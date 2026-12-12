"""Native HTTP provider planning. Private inputs stay in local processes."""
from __future__ import annotations

import copy
import hashlib
import json
import os
from pathlib import Path
import re
from urllib.parse import urlsplit

import yaml

from node_engine import classification_exclusions

NATIVE_PENDING_MARKER = " | 原生依赖待处理"


def _component(value: str) -> str:
    return value if re.fullmatch(r"[A-Za-z0-9_-]{1,100}", value) else "src-" + hashlib.sha256(value.encode()).hexdigest()[:16]


def _label(value: str, sid: str) -> str:
    if not value or re.search(r"https?://|\S+@\S+|[\r\n]", value, re.I):
        return "来源 " + _component(sid)
    return value.strip()


def _exact(names: list[str]) -> str:
    return "^(?:" + "|".join(re.escape(n) for n in names) + ")$" if names else "^$"


def _json(path: Path, default):
    try:
        return json.loads(path.read_text(encoding="utf-8")) if path.exists() else copy.deepcopy(default)
    except (OSError, ValueError):
        raise ValueError("GEN_DYNAMIC_STATE_INVALID") from None


def _payload(root: Path, sid: str, records: list[dict]) -> dict:
    path = root / "cache" / (_component(sid) + ".yaml")
    if path.is_file():
        try:
            value = yaml.safe_load(path.read_text(encoding="utf-8-sig"))
            if isinstance(value, dict) and isinstance(value.get("proxies"), list):
                return value
        except (OSError, yaml.YAMLError):
            pass
    proxies = []
    for record in records:
        proxy = copy.deepcopy(record["proxy"])
        proxy["name"] = record.get("original_name", record["name"])
        proxies.append(proxy)
    return {"proxies": proxies}


def plan_providers(root: Path, settings: dict, records: list[dict]) -> dict:
    """Return private definitions plus safe status for every enabled source."""
    updates = settings.get("provider_updates") or {}
    active = updates.get("mode", "file") == "native-http"
    status = _json(root / "state" / "source_status.json", {})
    result = {}
    for source in settings.get("sources", []):
        if not source.get("enabled", True):
            continue
        sid = str(source["id"])
        own = [r for r in records if str(r.get("source_id")) == sid]
        payload = _payload(root, sid, own)
        raw = [p for p in payload.get("proxies", []) if isinstance(p, dict)]
        mode = source.get("provider_mode", "auto")
        if mode not in {"auto", "http", "file"}:
            raise ValueError("GEN_PROVIDER_MODE_INVALID")
        reason = "native_http"
        observed = status.get(sid, {}).get("native_format")
        if not active or mode == "file":
            reason = "local_adapter_selected"
        elif source.get("kind") != "url":
            reason = "local_file_requires_manual_update"
        elif any(p.get("dialer-proxy") for p in raw) or any(r.get("inherited_dialer") or r.get("native_chain") for r in own):
            reason = "native_graph_requires_adapter"
        elif mode == "auto" and observed in {"yaml-list", "unknown"}:
            reason = "subscription_format_requires_adapter"
        elif urlsplit(str(source.get("url", ""))).scheme not in {"http", "https"}:
            reason = "subscription_url_missing_or_invalid"
        elif len([p.get("name") for p in raw]) != len({p.get("name") for p in raw}):
            reason = "duplicate_source_names_require_adapter"
        else:
            from node_engine import validate_proxy
            if any(validate_proxy(p) for p in raw):reason="invalid_source_entries_require_adapter"
        use_http = reason == "native_http"
        item = {"mode": "http" if use_http else "file", "reason": reason,
                "remote_format": observed or "unverified", "remote_format_verified": bool(observed),
                "definition": None, "seed": None, "prefix": None}
        if not use_http:
            result[sid] = item
            continue
        interval = max(60, int(source.get("interval", updates.get("interval", 3600))))
        prefix = _label(str(source.get("name", sid)), sid) + " | "
        mappings = []
        known = []
        expressions = []
        for record in own:
            original = record.get("original_name", record["name"])
            existing = record["name"]
            # Existing normalized names remain stable. A changed protocol must
            # be renamed from its original label rather than keep a stale type.
            target = existing[len(prefix):] if existing.startswith(prefix) else existing
            final_name = prefix + target
            mappings.append({"pattern": "^" + re.escape(original) + "$", "target": target})
            known.append(final_name)
            expected_type = str(record["proxy"].get("type", ""))
            expressions.append("(select(.name == " + json.dumps(final_name, ensure_ascii=False)
                               + " and .type != " + json.dumps(expected_type) + ") | .name) = "
                               + json.dumps(prefix + original, ensure_ascii=False))
        # Conditional assignment preserves the object when its name matches.
        expressions.append("(select(.name | test(" + json.dumps(_exact(known), ensure_ascii=False)
                           + ") | not) | .name) = .name + \" | \" + (.type | upcase) + "
                           + json.dumps(" | #" + hashlib.sha256(sid.encode()).hexdigest()[:8]))
        # A previously simple subscription can introduce a source-owned dialer
        # later. Preserve its parameters, but keep it out of ordinary/front pools
        # until the local adapter has closed the dependency graph.
        expressions.append('(select(."dialer-proxy" != null and ."dialer-proxy" != "") | .name) = .name + '
                           + json.dumps(NATIVE_PENDING_MARKER, ensure_ascii=False))
        excludes = classification_exclusions(settings)
        excludes.extend(source.get("exclude_patterns", []))
        excluded = _json(root / "state" / "excluded.json", [])
        excludes.extend("^" + re.escape(e.get("original_name", "")) + "$" for e in excluded
                        if str(e.get("source_id")) == sid and e.get("reason") == "manual_exclusion")
        definition = {"type": "http", "url": source["url"], "interval": interval,
                      "path": (root / "providers" / "http" / (_component(sid) + ".yaml")).as_posix(),
                      "proxy": source.get("download_proxy", updates.get("download_proxy", "DIRECT")),
                      "override": {"additional-prefix": prefix, "proxy-name": mappings,
                                   "override-expr": expressions}}
        if source.get("headers"):
            definition["header"] = {str(k): v if isinstance(v, list) else [str(v)]
                                    for k, v in source["headers"].items()}
        if excludes:
            definition["exclude-filter"] = "(?i)(?:" + "|".join("(?:" + str(p) + ")" for p in excludes) + ")"
        item.update(definition=definition, seed={"proxies": raw}, prefix=prefix, interval=interval,
                    naming="stable_existing_names_and_actual_yaml_type_for_new_nodes")
        result[sid] = item
    return result


def seed_caches(plan: dict) -> None:
    """Seed only missing HTTP caches; never replace an updated valid cache."""
    for item in plan.values():
        if item["mode"] != "http":
            continue
        path = Path(item["definition"]["path"])
        if path.exists():
            continue
        path.parent.mkdir(parents=True, exist_ok=True)
        temporary = path.with_suffix(".yaml.pending")
        temporary.write_text(yaml.safe_dump(item["seed"], allow_unicode=True, sort_keys=False), encoding="utf-8")
        # Project command locking serializes generation; an existing cache is
        # still protected if another local caller completed a seed first.
        if path.exists():
            temporary.unlink()
        else:
            os.replace(temporary, path)


def add_dynamic_choices(group: dict, plan: dict, ids: list[str], static_names: list[str], uses: list[str]) -> None:
    """Replace exact-name snapshots with source-prefix alternatives."""
    dynamic_ids = [sid for sid in ids if plan[sid]["mode"] == "http"]
    combined = list(dict.fromkeys(uses + [_component(sid) + "-http" for sid in dynamic_ids]))
    if not combined:
        group["proxies"] = ["REJECT"]
        return
    group["use"] = combined
    patterns = [re.escape(name) for name in static_names]
    patterns.extend(re.escape(plan[sid]["prefix"]) + ".*" for sid in dynamic_ids)
    group["filter"] = "^(?:" + "|".join(patterns) + ")$" if patterns else "^$"
    if group.get("proxies") == ["REJECT"] and patterns:
        group.pop("proxies")
    group["empty-fallback"] = "REJECT"
    marker = re.escape(NATIVE_PENDING_MARKER) + "$"
    prior = group.get("exclude-filter")
    group["exclude-filter"] = "(?:" + prior + ")|(?:" + marker + ")" if prior else marker


def safe_status(plan: dict) -> dict:
    return {sid: {k: item.get(k) for k in ("mode", "reason", "remote_format", "remote_format_verified", "interval", "naming")}
            for sid, item in plan.items()}
