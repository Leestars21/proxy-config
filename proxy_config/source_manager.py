"""Local source operations using the existing subscription and identity engines."""
from __future__ import annotations

import copy
from datetime import datetime, timezone
from pathlib import Path
import re
import secrets
from urllib.parse import urlsplit

import requests
import yaml

from native_topology import compile_native_topology
from node_engine import normalize_source, safe_display
from sources import failure_category, parse_payload

MAX_BYTES = 25_000_000


class SourceError(ValueError):
    pass


def _now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def public_name(value) -> str:
    value = safe_display(str(value or ""))
    value = re.sub(r"\b[0-9a-fA-F]{8}-[0-9a-fA-F-]{27,}\b", "[标识已隐藏]", value)
    return value[:160]


def _source(workspace, source_id):
    matches = [s for s in workspace.get("sources", []) if str(s.get("id")) == str(source_id)]
    if len(matches) != 1:
        raise SourceError("source_not_found")
    return matches[0]


def _validate(source):
    if not str(source.get("name", "")).strip():
        raise SourceError("source_name_required")
    kind = source.get("kind", "url")
    if kind not in {"url", "file", "node"}:
        raise SourceError("source_kind_invalid")
    if kind == "url" and urlsplit(str(source.get("url", ""))).scheme not in {"http", "https"}:
        raise SourceError("invalid_subscription_url")
    if kind == "file" and not str(source.get("path", "")).strip():
        raise SourceError("source_path_required")
    if kind == "node" and not any(key in source for key in ("node", "text", "payload", "input_payload")):
        raise SourceError("node_required")


def add_source(workspace: dict, source: dict) -> str:
    item = copy.deepcopy(source)
    _validate(item)
    item["id"] = "src-" + secrets.token_hex(8)
    item["name"] = public_name(item["name"])
    item.setdefault("enabled", True)
    item.setdefault("interval", 3600)
    item.setdefault("status", "not_checked")
    if item.get("kind") == "node" and "payload" in item:
        item["input_payload"] = item.pop("payload")
    workspace.setdefault("sources", []).append(item)
    return item["id"]


def edit_source(workspace: dict, source_id: str, changes: dict) -> None:
    source = _source(workspace, source_id)
    allowed = {"name", "enabled", "kind", "url", "path", "node", "text", "payload", "interval"}
    candidate = {**source, **{k: copy.deepcopy(v) for k, v in changes.items() if k in allowed and k != "payload"}}
    if "payload" in changes:
        candidate.pop("node", None)
        candidate.pop("text", None)
        candidate["input_payload"] = copy.deepcopy(changes["payload"])
    elif "text" in changes:
        candidate.pop("node", None)
        candidate.pop("input_payload", None)
    elif "node" in changes:
        candidate.pop("text", None)
        candidate.pop("input_payload", None)
    _validate(candidate)
    candidate["name"] = public_name(candidate["name"])
    source.clear()
    source.update(candidate)


def remove_source(workspace: dict, source_id: str) -> None:
    _source(workspace, source_id)
    workspace["sources"] = [s for s in workspace["sources"] if str(s["id"]) != str(source_id)]
    # Fixed group IDs remain as missing references, visible to the validation screen.
    workspace["records"] = [r for r in workspace.get("records", []) if r.get("source_id") != source_id]


def _settings(workspace):
    settings = copy.deepcopy(workspace.get("settings", {}))
    settings["overrides"] = {node_id: {k: v for k, v in override.items() if k != "exclude"}
                             for node_id, override in workspace.get("overrides", {}).items()}
    settings.setdefault("display", {})["compact_names"] = True
    return settings


def set_override(workspace: dict, node_id: str, changes: dict) -> None:
    record = next((r for r in workspace.get("records", []) if r["id"] == node_id), None)
    if record is None:
        raise SourceError("node_not_found")
    allowed = {"name", "region", "exclude", "enabled", "front", "chain", "line"}
    override = workspace.setdefault("overrides", {}).setdefault(node_id, {})
    override.update({k: copy.deepcopy(v) for k, v in changes.items() if k in allowed})
    source = _source(workspace, record["source_id"])
    if source.get("payload"):
        records, _ = normalize_source(source, source["payload"], workspace["records"], _settings(workspace))
        topology = compile_native_topology(source, source["payload"], records, source.get("topology"))
        source["topology"] = topology
        workspace["records"] = [r for r in workspace["records"] if r["source_id"] != source["id"]] + records


def refresh_records(workspace: dict) -> None:
    """Reapply display/classification overrides from the last valid in-memory cache."""
    previous = workspace.setdefault("records", [])
    for source in workspace.get("sources", []):
        if not source.get("payload"):
            continue
        records, _ = normalize_source(source, source["payload"], previous, _settings(workspace))
        source["topology"] = compile_native_topology(source, source["payload"], records, source.get("topology"))
        previous = [r for r in previous if r.get("source_id") != source["id"]] + records
    workspace["records"] = previous


def _fetch(url: str, timeout=25) -> tuple[str, dict]:
    if urlsplit(url).scheme not in {"http", "https"}:
        raise SourceError("invalid_subscription_url")
    with requests.Session() as session:
        session.trust_env = False
        with session.get(url, headers={"User-Agent": "Clash.Meta"}, timeout=timeout, stream=True) as response:
            response.raise_for_status()
            chunks = []
            length = 0
            for chunk in response.iter_content(65536):
                length += len(chunk)
                if length > MAX_BYTES:
                    raise SourceError("empty_or_oversized_subscription")
                chunks.append(chunk)
            return b"".join(chunks).decode("utf-8-sig"), _userinfo(response.headers)


def _userinfo(headers) -> dict:
    value = headers.get("subscription-userinfo", "")
    values = {}
    for key, number in re.findall(r"\b(upload|download|total|expire)\s*=\s*(\d+)", value, re.I):
        values[key.lower()] = int(number)
    result = {"traffic_available": bool(values)}
    if values:
        result.update(upload=values.get("upload", 0), download=values.get("download", 0), total=values.get("total", 0))
        result["used"] = result["upload"] + result["download"]
        result["remaining"] = max(0, result["total"] - result["used"])
        if values.get("expire"):
            try:
                result["expire"] = datetime.fromtimestamp(values["expire"], timezone.utc).isoformat(timespec="seconds")
            except (OverflowError, OSError, ValueError):
                pass
    return result


def _read_file(path: Path) -> str:
    if not path.is_file():
        raise SourceError("local_source_missing")
    if path.stat().st_size > MAX_BYTES:
        raise SourceError("empty_or_oversized_subscription")
    return path.read_text(encoding="utf-8-sig")


def _parse(text: str) -> dict:
    """Accept provider-only Mihomo YAML while reusing the existing URI/YAML parser."""
    if not text or len(text) > MAX_BYTES:
        raise SourceError("empty_or_oversized_subscription")
    try:
        data = yaml.safe_load(text)
    except yaml.YAMLError:
        data = None
    if isinstance(data, dict) and isinstance(data.get("proxy-providers"), dict) and "proxies" not in data:
        data["proxies"] = []
        return data
    return parse_payload(text)


def _close_providers(payload: dict, base: Path | None) -> dict:
    """Resolve provider membership locally for the existing native topology compiler."""
    providers = payload.get("proxy-providers", {})
    if not isinstance(providers, dict):
        raise SourceError("provider_format_invalid")
    if not providers:
        return payload
    closed = copy.deepcopy(payload)
    closed.setdefault("proxies", [])
    provider_members = {}
    provider_payloads = {}
    for name, provider in providers.items():
        if not isinstance(provider, dict):
            raise SourceError("provider_format_invalid")
        item = provider.get("payload")
        provider_payload = {"proxies": item} if isinstance(item, list) else None
        if provider_payload is None and provider.get("path") and base:
            candidate = (base / str(provider["path"])).resolve()
            if candidate.is_relative_to(base.resolve()) and candidate.is_file() and candidate.suffix.lower() in {".yaml", ".yml"}:
                provider_payload = _parse(_read_file(candidate))
        if provider_payload is None and provider.get("url"):
            text, _ = _fetch(str(provider["url"]))
            provider_payload = _parse(text)
        if provider_payload is None:
            raise SourceError("native_provider_unresolved")
        proxies = provider_payload.get("proxies", [])
        if not isinstance(proxies, list):
            raise SourceError("provider_format_invalid")
        provider_payloads[name] = copy.deepcopy(provider_payload)
        override = provider.get("override", {}) or {}
        if not isinstance(override, dict):
            raise SourceError("native_provider_override_invalid")
        if provider.get("override-expr") or any(key in override for key in ("proxy-name", "override-expr")):
            raise SourceError("native_provider_expression_unsupported")
        adjusted = []
        for raw in proxies:
            if not isinstance(raw, dict):
                continue
            proxy = copy.deepcopy(raw)
            proxy.update({key: copy.deepcopy(value) for key, value in override.items()
                          if key not in {"additional-prefix", "additional-suffix"}})
            proxy["name"] = str(override.get("additional-prefix", "")) + str(proxy.get("name", "")) + str(override.get("additional-suffix", ""))
            try:
                include = provider.get("filter")
                exclude = provider.get("exclude-filter")
                if include and not any(re.search(part, proxy["name"]) for part in str(include).split("`")):
                    continue
                if exclude and any(re.search(part, proxy["name"]) for part in str(exclude).split("`")):
                    continue
                excluded_types = set(re.split(r"[|,]", str(provider.get("exclude-type", "")).casefold()))
                if str(proxy.get("type", "")).casefold() in excluded_types:
                    continue
            except re.error:
                raise SourceError("native_provider_filter_invalid") from None
            adjusted.append(proxy)
        provider_members[name] = [p.get("name") for p in adjusted if p.get("name")]
        closed["proxies"].extend(adjusted)
    all_names = [p.get("name") for p in closed["proxies"] if isinstance(p, dict) and p.get("name")]
    for group in closed.get("proxy-groups", []):
        if not isinstance(group, dict):
            continue
        members = list(group.get("proxies", []))
        for name in group.get("use", []):
            if name not in provider_members:
                raise SourceError("native_provider_reference_invalid")
            members.extend(provider_members[name])
        if any(group.get(key) for key in ("include-all", "include-all-proxies", "include-all-providers")):
            members.extend(all_names)
        include = group.get("filter")
        exclude = group.get("exclude-filter")
        if include:
            members = [name for name in members if re.search(str(include), str(name))]
        if exclude:
            members = [name for name in members if not re.search(str(exclude), str(name))]
        group["proxies"] = list(dict.fromkeys(members))
        for key in ("use", "include-all", "include-all-proxies", "include-all-providers", "filter", "exclude-filter"):
            group.pop(key, None)
    closed["source-provider-definitions"] = copy.deepcopy(providers)
    closed["source-provider-payloads"] = provider_payloads
    closed["source-providers-resolved"] = True
    return closed


def _read_source(source) -> tuple[dict, dict]:
    kind = source.get("kind", "url")
    base = None
    metadata = {}
    if kind == "url":
        text, metadata = _fetch(str(source.get("url", "")))
        payload = _parse(text)
    elif kind == "file":
        path = Path(source["path"]).expanduser()
        base = path.parent
        payload = _parse(_read_file(path))
    elif kind == "node":
        if isinstance(source.get("node"), dict):
            payload = {"proxies": [copy.deepcopy(source["node"])]}
        elif str(source.get("text", "")).strip():
            payload = _parse(str(source["text"]))
        elif isinstance(source.get("input_payload"), dict):
            payload = copy.deepcopy(source["input_payload"])
        elif isinstance(source.get("payload"), dict):
            payload = copy.deepcopy(source.get("original_payload", source["payload"]))
        else:
            payload = _parse(str(source.get("text", "")))
    else:
        raise SourceError("source_kind_invalid")
    closed = _close_providers(payload, base)
    closed["source-original-payload"] = copy.deepcopy(payload)
    return closed, metadata


def update_sources(workspace: dict, source_id: str | None = None) -> dict:
    previous = workspace.setdefault("records", [])
    reports = []
    for source in workspace.setdefault("sources", []):
        sid = str(source["id"])
        if source_id is not None and sid != str(source_id):
            continue
        prior = [r for r in previous if r.get("source_id") == sid]
        if not source.get("enabled", True):
            reports.append({"source_id": sid, "status": "disabled", "count": len(prior)})
            continue
        try:
            payload, metadata = _read_source(source)
            records, excluded = normalize_source(source, payload, prior, _settings(workspace))
            if not records:
                raise SourceError("no_valid_nodes")
            topology = compile_native_topology(source, payload, records, source.get("topology"))
            if not any(r.get("single") for r in records) and not topology["supported"]:
                raise SourceError("no_valid_nodes")
            old_ids = {r["id"] for r in prior}
            new_ids = {r["id"] for r in records}
            changes = {"added": len(new_ids - old_ids), "deleted": len(old_ids - new_ids),
                       "renamed": sum(bool(r.get("renamed")) for r in records),
                       "changed": sum(bool(r.get("connection_changed")) for r in records)}
            source.update(payload=payload, topology=topology, status="ok", error=None,
                          provider_payloads=payload.get("source-provider-payloads", {}),
                          original_payload=payload.get("source-original-payload", payload),
                          metadata=metadata, checked_at=_now(), last_valid_at=_now(), changes=changes,
                          excluded_count=len(excluded))
            previous = [r for r in previous if r.get("source_id") != sid] + records
            workspace["records"] = previous
        except Exception as error:
            category = str(error) if isinstance(error, SourceError) else failure_category(error)
            if not re.fullmatch(r"[a-z0-9_]+", category):
                category = "subscription_processing_error"
            source.update(status="stale" if prior else "unavailable", error=category, checked_at=_now())
        reports.append({"source_id": sid, "status": source["status"], "count": len([r for r in previous if r["source_id"] == sid]),
                        "error": source.get("error"), "changes": source.get("changes", {}),
                        "using_last_valid": source["status"] == "stale"})
    return {"sources": reports, "nodes": len(previous),
            "updated": sum(r["status"] == "ok" for r in reports),
            "failed": sum(r["status"] in {"stale", "unavailable"} for r in reports)}


def public_sources(workspace: dict) -> list[dict]:
    return [{"id": s["id"], "name": public_name(s.get("name")), "kind": s.get("kind"),
             "enabled": s.get("enabled", True), "status": s.get("status", "not_checked"),
             "error": s.get("error"), "nodes": sum(r.get("source_id") == s["id"] for r in workspace.get("records", [])),
             "metadata": {k: v for k, v in s.get("metadata", {}).items() if k in {"traffic_available", "upload", "download", "used", "total", "remaining", "expire"}},
             "checked_at": s.get("checked_at"), "changes": s.get("changes", {})}
            for s in workspace.get("sources", [])]


def public_nodes(workspace: dict) -> list[dict]:
    enabled = {s["id"] for s in workspace.get("sources", []) if s.get("enabled", True)}
    result = []
    for record in workspace.get("records", []):
        override = workspace.get("overrides", {}).get(record["id"], {})
        verification = record.get("verification", {})
        single = verification.get("single", {})
        chain = verification.get("chain", {})
        single_status = single.get("status", "unmeasured") if isinstance(single, dict) else "unmeasured"
        chain_status = chain.get("status", "unmeasured") if isinstance(chain, dict) else "unmeasured"
        if single_status == "unmeasured" and verification.get("exit_checked_at") and verification.get("exit_region"):
            single_status = "passed"
        if chain_status == "unmeasured" and "chain_compatible" in verification:
            chain_status = "passed" if verification["chain_compatible"] is True else "failed"
        result.append({"id": record["id"], "source_id": record["source_id"],
                       "source_name": public_name(record.get("source_name")),
                       "name": public_name(override.get("name") or record.get("name")),
                       "original_name": public_name(record.get("original_name")),
                       "region": override.get("region") or record.get("region", "UNKNOWN"),
                       "protocol": record.get("protocol", ""),
                       "enabled": record["source_id"] in enabled and override.get("enabled", True) and not override.get("exclude", False),
                       "excluded": override.get("exclude", False), "single": record.get("single", False),
                       "native_chain": record.get("native_chain", False), "chain": record.get("chain", False),
                       "single_status": single_status, "chain_status": chain_status,
                       "availability": single_status,
                       "line": override.get("line", ""),
                       "entry_region": "UNKNOWN",
                       "exit_region": str(verification.get("exit_region", "UNKNOWN"))[:16],
                       "region_evidence": "人工分类" if override.get("region") else "机场名称标注",
                       "attributes": ", ".join(public_name(a.get("value", "")) + "（机场标注未验证）" for a in record.get("attributes", []) if isinstance(a, dict)),
                       "changed": bool(record.get("connection_changed")), "renamed": bool(record.get("renamed"))})
    return result
