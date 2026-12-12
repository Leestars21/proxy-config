"""Preserve source-owned dialer graphs in a separate native provider.

Only local scripts handle private records. Errors contain fixed codes, and tests
use fictional source graphs. Native routes never silently become new dialers.
"""
from __future__ import annotations

import copy
import hashlib
import json

from node_engine import safe_display


class TopologyError(ValueError):
    pass


def _hash(value) -> str:
    return hashlib.sha256(json.dumps(value, sort_keys=True, ensure_ascii=False,
                                     default=str).encode("utf-8")).hexdigest()


def compile_native_topology(source: dict, payload: dict, records: list,
                            previous: dict | None = None) -> dict:
    sid = str(source["id"])
    roots = [r for r in records if r["proxy"].get("dialer-proxy")]
    if not roots:
        return {"source_id": sid, "groups": [], "proxies": [], "nodes": {},
                "supported": 0, "rejected": 0, "errors": {}, "hash": _hash([])}
    original_proxies = [p for p in payload.get("proxies", []) if isinstance(p, dict)]
    original_names = {p.get("name") for p in original_proxies}
    by_name = {}
    for record in records:
        for name in [record.get("original_name"), *record.get("aliases", [])]:
            if name in original_names:
                by_name.setdefault(name, []).append(record)
    groups = {}
    for group in payload.get("proxy-groups", []):
        if isinstance(group, dict) and isinstance(group.get("name"), str):
            if group["name"] in groups:
                raise TopologyError("native_duplicate_group_name")
            groups[group["name"]] = group
    source_label = safe_display(str(source.get("name", sid)))
    group_names = {name: "机场原生前置 · " + source_label + " · " + safe_display(name)
                   + " | " + _hash([sid, name])[:8] for name in groups}
    proxies_out = {}; groups_out = {}; visiting = set(); finished = {}
    direct_groups = {str(r["proxy"]["dialer-proxy"]) for r in roots
                     if str(r["proxy"]["dialer-proxy"]) in groups}

    def resolve(name: str) -> str:
        if name in {"DIRECT", "REJECT"}:
            return name
        if name in by_name and name in groups:
            raise TopologyError("native_ambiguous_reference")
        kind = "group" if name in groups else "proxy"
        key = (kind, name)
        if key in visiting:
            raise TopologyError("native_reference_cycle")
        if key in finished:
            return finished[key]
        visiting.add(key)
        try:
            if kind == "group":
                original = groups[name]
                if original.get("type") not in {"select", "url-test", "fallback", "load-balance"}:
                    raise TopologyError("native_group_type_unsupported")
                if original.get("use") or original.get("include-all") or original.get("include-all-providers") or original.get("include-all-proxies"):
                    raise TopologyError("native_dynamic_group_unresolved")
                if original.get("filter") or original.get("exclude-filter"):
                    raise TopologyError("native_group_filter_unsupported")
                options = original.get("proxies")
                if not isinstance(options, list):
                    raise TopologyError("native_group_options_missing")
                resolved = []
                for option in options:
                    if not isinstance(option, str):
                        raise TopologyError("native_group_option_invalid")
                    # Announcements and manually excluded nodes can be omitted;
                    # a wholly empty front is rejected, never DIRECT fallback.
                    if option in original_names and option not in by_name:
                        continue
                    resolved.append(resolve(option))
                if not resolved:
                    raise TopologyError("native_group_empty")
                adjusted = copy.deepcopy(original)
                adjusted["name"] = group_names[name]
                adjusted["proxies"] = list(dict.fromkeys(resolved))
                adjusted["hidden"] = not (name in direct_groups and len(direct_groups) <= 3)
                adjusted["empty-fallback"] = "REJECT"
                groups_out[name] = adjusted
                mapped = adjusted["name"]
            else:
                matches = by_name.get(name, [])
                unique = {r["id"]: r for r in matches}
                if not unique:
                    raise TopologyError("native_reference_unresolved")
                if len(unique) != 1:
                    raise TopologyError("native_duplicate_proxy_name")
                record = next(iter(unique.values()))
                proxy = copy.deepcopy(record["proxy"])
                suffix = " | 机场原生链路" if proxy.get("dialer-proxy") else " | 原生前置"
                proxy["name"] = record["name"] + suffix
                if proxy.get("dialer-proxy"):
                    proxy["dialer-proxy"] = resolve(str(proxy["dialer-proxy"]))
                proxies_out[record["id"]] = proxy
                mapped = proxy["name"]
            finished[key] = mapped
            return mapped
        finally:
            visiting.discard(key)

    nodes = {}; errors = {}
    for record in roots:
        record["chain"] = False
        record["single"] = False
        record["front"] = False
        try:
            name = resolve(record["original_name"])
            nodes[record["id"]] = {"name": name, "supported": True}
            record["native_chain"] = True
            record.pop("native_chain_error", None)
        except TopologyError as error:
            code = str(error)
            nodes[record["id"]] = {"supported": False, "error": code}
            errors[code] = errors.get(code, 0) + 1
            record["native_chain"] = False
            record["native_chain_error"] = code
    topology_hash = _hash({"groups": list(groups_out.values()), "proxies": list(proxies_out.values()),
                           "nodes": nodes})
    prior_hash = (previous or {}).get("hash")
    for record in roots:
        if prior_hash != topology_hash:
            record["verification"] = {}
            record["exit_region"] = {"value": "UNKNOWN", "verified": False}
            record["native_topology_changed"] = True
        else:
            record.pop("native_topology_changed", None)
        record["native_topology_hash"] = topology_hash
    return {"source_id": sid, "groups": list(groups_out.values()), "proxies": list(proxies_out.values()),
            "nodes": nodes, "supported": sum(value["supported"] for value in nodes.values()),
            "rejected": sum(not value["supported"] for value in nodes.values()),
            "errors": errors, "hash": topology_hash}


def source_validation_config(source: dict, payload: dict, records: list) -> dict:
    """Build a local validation config, preserving only source-owned topology."""
    topology = compile_native_topology(source, payload, copy.deepcopy(records))
    proxies = [copy.deepcopy(r["proxy"]) for r in records if not r["proxy"].get("dialer-proxy")]
    proxies.extend(topology["proxies"])
    return {"mode": "rule", "mixed-port": 0, "tun": {"enable": False}, "dns": {"enable": False},
            "proxies": proxies, "proxy-groups": topology["groups"], "rules": ["MATCH,REJECT"]}


def provider_groups(topology: dict, provider_key: str) -> list:
    """Convert concrete source choices without changing a source's first option."""
    import re
    concrete_order = [p["name"] for p in topology.get("proxies", [])]
    concrete = set(concrete_order)
    result = []; helpers = {}
    for original in topology.get("groups", []):
        group = copy.deepcopy(original)
        choices = group.pop("proxies", [])
        names = [name for name in choices if name in concrete]
        static = [name for name in choices if name not in concrete]
        # Mihomo lists static group choices before provider nodes, and provider
        # choices follow provider order. Preserve the source order when either
        # would change it, especially when DIRECT originally followed a front.
        provider_order = static + [name for name in concrete_order if name in names]
        if names and provider_order != choices:
            ordered = []
            for choice in choices:
                if choice not in concrete:
                    ordered.append(choice)
                    continue
                helper_name = "原生前置选项 · " + _hash([topology.get("source_id"), choice])[:16]
                helpers[helper_name] = {"name": helper_name, "type": "select", "hidden": True,
                                        "empty-fallback": "REJECT", "use": [provider_key],
                                        "filter": "^(?:" + re.escape(choice) + ")$"}
                ordered.append(helper_name)
            group["proxies"] = ordered
            result.append(group)
            continue
        if names:
            group["use"] = [provider_key]
            group["filter"] = "^(?:" + "|".join(re.escape(name) for name in names) + ")$"
        if static:
            group["proxies"] = static
        if not names and not static:
            group["proxies"] = ["REJECT"]
        result.append(group)
    result.extend(helpers.values())
    return result
