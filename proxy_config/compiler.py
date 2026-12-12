"""Editable local compiler. Private connection dictionaries never enter reports."""
from __future__ import annotations

import copy
import hashlib
import json
from pathlib import Path
import re

import yaml

from native_topology import compile_native_topology, provider_groups, TopologyError
from node_engine import safe_display, validate_proxy


TEST_URL = "https://www.gstatic.com/generate_204"
GROUP_TYPES = {"select", "url-test", "fallback", "load-balance"}
BUILTINS = {"DIRECT", "REJECT", "REJECT-DROP", "PASS", "COMPATIBLE"}
RULE_TYPES = {
    "DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-KEYWORD", "DOMAIN-REGEX", "GEOSITE", "GEOIP",
    "IP-CIDR", "IP-CIDR6", "IP-SUFFIX", "IP-ASN", "SRC-IP-CIDR", "SRC-IP-SUFFIX",
    "SRC-IP-ASN", "SRC-GEOIP", "DST-PORT", "SRC-PORT", "IN-PORT", "IN-TYPE",
    "IN-USER", "IN-NAME", "PROCESS-NAME", "PROCESS-PATH", "PROCESS-NAME-REGEX",
    "PROCESS-PATH-REGEX", "NETWORK", "UID", "AND", "OR", "NOT", "MATCH",
}


class CompileError(ValueError):
    """The message is a fixed error code, never source data."""


def _digest(value) -> str:
    return hashlib.sha256(json.dumps(value, sort_keys=True, ensure_ascii=False,
                                     default=str).encode("utf-8")).hexdigest()


def node_signature(record: dict) -> str:
    """Matches existing isolated candidate detection evidence."""
    value = [record["id"], record.get("connection_hash"), record.get("endpoint_hash"),
             record.get("proxy")]
    return hashlib.sha256(json.dumps(value, sort_keys=True, default=str).encode()).hexdigest()


def _issue(code: str, message: str, group=None, severity="error") -> dict:
    result = {"code": code, "message": message, "severity": severity}
    if group is not None:
        result["group"] = safe_display(str(group))
    return result


def _records(workspace: dict) -> list[dict]:
    enabled = {str(s.get("id")) for s in workspace.get("sources", []) if s.get("enabled", True)}
    records = []
    names = set()
    for original in workspace.get("records", []):
        if str(original.get("source_id")) not in enabled:
            continue
        override = workspace.get("overrides", {}).get(str(original.get("id")), {})
        if original.get("excluded") or override.get("exclude") or override.get("enabled") is False:
            continue
        record = copy.deepcopy(original)
        if override.get("region"):
            record["region"] = str(override["region"])
        if override.get("name"):
            record["name"] = safe_display(str(override["name"])) + " | " + str(record["id"]).rsplit("-", 1)[-1][:7]
        if not record.get("name"):
            record["name"] = safe_display(str(record.get("original_name", "节点")))
        if record["name"] in names or record["name"] in BUILTINS:
            record["name"] += " | " + _digest([record.get("source_id"), record["id"]])[:9]
        names.add(record["name"])
        if isinstance(record.get("proxy"), dict):
            record["proxy"]["name"] = record["name"]
        records.append(record)
    return records


def _availability(record: dict, connection: str) -> str:
    verification = record.get("verification", {})
    if connection == "chain":
        if verification.get("chain_probe_status") == "unmeasured":
            return "unmeasured"
        value = verification.get("chain_compatible", verification.get("chain"))
    elif connection == "native":
        value = verification.get("native", verification.get("native_chain"))
    else:
        value = verification.get("single", verification.get("available"))
    if isinstance(value, dict):
        value = value.get("passed", value.get("status"))
    if value is True or value == "passed":
        return "passed"
    if value is False or value == "failed":
        return "failed"
    return "unmeasured"


def _match(record: dict, group: dict) -> bool:
    filters = group.get("filter") or {}
    for field, key in (("sources", "source_id"), ("regions", "region"), ("protocols", "protocol")):
        values = filters.get(field) or []
        if values and str(record.get(key)) not in set(map(str, values)):
            return False
    search = str(filters.get("search", "")).casefold().strip()
    if search and search not in (str(record.get("name", "")) + " " +
                                 str(record.get("original_name", ""))).casefold():
        return False
    expression = filters.get("regex")
    if expression:
        try:
            if re.search(str(expression), str(record.get("original_name", ""))) is None:
                return False
        except re.error:
            return False
    line = str(filters.get("line", "")).casefold().strip()
    if line:
        marked = " ".join(str(attribute.get("value", "")) for attribute in record.get("attributes", [])
                          if isinstance(attribute, dict))
        if line not in (marked + " " + str(record.get("original_name", ""))).casefold():
            return False
    availability = filters.get("availability", "all")
    if availability not in {None, "", "all"} and _availability(record, group.get("connection", "single")) != availability:
        return False
    return True


def matching_nodes(workspace: dict, group: dict) -> list[dict]:
    """Resolve the persistent fixed list or the current dynamic filter."""
    candidates = _records(workspace)
    connection = group.get("connection", "single")
    if connection == "native":
        candidates = [r for r in candidates if r.get("proxy", {}).get("dialer-proxy")]
    else:
        candidates = [r for r in candidates if not r.get("proxy", {}).get("dialer-proxy")
                      and not r.get("inherited_dialer")]
    if group.get("mode", "dynamic") == "fixed":
        by_id = {str(r["id"]): r for r in candidates}
        return [by_id[str(node_id)] for node_id in dict.fromkeys(group.get("node_ids", []))
                if str(node_id) in by_id]
    return [record for record in candidates if _match(record, group)]


def dependency_edges(workspace: dict) -> list[tuple[str, str]]:
    groups = workspace.get("groups", [])
    names = {g.get("name") for g in groups}
    edges = []
    for group in groups:
        refs = list(group.get("references", []))
        if group.get("connection") == "chain":
            refs.append(group.get("front", "前置节点"))
        for reference in refs:
            if reference in names:
                edges.append((group.get("name"), reference))
    return list(dict.fromkeys(edges))


def _split_rule(rule: str) -> list[str]:
    parts, depth, start = [], 0, 0
    for index, char in enumerate(rule):
        if char == "(":
            depth += 1
        elif char == ")":
            depth -= 1
            if depth < 0:
                raise CompileError("rule_parenthesis_invalid")
        elif char == "," and depth == 0:
            parts.append(rule[start:index].strip())
            start = index + 1
    if depth:
        raise CompileError("rule_parenthesis_invalid")
    parts.append(rule[start:].strip())
    return parts


def _rule_parts(rule: str) -> list[str]:
    if not isinstance(rule, str) or "\n" in rule or "\r" in rule:
        raise CompileError("rule_format_invalid")
    parts = _split_rule(rule.strip())
    kind = parts[0].upper() if parts else ""
    if kind not in RULE_TYPES:
        raise CompileError("rule_type_unsupported")
    if kind == "MATCH":
        if len(parts) != 1:
            raise CompileError("rule_has_existing_target")
    elif len(parts) not in {2, 3} or not parts[1] or (len(parts) == 3 and parts[2].lower() != "no-resolve"):
        raise CompileError("rule_format_invalid")
    if kind in {"IP-CIDR", "IP-CIDR6", "SRC-IP-CIDR"}:
        import ipaddress
        try:
            ipaddress.ip_network(parts[1], strict=False)
        except ValueError:
            raise CompileError("rule_cidr_invalid") from None
    parts[0] = kind
    return parts


def _front_records(workspace: dict, front: str, visiting=None) -> list[dict]:
    records = _records(workspace)
    by_id = {r["id"]: r for r in records}
    by_name = {r["name"]: r for r in records}
    if front in by_id or front in by_name:
        record = by_id.get(front, by_name.get(front))
        return [record] if not record.get("proxy", {}).get("dialer-proxy") else []
    group = next((g for g in workspace.get("groups", []) if g.get("name") == front), None)
    if group is None or group.get("connection", "single") != "single":
        return []
    visiting = set(visiting or ())
    if front in visiting:
        return []
    visiting.add(front)
    result = matching_nodes(workspace, group)
    for reference in group.get("references", []):
        result.extend(_front_records(workspace, reference, visiting))
    return list({r["id"]: r for r in result}.values())


def _chain_allowed(record: dict, fronts: list[dict]) -> bool:
    if not fronts or record.get("proxy", {}).get("dialer-proxy"):
        return False
    verification = record.get("verification", {})
    region = record.get("region")
    if not region or region == "UNKNOWN":
        return False
    paths = verification.get("chain_paths", {})
    for front in fronts:
        if front["id"] == record["id"] or (record.get("endpoint_hash") and
                                             record.get("endpoint_hash") == front.get("endpoint_hash")):
            return False
        evidence = paths.get(front["id"], {})
        if evidence:
            if evidence.get("compatible", evidence.get("passed")) is not True:
                return False
            if evidence.get("exit_region") != region or evidence.get("front_signature") != node_signature(front):
                return False
            if evidence.get("landing_signature") != node_signature(record):
                return False
        elif not (verification.get("chain_compatible") is True
                  and verification.get("chain") is not False
                  and verification.get("chain_exit_region") == region
                  and verification.get("chain_front_id") == front["id"]
                  and verification.get("chain_front_signature") == node_signature(front)):
            return False
    return True


def _effective_fronts(workspace: dict, front: str, record: dict) -> list[dict]:
    fronts = _front_records(workspace, front)
    model = next((g for g in workspace.get("groups", []) if g.get("name") == front), None)
    if model and model.get("type") in {"url-test", "fallback", "load-balance"}:
        return [candidate for candidate in fronts if candidate["id"] != record["id"]
                and not (record.get("endpoint_hash") and candidate.get("endpoint_hash") == record["endpoint_hash"])]
    return fronts


def _safe_front_graph(workspace: dict, front: str, visited=None) -> bool:
    if front in BUILTINS:
        return front == "REJECT"
    records = _records(workspace)
    record = next((r for r in records if front in {r["id"], r["name"]}), None)
    if record:
        return not record.get("proxy", {}).get("dialer-proxy")
    model = next((g for g in workspace.get("groups", []) if g.get("name") == front), None)
    if model is None or model.get("connection", "single") != "single" or model.get("empty") == "DIRECT":
        return False
    visited = set(visited or ())
    if front in visited:
        return False
    visited.add(front)
    return all(_safe_front_graph(workspace, ref, visited) for ref in model.get("references", []))


def eligible_nodes(workspace: dict, group: dict) -> list[dict]:
    """UI preview of verified route eligibility, separate from raw filtering."""
    matches = matching_nodes(workspace, group)
    if group.get("connection") == "chain":
        front = group.get("front", "前置节点")
        return [record for record in matches if _chain_allowed(record, _effective_fronts(workspace, front, record))]
    if group.get("connection") == "native":
        eligible = set()
        records = _records(workspace)
        for source in workspace.get("sources", []):
            if not source.get("enabled", True):
                continue
            selected = [r for r in records if r.get("source_id") == str(source.get("id"))]
            try:
                topology = compile_native_topology(source, _materialize_native(source), selected,
                                                   source.get("native_topology"))
            except (TopologyError, TypeError, KeyError):
                continue
            eligible.update(node_id for node_id, result in topology.get("nodes", {}).items() if result.get("supported"))
        return [record for record in matches if record["id"] in eligible]
    return matches


def validate_workspace(workspace: dict) -> list[dict]:
    issues = []
    groups = workspace.get("groups", [])
    if not isinstance(groups, list):
        return [_issue("groups_invalid", "策略组数据格式错误。")]
    names = [g.get("name") for g in groups]
    records = _records(workspace)
    node_names = {r["name"] for r in records}
    node_ids = {r["id"] for r in records}
    known = set(names) | node_names | node_ids | BUILTINS
    for group in groups:
        name = group.get("name")
        if not isinstance(name, str) or not name.strip() or name in BUILTINS or name in node_names:
            issues.append(_issue("group_name_invalid", "策略组名称为空、保留名或与节点冲突。", name))
        if names.count(name) > 1:
            issues.append(_issue("group_name_duplicate", "存在同名策略组。", name))
        if group.get("type", "select") not in GROUP_TYPES:
            issues.append(_issue("group_type_invalid", "不支持的策略组类型。", name))
        if group.get("mode", "dynamic") not in {"fixed", "dynamic"}:
            issues.append(_issue("selection_mode_invalid", "节点导入方式须为固定或动态筛选。", name))
        if group.get("connection", "single") not in {"single", "native", "chain"}:
            issues.append(_issue("connection_mode_invalid", "不支持的连接方式。", name))
        for field, default, minimum in (("interval", 300, 0), ("timeout", 5000, 1), ("tolerance", 50, 0)):
            value = group.get(field, default)
            if isinstance(value, bool) or not isinstance(value, int) or value < minimum:
                issues.append(_issue("group_timing_invalid", "测速周期、超时或容差无效。", name))
        if group.get("empty", "REJECT") not in {"REJECT", "DIRECT", "error"}:
            issues.append(_issue("empty_policy_invalid", "空组处理策略无效。", name))
        expression = (group.get("filter") or {}).get("regex")
        if expression:
            try:
                re.compile(expression)
            except (re.error, TypeError):
                issues.append(_issue("node_filter_invalid", "节点筛选正则表达式无效。", name))
        refs = group.get("references") or []
        for reference in refs:
            if reference not in known:
                issues.append(_issue("group_reference_invalid", "存在无法解析的策略组或节点引用。", name))
        matches = matching_nodes(workspace, group)
        if group.get("mode") == "fixed":
            missing = set(map(str, group.get("node_ids", []))) - {r["id"] for r in matches}
            if missing:
                issues.append(_issue("fixed_nodes_missing", "部分固定节点已删除、禁用或连接方式不匹配；固定选择仍被保留。", name, "warning"))
        if group.get("connection") == "chain":
            front = group.get("front", "前置节点")
            if front not in known:
                issues.append(_issue("chain_front_invalid", "链式前置引用无效。", name))
            elif not _safe_front_graph(workspace, front):
                issues.append(_issue("chain_front_mode_invalid", "链式前置只能引用单跳节点或安全的单跳策略组；DIRECT 应作为独立连接方式。", name))
            fronts = _front_records(workspace, front)
            if not fronts:
                issues.append(_issue("chain_front_empty", "前置池没有可用的单跳节点。", name, "warning"))
            allowed = [r for r in matches if _chain_allowed(r, _effective_fronts(workspace, front, r))]
            if len(allowed) < len(matches):
                issues.append(_issue("chain_evidence_required", "未验证完整路径或前置参数已变化的节点不会进入链式候选池。", name, "warning"))
            matches = allowed
            # Chain pools never fall back to unverified ordinary nodes.
            if group.get("empty", "REJECT") == "DIRECT":
                issues.append(_issue("chain_direct_fallback_invalid", "链式空池须拒绝请求或阻止生成，不能隐式直连。", name))
            for reference in refs:
                referenced = next((g for g in groups if g.get("name") == reference), None)
                if reference == "REJECT":
                    continue
                if referenced is None or referenced.get("connection") != "chain" or referenced.get("front", "前置节点") != front:
                    issues.append(_issue("chain_reference_mode_invalid", "链式引用须指向使用相同前置的链式组；普通节点须作为落地节点选择。", name))
        if not matches and not refs:
            severity = "error" if group.get("empty") == "error" else "warning"
            issues.append(_issue("group_candidates_empty", "候选池为空，将按空组处理策略执行。", name, severity))
        default = group.get("default")
        if default and default not in refs and default not in {r["name"] for r in matches} and default not in {r["id"] for r in matches}:
            issues.append(_issue("group_default_invalid", "默认选择不在当前候选集合中。", name))
        candidate_order = group.get("candidate_order") or []
        order_known = set(refs) | {r["name"] for r in matches} | {r["id"] for r in matches}
        if any(candidate not in order_known for candidate in candidate_order):
            issues.append(_issue("candidate_order_missing", "部分指定顺序的候选已删除或不在当前候选池，已保留顺序记录并忽略失效项。", name, "warning"))
    graph = {name: [] for name in names}
    for left, right in dependency_edges(workspace):
        graph[left].append(right)
    visiting, visited = set(), set()
    def visit(name):
        if name in visiting:
            return True
        if name in visited:
            return False
        visiting.add(name)
        cycle = any(visit(child) for child in graph.get(name, []))
        visiting.discard(name)
        visited.add(name)
        return cycle
    if any(visit(name) for name in graph):
        issues.append(_issue("group_reference_cycle", "策略组依赖包含循环引用。"))
    seen, match_seen = {}, False
    business_names = set()
    for business in workspace.get("businesses", []):
        if not business.get("enabled", True):
            continue
        name = business.get("name", "")
        if name in business_names:
            issues.append(_issue("business_name_duplicate", "存在同名业务组。", name))
        business_names.add(name)
        if business.get("policy", "REJECT") not in known:
            issues.append(_issue("business_policy_invalid", "业务组关联策略无效。", name))
        for rule in business.get("rules", []):
            try:
                parts = _rule_parts(rule)
            except CompileError as error:
                issues.append(_issue(str(error), "业务规则格式无效；规则中无需填写策略目标。", name))
                continue
            key = ",".join(parts).casefold()
            if key in seen:
                severity = "warning" if seen[key] == business.get("policy") else "error"
                issues.append(_issue("rule_duplicate" if severity == "warning" else "rule_policy_conflict",
                                     "存在重复规则或相同匹配条件的策略冲突。", name, severity))
            seen[key] = business.get("policy")
            if parts[0] == "MATCH":
                if match_seen:
                    issues.append(_issue("rule_multiple_match", "仅允许一个最终 MATCH 规则。", name))
                match_seen = True
            elif match_seen:
                issues.append(_issue("rule_after_match", "MATCH 后的规则无法命中，请调整业务组顺序。", name))
    return list({json.dumps(issue, sort_keys=True, ensure_ascii=False): issue for issue in issues}.values())


def _materialize_native(source: dict) -> dict:
    payload = copy.deepcopy(source.get("payload") or {})
    if not isinstance(payload, dict):
        return {}
    if payload.get("source-providers-resolved") is True:
        return payload
    providers = payload.get("proxy-providers") or {}
    supplied = source.get("provider_payloads") or {}
    all_proxies = list(payload.get("proxies") or [])
    by_provider = {}
    for name, definition in providers.items():
        material = supplied.get(name)
        if material is None and isinstance(definition, dict):
            material = definition.get("payload")
        if isinstance(material, list):
            material = {"proxies": material}
        if isinstance(material, dict) and isinstance(material.get("proxies"), list):
            by_provider[name] = material["proxies"]
            all_proxies.extend(material["proxies"])
    unique = {}
    for proxy in all_proxies:
        if isinstance(proxy, dict):
            key = _digest(proxy)
            unique.setdefault(key, proxy)
    payload["proxies"] = list(unique.values())
    for group in payload.get("proxy-groups", []):
        if not isinstance(group, dict):
            continue
        uses = list(group.get("use") or [])
        if group.get("include-all") or group.get("include-all-providers"):
            uses = list(providers)
        if any(provider not in by_provider for provider in uses):
            continue  # Existing resolver reports an unresolved native provider.
        selected = list(group.get("proxies") or [])
        dynamic = [proxy for provider in uses for proxy in by_provider[provider]]
        if group.get("include-all") or group.get("include-all-proxies"):
            dynamic.extend(payload["proxies"])
        include, exclude = group.get("filter"), group.get("exclude-filter")
        try:
            include_parts = str(include).split("`") if include else []
            exclude_parts = str(exclude).split("`") if exclude else []
            excluded_types = set(str(group.get("exclude-type", "")).casefold().split("|"))
            for proxy in dynamic:
                name = str(proxy.get("name", ""))
                if include_parts and not any(re.search(part, name) for part in include_parts):
                    continue
                if exclude_parts and any(re.search(part, name) for part in exclude_parts):
                    continue
                if str(proxy.get("type", "")).casefold() in excluded_types:
                    continue
                selected.append(name)
        except re.error:
            continue
        group["proxies"] = list(dict.fromkeys(selected))
        for key in ("use", "filter", "exclude-filter", "exclude-type", "include-all", "include-all-providers", "include-all-proxies"):
            group.pop(key, None)
    return payload


def _exact(names: list[str]) -> str:
    return "^(?:" + "|".join(re.escape(name) for name in names) + ")$" if names else "^$"


def _selector_label(record: dict) -> str:
    label = safe_display(str(record.get("name", record.get("original_name", "节点"))))
    source = safe_display(str(record.get("source_name", record.get("source_id", "来源"))))
    return label if label.startswith(source + " |") else source + " · " + label


def compile_workspace(workspace: dict, destination: Path, target="mihomo") -> dict:
    """Write a portable, local provider bundle after structural validation."""
    if target not in {"mihomo", "flclash", "verge"}:
        raise CompileError("target_invalid")
    issues = validate_workspace(workspace)
    errors = [issue for issue in issues if issue.get("severity") == "error"]
    if errors:
        raise CompileError(errors[0]["code"])
    destination = Path(destination).resolve()
    destination.mkdir(parents=True, exist_ok=True)
    records = _records(workspace)
    if any(not isinstance(r.get("proxy"), dict) or validate_proxy(r["proxy"]) for r in records):
        raise CompileError("node_connection_invalid")
    providers, payloads, provider_for_node, names = {}, {}, {}, {}
    native_groups = []
    native_count, native_rejected = 0, 0
    sources = [s for s in workspace.get("sources", []) if s.get("enabled", True)]
    def add_provider(key, proxies, health=None):
        relative = "providers/" + key + ".yaml"
        providers[key] = {"type": "file", "path": "./" + relative,
                          "health-check": health or {"enable": False}}
        payloads[relative] = {"proxies": proxies}
    for source in sources:
        sid = str(source["id"])
        selected = [r for r in records if str(r.get("source_id")) == sid]
        single = [r for r in selected if not r["proxy"].get("dialer-proxy")]
        if single:
            key = "single-" + _digest(sid)[:14]
            add_provider(key, [copy.deepcopy(r["proxy"]) for r in single])
            for record in single:
                provider_for_node[record["id"]] = key
                names[record["id"]] = record["name"]
        roots = [r for r in selected if r["proxy"].get("dialer-proxy")]
        if not roots:
            continue
        try:
            topology = compile_native_topology(source, _materialize_native(source), selected,
                                               source.get("native_topology"))
        except (TopologyError, TypeError, KeyError):
            issues.append(_issue("native_topology_invalid", "机场原生链式依赖无法闭合，已阻止其进入候选池。", severity="warning"))
            native_rejected += len(roots)
            continue
        native_count += topology.get("supported", 0)
        native_rejected += topology.get("rejected", 0)
        for code in topology.get("errors", {}):
            issues.append(_issue(code, "部分原生链式依赖无法解析，其原有拨号路径未被覆盖。", severity="warning"))
        if topology.get("proxies"):
            key = "native-" + _digest(sid)[:14]
            add_provider(key, topology["proxies"])
            native_groups.extend(provider_groups(topology, key))
            for node_id, value in topology.get("nodes", {}).items():
                if value.get("supported"):
                    names[node_id] = value["name"]
                    provider_for_node[node_id] = key
    record_by_name = {r["name"]: r for r in records}
    record_by_id = {r["id"]: r for r in records}
    helper_groups = {}
    def target_name(value):
        if value in {g.get("name") for g in workspace.get("groups", [])} or value in BUILTINS:
            return value
        record = record_by_id.get(value, record_by_name.get(value))
        if not record:
            return value
        if record["id"] not in names:
            raise CompileError("node_reference_unavailable")
        helper_name = "固定节点 · " + _selector_label(record) + " | " + _digest(record["id"])[:12]
        helper_groups[helper_name] = {"name": helper_name, "type": "select", "hidden": True,
                                      "use": [provider_for_node[record["id"]]], "filter": _exact([names[record["id"]]]),
                                      "empty-fallback": "REJECT"}
        return helper_name
    groups = []
    candidate_counts = {}
    chain_count = 0
    for model in workspace.get("groups", []):
        name = model["name"]
        connection = model.get("connection", "single")
        matches = matching_nodes(workspace, model)
        candidates = [r for r in matches if r["id"] in names]
        local_names, local_keys = {}, {}
        if connection == "chain":
            front = model.get("front", "前置节点")
            fronts = _front_records(workspace, front)
            candidates = [r for r in matches if _chain_allowed(r, _effective_fronts(workspace, front, r))]
            if candidates:
                key = "chain-" + _digest([model.get("id", name), front])[:14]
                copies = []
                for record in candidates:
                    proxy = copy.deepcopy(record["proxy"])
                    proxy["name"] = record["name"] + " | 链式 " + _digest([name, front])[:7]
                    effective = _effective_fronts(workspace, front, record)
                    if len(effective) != len(fronts):
                        original_front = next(g for g in workspace["groups"] if g.get("name") == front)
                        front_name = "链式前置 · " + _digest([front, record["id"]])[:14]
                        front_keys = list(dict.fromkeys(provider_for_node[r["id"]] for r in effective))
                        front_model = {"name": front_name, "type": original_front["type"], "hidden": True,
                                       "use": front_keys, "filter": _exact([names[r["id"]] for r in effective]),
                                       "empty-fallback": "REJECT", "url": original_front.get("test_url") or TEST_URL,
                                       "interval": original_front.get("interval", 300),
                                       "timeout": original_front.get("timeout", 5000), "lazy": True}
                        if front_model["type"] == "url-test":
                            front_model["tolerance"] = original_front.get("tolerance", 50)
                        if front_model["type"] == "load-balance":
                            front_model["strategy"] = original_front.get("strategy", "consistent-hashing")
                        helper_groups[front_name] = front_model
                        proxy["dialer-proxy"] = front_name
                    else:
                        proxy["dialer-proxy"] = target_name(front)
                    copies.append(proxy)
                    local_names[record["id"]] = proxy["name"]
                    local_keys[record["id"]] = key
                add_provider(key, copies)
                chain_count += len(copies)
        else:
            local_names = {r["id"]: names[r["id"]] for r in candidates}
            local_keys = {r["id"]: provider_for_node[r["id"]] for r in candidates}
        refs = [target_name(ref) for ref in model.get("references", [])]
        choices = [local_names[r["id"]] for r in candidates]
        uses = list(dict.fromkeys(local_keys[r["id"]] for r in candidates))
        group = {"name": name, "type": model.get("type", "select"),
                 "hidden": bool(model.get("hidden", False)),
                 "empty-fallback": "REJECT" if connection == "chain" else model.get("empty", "REJECT")}
        if group["empty-fallback"] == "error":
            group["empty-fallback"] = "REJECT"
        if model.get("icon"):
            group["icon"] = model["icon"]
        # Ordered singleton selectors preserve a fixed/interleaved candidate order.
        # Automatic groups use providers directly so health checks measure real paths.
        ordered = (model.get("mode") == "fixed" and group["type"] in {"select", "fallback"}) or bool(model.get("candidate_order"))
        if ordered and choices:
            ordered_choices = []
            order_mapping = {reference: resolved for reference, resolved in zip(model.get("references", []), refs)}
            for record in candidates:
                node_name = local_names[record["id"]]
                helper_name = "节点选择 · " + _selector_label(record) + " | " + _digest([name, node_name])[:10]
                helper_groups[helper_name] = {"name": helper_name, "type": "select", "hidden": True,
                                              "use": [local_keys[record["id"]]], "filter": _exact([node_name]),
                                              "empty-fallback": "REJECT"}
                ordered_choices.append(helper_name)
                order_mapping[record["id"]] = helper_name
                order_mapping[record["name"]] = helper_name
            all_choices = refs + ordered_choices
            preferred = [order_mapping[item] for item in model.get("candidate_order", []) if item in order_mapping]
            group["proxies"] = list(dict.fromkeys(preferred + all_choices))
        else:
            if uses:
                group["use"] = uses
                group["filter"] = _exact(choices)
            if refs:
                mapping = {reference: resolved for reference, resolved in zip(model.get("references", []), refs)}
                preferred = [mapping[item] for item in model.get("candidate_order", []) if item in mapping]
                group["proxies"] = list(dict.fromkeys(preferred + refs))
        if not choices and not refs:
            if model.get("empty") == "error":
                raise CompileError("group_candidates_empty")
            group["proxies"] = [group["empty-fallback"]]
            if not any(i.get("code") == "group_candidates_empty" and i.get("group") == safe_display(name) for i in issues):
                issues.append(_issue("group_candidates_empty", "当前连接方式的有效候选池为空，将按空组处理策略执行。", name, "warning"))
        if group["type"] in {"url-test", "fallback", "load-balance"}:
            test_url = model.get("test_url") or TEST_URL
            group.update(url=test_url, interval=model.get("interval", 300),
                         timeout=model.get("timeout", 5000), lazy=True)
            if group["type"] == "url-test":
                group["tolerance"] = model.get("tolerance", 50)
            if group["type"] == "load-balance":
                group["strategy"] = model.get("strategy", "consistent-hashing")
            for key in uses:
                providers[key]["health-check"] = {"enable": True, "url": test_url,
                                                   "interval": model.get("interval", 300),
                                                   "timeout": model.get("timeout", 5000), "lazy": True}
        default = model.get("default")
        if default:
            default_record = record_by_id.get(default, record_by_name.get(default))
            if default_record and default_record["id"] in local_names:
                resolved = local_names[default_record["id"]]
            else:
                resolved = target_name(default)
            if ordered and choices:
                record = record_by_id.get(default, record_by_name.get(default))
                if record and record["id"] in local_names:
                    resolved = "节点选择 · " + _selector_label(record) + " | " + _digest([name, local_names[record["id"]]])[:10]
            group["default-selected"] = resolved
        candidate_counts[name] = len(candidates) + len(refs)
        groups.append(group)
    rules, seen = [], set()
    business_policies = {}
    for business in workspace.get("businesses", []):
        if not business.get("enabled", True):
            continue
        policy = target_name(business.get("policy", "REJECT"))
        business_policies[str(business.get("id", business.get("name")))] = policy
        for rule in business.get("rules", []):
            parts = _rule_parts(rule)
            if tuple(parts) in seen:
                continue
            seen.add(tuple(parts))
            if parts[-1].lower() == "no-resolve":
                rules.append(",".join(parts[:-1] + [policy, parts[-1]]))
            else:
                rules.append(",".join(parts + [policy]))
    if not any(rule.startswith("MATCH,") for rule in rules):
        rules.append("MATCH,REJECT")
        issues.append(_issue("final_match_added", "未设置其他流量规则，已添加最终拒绝规则。", severity="warning"))
    all_group_names = [g["name"] for g in groups + native_groups + list(helper_groups.values())]
    if len(all_group_names) != len(set(all_group_names)):
        raise CompileError("generated_group_name_collision")
    network = workspace.get("network") or {}
    config = {key: copy.deepcopy(network[key]) for key in (
        "mixed-port", "port", "socks-port", "redir-port", "tproxy-port", "allow-lan", "bind-address",
        "ipv6", "dns", "tun", "sniffer", "profile", "external-controller", "secret",
    ) if key in network}
    config.update({"mode": "rule", "proxy-providers": providers,
                   "proxy-groups": groups + native_groups + list(helper_groups.values()), "rules": rules})
    config.setdefault("mixed-port", 7890)
    config.setdefault("allow-lan", False)
    config.setdefault("tun", {"enable": False})
    config["x-proxy-config"] = {"schema": 1, "target": target,
                                "provider-update": "local-transactional",
                                "source-originals-preserved": True}
    fingerprint = _digest({"config": config, "providers": payloads})
    summary = {"sources": len(sources), "nodes": len(records), "groups": len(groups),
               "auxiliary_groups": len(native_groups) + len(helper_groups), "businesses": len(business_policies),
               "rules": len(rules), "providers": len(providers), "native_nodes": native_count,
               "native_rejected": native_rejected, "custom_chain_instances": chain_count,
               "group_candidates": candidate_counts, "source_update": "local-transactional",
               "runtime_network_verified": False}
    (destination / "providers").mkdir(exist_ok=True)
    for relative, payload in payloads.items():
        (destination / relative).write_text(yaml.safe_dump(payload, allow_unicode=True, sort_keys=False), encoding="utf-8")
    config_path = destination / "Proxy Config.yaml"
    config_path.write_text(yaml.safe_dump(config, allow_unicode=True, sort_keys=False), encoding="utf-8")
    report = {"config_path": str(config_path), "summary": summary,
              "warnings": [issue for issue in issues if issue.get("severity") == "warning"],
              "fingerprint": fingerprint, "target": target, "structural_validation": True,
              "core_validation": False}
    (destination / "summary.json").write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    return report
