"""Build immutable, provider based Mihomo generations without touching live config.

Real configuration is read only when the user runs this local module. Public tests
use synthetic records. Exceptions are stable codes and never echo credentials.
"""
from __future__ import annotations

import copy
import hashlib
import json
import os
from pathlib import Path
import re
from typing import Any

import yaml

from native_topology import provider_groups
from dynamic_providers import add_dynamic_choices, plan_providers, safe_status, seed_caches
from node_engine import classification_regions


REGIONS = {
    "JP": "日本", "US": "美国", "SG": "新加坡", "HK": "香港",
    "TW": "台湾", "KR": "韩国", "EU": "欧洲", "OTHER": "其他地区",
    "UNKNOWN": "地区待确认",
}
REGION_ORDER = ["JP", "HK", "SG", "TW", "KR", "US", "EU", "OTHER", "UNKNOWN"]
CHAIN_REGIONS = ["JP", "US", "SG"]
BUSINESSES = [
    "AI 服务", "Google 服务", "流媒体", "Telegram", "社交媒体", "游戏平台",
    "Apple 服务", "Microsoft 服务", "广告拦截", "国内流量", "其他流量",
]
POLICY_DEFAULT = {
    "version": 1,
    "regions": REGIONS,
    "region_order": REGION_ORDER,
    "chain_regions": CHAIN_REGIONS,
    "businesses": BUSINESSES,
    "business_defaults": {
        "AI 服务": "日本落地", "Google 服务": "统一代理",
        "流媒体": "统一代理", "Telegram": "统一代理", "社交媒体": "统一代理",
        "游戏平台": "统一代理", "Apple 服务": "DIRECT", "Microsoft 服务": "DIRECT",
        "广告拦截": "REJECT", "国内流量": "DIRECT", "其他流量": "统一代理",
    },
    "direct_businesses": ["Apple 服务", "Microsoft 服务", "国内流量", "广告拦截", "其他流量", "游戏平台"],
    "reject_businesses": BUSINESSES,
    "business_independent_nodes": True,
    "business_independent_chain_nodes": True,
    "hidden_auxiliary": True,
}

# Rule content is deliberately kept separately from source subscriptions.
RULE_DEFAULT = {
    "version": 1,
    "domain_suffixes": {
        "AI 服务": ["openai.com", "ai.com", "chatgpt.com", "oaistatic.com", "oaiusercontent.com",
                    "claude.ai", "anthropic.com", "gemini.google.com", "bard.google.com", "perplexity.ai",
                    "poe.com", "character.ai", "midjourney.com", "suno.ai", "udio.com"],
        "流媒体": ["netflix.com", "netflix.net", "nflximg.com", "nflximg.net", "nflxvideo.net", "nflxso.net",
                  "nflxext.com", "disneyplus.com", "disney-plus.net", "disneystreaming.com", "dssott.com",
                  "youtube.com", "youtubei.googleapis.com", "googlevideo.com", "ytimg.com", "yt.be",
                  "spotify.com", "spotifycdn.com", "scdn.co", "tiktok.com", "tiktokcdn.com", "tiktokv.com",
                  "twitch.tv", "ttvnw.net", "hbo.com", "hbomax.com", "primevideo.com", "aiv-cdn.net"],
        "Telegram": ["telegram.org", "telegram.me", "telegram.dog", "t.me", "telegra.ph"],
        "社交媒体": ["twitter.com", "x.com", "twimg.com", "facebook.com", "fbcdn.net", "instagram.com",
                   "cdninstagram.com", "whatsapp.com", "whatsapp.net", "discord.com", "discord.gg",
                   "discordapp.com", "discordapp.net", "reddit.com", "redd.it"],
        "游戏平台": ["steampowered.com", "steamcommunity.com", "steamcontent.com", "steamstatic.com",
                   "steamserver.net", "epicgames.com", "battle.net", "blizzard.com", "playstation.net",
                   "playstation.com", "xboxlive.com", "xbox.com", "nintendo.net", "nintendo.com"],
        "Google 服务": ["google.com", "googleapis.com", "gstatic.com", "googleusercontent.com", "googlevideo.cn",
                      "gmail.com", "google.co.jp", "google.com.hk", "google.com.sg", "google.com.tw"],
        "Apple 服务": ["apple.com", "icloud.com", "icloud-content.com", "me.com", "aaplimg.com", "mzstatic.com",
                     "apple-dns.net", "apple-cloudkit.com", "apple-mapkit.com"],
        "Microsoft 服务": ["microsoft.com", "microsoftonline.com", "office.com", "office365.com", "office.net",
                         "windows.com", "windows.net", "live.com", "outlook.com", "bing.com", "msn.com"],
        "广告拦截": ["doubleclick.net", "googlesyndication.com", "googleadservices.com", "adservice.google.com"],
    },
    "private_rules": [
        "DOMAIN-SUFFIX,lan,DIRECT", "DOMAIN-SUFFIX,local,DIRECT",
        "IP-CIDR,127.0.0.0/8,DIRECT,no-resolve", "IP-CIDR,10.0.0.0/8,DIRECT,no-resolve",
        "IP-CIDR,172.16.0.0/12,DIRECT,no-resolve", "IP-CIDR,192.168.0.0/16,DIRECT,no-resolve",
        "IP-CIDR,169.254.0.0/16,DIRECT,no-resolve", "IP-CIDR6,fe80::/10,DIRECT,no-resolve",
    ],
    "final_rules": ["DOMAIN-SUFFIX,cn,国内流量", "GEOIP,CN,国内流量", "MATCH,其他流量"],
}


def _write_json(path: Path, data: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(path.suffix + ".tmp")
    temporary.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    os.replace(temporary, path)


def _dump_yaml(value: Any) -> str:
    return yaml.safe_dump(value, allow_unicode=True, sort_keys=False, width=140)


def _load_template(root: Path, settings: dict, key: str, filename: str, default: dict) -> dict:
    configured = settings.get("templates", {}).get(key)
    path = Path(configured) if configured else root / "templates" / filename
    if not path.is_absolute():
        path = root / path
    if not path.exists():
        if configured:
            raise ValueError("GEN_TEMPLATE_MISSING")
        _write_json(path, default)
    try:
        loaded = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        raise ValueError("GEN_TEMPLATE_INVALID") from None
    result = copy.deepcopy(default)
    result.update(loaded)
    return result


def _safe_component(value: Any) -> str:
    text = str(value)
    if re.fullmatch(r"[A-Za-z0-9_-]{1,100}", text):
        return text
    return "src-" + hashlib.sha256(text.encode("utf-8")).hexdigest()[:16]


def _safe_source_label(value: Any, source_id: str) -> str:
    label = str(value).strip()
    if not label or re.search(r"https?://|\S+@\S+|[\r\n]", label, re.IGNORECASE):
        return "来源 " + _safe_component(source_id)
    return label


def _exact_filter(names: list[str]) -> str:
    # Go RE2 does not support look-around; explicit alternatives are portable.
    return "^(?:" + "|".join(re.escape(n) for n in names) + ")$" if names else "^$"


def _is_verified_mismatch(record: dict, region: str) -> bool:
    verification = record.get("verification") or {}
    observed = verification.get("exit_region") or verification.get("country_code") or verification.get("region")
    if isinstance(observed, dict):
        observed = observed.get("country_code") or observed.get("region")
    return bool(observed and str(observed).upper() != region)


def _chain_allowed(record: dict, region: str, require_verified: bool = True) -> bool:
    # Source-owned dialers must retain their own graph. Replacing their front
    # here changes the route and can create an extra hop or a reference cycle.
    if record.get("inherited_dialer") or record.get("proxy", {}).get("dialer-proxy"):
        return False
    if record.get("region") != region or not record.get("chain", False):
        return False
    verification = record.get("verification") or {}
    chain_exit = verification.get("chain_exit_region", verification.get("exit_region"))
    if require_verified and (chain_exit != region or verification.get("chain_compatible") is not True):
        return False
    if chain_exit and chain_exit != region:
        return False
    if verification.get("chain_compatible") is False or verification.get("chain") is False:
        return False
    return True


def _split_rule(rule: str) -> list[str]:
    parts = []; depth = 0; start = 0
    for index, char in enumerate(rule):
        if char == "(":
            depth += 1
        elif char == ")":
            depth -= 1
        elif char == "," and depth == 0:
            parts.append(rule[start:index].strip()); start = index + 1
    parts.append(rule[start:].strip())
    return parts


def _rule_target_index(parts: list[str]) -> int:
    return len(parts) - 2 if parts and parts[-1].lower() == "no-resolve" else len(parts) - 1


def _layout_aliases(regions: dict) -> dict[str, str]:
    aliases = {}
    for region, label in list(REGIONS.items()) + list(regions.items()):
        current_label = regions.get(region, label)
        entry = current_label if region in CHAIN_REGIONS else "其他"
        automatic = entry + "自动"
        aliases.update({label: entry, label + "自动": automatic,
                        label + "单跳代理": entry, label + "单跳自动": automatic})
        if region in CHAIN_REGIONS:
            aliases.update({label + "链式代理": current_label + "落地",
                            label + "链式": current_label + "落地",
                            label + "链式自动": current_label + "落地自动",
                            label + "落地节点选择": current_label + "落地",
                            label + "落地": current_label + "落地",
                            label + "落地自动": current_label + "落地自动"})
    aliases.update({"未知": "其他", "未知自动": "其他自动"})
    return {old: new for old, new in aliases.items() if old != new}


def _reference_target(target: str, known: set[str], aliases: dict | None = None) -> str:
    if target == "DIRECT":
        return "国内流量"
    if target == "REJECT":
        return "广告拦截"
    target = (aliases or {}).get(target, target)
    if target in known:
        return target
    for suffix,replacement in [("单跳代理",""),("单跳自动","自动")]:
        if target.endswith(suffix) and target.removesuffix(suffix)+replacement in known:
            return target.removesuffix(suffix)+replacement
    folded = target.lower()
    aliases = [
        ("AI 服务", ["ai 服务", "ai服务", "ai网站", "ai 网站", "ai service"]),
        ("Google 服务", ["google"]), ("流媒体", ["流媒体", "媒体", "stream", "netflix"]),
        ("Telegram", ["telegram", "电报"]), ("社交媒体", ["社交", "social"]),
        ("游戏平台", ["游戏", "game"]), ("Apple 服务", ["apple", "苹果"]),
        ("Microsoft 服务", ["microsoft", "微软"]), ("广告拦截", ["广告", "adblock", "ad block"]),
    ]
    for replacement, needles in aliases:
        if any(n in folded for n in needles):
            return replacement
    return "统一代理"


def _build_rules(settings: dict, reference: dict, rule_template: dict, group_names: set[str],
                 aliases: dict | None = None) -> tuple[list[str], dict]:
    aliases = aliases or {}
    known = group_names | {"DIRECT", "REJECT", "REJECT-DROP", "PASS"}
    reference_rules = reference.get("rules") or []
    user_rules = settings.get("user_rules") or []
    if not isinstance(user_rules, list) or any(not isinstance(r, str) for r in user_rules):
        raise ValueError("GEN_USER_RULES_INVALID")
    ordered = list(user_rules) + list(rule_template.get("private_rules") or [])
    for target, suffixes in (rule_template.get("domain_suffixes") or {}).items():
        target = aliases.get(target, target)
        if target not in known:
            raise ValueError("GEN_RULE_TEMPLATE_TARGET")
        ordered.extend("DOMAIN-SUFFIX," + str(domain) + "," + target for domain in suffixes)
    skipped = 0
    dns_direct = {"doh.pub", "dns.alidns.com", "223.5.5.5/32", "119.29.29.29/32", "114.114.114.114/32"}
    for rule in reference_rules:
        if not isinstance(rule, str):
            skipped += 1; continue
        parts = _split_rule(rule)
        if len(parts) < 2 or parts[0].upper() == "MATCH":
            continue
        if parts[0].upper() in {"RULE-SET", "SUB-RULE"}:
        # Missing subscription rule providers/sub-rules cannot be retained safely.
            skipped += 1; continue
        target_index = _rule_target_index(parts)
        if target_index < 1:
            skipped += 1; continue
        if not (parts[target_index] == "DIRECT" and len(parts) > 2 and parts[1] in dns_direct):
            parts[target_index] = _reference_target(parts[target_index], known, aliases)
        ordered.append(",".join(parts))
    ordered.extend(rule_template.get("final_rules") or ["MATCH,其他流量"])
    rules = []; seen = set(); duplicates = 0
    for rule in ordered:
        parts = _split_rule(rule)
        target_index = _rule_target_index(parts)
        if target_index > 0:
            parts[target_index] = aliases.get(parts[target_index], parts[target_index])
        if target_index < 1 or parts[target_index] not in known:
            raise ValueError("GEN_RULE_TARGET_MISSING")
        # The match condition determines priority; policies do not create duplicates.
        condition = tuple(parts[:target_index]) + tuple(parts[target_index + 1:])
        if condition in seen:
            duplicates += 1; continue
        seen.add(condition); rules.append(",".join(parts))
    if not rules or not rules[-1].startswith("MATCH,"):
        rules.append("MATCH,其他流量")
    return rules, {"reference_count": len(reference_rules), "reference_skipped": skipped,
                   "deduplicated": duplicates, "final_count": len(rules)}


def _load_yaml(root: Path, value: Any, optional: bool = False) -> dict:
    if not value:
        return {} if optional else {}
    if isinstance(value, dict):
        return copy.deepcopy(value)
    path = Path(value)
    if not path.is_absolute():
        path = root / path
    if not path.exists() and optional:
        return {}
    try:
        payload = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    except (OSError, yaml.YAMLError):
        raise ValueError("GEN_BASE_INVALID") from None
    if not isinstance(payload, dict):
        raise ValueError("GEN_BASE_INVALID")
    return payload


def _output_directory(root: Path, settings: dict) -> Path:
    base_directory = root.parent if root.name.casefold() == "data" else root
    configured = settings.get("output_dir")
    if configured:
        if not isinstance(configured, str):
            raise ValueError("GEN_OUTPUT_DIRECTORY_INVALID")
        directory = Path(configured).expanduser()
        if not directory.is_absolute():
            directory = base_directory / directory
        return directory.resolve()
    return (base_directory / "output").resolve()


def generate(root: Path | str, settings: dict, records: list[dict]) -> Path:
    """Return a validated-structure staging YAML path, without applying it.

    Versioned YAML files live directly in output without replacing user files.
    Providers and state remain in the data root, with immutable content versions.
    The client adapter owns promotion, full kernel validation and rollback.
    """
    root = Path(root).resolve()
    output_provider_mode = settings.get("output_provider_mode", "inline")
    if not isinstance(output_provider_mode, str) or output_provider_mode not in {"inline", "file"}:
        raise ValueError("GEN_OUTPUT_PROVIDER_MODE_INVALID")
    policy = _load_template(root, settings, "policy", "policy.json", POLICY_DEFAULT)
    rule_template = _load_template(root, settings, "rules", "rules.json", RULE_DEFAULT)
    regions = policy["regions"]
    aliases = _layout_aliases(regions)
    chain_regions = [r for r in policy["chain_regions"] if r in {"JP", "US", "SG"}]
    if len(chain_regions) != 3:
        raise ValueError("GEN_CHAIN_REGIONS_INVALID")
    base = _load_yaml(root, settings.get("base"))
    reference = _load_yaml(root, settings.get("reference_rules") or settings.get("reference_profile"), optional=True)
    source_settings = {str(s["id"]): s for s in settings.get("sources", [])}
    enabled = {sid for sid, source in source_settings.items() if source.get("enabled", True)}
    native_state = root / "state" / "native-topology.json"
    try:
        native_topologies = json.loads(native_state.read_text(encoding="utf-8")) if native_state.exists() else {}
        if not isinstance(native_topologies, dict):
            raise ValueError("GEN_NATIVE_STATE_INVALID")
    except (OSError, ValueError):
        raise ValueError("GEN_NATIVE_STATE_INVALID") from None
    native_topologies = {sid: value for sid, value in native_topologies.items() if sid in enabled}
    valid_records = [r for r in records if str(r.get("source_id")) in enabled and not r.get("excluded", False)]
    for record in valid_records:
        if not isinstance(record.get("proxy"), dict) or not record.get("name"):
            raise ValueError("GEN_NODE_RECORD_INVALID")
    names = [r["name"] for r in valid_records]
    if len(names) != len(set(names)):
        raise ValueError("GEN_NODE_NAME_COLLISION")
    dynamic_plan = plan_providers(root, settings, valid_records)
    http_ids = [sid for sid, item in dynamic_plan.items() if item["mode"] == "http"]
    single_all = [r for r in valid_records if r.get("single", False) and not r["proxy"].get("dialer-proxy")]
    single = [r for r in single_all if not r.get("duplicate_of")]
    front_settings = settings.get("front") or {}
    allowed_sources = set(map(str, front_settings.get("include_sources") or []))
    excluded_front = set(map(str, front_settings.get("exclude_ids") or []))
    front = [r for r in single if r.get("front", False) and str(r["id"]) not in excluded_front
             and (not allowed_sources or str(r["source_id"]) in allowed_sources)]
    require_verified = bool(settings.get("require_verified_exit", True))
    chain = {region: [r for r in valid_records if not r.get("duplicate_of") and _chain_allowed(r, region, require_verified)]
             for region in chain_regions}
    native_source_records = {}; native_records = []
    for sid, topology in native_topologies.items():
        selected = []
        for record in valid_records:
            mapped = topology.get("nodes", {}).get(record["id"])
            if str(record["source_id"]) == sid and mapped and mapped.get("supported") and record.get("native_chain"):
                adjusted = copy.deepcopy(record)
                adjusted["name"] = mapped["name"]
                selected.append(adjusted)
        native_source_records[sid] = selected
        native_records.extend(r for r in selected if not r.get("duplicate_of"))
    seed = {"generator_hash": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
            "records": valid_records, "base": base, "reference": reference, "policy": policy, "rule_template": rule_template,
            "sources": [{k: s.get(k) for k in ["id", "name", "enabled", "interval"]} for s in settings.get("sources", [])],
            "tests": settings.get("tests"), "front": front_settings, "user_rules": settings.get("user_rules"),
            "business_defaults": settings.get("business_defaults")}
    seed["native_topologies"] = native_topologies
    seed["native_adapter_hash"] = hashlib.sha256(Path(__file__).with_name("native_topology.py").read_bytes()).hexdigest()
    seed["require_verified_exit"] = require_verified
    seed["dynamic_plan"] = dynamic_plan
    seed["dynamic_adapter_hash"] = hashlib.sha256(Path(__file__).with_name("dynamic_providers.py").read_bytes()).hexdigest()
    seed["output_provider_mode"] = output_provider_mode
    digest = hashlib.sha256(json.dumps(seed, sort_keys=True, ensure_ascii=False, default=str).encode("utf-8")).hexdigest()[:20]
    generation = root / "generated" / digest
    provider_dir = generation / "providers"
    output_directory = _output_directory(root, settings)
    config_path = output_directory / f"多机场统一代理-cli-{digest}.yaml"
    providers = {}; provider_payloads = {}; single_uses = []; chain_uses = {r: [] for r in chain_regions}
    source_single = {}; source_native = {}; source_counts = {}; native_uses = []; native_groups = []
    tests = settings.get("tests") or {}
    url = tests.get("url", "https://www.gstatic.com/generate_204")
    interval = max(60, int(tests.get("interval", 300)))
    timeout = max(1000, int(tests.get("timeout", 5000)))
    tolerance = max(0, int(tests.get("tolerance", 50)))
    health = {"enable": True, "url": url, "interval": interval, "timeout": timeout, "lazy": True, "expected-status": 204}

    def add_provider(key: str, selected: list[dict], suffix: str | None = None) -> None:
        payload = []
        for record in selected:
            proxy = copy.deepcopy(record["proxy"])
            proxy["name"] = record["name"]
            # Cross-airport instances originate only from ordinary single nodes.
            if suffix:
                proxy.pop("dialer-proxy", None)
            payload.append(proxy)
        provider_payloads[key + ".yaml"] = _dump_yaml({"proxies": payload})
        provider = {"type": "file", "path": (provider_dir / (key + ".yaml")).as_posix(),
                    "interval": interval, "health-check": copy.deepcopy(health)}
        if suffix:
            provider["override"] = {"dialer-proxy": "前置节点选择", "additional-suffix": suffix}
        providers[key] = provider

    for source in settings.get("sources", []):
        sid = str(source["id"])
        if sid not in enabled:
            continue
        component = _safe_component(sid)
        source_nodes = [r for r in single_all if str(r["source_id"]) == sid]
        if sid in http_ids:
            definition = copy.deepcopy(dynamic_plan[sid]["definition"])
            definition["health-check"] = copy.deepcopy(health)
            providers[component + "-http"] = definition
        source_counts[sid] = {"single": len(source_nodes), "chain": {region: 0 for region in chain_regions}}
        if source_nodes:
            key = component + "-single"
            add_provider(key, source_nodes)
            single_uses.append(key); source_single[sid] = [key]
        else:
            source_single[sid] = []
        source_native[sid] = []
        topology = native_topologies.get(sid, {})
        native_selected = native_source_records.get(sid, [])
        source_counts[sid]["native_chain"] = len(native_selected)
        source_counts[sid]["native_rejected"] = topology.get("rejected", 0)
        if native_selected:
            key = component + "-native"
            provider_payloads[key + ".yaml"] = _dump_yaml({"proxies": topology["proxies"]})
            providers[key] = {"type": "file", "path": (provider_dir / (key + ".yaml")).as_posix(),
                              "interval": interval, "health-check": copy.deepcopy(health)}
            native_uses.append(key); source_native[sid] = [key]
            native_groups.extend(provider_groups(topology, key))
        for region in chain_regions:
            candidates = [r for r in chain[region] if str(r["source_id"]) == sid]
            source_counts[sid]["chain"][region] = len(candidates)
            if candidates:
                key = component + "-" + region + "-chain"
                add_provider(key, candidates, " | 链" + region)
                chain_uses[region].append(key)

    for native_group in native_groups:
        native_group["hidden"] = True
    groups = native_groups; hidden = bool(policy.get("hidden_auxiliary", True))

    def group(name: str, kind: str = "select", selected: list[dict] | None = None,
              uses: list[str] | None = None, options: list[str] | None = None,
              auxiliary: bool = False, suffix: str = "") -> dict:
        definition = {"name": name, "type": kind, "empty-fallback": "REJECT"}
        if auxiliary and hidden:
            definition["hidden"] = True
        selected = selected or []; uses = uses or []; options = list(dict.fromkeys(options or []))
        if uses and selected:
            definition["use"] = uses
            definition["filter"] = _exact_filter([r["name"] + suffix for r in selected])
        if options:
            definition["proxies"] = options
        elif not selected or not uses:
            definition["proxies"] = ["REJECT"]
        if kind in {"url-test", "fallback"}:
            definition.update({"url": url, "interval": interval, "timeout": timeout, "lazy": True, "expected-status": 204})
            if kind == "url-test":
                definition["tolerance"] = tolerance
        groups.append(definition)
        return definition

    # Define helpers first and reorder the visible groups after all references exist.
    unified_nodes = single + native_records
    unified_uses = single_uses + native_uses
    group("全机场自动选择", "url-test", unified_nodes, unified_uses, auxiliary=True)
    group("全机场手动选择", "select", unified_nodes, unified_uses)
    group("故障转移", "fallback", unified_nodes, unified_uses, auxiliary=True)
    group("前置自动选择", "url-test", front, single_uses, auxiliary=True)
    group("前置故障转移", "fallback", front, single_uses, auxiliary=True)
    group("前置节点选择", "select", front, single_uses,
          ["前置自动选择", "前置故障转移"] if front else ["REJECT"])
    region_entries = []; single_entries = []; chain_entries = []
    for region in policy.get("region_order", REGION_ORDER):
        if region not in regions:
            raise ValueError("GEN_REGION_TEMPLATE_INVALID")
    for region in chain_regions:
        labeled = [r for r in single if r.get("region", "UNKNOWN") == region]
        selected = labeled
        if region in chain_regions and require_verified:
            selected = [r for r in labeled if (r.get("verification") or {}).get("exit_region") == region]
        if region in chain_regions and (labeled or http_ids):
            group(regions[region] + "（来源标注）", "select", labeled, single_uses, auxiliary=True)
        label = regions[region]
        entry = label
        auto_name = label + "自动"
        group(auto_name, "url-test", selected, single_uses, auxiliary=True)
        group(entry, "select", selected, single_uses, [auto_name] if selected else ["REJECT"])
        region_entries.append(entry); single_entries.append(entry)
    other_nodes = [r for r in single if r.get("region", "UNKNOWN") not in chain_regions]
    group("其他自动", "url-test", other_nodes, single_uses, auxiliary=True)
    group("其他", "select", other_nodes, single_uses,
          ["其他自动"] if other_nodes else ["REJECT"])
    region_entries.append("其他"); single_entries.append("其他")
    for region in chain_regions:
        label = regions[region]; candidates = chain[region]; suffix = " | 链" + region
        auto_name = label + "落地自动"
        group(auto_name, "url-test", candidates, chain_uses[region], auxiliary=True, suffix=suffix)
        entry = label + "落地"
        group(entry, "select", candidates, chain_uses[region], [auto_name] if candidates else ["REJECT"], suffix=suffix)
        chain_entries.append(entry)
    source_entries = []; source_entry_ids = {}; native_entries = []; used_labels = set()
    for source in settings.get("sources", []):
        sid = str(source["id"])
        if sid not in enabled:
            continue
        label = _safe_source_label(source.get("name", sid), sid)
        entry = "机场 · " + label
        if entry in used_labels:
            entry += " [" + _safe_component(sid)[-8:] + "]"
        used_labels.add(entry)
        selected = [r for r in single_all if str(r["source_id"]) == sid]
        native_selected = native_source_records.get(sid, [])
        group(entry, "select", selected + native_selected, source_single[sid] + source_native[sid])["hidden"] = True
        source_entries.append(entry)
        source_entry_ids[entry] = sid
        if native_selected:
            native_entry = "机场原生链路 · " + entry.removeprefix("机场 · ")
            group(native_entry, "select", native_selected, source_native[sid])["hidden"] = True
            native_entries.append(native_entry)
    all_chain_records = [r for region in chain_regions for r in chain[region]]
    all_chain_uses = [p for region in chain_regions for p in chain_uses[region]]
    # A fixed outlet contains concrete nodes rather than mutable auto selectors.
    fixed_names = [r["name"] + " | 链JP" for r in chain.get("JP", [])]
    fixed_names += [r["name"] for r in single if r.get("region") == "JP"]
    fixed_names += [r["name"] for r in single]
    fixed_names += [r["name"] + " | 链" + region for region in chain_regions for r in chain[region] if region != "JP"]
    fixed_names += [r["name"] for r in native_records]
    fixed = {"name": "固定出口模式", "type": "select", "empty-fallback": "REJECT"}
    if fixed_names:
        fixed["use"] = chain_uses.get("JP", []) + single_uses + [p for region in chain_regions if region != "JP" for p in chain_uses[region]] + native_uses
        fixed["filter"] = _exact_filter(list(dict.fromkeys(fixed_names)))
    else:
        fixed["proxies"] = ["REJECT"]
    groups.append(fixed)
    shared = ["全机场自动选择", "全机场手动选择", "故障转移"] + single_entries + chain_entries + ["固定出口模式"]
    group("统一代理", "select", options=shared + ["DIRECT", "REJECT"])
    defaults = dict(policy.get("business_defaults", {})); defaults.update(settings.get("business_defaults") or {})
    business_names = list(policy.get("businesses") or BUSINESSES)
    default_targets = {g["name"] for g in groups}
    business_stats = {}
    for name in business_names:
        options = ["统一代理"] + shared
        if name in policy.get("direct_businesses", []):
            options.append("DIRECT")
        if name in policy.get("reject_businesses", []):
            options.append("REJECT")
        default = defaults.get(name, "统一代理")
        default = aliases.get(default, default)
        if default in default_targets and default not in options:
            options.append(default)
        if default not in options:
            raise ValueError("GEN_BUSINESS_DEFAULT_INVALID")
        options = [default] + [option for option in options if option != default]
        definition = group(name, "select", options=options)
        independent_names = []
        independent_uses = []
        if policy.get("business_independent_nodes", True) and single:
            independent_names.extend(r["name"] for r in single)
            independent_uses.extend(single_uses)
        if policy.get("business_independent_chain_nodes", True) and all_chain_records:
            independent_names.extend(r["name"] + " | 链" + region for region in chain_regions for r in chain[region])
            independent_uses.extend(all_chain_uses)
        if policy.get("business_independent_nodes", True) and native_records:
            independent_names.extend(r["name"] for r in native_records)
            independent_uses.extend(native_uses)
        if independent_names:
            definition["use"] = list(dict.fromkeys(independent_uses))
            definition["filter"] = _exact_filter(independent_names)
        business_stats[name] = {"independent_single": bool(single and policy.get("business_independent_nodes", True)),
                                "independent_chain": bool(all_chain_records and policy.get("business_independent_chain_nodes", True)),
                                "independent_native": bool(native_records and policy.get("business_independent_nodes", True)),
                                "direct_selectable": "DIRECT" in options}
    if http_ids:
        by_group = {g["name"]: g for g in groups}
        ordinary = [r for r in single if str(r["source_id"]) not in http_ids]
        ordinary_uses = [p for sid, uses in source_single.items() if sid not in http_ids for p in uses]
        unified_names = [r["name"] for r in ordinary + native_records]
        for name in ["全机场自动选择", "全机场手动选择", "故障转移"]:
            add_dynamic_choices(by_group[name], dynamic_plan, http_ids, unified_names, ordinary_uses + native_uses)
        front_ids = [sid for sid in http_ids if not allowed_sources or sid in allowed_sources]
        front_static = [r for r in front if str(r["source_id"]) not in http_ids]
        denied = [r["name"] if r["name"].startswith(dynamic_plan[str(r["source_id"])]["prefix"])
                  else dynamic_plan[str(r["source_id"])]["prefix"] + r["name"]
                  for r in single_all if str(r["source_id"]) in front_ids
                  and (not r.get("front") or str(r["id"]) in excluded_front)]
        for name in ["前置自动选择", "前置故障转移", "前置节点选择"]:
            add_dynamic_choices(by_group[name], dynamic_plan, front_ids, [r["name"] for r in front_static], ordinary_uses)
            if denied:
                prior = by_group[name].get("exclude-filter")
                by_group[name]["exclude-filter"] = "(?:" + prior + ")|(?:" + _exact_filter(denied) + ")" if prior else _exact_filter(denied)
        for entry, sid in source_entry_ids.items():
            if sid not in http_ids:
                continue
            add_dynamic_choices(by_group[entry], dynamic_plan, [sid],
                                [r["name"] for r in native_source_records.get(sid, [])], source_native[sid])
        dynamic_fixed = [r["name"] + " | 链" + region for region in chain_regions for r in chain[region]]
        dynamic_fixed += unified_names
        add_dynamic_choices(fixed, dynamic_plan, http_ids, dynamic_fixed, ordinary_uses + native_uses + all_chain_uses)
        for name in business_names:
            if not policy.get("business_independent_nodes", True):
                continue
            business_uses = ordinary_uses + native_uses
            business_nodes = unified_names[:]
            if policy.get("business_independent_chain_nodes", True):
                business_uses += all_chain_uses
                business_nodes += [r["name"] + " | 链" + region for region in chain_regions for r in chain[region]]
            add_dynamic_choices(by_group[name], dynamic_plan, http_ids, business_nodes, business_uses)
        # Dynamic region filters describe airport labels only. Strict three-region
        # single/chain pools continue to use independently verified snapshots.
        region_patterns = classification_regions(settings)
        for region in chain_regions:
            entry = regions[region] + "（来源标注）"
            if entry not in by_group:
                continue
            definition = by_group[entry]
            labeled_static = [r["name"] for r in ordinary if r.get("region", "UNKNOWN") == region]
            add_dynamic_choices(definition, dynamic_plan, http_ids, labeled_static, ordinary_uses)
            patterns = list(region_patterns.get(region, []))
            dynamic_regex = []
            for sid in http_ids:
                # Leave the final separator for consuming RE2 token boundaries.
                prefix = re.escape(dynamic_plan[sid]["prefix"].rstrip())
                merged = "|".join("(?:" + str(p).replace("(?i)", "") + ")" for p in patterns)
                if merged:
                    dynamic_regex.append(prefix + ".*(?:" + merged + ").*")
            definition["filter"] = "(?i)^(?:" + "|".join([re.escape(n) for n in labeled_static] + dynamic_regex) + ")$"
        # HTTP additions have not passed the local classifier yet. Keep them in
        # the other/pending pool until refresh, including ambiguous labels, while
        # excluding already classified primary-region records by exact name.
        # Keyword exclusion would silently drop UNKNOWN labels such as JP_US.
        other_static = [r["name"] for r in ordinary if r.get("region", "UNKNOWN") not in chain_regions]
        primary_http = []
        for record in single_all:
            sid = str(record["source_id"])
            if sid not in http_ids or record.get("region", "UNKNOWN") not in chain_regions:
                continue
            prefix = dynamic_plan[sid]["prefix"]
            primary_http.append(record["name"] if record["name"].startswith(prefix) else prefix + record["name"])
        for name in ["其他自动", "其他"]:
            definition = by_group[name]
            add_dynamic_choices(definition, dynamic_plan, http_ids, other_static, ordinary_uses)
            if primary_http:
                prior = definition.get("exclude-filter")
                exclusion = _exact_filter(primary_http)
                definition["exclude-filter"] = "(?:" + prior + ")|(?:" + exclusion + ")" if prior else exclusion
        by_group["其他"]["proxies"] = ["其他自动"]
    visible_order = ["统一代理", "全机场手动选择", "固定出口模式", "前置节点选择"] + chain_entries
    visible_order += region_entries + business_names
    ranking = {name: index for index, name in enumerate(visible_order)}
    groups.sort(key=lambda g: (bool(g.get("hidden")), ranking.get(g["name"], len(ranking)), g["name"]))
    group_names = {g["name"] for g in groups}
    if len(group_names) != len(groups):
        raise ValueError("GEN_GROUP_NAME_COLLISION")
    concrete = set(names) | {r["name"] + " | 链" + region for region in chain_regions for r in chain[region]}
    concrete.update(p["name"] for sid in source_native if source_native[sid] for p in native_topologies[sid].get("proxies", []))
    for definition in groups:
        for option in definition.get("proxies", []):
            if option not in group_names | concrete | {"DIRECT", "REJECT"}:
                raise ValueError("GEN_GROUP_REFERENCE_MISSING")
    rules, rule_stats = _build_rules(settings, reference, rule_template, group_names, aliases)
    result = copy.deepcopy(base)
    result["proxies"] = []
    exported_providers = copy.deepcopy(providers)
    if output_provider_mode == "inline":
        for key, definition in exported_providers.items():
            if definition.get("type") != "file":
                continue
            snapshot = yaml.safe_load(provider_payloads[key + ".yaml"])
            definition["type"] = "inline"
            definition["payload"] = snapshot["proxies"]
            definition.pop("path", None)
            definition.pop("interval", None)
    result["proxy-providers"] = exported_providers
    result["proxy-groups"] = groups
    result["rules"] = rules
    result["x-flclash-unified"] = {"version": 1, "group-aliases": aliases}
    result.pop("sub-rules", None)
    # Store-select uses the kernel's stable group/node names across regenerations.
    profile = result.setdefault("profile", {})
    if not isinstance(profile, dict):
        profile = {}; result["profile"] = profile
    profile["store-selected"] = True
    contents = {config_path: _dump_yaml(result)}
    contents.update({provider_dir / filename: content for filename, content in provider_payloads.items()})
    seed_caches(dynamic_plan)
    for path, content in contents.items():
        if path.exists():
            if path.read_text(encoding="utf-8") != content:
                raise ValueError("GEN_IMMUTABLE_CONFLICT")
            continue
        path.parent.mkdir(parents=True, exist_ok=True)
        temporary = path.with_suffix(path.suffix + ".tmp")
        temporary.write_text(content, encoding="utf-8")
        os.replace(temporary, path)
    status = {"generation_id": digest, "configuration": str(config_path),
              "output_directory": str(output_directory),
              "output_provider_mode": output_provider_mode,
              "output_inline_provider_count": sum(p.get("type") == "inline" for p in exported_providers.values()),
              "output_file_provider_count": sum(p.get("type") == "file" for p in exported_providers.values()),
              "provider_count": len(providers), "single_unique": len(single), "single_source_records": len(single_all),
              "front_count": len(front), "chain_count": {region: len(chain[region]) for region in chain_regions},
              "native_chain_count": len(native_records),
              "native_chain_rejected": sum(t.get("rejected", 0) for t in native_topologies.values()),
              "native_unresolved_records": sum(bool(r["proxy"].get("dialer-proxy")) and not r.get("native_chain") for r in valid_records),
              "region_count": {region: sum(r.get("region", "UNKNOWN") == region for r in single) for region in regions},
              "source_count": source_counts, "group_count": len(groups),
              "visible_group_count": sum(not g.get("hidden", False) for g in groups),
              "rules": rule_stats, "businesses": business_stats,
              "candidate_region_basis": "source classification; observed exit verification is stored separately",
              "require_verified_exit": require_verified,
              "same_endpoint_guard_required": True,
              "provider_update_mode": "native HTTP providers with independent timed caches; compatible file snapshots" if http_ids else "native file providers; run update to fetch subscriptions and generate an immutable generation",
              "provider_sources": safe_status(dynamic_plan),
              "dynamic_http_sources": len(http_ids),
              "dynamic_regions": "primary source labels use regex; other includes known non-primary and locally unclassified HTTP additions",
              "strict_pools_update_mode": "verified local snapshots; new nodes require independent exit and chain verification"}
    _write_json(root / "state" / "generation.json", status)
    return config_path
