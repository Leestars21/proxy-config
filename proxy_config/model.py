"""Editable first-run templates and explicitly fictional demonstration data."""
from __future__ import annotations

import copy
import json
import secrets
from pathlib import Path

from node_engine import normalize_source

REGIONS = {"JP": "日本", "US": "美国", "SG": "新加坡", "HK": "香港", "TW": "台湾", "KR": "韩国", "EU": "欧洲", "OTHER": "其他", "UNKNOWN": "未知"}
TEST_URL = "https://www.gstatic.com/generate_204"
BUSINESSES = ["AI 服务", "Google 服务", "流媒体", "Telegram", "社交媒体", "游戏平台", "Apple 服务", "Microsoft 服务", "广告拦截", "国内流量", "其他流量"]


def identifier(prefix):
    return prefix + "-" + secrets.token_hex(6)


def group(name, typ="select", **changes):
    item = {"id": identifier("group"), "name": name, "type": typ, "icon": "", "hidden": False,
            "mode": "dynamic", "node_ids": [], "filter": {"sources": [], "regions": [], "protocols": [], "search": "", "availability": "all", "line": ""},
            "references": [], "connection": "single", "front": "前置节点", "test_url": TEST_URL,
            "interval": 300, "timeout": 5000, "tolerance": 50, "default": "", "empty": "REJECT", "strategy": "consistent-hashing"}
    item.update(changes)
    return item


def default_workspace():
    groups = [group("全机场聚合", mode="fixed", references=["自动选择", "故障转移"]),
              group("自动选择", "url-test"), group("故障转移", "fallback"), group("前置节点", "url-test")]
    for region in ("JP", "US", "SG"):
        name = REGIONS[region]
        groups.extend([group(name, references=[name + "自动"], filter={"regions": [region]}),
                       group(name + "自动", "url-test", hidden=True, filter={"regions": [region]}),
                       group(name + "链式", connection="chain", references=[name + "链式自动"], filter={"regions": [region]}),
                       group(name + "链式自动", "url-test", hidden=True, connection="chain", filter={"regions": [region]})])
    groups.append(group("机场原生链式", connection="native"))
    rules_path = Path(__file__).resolve().parent.parent / "templates" / "rules.json"
    rules = json.loads(rules_path.read_text(encoding="utf-8")) if rules_path.exists() else {}
    businesses = []
    for name in BUSINESSES:
        policy = "REJECT" if name == "广告拦截" else "DIRECT" if name == "国内流量" else "全机场聚合"
        matches = ["DOMAIN-SUFFIX," + domain for domain in rules.get("domain_suffixes", {}).get(name, [])]
        if name == "国内流量":
            matches = ["DOMAIN-SUFFIX,lan", "DOMAIN-SUFFIX,local", "IP-CIDR,127.0.0.0/8,no-resolve", "IP-CIDR,10.0.0.0/8,no-resolve", "IP-CIDR,172.16.0.0/12,no-resolve", "IP-CIDR,192.168.0.0/16,no-resolve", "DOMAIN-SUFFIX,cn", "GEOIP,CN"]
        if name == "其他流量":
            matches = ["MATCH"]
        businesses.append({"id": identifier("business"), "name": name, "enabled": True, "policy": policy, "rules": matches})
    return {"version": 1, "sources": [], "records": [], "overrides": {}, "groups": groups,
            "businesses": businesses, "settings": {"target": "mihomo", "core_path": ""}}


def demo_workspace():
    from .compiler import node_signature
    state = default_workspace()
    state["demo"] = True
    for i, label in enumerate(("演示机场 A", "演示机场 B")):
        source = {"id": "demo-" + str(i), "name": label, "enabled": True, "kind": "node", "status": "ok",
                  "metadata": {"total": 107374182400, "download": 2147483648, "expire": 1893456000}, "payload": {"proxies": []}}
        for j, region in enumerate(("JP", "US", "SG")):
            source["payload"]["proxies"].append({"name": REGIONS[region] + " · 演示 01", "type": "ss", "server": "192.0.2." + str(10 + i * 3 + j),
                                               "port": 10000 + j, "cipher": "aes-128-gcm", "password": "fictional-demo-only"})
        state["sources"].append(source)
        records, _ = normalize_source(source, source["payload"], [], {"display": {"compact_names": True}})
        state["records"].extend(records)
    # Demo evidence is synthetic. It is never copied into a private workspace.
    for record in state["records"]:
        record["verification"] = {"single": True, "single_ms": 42, "exit_region": record["region"], "synthetic": True,
                                  "chain_compatible": True, "chain": True, "chain_exit_region": record["region"],
                                  "chain_paths": {front["id"]: {"passed": True, "chain": True, "chain_compatible": True,
                                                    "front_signature": node_signature(front), "chain_front_signature": node_signature(front),
                                                    "landing_signature": node_signature(record),
                                                    "exit_region": record["region"], "chain_exit_region": record["region"], "chain_ms": 86}
                                                  for front in state["records"] if front["id"] != record["id"]}}
    return copy.deepcopy(state)
