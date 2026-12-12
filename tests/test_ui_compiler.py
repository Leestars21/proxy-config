"""Fictional node graphs verify editor-to-YAML behavior without network access."""
import copy
from pathlib import Path
import tempfile
import unittest

import yaml

from node_engine import normalize_source
from proxy_config.compiler import (CompileError, compile_workspace, dependency_edges,
                                   matching_nodes, node_signature, validate_workspace)


def node(name, port, **fields):
    return {"name": name, "type": "socks5", "server": "192.0.2.10", "port": port, **fields}


def group(name="机场聚合", **fields):
    return {"id": name, "name": name, "type": "select", "mode": "dynamic",
            "connection": "single", "node_ids": [], "references": [], "filter": {}, **fields}


def workspace():
    sources = [{"id": "fictional-a", "name": "模拟甲", "enabled": True,
                "payload": {"proxies": [node("日本一", 21001), node("美国一", 21002), node("新加坡一", 21003)]}},
               {"id": "fictional-b", "name": "模拟乙", "enabled": True,
                "payload": {"proxies": [node("日本一", 22001), node("香港前置", 22002)]}}]
    records = []
    for source in sources:
        parsed, _ = normalize_source(source, source["payload"], [], {"display": {"compact_names": True}})
        records.extend(parsed)
    return {"version": 1, "sources": sources, "records": records, "overrides": {},
            "groups": [group()], "businesses": [{"id": "other", "name": "其他流量", "enabled": True,
                                                   "policy": "机场聚合", "rules": ["MATCH"]}]}


class UICompilerTests(unittest.TestCase):
    def compile(self, value):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        report = compile_workspace(value, Path(temporary.name))
        data = yaml.safe_load(Path(report["config_path"]).read_text(encoding="utf-8"))
        return report, data

    def test_aggregation_file_bundle_no_private_summary(self):
        value = workspace()
        value["sources"][0]["url"] = "https://invalid.example/fictional-secret?token=fake"
        report, data = self.compile(value)
        self.assertNotIn("proxies", data)
        self.assertEqual(len(data["proxy-providers"]), 2)
        self.assertNotIn("fictional-secret", str(report))
        self.assertNotIn("192.0.2", str(report))
        self.assertTrue(all(p["path"].startswith("./providers/") for p in data["proxy-providers"].values()))
        self.assertFalse(report["core_validation"])
        self.assertEqual(report["summary"]["nodes"], 5)

    def test_same_name_different_sources_distinct(self):
        value = workspace()
        nodes = matching_nodes(value, group(filter={"regions": ["JP"]}))
        self.assertEqual(len(nodes), 2)
        self.assertEqual(len({r["id"] for r in nodes}), 2)
        self.assertEqual(len({r["name"] for r in nodes}), 2)

    def test_fixed_selection_and_dynamic_new_node(self):
        value = workspace()
        selected = value["records"][0]["id"]
        fixed = group("固定", mode="fixed", node_ids=[selected])
        dynamic = group("动态", filter={"sources": ["fictional-a"], "regions": ["JP"]})
        source = value["sources"][0]
        source["payload"]["proxies"].append(node("日本新增", 23001))
        updated, _ = normalize_source(source, source["payload"], value["records"], {})
        value["records"] = updated + [r for r in value["records"] if r["source_id"] != source["id"]]
        self.assertEqual([r["id"] for r in matching_nodes(value, fixed)], [selected])
        self.assertEqual(len(matching_nodes(value, dynamic)), 2)

    def test_fixed_deleted_retained_and_rename_credentials_updated(self):
        value = workspace()
        source = value["sources"][0]
        selected = value["records"][0]["id"]
        value["groups"] = [group(mode="fixed", node_ids=[selected])]
        source["payload"]["proxies"][0]["name"] = "东京更名"
        source["payload"]["proxies"][0]["password"] = "fictional-new-password"
        updated, _ = normalize_source(source, source["payload"], value["records"], {})
        value["records"] = updated
        self.assertEqual(matching_nodes(value, value["groups"][0])[0]["id"], selected)
        self.assertTrue(updated[0]["connection_changed"])
        value["records"] = updated[1:]
        self.assertIn("fixed_nodes_missing", {i["code"] for i in validate_workspace(value)})
        report, data = self.compile(value)
        self.assertEqual(value["groups"][0]["node_ids"], [selected])
        self.assertEqual(data["proxy-groups"][0]["proxies"], ["REJECT"])

    def test_disable_airport_filters_nodes(self):
        value = workspace()
        value["sources"][0]["enabled"] = False
        self.assertEqual(len(matching_nodes(value, value["groups"][0])), 2)
        report, _ = self.compile(value)
        self.assertEqual(report["summary"]["sources"], 1)

    def test_cycles_invalid_reference_and_business_targets(self):
        value = workspace()
        value["groups"] = [group("A", references=["B"]), group("B", references=["A"])]
        value["businesses"][0]["policy"] = "A"
        self.assertIn("group_reference_cycle", {i["code"] for i in validate_workspace(value)})
        with self.assertRaisesRegex(CompileError, "group_reference_cycle"):
            self.compile(value)
        value["groups"] = [group(references=["不存在"])]
        value["businesses"][0]["policy"] = "不存在"
        codes = {i["code"] for i in validate_workspace(value)}
        self.assertIn("group_reference_invalid", codes)
        self.assertIn("business_policy_invalid", codes)

    def test_regions_types_timing_and_fixed_order(self):
        value = workspace()
        value["groups"] = [group(code, type=typ, filter={"regions": [code]},
                                 interval=120, timeout=2500, tolerance=30)
                           for code, typ in (("JP", "url-test"), ("US", "fallback"), ("SG", "load-balance"))]
        value["businesses"][0]["policy"] = "JP"
        report, data = self.compile(value)
        self.assertEqual([g["type"] for g in data["proxy-groups"]], ["url-test", "fallback", "load-balance"])
        self.assertEqual(report["summary"]["group_candidates"], {"JP": 2, "US": 1, "SG": 1})
        self.assertEqual(data["proxy-groups"][0]["tolerance"], 30)
        chosen = [value["records"][3]["id"], value["records"][0]["id"]]
        value["groups"] = [group(mode="fixed", node_ids=chosen)]
        value["businesses"][0]["policy"] = "机场聚合"
        _, data = self.compile(value)
        self.assertEqual(len(data["proxy-groups"][0]["proxies"]), 2)
        self.assertTrue(all(g["hidden"] for g in data["proxy-groups"][1:]))

    def test_native_chain_preserves_source_dialer(self):
        value = workspace()
        source = value["sources"][0]
        source["payload"] = {"proxies": [node("原生入口", 24001), node("日本落地", 24002, **{"dialer-proxy": "源前置"})],
                             "proxy-groups": [{"name": "源前置", "type": "select", "proxies": ["原生入口", "DIRECT"]}]}
        parsed, _ = normalize_source(source, source["payload"], [], {})
        value["records"] = parsed
        value["groups"] = [group(), group("原生", connection="native")]
        report, data = self.compile(value)
        self.assertEqual(report["summary"]["native_nodes"], 1)
        self.assertEqual(len(matching_nodes(value, value["groups"][0])), 1)
        native_provider = next(p for key, p in data["proxy-providers"].items() if key.startswith("native-"))
        native = yaml.safe_load((Path(report["config_path"]).parent / native_provider["path"]).read_text(encoding="utf-8"))["proxies"]
        landing = next(p for p in native if p.get("dialer-proxy"))
        self.assertIn("源前置", landing["dialer-proxy"])
        self.assertNotEqual(landing["dialer-proxy"], "前置节点")
        original = source["payload"]["proxies"][1]
        self.assertEqual(original["dialer-proxy"], "源前置")

    def test_native_provider_dependency_materialization(self):
        value = workspace()
        source = value["sources"][0]
        entry = node("Provider入口", 25001)
        landing = node("日本Provider落地", 25002, **{"dialer-proxy": "Provider前置"})
        source["payload"] = {"proxies": [landing], "proxy-providers": {"原始Provider": {"type": "http"}},
                             "proxy-groups": [{"name": "Provider前置", "type": "select", "use": ["原始Provider"], "filter": "入口"}]}
        source["provider_payloads"] = {"原始Provider": {"proxies": [entry]}}
        parsed, _ = normalize_source(source, {"proxies": [landing, entry]}, [], {})
        value["records"] = parsed
        value["groups"] = [group(connection="native")]
        report, _ = self.compile(value)
        self.assertEqual(report["summary"]["native_nodes"], 1)
        self.assertEqual(report["summary"]["native_rejected"], 0)

    def test_native_unresolved_warned_never_single(self):
        value = workspace()
        source = value["sources"][0]
        source["payload"] = {"proxies": [node("日本落地", 24002, **{"dialer-proxy": "不存在"})]}
        value["records"], _ = normalize_source(source, source["payload"], [], {})
        report, data = self.compile(value)
        self.assertEqual(report["summary"]["native_rejected"], 1)
        self.assertEqual(report["summary"]["group_candidates"]["机场聚合"], 0)
        self.assertIn("native_reference_unresolved", {i["code"] for i in report["warnings"]})

    def chain_workspace(self, region="JP"):
        value = workspace()
        front = value["records"][-1]
        landing = next(r for r in value["records"] if r["region"] == region)
        landing["verification"] = {"chain_compatible": True, "chain": True,
                                    "chain_exit_region": region, "chain_front_id": front["id"],
                                    "chain_front_signature": node_signature(front)}
        value["groups"] = [group("前置节点", mode="fixed", node_ids=[front["id"]]),
                           group("地区链式", connection="chain", front="前置节点", filter={"regions": [region]})]
        value["businesses"][0]["policy"] = "地区链式"
        return value, front, landing

    def test_chain_three_regions_and_front_parameter_change(self):
        for region in ("JP", "US", "SG"):
            with self.subTest(region=region):
                value, front, landing = self.chain_workspace(region)
                report, data = self.compile(value)
                self.assertEqual(report["summary"]["custom_chain_instances"], 1)
                chain_provider = next(p for k, p in data["proxy-providers"].items() if k.startswith("chain-"))
                proxies = yaml.safe_load((Path(report["config_path"]).parent / chain_provider["path"]).read_text(encoding="utf-8"))["proxies"]
                self.assertEqual(proxies[0]["dialer-proxy"], "前置节点")
                self.assertNotIn("dialer-proxy", landing["proxy"])
                front["proxy"]["port"] += 10
                report, _ = self.compile(value)
                self.assertEqual(report["summary"]["custom_chain_instances"], 0)

    def test_auto_front_requires_every_complete_path(self):
        value, front, landing = self.chain_workspace()
        value["groups"][0]["mode"] = "dynamic"
        report, _ = self.compile(value)
        self.assertEqual(report["summary"]["custom_chain_instances"], 0)
        self.assertIn("chain_evidence_required", {i["code"] for i in report["warnings"]})

    def test_auto_front_excludes_self_and_uses_verified_path_copies(self):
        value, front, landing = self.chain_workspace()
        value["groups"][0].update(mode="dynamic", type="url-test")
        landing["verification"]["chain_paths"] = {
            other["id"]: {"passed": True, "exit_region": "JP", "front_signature": node_signature(other),
                          "landing_signature": node_signature(landing)}
            for other in value["records"] if other["id"] != landing["id"]}
        report, data = self.compile(value)
        self.assertEqual(report["summary"]["custom_chain_instances"], 1)
        copied_fronts = [g for g in data["proxy-groups"] if g["name"].startswith("链式前置 · ")]
        self.assertEqual(len(copied_fronts), 1)
        self.assertNotIn(landing["name"], copied_fronts[0]["filter"])
        self.assertEqual(copied_fronts[0]["type"], "url-test")

    def test_chain_cycle_front_is_in_dependency_graph(self):
        value, _, _ = self.chain_workspace()
        value["groups"][0]["references"] = ["地区链式"]
        self.assertIn(("地区链式", "前置节点"), dependency_edges(value))
        self.assertIn("group_reference_cycle", {i["code"] for i in validate_workspace(value)})

    def test_business_rule_order_conflicts_and_no_resolve(self):
        value = workspace()
        value["businesses"] = [{"id": "ai", "name": "AI 服务", "policy": "机场聚合", "rules": ["DOMAIN-SUFFIX,example.org"]},
                               {"id": "cn", "name": "国内流量", "policy": "DIRECT", "rules": ["IP-CIDR,192.0.2.0/24,no-resolve"]},
                               {"id": "other", "name": "其他流量", "policy": "REJECT", "rules": ["MATCH"]}]
        _, data = self.compile(value)
        self.assertEqual(data["rules"], ["DOMAIN-SUFFIX,example.org,机场聚合", "IP-CIDR,192.0.2.0/24,DIRECT,no-resolve", "MATCH,REJECT"])
        value["businesses"][1]["rules"] = ["DOMAIN-SUFFIX,example.org"]
        self.assertIn("rule_policy_conflict", {i["code"] for i in validate_workspace(value)})
        value["businesses"].reverse()
        self.assertIn("rule_after_match", {i["code"] for i in validate_workspace(value)})

    def test_unknown_attributes_are_only_name_filters(self):
        value = workspace()
        value["records"][0]["original_name"] = "日本住宅专线"
        value["records"][0]["attributes"] = [{"value": "住宅", "verified": False}]
        matches = matching_nodes(value, group(filter={"line": "住宅"}))
        self.assertEqual(len(matches), 1)
        self.assertFalse(matches[0]["attributes"][0]["verified"])

    def test_concrete_business_and_group_reference_use_singleton_selectors(self):
        value = workspace()
        record = value["records"][0]
        value["groups"][0]["references"] = [record["name"]]
        value["businesses"][0]["policy"] = record["id"]
        _, data = self.compile(value)
        target = data["rules"][0].removeprefix("MATCH,")
        self.assertTrue(target.startswith("固定节点 · "))
        selector = next(g for g in data["proxy-groups"] if g["name"] == target)
        self.assertEqual(selector["type"], "select")
        self.assertTrue(selector["hidden"])
        self.assertIn("use", selector)
        self.assertEqual(data["proxy-groups"][0]["proxies"], [target])

    def test_manual_name_override_matches_engine_and_concrete_policy(self):
        value = workspace()
        record = value["records"][0]
        value["overrides"][record["id"]] = {"name": "我的日本出口"}
        records, _ = normalize_source(value["sources"][0], value["sources"][0]["payload"],
                                       value["records"], {"overrides": value["overrides"]})
        value["records"] = records + [r for r in value["records"] if r["source_id"] != "fictional-a"]
        value["businesses"][0]["policy"] = records[0]["name"]
        report, data = self.compile(value)
        self.assertTrue(report["structural_validation"])
        self.assertTrue(data["rules"][0].startswith("MATCH,固定节点 · "))

    def test_dynamic_candidate_order_keeps_new_members(self):
        value = workspace()
        last, first = value["records"][-1], value["records"][0]
        value["groups"][0]["candidate_order"] = [last["name"], first["name"]]
        report, data = self.compile(value)
        candidates = data["proxy-groups"][0]["proxies"]
        self.assertEqual(len(candidates), len(value["records"]))
        self.assertIn(last["original_name"], candidates[0])
        self.assertIn(first["original_name"], candidates[1])
        self.assertEqual(report["summary"]["group_candidates"]["机场聚合"], 5)


if __name__ == "__main__":
    unittest.main()
