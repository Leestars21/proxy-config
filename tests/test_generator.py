"""Synthetic regression coverage: no user configuration is read by these tests."""
import copy
import json
from pathlib import Path
import sys
import tempfile
import unittest

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from generator import generate


def node(sid, nid, region="JP", **changes):
    record = {
        "id": nid, "source_id": sid, "source_name": "虚构" + sid,
        "original_name": "模拟 " + nid, "name": "虚构" + sid + " | " + region + " | " + nid + " | VMess",
        "region": region, "protocol": "vmess",
        "proxy": {"name": "ignored", "type": "vmess", "server": nid + ".invalid", "port": 443,
                  "uuid": "00000000-0000-0000-0000-000000000000", "alterId": 0, "cipher": "auto"},
        "single": True, "front": True, "chain": region in {"JP", "US", "SG"},
        "attributes": [], "verification": {"exit_region": region, "chain_compatible": True},
    }
    record.update(changes)
    return record


class GeneratorTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.base = {"mixed-port": 17890, "tun": {"enable": False},
                     "dns": {"enable": True, "nameserver": ["192.0.2.53"]},
                     "proxy-groups": [{"name": "old", "type": "select", "proxies": ["DIRECT"]}], "rules": ["MATCH,old"]}
        (self.root / "base.yaml").write_text(yaml.safe_dump(self.base), encoding="utf-8")
        self.settings = {"base": "base.yaml", "sources": [
            {"id": "a", "name": "虚构机场甲", "enabled": True},
            {"id": "b", "name": "虚构机场乙", "enabled": True}],
            "tests": {"interval": 300, "tolerance": 50, "timeout": 5000}, "user_rules": []}
        self.records = [node("a", "a-jp"), node("a", "a-us", "US"), node("b", "b-sg", "SG"), node("b", "b-hk", "HK")]

    def tearDown(self):
        self.tmp.cleanup()

    def build(self, records=None, settings=None):
        path = generate(self.root, settings or self.settings, self.records if records is None else records)
        config = yaml.safe_load(path.read_text(encoding="utf-8"))
        groups = {g["name"]: g for g in config["proxy-groups"]}
        return path, config, groups

    def test_native_providers_and_network_preserved(self):
        _, cfg, groups = self.build()
        self.assertEqual(cfg["proxies"], [])
        self.assertEqual(cfg["tun"], self.base["tun"])
        self.assertEqual(cfg["dns"], self.base["dns"])
        self.assertEqual(cfg["mixed-port"], self.base["mixed-port"])
        self.assertTrue(cfg["profile"]["store-selected"])
        self.assertEqual(len(groups["全机场手动选择"]["use"]), 2)
        for key, provider in cfg["proxy-providers"].items():
            self.assertEqual(provider["type"], "inline")
            self.assertNotIn("path", provider)
            content = {"proxies": provider["payload"]}
            self.assertTrue(content["proxies"])
            if key.endswith("chain"):
                self.assertEqual(provider["override"]["dialer-proxy"], "前置节点选择")
                self.assertTrue(provider["override"]["additional-suffix"].startswith(" | 链"))
                self.assertTrue(all(not p.get("dialer-proxy") for p in content["proxies"]))

    def test_repeat_generation_is_idempotent(self):
        path, cfg, _ = self.build()
        before = {p.relative_to(path.parent): p.stat().st_mtime_ns for p in path.parent.rglob("*.yaml")}
        second, cfg2, _ = self.build()
        self.assertEqual(path, second)
        self.assertEqual(cfg, cfg2)
        self.assertEqual(before, {p.relative_to(path.parent): p.stat().st_mtime_ns for p in path.parent.rglob("*.yaml")})
        self.assertEqual(len(list((self.root / "generated").iterdir())), 1)

    def test_source_add_disable_and_deletion(self):
        path1, _, _ = self.build()
        settings = copy.deepcopy(self.settings)
        settings["sources"].append({"id": "c", "name": "虚构机场丙", "enabled": True})
        records = self.records + [node("c", "c-jp")]
        path2, cfg2, groups2 = self.build(records, settings)
        self.assertNotEqual(path1, path2)
        self.assertEqual(len(groups2["全机场手动选择"]["use"]), 3)
        self.assertIn("机场 · 虚构机场丙", groups2)
        settings["sources"][0]["enabled"] = False
        records = [r for r in records if r["id"] != "b-sg"]
        _, cfg3, groups3 = self.build(records, settings)
        self.assertNotIn("机场 · 虚构机场甲", groups3)
        self.assertFalse(any(key.startswith("a-") for key in cfg3["proxy-providers"]))
        self.assertEqual(groups3["新加坡落地"]["proxies"], ["REJECT"])
        self.assertTrue(path1.exists())

    def test_region_isolation_and_unverified_fail_closed(self):
        records = [node("a", "a-jp", verification={}), node("b", "b-us", "US")]
        _, cfg, groups = self.build(records)
        for name in ["日本落地", "日本"]:
            self.assertEqual(groups[name]["proxies"], ["REJECT"])
        self.assertNotIn("日本落地节点选择", groups)
        self.assertFalse(groups["日本落地"].get("hidden", False))
        self.assertTrue(groups["日本（来源标注）"]["hidden"])
        self.assertIn("日本（来源标注）", groups)
        self.assertIn(records[0]["name"], groups["全机场手动选择"]["filter"].replace("\\", ""))
        self.assertFalse(any(key.endswith("JP-chain") for key in cfg["proxy-providers"]))
        for name, definition in groups.items():
            if "日本" in name and name != "日本（来源标注）":
                self.assertNotIn("DIRECT", definition.get("proxies", []))
                self.assertNotIn("美国落地", definition.get("proxies", []))
        settings = copy.deepcopy(self.settings); settings["require_verified_exit"] = False
        _, cfg_candidate, _ = self.build(records, settings)
        self.assertTrue(any(key.endswith("JP-chain") for key in cfg_candidate["proxy-providers"]))

    def test_observed_mismatch_and_chain_failure_excluded(self):
        records = [node("a", "a-jp", verification={"exit_region": "US", "chain_compatible": True}),
                   node("b", "b-sg", "SG", verification={"exit_region": "SG", "chain_compatible": False})]
        _, cfg, groups = self.build(records)
        self.assertFalse(any(key.endswith("chain") for key in cfg["proxy-providers"]))
        self.assertEqual(groups["日本"]["proxies"], ["REJECT"])
        self.assertIn("use", groups["新加坡"])

    def test_front_limits_and_inherited_dialer(self):
        original = node("b", "b-jp", single=False, front=False)
        original["proxy"]["dialer-proxy"] = "original-unresolved-group"
        settings = copy.deepcopy(self.settings)
        settings["front"] = {"include_sources": ["a"], "exclude_ids": ["a-us"]}
        _, cfg, groups = self.build(self.records + [original], settings)
        front_filter = groups["前置自动选择"]["filter"].replace("\\", "")
        self.assertIn("a-jp", front_filter)
        self.assertNotIn("a-us", front_filter)
        self.assertNotIn("b-jp", front_filter)
        for key, provider in cfg["proxy-providers"].items():
            payload = {"proxies": provider["payload"]}
            self.assertFalse(any(p.get("dialer-proxy") for p in payload["proxies"]))
        self.assertFalse(any(key == "b-JP-chain" for key in cfg["proxy-providers"]))

    def test_cross_source_duplicate_only_once_in_unified_pool(self):
        duplicate = node("b", "duplicate", duplicate_of="a-jp")
        _, _, groups = self.build(self.records + [duplicate])
        self.assertNotIn("duplicate", groups["全机场手动选择"]["filter"])
        self.assertIn("duplicate", groups["机场 · 虚构机场乙"]["filter"])
        self.assertNotIn("duplicate", groups["日本落地自动"]["filter"])

    def test_business_choices_are_independent(self):
        _, _, groups = self.build()
        self.assertEqual(groups["AI 服务"]["proxies"][0], "日本落地")
        self.assertEqual(groups["Google 服务"]["proxies"][0], "统一代理")
        for name in ["AI 服务", "Google 服务", "Telegram", "流媒体"]:
            definition = groups[name]
            self.assertTrue(definition["use"])
            self.assertIn(" | ", definition["filter"].replace("\\", ""))
            self.assertIn("日本", definition["proxies"])
            self.assertIn("美国落地", definition["proxies"])
            self.assertNotIn("DIRECT", definition["proxies"])
        self.assertIn("DIRECT", groups["国内流量"]["proxies"])
        self.assertIn("REJECT", groups["广告拦截"]["proxies"])
        self.assertIn("DIRECT", groups["统一代理"]["proxies"])

    def test_manual_choices_are_directly_available_in_parent_groups(self):
        _, _, groups = self.build()
        self.assertEqual(groups["前置节点选择"]["proxies"], ["前置自动选择", "前置故障转移"])
        self.assertIn(self.records[0]["name"], groups["前置节点选择"]["filter"].replace("\\", ""))
        for label in ["日本", "美国", "新加坡"]:
            self.assertEqual(groups[label + "落地"]["proxies"], [label + "落地自动"])
            self.assertTrue(groups[label + "落地"]["use"])
            self.assertFalse(groups[label + "落地"].get("hidden", False))
            self.assertTrue(groups[label + "落地自动"]["hidden"])
            self.assertNotIn(label + "落地节点选择", groups)
            self.assertEqual(groups[label]["proxies"], [label + "自动"])
            self.assertNotIn(label + "链式手动", groups)
            self.assertNotIn(label + "单跳手动", groups)
        self.assertNotIn("前置手动选择", groups)

    def test_reference_rule_mapping_priority_and_dedupe(self):
        reference = {"rules": ["DOMAIN-SUFFIX,chatgpt.com,DIRECT", "DOMAIN-SUFFIX,apple.com,DIRECT",
                               "DOMAIN-SUFFIX,google.com,旧机场", "DOMAIN-SUFFIX,example.invalid,🤖 AI 服务",
                               "DOMAIN-SUFFIX,example.invalid,DIRECT", "DOMAIN-SUFFIX,domestic.invalid,DIRECT",
                               "DOMAIN-SUFFIX,advert.invalid,REJECT", "DOMAIN,doh.pub,DIRECT",
                               "RULE-SET,unknown,旧机场", "MATCH,旧机场"]}
        (self.root / "reference.yaml").write_text(yaml.safe_dump(reference, allow_unicode=True), encoding="utf-8")
        settings = copy.deepcopy(self.settings); settings["reference_rules"] = "reference.yaml"
        settings["user_rules"] = ["DOMAIN-SUFFIX,custom.invalid,Telegram"]
        _, cfg, _ = self.build(settings=settings)
        self.assertEqual(cfg["rules"][0], "DOMAIN-SUFFIX,custom.invalid,Telegram")
        self.assertIn("DOMAIN-SUFFIX,chatgpt.com,AI 服务", cfg["rules"])
        self.assertNotIn("DOMAIN-SUFFIX,chatgpt.com,国内流量", cfg["rules"])
        self.assertIn("DOMAIN-SUFFIX,apple.com,Apple 服务", cfg["rules"])
        self.assertIn("DOMAIN-SUFFIX,google.com,Google 服务", cfg["rules"])
        self.assertIn("DOMAIN-SUFFIX,example.invalid,AI 服务", cfg["rules"])
        self.assertIn("DOMAIN-SUFFIX,domestic.invalid,国内流量", cfg["rules"])
        self.assertIn("DOMAIN-SUFFIX,advert.invalid,广告拦截", cfg["rules"])
        self.assertIn("DOMAIN,doh.pub,DIRECT", cfg["rules"])
        self.assertNotIn("DOMAIN-SUFFIX,example.invalid,国内流量", cfg["rules"])
        self.assertEqual(cfg["rules"][-1], "MATCH,其他流量")
        self.assertFalse(any(r.startswith("RULE-SET,unknown,") for r in cfg["rules"]))
        stats = json.loads((self.root / "state/generation.json").read_text(encoding="utf-8"))
        self.assertGreater(stats["rules"]["deduplicated"], 0)
        self.assertEqual(stats["rules"]["reference_skipped"], 1)

    def test_short_region_names_migrate_defaults_and_explicit_rule_targets(self):
        settings=copy.deepcopy(self.settings)
        settings["business_defaults"]={"AI 服务":"日本单跳代理"}
        settings["user_rules"]=["DOMAIN,custom.invalid,日本单跳代理", "IP-CIDR,203.0.113.0/24,美国单跳代理,no-resolve"]
        _,config,groups=self.build(settings=settings)
        self.assertEqual(groups["AI 服务"]["proxies"][0],"日本")
        self.assertEqual(config["rules"][0],"DOMAIN,custom.invalid,日本")
        self.assertEqual(config["rules"][1],"IP-CIDR,203.0.113.0/24,美国,no-resolve")
        for label in ("日本","美国","新加坡"):
            self.assertIn(label,groups)
            self.assertTrue(groups[label+"自动"]["hidden"])
            self.assertNotIn(label+"单跳代理",groups)
            self.assertNotIn(label+"单跳自动",groups)
        self.assertEqual(config["x-flclash-unified"]["group-aliases"]["日本单跳代理"],"日本")

    def test_parameter_change_new_generation_old_preserved(self):
        path1, _, _ = self.build()
        records = copy.deepcopy(self.records)
        records[0]["proxy"]["port"] = 8443
        records[0]["verification"] = {}
        path2, _, groups2 = self.build(records)
        self.assertNotEqual(path1, path2)
        self.assertTrue(path1.exists())
        self.assertEqual(groups2["日本落地"]["proxies"], ["REJECT"])

    def test_empty_all_sources_fail_closed(self):
        _, cfg, groups = self.build([])
        self.assertFalse(cfg["proxy-providers"])
        for name in ["全机场自动选择", "全机场手动选择", "故障转移", "前置节点选择", "固定出口模式", "日本落地"]:
            self.assertEqual(groups[name]["proxies"], ["REJECT"])
        self.assertEqual(groups["AI 服务"]["proxies"][0], "日本落地")


if __name__ == "__main__":
    unittest.main()
