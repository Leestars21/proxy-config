"""CLI layout regressions use fictional subscriptions and temporary roots only."""
import copy
import json
from pathlib import Path
import re
import sys
import tempfile
import unittest

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from generator import BUSINESSES, REGIONS, generate
from dynamic_providers import NATIVE_PENDING_MARKER
from native_topology import compile_native_topology
from node_engine import normalize_source


def record(nid, region="JP", sid="fixture"):
    name = f"Fictional {sid} | {region} | {nid}"
    return {"id": nid, "source_id": sid, "source_name": "Fictional " + sid,
            "original_name": region + " " + nid, "name": name,
            "region": region, "protocol": "SOCKS5", "single": True, "front": True,
            "chain": region in {"JP", "US", "SG"},
            "proxy": {"name": name, "type": "socks5", "server": "192.0.2.1", "port": 1080},
            "verification": {"exit_region": region, "chain_exit_region": region,
                             "chain_compatible": True}}


class CliLayoutTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        self.settings = {"sources": [{"id": "fixture", "name": "Fictional fixture", "enabled": True}],
                         "user_rules": []}
        self.records = [record("node-" + code, code)
                        for code in ["JP", "US", "SG", "HK", "TW", "KR", "EU", "OTHER", "UNKNOWN", "AU"]]

    def tearDown(self):
        self.temporary.cleanup()

    def build(self):
        path = generate(self.root, self.settings, self.records)
        config = yaml.safe_load(path.read_text(encoding="utf-8"))
        return config, {g["name"]: g for g in config["proxy-groups"]}

    def candidates(self, config, group):
        names = set()
        for key in group.get("use", []):
            definition = config["proxy-providers"][key]
            payload = ({"proxies": definition["payload"]} if definition.get("type") == "inline" else
                       yaml.safe_load(Path(definition["path"]).read_text(encoding="utf-8")))
            override = definition.get("override", {})
            for proxy in payload["proxies"]:
                name = proxy["name"] + override.get("additional-suffix", "")
                if re.search(group.get("filter", ".*"), name) and not re.search(group.get("exclude-filter", "^$"), name):
                    names.add(name)
        return names

    def test_visible_layout_preserves_businesses_and_only_four_ordinary_regions(self):
        _, groups = self.build()
        visible = {name for name, group in groups.items() if not group.get("hidden")}
        expected = {"统一代理", "全机场手动选择", "固定出口模式", "前置节点选择",
                    "日本", "美国", "新加坡", "其他", "日本落地", "美国落地", "新加坡落地"} | set(BUSINESSES)
        self.assertEqual(visible, expected)
        self.assertEqual(groups["AI 服务"]["proxies"][0], "日本落地")
        self.assertTrue(groups["机场 · Fictional fixture"]["hidden"])
        for group in [groups["统一代理"]] + [groups[name] for name in BUSINESSES]:
            self.assertFalse(any(choice.startswith(("机场 · ", "机场原生链路 · "))
                                 for choice in group.get("proxies", [])))

    def test_other_pool_includes_all_secondary_unknown_and_custom_regions(self):
        config, groups = self.build()
        expected = {r["name"] for r in self.records if r["region"] not in {"JP", "US", "SG"}}
        self.assertEqual(self.candidates(config, groups["其他"]), expected)
        self.assertEqual(self.candidates(config, groups["其他自动"]), expected)
        self.assertEqual(groups["其他"]["proxies"], ["其他自动"])
        self.assertTrue(groups["其他自动"]["hidden"])
        self.records.extend(record("tail-" + str(i), "HK") for i in range(200))
        config, groups = self.build()
        self.assertEqual(len(self.candidates(config, groups["其他"])), len(expected) + 200)
        self.assertIn(self.records[-1]["name"], self.candidates(config, groups["其他自动"]))

    def test_primary_and_landing_parents_share_their_automatic_candidates(self):
        config, groups = self.build()
        for code, label in [("JP", "日本"), ("US", "美国"), ("SG", "新加坡")]:
            with self.subTest(region=code):
                ordinary = {r["name"] for r in self.records if r["region"] == code}
                landing = {name + " | 链" + code for name in ordinary}
                for entry, expected in [(label, ordinary), (label + "落地", landing)]:
                    self.assertEqual(self.candidates(config, groups[entry]), expected)
                    self.assertEqual(self.candidates(config, groups[entry + "自动"]), expected)
                    self.assertEqual(groups[entry]["proxies"], [entry + "自动"])
                    self.assertTrue(groups[entry + "自动"]["hidden"])
                self.assertNotIn(label + "链式代理", groups)
                self.assertNotIn(label + "落地节点选择", groups)

    def test_empty_and_unverified_primary_pools_still_reject(self):
        self.records = [record("unverified")]
        self.records[0]["verification"] = {}
        _, groups = self.build()
        for name in ["日本", "日本落地", "美国落地", "新加坡落地", "其他"]:
            self.assertEqual(groups[name]["proxies"], ["REJECT"])
        self.assertEqual(groups["其他自动"]["proxies"], ["REJECT"])

    def test_old_defaults_user_and_reference_targets_share_layout_aliases(self):
        self.settings["business_defaults"] = {"AI 服务": "日本链式代理", "Google 服务": "香港单跳代理"}
        self.settings["user_rules"] = ["DOMAIN,user.example.invalid,日本落地节点选择",
                                        "IP-CIDR,203.0.113.0/24,地区待确认单跳代理,no-resolve",
                                        "DOMAIN,auto.example.invalid,美国链式自动"]
        self.settings["reference_rules"] = {"rules": ["DOMAIN,reference.example.invalid,新加坡链式代理",
                                                       "DOMAIN,secondary.example.invalid,台湾自动"]}
        before = copy.deepcopy(self.settings)
        config, groups = self.build()
        self.assertEqual(self.settings, before)
        self.assertEqual(groups["AI 服务"]["proxies"][0], "日本落地")
        self.assertEqual(groups["Google 服务"]["proxies"][0], "其他")
        for rule in ["DOMAIN,user.example.invalid,日本落地",
                     "IP-CIDR,203.0.113.0/24,其他,no-resolve",
                     "DOMAIN,auto.example.invalid,美国落地自动",
                     "DOMAIN,reference.example.invalid,新加坡落地",
                     "DOMAIN,secondary.example.invalid,其他自动"]:
            self.assertIn(rule, config["rules"])
        aliases = config["x-flclash-unified"]["group-aliases"]
        for old, new in [("日本链式代理", "日本落地"), ("日本落地节点选择", "日本落地"),
                         ("美国链式自动", "美国落地自动"), ("香港", "其他"),
                         ("欧洲单跳自动", "其他自动"), ("地区待确认", "其他")]:
            self.assertEqual(aliases[old], new)

    def test_explicit_hidden_source_default_is_preserved(self):
        self.settings["business_defaults"] = {"AI 服务": "机场 · Fictional fixture"}
        _, groups = self.build()
        self.assertTrue(groups["机场 · Fictional fixture"]["hidden"])
        self.assertEqual(groups["AI 服务"]["proxies"][0], "机场 · Fictional fixture")
        self.assertNotIn("机场 · Fictional fixture", groups["Google 服务"]["proxies"])

    def test_custom_display_labels_migrate_both_old_and_current_names(self):
        regions = dict(REGIONS, JP="Japan")
        (self.root / "templates").mkdir()
        (self.root / "templates/policy.json").write_text(json.dumps({"regions": regions}), encoding="utf-8")
        self.settings["business_defaults"] = {"Google 服务": "日本单跳自动"}
        self.settings["user_rules"] = ["DOMAIN,custom-label.example.invalid,日本链式代理"]
        config, groups = self.build()
        self.assertIn("Japan落地", groups)
        self.assertEqual(groups["AI 服务"]["proxies"][0], "Japan落地")
        self.assertEqual(groups["Google 服务"]["proxies"][0], "Japan自动")
        self.assertIn("DOMAIN,custom-label.example.invalid,Japan落地", config["rules"])
        self.assertEqual(config["x-flclash-unified"]["group-aliases"]["日本落地"], "Japan落地")

    def test_template_old_region_targets_migrate_without_changing_priority(self):
        template = {"private_rules": ["DOMAIN,private.example.invalid,台湾单跳代理"],
                    "domain_suffixes": {"香港": ["template.example.invalid"]},
                    "final_rules": ["MATCH,其他流量"]}
        (self.root / "fixture-rules.json").write_text(json.dumps(template), encoding="utf-8")
        self.settings["templates"] = {"rules": "fixture-rules.json"}
        config, _ = self.build()
        self.assertEqual(config["rules"], ["DOMAIN,private.example.invalid,其他",
                                           "DOMAIN-SUFFIX,template.example.invalid,其他", "MATCH,其他流量"])

    def test_output_defaults_to_isolated_root_and_keeps_providers_in_data_root(self):
        path = generate(self.root, self.settings, self.records)
        status = json.loads((self.root / "state/generation.json").read_text(encoding="utf-8"))
        self.assertEqual(path, self.root / "output" / f"多机场统一代理-cli-{status['generation_id']}.yaml")
        self.assertEqual(status["configuration"], str(path))
        config = yaml.safe_load(path.read_text(encoding="utf-8"))
        for provider in config["proxy-providers"].values():
            self.assertEqual(provider["type"], "inline")
            self.assertNotIn("path", provider)
        snapshots = self.root / "generated" / status["generation_id"] / "providers"
        self.assertTrue(list(snapshots.glob("*.yaml")))
        self.assertFalse((self.root / "多机场统一代理.yaml").exists())

    def test_project_data_root_outputs_beside_data_and_preserves_trial_files(self):
        project = self.root / "project"
        data_root = project / "data"
        output = project / "output"
        output.mkdir(parents=True)
        trial = output / "多机场统一代理.yaml"
        trial.write_bytes(b"# fictional previous trial\n")
        previous = trial.read_bytes(), trial.stat().st_mtime_ns
        path = generate(data_root, self.settings, self.records)
        self.assertEqual(path.parent, output)
        self.assertNotEqual(path, trial)
        self.assertEqual((trial.read_bytes(), trial.stat().st_mtime_ns), previous)
        self.assertTrue((data_root / "state/generation.json").is_file())

    def test_output_override_and_repeat_generation_preserve_all_version_files(self):
        configured = self.root / "explicit-output"
        configured.mkdir()
        trial = configured / "多机场统一代理.yaml"
        trial.write_bytes(b"# fictional untouched custom trial\n")
        self.settings["output_dir"] = str(configured)
        path = generate(self.root, self.settings, self.records)
        previous = {file: (file.read_bytes(), file.stat().st_mtime_ns)
                    for directory in [configured, self.root / "generated"]
                    for file in directory.rglob("*.yaml")}
        self.assertEqual(generate(self.root, self.settings, self.records), path)
        self.assertEqual(path.parent, configured)
        for file, saved in previous.items():
            self.assertEqual((file.read_bytes(), file.stat().st_mtime_ns), saved)
        self.records.append(record("new-version", "HK"))
        new_path = generate(self.root, self.settings, self.records)
        self.assertNotEqual(new_path, path)
        self.assertTrue(path.is_file())
        self.assertEqual(trial.read_bytes(), b"# fictional untouched custom trial\n")

    def test_relative_output_override_resolves_from_data_root(self):
        self.settings["output_dir"] = "custom/output"
        path = generate(self.root, self.settings, self.records)
        self.assertEqual(path.parent, self.root / "custom/output")

    def test_relative_output_for_project_data_resolves_from_project(self):
        self.settings["output_dir"] = "output"
        project = self.root / "project"
        path = generate(project / "data", self.settings, self.records)
        self.assertEqual(path.parent, project / "output")
        self.assertFalse((project / "data/output").exists())

    def test_modified_existing_version_is_rejected_without_overwrite(self):
        path = generate(self.root, self.settings, self.records)
        changed = b"# fictional manual edit of one version\n"
        path.write_bytes(changed)
        with self.assertRaisesRegex(ValueError, "^GEN_IMMUTABLE_CONFLICT$"):
            generate(self.root, self.settings, self.records)
        self.assertEqual(path.read_bytes(), changed)

    def test_http_other_keeps_new_unclassified_and_ambiguous_nodes(self):
        self.settings["sources"][0].update(kind="url", url="https://fictional.example.invalid/subscription")
        self.settings["provider_updates"] = {"mode": "native-http", "interval": 3600}
        _, groups = self.build()
        for name in ["其他", "其他自动"]:
            group = groups[name]
            self.assertEqual(group["use"], ["fixture-http"])
            for label in ["HK new", "arbitrary new", "JP_US new", "Japan new"]:
                candidate = "Fictional fixture | " + label + " | SOCKS5 | #12345678"
                self.assertRegex(candidate, group["filter"])
                self.assertNotRegex(candidate, group["exclude-filter"])
            for row in self.records:
                self.assertRegex(row["name"], group["filter"])
                if row["region"] in {"JP", "US", "SG"}:
                    self.assertRegex(row["name"], group["exclude-filter"])
                else:
                    self.assertNotRegex(row["name"], group["exclude-filter"])
        self.assertEqual(groups["其他"]["proxies"], ["其他自动"])
        self.assertEqual(groups["其他"]["filter"], groups["其他自动"]["filter"])
        self.assertEqual(groups["其他"]["exclude-filter"], groups["其他自动"]["exclude-filter"])
        self.assertRegex("Fictional fixture | HK new" + NATIVE_PENDING_MARKER, groups["其他"]["exclude-filter"])

    def test_native_groups_hidden_without_changing_source_dialer_or_first_choice(self):
        source = self.settings["sources"][0]
        payload = {"proxies": [{"name": "Japan native", "type": "socks5", "server": "192.0.2.20", "port": 1080,
                                  "dialer-proxy": "Original front"},
                                 {"name": "Hong Kong front", "type": "socks5", "server": "192.0.2.21", "port": 1080}],
                   "proxy-groups": [{"name": "Original front", "type": "select",
                                      "proxies": ["Hong Kong front", "DIRECT"]}]}
        self.records, _ = normalize_source(source, payload, [], {})
        topology = compile_native_topology(source, payload, self.records)
        self.assertFalse(topology["groups"][0]["hidden"])
        (self.root / "state").mkdir()
        (self.root / "state/native-topology.json").write_text(json.dumps({source["id"]: topology}), encoding="utf-8")
        config, groups = self.build()
        for native in topology["groups"]:
            self.assertTrue(groups[native["name"]]["hidden"])
        native_provider = config["proxy-providers"]["fixture-native"]
        proxies = native_provider["payload"]
        landing = next(proxy for proxy in proxies if proxy.get("dialer-proxy"))
        self.assertEqual(landing["dialer-proxy"], topology["groups"][0]["name"])
        self.assertNotIn("override", native_provider)
        front = groups[landing["dialer-proxy"]]
        self.assertNotEqual(front["proxies"][0], "DIRECT")
        self.assertEqual(front["proxies"][-1], "DIRECT")
        self.assertTrue(all(group.get("hidden") for name, group in groups.items()
                            if name.startswith(("机场 · ", "机场原生链路 · ", "原生前置选项 · "))))
        self.assertEqual(groups["日本落地"]["proxies"], ["REJECT"])


if __name__ == "__main__":
    unittest.main()
