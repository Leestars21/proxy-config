"""Synthetic source-owned chain tests; never read installed client profiles."""
import copy
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from generator import generate
from native_topology import compile_native_topology, provider_groups, source_validation_config
from node_engine import normalize_source
from sources import update_sources


CORE_PATH = os.environ.get("PROXY_CONFIG_TEST_MIHOMO")
CORE = Path(CORE_PATH) if CORE_PATH else None


def source(sid="fictional"):
    return {"id": sid, "name": "虚构机场 " + sid, "kind": "file", "enabled": True}


def proxy(name, address="192.0.2.10", dialer=None):
    result = {"name": name, "type": "socks5", "server": address, "port": 1080,
              "username": "fictional-user", "password": "fictional-secret", "udp": True}
    if dialer:
        result["dialer-proxy"] = dialer
    return result


def payload():
    return {"proxies": [proxy("Japan landing", "192.0.2.20", "Original front"),
                         proxy("Hong Kong front"), proxy("Singapore front", "192.0.2.11")],
            "proxy-groups": [{"name": "Original front", "type": "select",
                              "proxies": ["Hong Kong front", "Singapore front"]}]}


def compile_data(data=None, sid="fictional", prior=None, previous=None):
    data = payload() if data is None else data
    records, _ = normalize_source(source(sid), data, prior or [], {})
    topology = compile_native_topology(source(sid), data, records, previous)
    return records, topology


class NativeTopologyTests(unittest.TestCase):
    def test_preserve_fields_and_source_front(self):
        records, topology = compile_data()
        landing = records[0]
        self.assertTrue(landing["native_chain"])
        self.assertFalse(landing["chain"])
        self.assertFalse(landing["single"])
        self.assertFalse(landing["front"])
        self.assertEqual(topology["supported"], 1)
        native = next(p for p in topology["proxies"] if "机场原生链路" in p["name"])
        expected = copy.deepcopy(payload()["proxies"][0])
        expected["name"] = native["name"]
        expected["dialer-proxy"] = topology["groups"][0]["name"]
        self.assertEqual(native, expected)
        self.assertNotEqual(native["dialer-proxy"], "前置节点选择")
        self.assertFalse(topology["groups"][0]["hidden"])
        self.assertEqual(records[0]["proxy"]["dialer-proxy"], "Original front")

    def test_recursive_group_and_direct_proxy_reference(self):
        data = payload()
        data["proxy-groups"][0]["proxies"] = ["Nested"]
        data["proxy-groups"].append({"name": "Nested", "type": "fallback",
                                     "proxies": ["Hong Kong front"], "url": "https://example.invalid"})
        records, topology = compile_data(data)
        self.assertTrue(records[0]["native_chain"])
        self.assertEqual(len(topology["groups"]), 2)
        self.assertEqual(sum(not g["hidden"] for g in topology["groups"]), 1)
        data["proxies"][0]["dialer-proxy"] = "Hong Kong front"
        records, topology = compile_data(data)
        self.assertTrue(records[0]["native_chain"])
        landing = next(p for p in topology["proxies"] if p.get("dialer-proxy"))
        self.assertIn(landing["dialer-proxy"], {p["name"] for p in topology["proxies"]})

    def test_cycles_dangling_and_dynamic_groups_fail_closed(self):
        for kind in ["cycle", "missing", "dynamic", "relay", "empty"]:
            with self.subTest(kind=kind):
                data = payload()
                if kind == "cycle":
                    data["proxy-groups"][0]["proxies"] = ["Japan landing"]
                elif kind == "missing":
                    data["proxies"][0]["dialer-proxy"] = "Unresolved"
                elif kind == "dynamic":
                    data["proxy-groups"][0]["use"] = ["remote"]
                elif kind == "relay":
                    data["proxy-groups"][0]["type"] = "relay"
                else:
                    data["proxy-groups"][0]["proxies"] = []
                records, topology = compile_data(data)
                self.assertFalse(records[0]["native_chain"])
                self.assertEqual(topology["rejected"], 1)
                self.assertIn("native_", records[0]["native_chain_error"])
                self.assertFalse(records[0]["chain"])

    def test_source_namespace_and_stable_names(self):
        first_records, first = compile_data(sid="one")
        _, second = compile_data(sid="two")
        _, repeated = compile_data(sid="one", prior=first_records, previous=first)
        self.assertNotEqual(first["groups"][0]["name"], second["groups"][0]["name"])
        self.assertEqual(first, repeated)

    def test_front_parameter_or_group_change_invalidates_evidence(self):
        records, original = compile_data()
        records[0]["verification"] = {"exit_region": "JP", "native_chain_compatible": True}
        unchanged, _ = compile_data(prior=records, previous=original)
        self.assertEqual(unchanged[0]["verification"]["exit_region"], "JP")
        for change in ["parameter", "options"]:
            data = payload()
            if change == "parameter":
                data["proxies"][1]["password"] = "fictional-rotated"
            else:
                data["proxy-groups"][0]["proxies"].reverse()
            changed, _ = compile_data(data, prior=records, previous=original)
            self.assertEqual(changed[0]["verification"], {})
            self.assertFalse(changed[0]["exit_region"]["verified"])
            self.assertTrue(changed[0]["native_topology_changed"])

    def test_update_failure_preserves_topology_and_cache(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            src = source()
            src["path"] = str(root / "fictional.yaml")
            settings = {"sources": [src]}
            Path(src["path"]).write_text(yaml.safe_dump(payload()), encoding="utf-8")
            first = update_sources(root, settings, fetch=False)
            self.assertEqual(first["sources"][0]["native_chain"]["supported"], 1)
            before = (root / "state/native-topology.json").read_bytes()
            cache = (root / "cache/fictional.yaml").read_bytes()
            Path(src["path"]).write_text("invalid source", encoding="utf-8")
            result = update_sources(root, settings, fetch=False)
            self.assertEqual(result["sources"][0]["status"], "stale")
            self.assertEqual((root / "state/native-topology.json").read_bytes(), before)
            self.assertEqual((root / "cache/fictional.yaml").read_bytes(), cache)

    def test_mixed_front_group_preserves_order_without_inserting_direct(self):
        data = payload()
        data["proxy-groups"][0]["proxies"] = ["Hong Kong front", "DIRECT", "Singapore front"]
        _, topology = compile_data(data)
        converted = provider_groups(topology, "fictional-native")
        original_group = topology["groups"][0]
        mapped = next(g for g in converted if g["name"] == original_group["name"])
        self.assertNotIn("use", mapped)
        self.assertEqual(mapped["proxies"][1], "DIRECT")
        self.assertNotEqual(mapped["proxies"][0], "DIRECT")
        helpers = {g["name"]: g for g in converted if g["name"].startswith("原生前置选项")}
        self.assertEqual(len(helpers), 2)
        for index in [0, 2]:
            helper = helpers[mapped["proxies"][index]]
            self.assertTrue(helper["hidden"])
            self.assertEqual(helper["use"], ["fictional-native"])
            self.assertEqual(helper["empty-fallback"], "REJECT")
        records, plain_topology = compile_data()
        plain_groups = provider_groups(plain_topology, "fictional-native")
        self.assertTrue(records[0]["native_chain"])
        self.assertFalse(any("DIRECT" in g.get("proxies", []) for g in plain_groups))

    def test_generation_native_provider_business_and_front_independence(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            records, topology = compile_data()
            (root / "state").mkdir()
            (root / "state/native-topology.json").write_text(json.dumps({"fictional": topology}), encoding="utf-8")
            settings = {"sources": [source()], "require_verified_exit": False}
            path = generate(root, settings, records)
            config = yaml.safe_load(path.read_text(encoding="utf-8"))
            groups = {g["name"]: g for g in config["proxy-groups"]}
            self.assertEqual(config["proxies"], [])
            self.assertIn("fictional-native", config["proxy-providers"])
            native_provider = config["proxy-providers"]["fictional-native"]
            self.assertNotIn("override", native_provider)
            provider_payload = {"proxies": native_provider["payload"]}
            landing = next(p for p in provider_payload["proxies"] if p.get("dialer-proxy"))
            self.assertEqual(landing["dialer-proxy"], topology["groups"][0]["name"])
            self.assertNotIn("fictional-JP-chain", config["proxy-providers"])
            for name in ["前置节点选择", "日本", "日本落地"]:
                self.assertNotIn("机场原生链路", groups[name].get("filter", ""))
            for name in ["全机场手动选择", "机场 · 虚构机场 fictional", "AI 服务", "Google 服务", "固定出口模式"]:
                self.assertIn("机场原生链路", groups[name]["filter"])
            self.assertNotIn("机场原生链路 · 虚构机场 fictional", groups["AI 服务"]["proxies"])
            self.assertTrue(groups["机场 · 虚构机场 fictional"]["hidden"])
            self.assertTrue(groups["机场原生链路 · 虚构机场 fictional"]["hidden"])
            self.assertTrue(groups[topology["groups"][0]["name"]]["hidden"])
            self.assertEqual(groups[topology["groups"][0]["name"]]["use"], ["fictional-native"])
            self.assertEqual(generate(root, settings, records), path)

    def test_native_disabled_source_is_not_generated(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            records, topology = compile_data()
            (root / "state").mkdir()
            (root / "state/native-topology.json").write_text(json.dumps({"fictional": topology}), encoding="utf-8")
            src = source(); src["enabled"] = False
            config = yaml.safe_load(generate(root, {"sources": [src]}, records).read_text(encoding="utf-8"))
            self.assertFalse(config["proxy-providers"])
            self.assertFalse(any("机场原生" in g["name"] for g in config["proxy-groups"]))

    @unittest.skipUnless(CORE is not None, "set PROXY_CONFIG_TEST_MIHOMO to opt into compatible Mihomo integration")
    def test_installed_kernel_parses_fictional_native_provider_and_source(self):
        self.assertTrue(CORE.is_file(), "PROXY_CONFIG_TEST_MIHOMO must refer to an existing compatible executable")
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for direct in [False, True, "mixed"]:
                data = payload()
                if direct == "mixed":
                    data["proxy-groups"][0]["proxies"] = ["Hong Kong front", "DIRECT", "Singapore front"]
                elif direct:
                    data["proxies"][0]["dialer-proxy"] = "Hong Kong front"
                records, topology = compile_data(data)
                (root / "state").mkdir(exist_ok=True)
                (root / "state/native-topology.json").write_text(json.dumps({"fictional": topology}), encoding="utf-8")
                path = generate(root, {"sources": [source()], "require_verified_exit": False}, records)
                config = yaml.safe_load(path.read_text(encoding="utf-8"))
                config["rules"] = ["MATCH,REJECT"]
                config["dns"] = {"enable": False}
                config["tun"] = {"enable": False}
                config["mixed-port"] = 0
                isolated = root / "fictional-core.yaml"
                isolated.write_text(yaml.safe_dump(config, allow_unicode=True), encoding="utf-8")
                process = subprocess.run([str(CORE), "-t", "-d", str(root), "-f", str(isolated)],
                                         capture_output=True, timeout=30)
                self.assertEqual(process.returncode, 0, process.stdout.decode("utf-8", errors="replace") + process.stderr.decode("utf-8", errors="replace"))
                isolated.write_text(yaml.safe_dump(source_validation_config(source(), data, records), allow_unicode=True), encoding="utf-8")
                process = subprocess.run([str(CORE), "-t", "-d", str(root), "-f", str(isolated)],
                                         capture_output=True, timeout=30)
                self.assertEqual(process.returncode, 0, process.stdout.decode("utf-8", errors="replace") + process.stderr.decode("utf-8", errors="replace"))


if __name__ == "__main__":
    unittest.main()
