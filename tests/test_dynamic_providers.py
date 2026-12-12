"""Fictional subscription tests. No user configuration is opened."""
import copy
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
from pathlib import Path
import re
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.request

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from dynamic_providers import NATIVE_PENDING_MARKER, plan_providers, seed_caches
from generator import generate


def record(sid="a", name="JP old", region="JP", protocol="socks5"):
    label = "虚构机场" + sid
    normalized = label + " | 标" + region + " | " + name + " | SOCKS5 | abc123"
    return {"id": sid + "-" + name, "source_id": sid, "source_name": label,
            "original_name": name, "name": normalized, "region": region, "protocol": "SOCKS5",
            "proxy": {"name": normalized, "type": protocol, "server": "127.0.0.1", "port": 9},
            "single": True, "front": True, "chain": region in {"JP", "US", "SG"},
            "verification": {"exit_region": region, "chain_compatible": True}}


class DynamicProviderTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        self.settings = {"sources": [{"id": "a", "name": "虚构机场a", "kind": "url",
                                      "enabled": True, "url": "https://subscription.example.invalid/fake",
                                      "interval": 3600}],
                         "provider_updates": {"mode": "native-http", "interval": 3600},
                         "base": {"dns": {"enable": False}, "tun": {"enable": False}},
                         "user_rules": ["DOMAIN,private.example.invalid,Telegram"]}
        self.records = [record()]

    def tearDown(self):
        self.temporary.cleanup()

    def build(self):
        path = generate(self.root, self.settings, self.records)
        config = yaml.safe_load(path.read_text(encoding="utf-8"))
        return path, config, {g["name"]: g for g in config["proxy-groups"]}

    def test_http_interval_paths_and_dynamic_group_references(self):
        _, config, groups = self.build()
        provider = config["proxy-providers"]["a-http"]
        self.assertEqual(provider["type"], "http")
        self.assertEqual(provider["interval"], 3600)
        self.assertEqual(provider["proxy"], "DIRECT")
        self.assertEqual(Path(provider["path"]), self.root / "providers/http/a.yaml")
        for name in ["全机场自动选择", "全机场手动选择", "故障转移", "前置节点选择", "AI 服务", "机场 · 虚构机场a", "固定出口模式"]:
            self.assertIn("a-http", groups[name]["use"])
            self.assertNotIn("a-single", groups[name]["use"])
            self.assertRegex("虚构机场a | HK newly added | TROJAN | #00000000", groups[name]["filter"])
            self.assertRegex("虚构机场a | JP new | SOCKS5" + NATIVE_PENDING_MARKER, groups[name]["exclude-filter"])
        self.assertEqual(config["rules"][0], self.settings["user_rules"][0])
        self.assertTrue(groups["全机场自动选择"]["hidden"])
        self.assertTrue(groups["故障转移"]["hidden"])
        self.assertEqual(groups["日本落地"]["proxies"], ["日本落地自动"])
        self.assertTrue(groups["日本落地"]["use"])
        self.assertFalse(groups["日本落地"].get("hidden", False))
        self.assertTrue(groups["日本落地自动"]["hidden"])
        self.assertNotIn("日本落地节点选择", groups)
        self.assertTrue(groups["机场 · 虚构机场a"]["hidden"])

    def test_cache_seed_is_never_overwritten(self):
        plan = plan_providers(self.root, self.settings, self.records)
        seed_caches(plan)
        path = Path(plan["a"]["definition"]["path"])
        path.write_text("proxies: []\n# fictional downloaded cache\n", encoding="utf-8")
        expected = path.read_bytes()
        self.records[0]["proxy"]["port"] = 1080
        seed_caches(plan_providers(self.root, self.settings, self.records))
        self.assertEqual(path.read_bytes(), expected)

    def test_formats_and_native_graphs_have_explicit_file_fallback(self):
        (self.root / "state").mkdir()
        (self.root / "state/source_status.json").write_text(json.dumps({"a": {"native_format": "yaml-list"}}), encoding="utf-8")
        plan = plan_providers(self.root, self.settings, self.records)
        self.assertEqual(plan["a"]["mode"], "file")
        self.assertEqual(plan["a"]["reason"], "subscription_format_requires_adapter")
        self.settings["sources"][0]["provider_mode"] = "http"
        self.assertEqual(plan_providers(self.root, self.settings, self.records)["a"]["mode"], "http")
        self.records[0]["proxy"]["dialer-proxy"] = "source-owned-front"
        self.assertEqual(plan_providers(self.root, self.settings, self.records)["a"]["reason"], "native_graph_requires_adapter")
        self.settings["sources"][0]["kind"] = "file"
        self.assertEqual(plan_providers(self.root, self.settings, self.records)["a"]["reason"], "local_file_requires_manual_update")

    def test_url_headers_interval_changes_create_new_generation(self):
        first, _, _ = self.build()
        self.settings["sources"][0].update(url="https://subscription.example.invalid/new-fake", interval=1800,
                                            headers={"User-Agent": "fictional-agent"})
        second, config, _ = self.build()
        self.assertNotEqual(first, second)
        self.assertTrue(first.exists())
        self.assertEqual(config["proxy-providers"]["a-http"]["interval"], 1800)
        self.assertEqual(config["proxy-providers"]["a-http"]["header"], {"User-Agent": ["fictional-agent"]})

    def test_new_unverified_nodes_do_not_enter_strict_exit_pools(self):
        self.records[0]["verification"] = {}
        _, config, groups = self.build()
        self.assertEqual(groups["日本落地"]["proxies"], ["REJECT"])
        self.assertEqual(groups["日本"]["proxies"], ["REJECT"])
        self.assertIn("a-http", groups["日本（来源标注）"]["use"])
        self.assertRegex("虚构机场a | 日本 new | TROJAN", groups["日本（来源标注）"]["filter"])
        self.assertIn("a-http", groups["其他"]["use"])
        self.assertRegex("虚构机场a | Hong Kong new | TROJAN", groups["其他"]["filter"])
        self.assertNotIn("地区待确认", groups)
        self.assertNotIn("香港", groups)
        self.assertTrue(config["proxy-providers"]["a-http"]["override"]["override-expr"])

    def test_front_source_limits_and_manual_exclusions_are_kept(self):
        self.settings["sources"].append({"id": "b", "name": "虚构机场b", "kind": "url", "enabled": True,
                                          "url": "https://subscription.example.invalid/other"})
        self.records.append(record("b", "US old", "US"))
        self.settings["front"] = {"include_sources": ["a"], "exclude_ids": [self.records[0]["id"]]}
        _, _, groups = self.build()
        self.assertIn("a-http", groups["前置节点选择"]["use"])
        self.assertNotIn("b-http", groups["前置节点选择"]["use"])
        self.assertEqual(re.fullmatch(groups["前置节点选择"]["exclude-filter"], self.records[0]["name"]).group(), self.records[0]["name"])

    def test_dynamic_region_tokens_at_label_start_keep_boundaries(self):
        _, _, groups = self.build()
        samples = {
            "其他": ["HK01", "Hong Kong new", "HongKong01", "Ｈｏｎｇ Ｋｏｎｇ 01"],
            "日本（来源标注）": ["JP01", "Japan_01", "Tokyo01", "ＪＰ０１"],
        }
        for group, names in samples.items():
            for name in names:
                with self.subTest(group=group, name=name):
                    self.assertRegex("虚构机场a | " + name + " | TROJAN", groups[group]["filter"])
        self.assertNotRegex("虚构机场a | jupiter01 | TROJAN", groups["日本（来源标注）"]["filter"])
        self.assertNotRegex("其他机场 | Hong Kong new | TROJAN", groups["其他"]["filter"])

    def test_installed_core_preserves_old_names_and_retypes_new_nodes(self):
        exe = Path(r"C:\Program Files\Clash Verge\verge-mihomo.exe")
        if not exe.is_file():
            self.skipTest("installed Verge Mihomo unavailable")
        class Handler(BaseHTTPRequestHandler):
            nodes = [{"name": "JP old", "type": "socks5", "server": "127.0.0.1", "port": 9},
                     {"name": "US new", "type": "trojan", "server": "127.0.0.1", "port": 9, "password": "fictional"}]
            def log_message(self, *args):
                pass
            def do_GET(self):
                self.send_response(200)
                self.end_headers()
                self.wfile.write(yaml.safe_dump({"proxies": self.nodes}).encode("utf-8"))
        server = HTTPServer(("127.0.0.1", 0), Handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self.settings["sources"][0]["url"] = f"http://127.0.0.1:{server.server_port}/fictional"
        _, config, _ = self.build()
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            controller = sock.getsockname()[1]
        config.update({"external-controller": f"127.0.0.1:{controller}", "secret": "fictional",
                       "mixed-port": 0, "allow-lan": False, "rules": ["MATCH,REJECT"]})
        for provider in config["proxy-providers"].values():
            provider["health-check"] = {"enable": False}
        for group in config["proxy-groups"]:
            if group.get("type") in {"url-test", "fallback"}:
                group["type"] = "select"
        path = self.root / "core-config.yaml"
        path.write_text(yaml.safe_dump(config, allow_unicode=True, sort_keys=False), encoding="utf-8")
        process = subprocess.Popen([str(exe), "-d", str(self.root), "-f", str(path)], stdout=subprocess.DEVNULL,
                                   stderr=subprocess.DEVNULL, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        def api(method, route):
            request = urllib.request.Request(f"http://127.0.0.1:{controller}" + route, method=method,
                                             headers={"Authorization": "Bearer fictional"})
            with opener.open(request, timeout=2) as response:
                return json.loads(response.read()) if response.status != 204 else None
        try:
            for _ in range(100):
                if process.poll() is not None:
                    self.fail("fictional configuration rejected by installed core")
                try:
                    state = api("GET", "/providers/proxies")
                    if state["providers"]["a-http"].get("proxies"):
                        break
                except Exception:
                    pass
                time.sleep(.05)
            api("PUT", "/providers/proxies/a-http")
            names = [p["name"] for p in api("GET", "/providers/proxies")["providers"]["a-http"]["proxies"]]
            self.assertIn(self.records[0]["name"], names)
            self.assertTrue(any("US new | TROJAN" in name for name in names))
            Handler.nodes = [{"name": "JP old", "type": "trojan", "server": "127.0.0.1", "port": 9, "password": "fictional-new"},
                             {"name": "HK added", "type": "socks5", "server": "127.0.0.1", "port": 9}]
            api("PUT", "/providers/proxies/a-http")
            changed = [p["name"] for p in api("GET", "/providers/proxies")["providers"]["a-http"]["proxies"]]
            self.assertTrue(any("JP old | TROJAN" in name for name in changed))
            self.assertFalse(any("US new" in name for name in changed))
            self.assertTrue(any("HK added" in name for name in changed))
            groups = api("GET", "/proxies")["proxies"]
            self.assertTrue(any("HK added" in name for name in groups["全机场手动选择"]["all"]))
            Handler.nodes.append({"name": "native newly added", "type": "socks5", "server": "127.0.0.1", "port": 9,
                                  "dialer-proxy": "前置节点选择"})
            api("PUT", "/providers/proxies/a-http")
            pending = [p["name"] for p in api("GET", "/providers/proxies")["providers"]["a-http"]["proxies"]]
            self.assertTrue(any(name.endswith(NATIVE_PENDING_MARKER) for name in pending))
            protected = api("GET", "/proxies")["proxies"]
            for group in ["全机场手动选择", "前置节点选择", "AI 服务", "机场 · 虚构机场a", "固定出口模式"]:
                self.assertFalse(any(name.endswith(NATIVE_PENDING_MARKER) for name in protected[group]["all"]))
        finally:
            process.terminate()
            process.wait(timeout=5)
            server.shutdown()
            server.server_close()
            thread.join(timeout=5)


if __name__ == "__main__":
    unittest.main()
