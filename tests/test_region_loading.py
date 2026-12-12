"""Installed-core region selection tests with fictional loopback inputs only."""
import copy
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from urllib.parse import quote

import requests
import yaml

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from client import Core
from generator import generate

MIHOMO = Path(r"C:\Program Files\Clash Verge\verge-mihomo.exe")
FLCLASH = Path(r"C:\Program Files\office91\FlClashCore.exe")
REGIONS = {"JP": "日本", "US": "美国", "SG": "新加坡"}


def available_port():
    with socket.socket() as handle:
        handle.bind(("127.0.0.1", 0))
        return handle.getsockname()[1]


def fictional_record(sid, nid, region):
    name = "虚构" + sid + " | 标" + region + " | " + nid + " | SOCKS5 | fixture-id"
    return {"id": nid, "source_id": sid, "source_name": "虚构" + sid,
            "original_name": nid, "name": name, "region": region, "protocol": "SOCKS5",
            "proxy": {"name": name, "type": "socks5", "server": "127.0.0.1", "port": 9},
            "single": True, "front": True, "chain": True, "attributes": [],
            "verification": {"exit_region": region, "chain_exit_region": region,
                             "chain_compatible": True}}


class RegionLoadingFixture:
    def __init__(self, directory, native_http):
        self.root = Path(directory)
        self.payloads = {}
        owner = self

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                body = owner.payloads.get(self.path)
                self.send_response(200 if body is not None else 404)
                self.end_headers()
                if body is not None:
                    self.wfile.write(body)

            def log_message(self, *args):
                pass

        self.http = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.thread = threading.Thread(target=self.http.serve_forever, daemon=True)
        self.thread.start()
        self.records = [fictional_record("a", "a-jp", "JP"), fictional_record("b", "b-jp", "JP"),
                        fictional_record("a", "a-us", "US"), fictional_record("b", "b-sg", "SG")]
        sources = []
        for sid in ("a", "b"):
            raw = []
            for record in self.records:
                if record["source_id"] == sid:
                    proxy = copy.deepcopy(record["proxy"])
                    proxy["name"] = record["original_name"]
                    raw.append(proxy)
            self.payloads["/" + sid] = yaml.safe_dump({"proxies": raw}, allow_unicode=True).encode()
            sources.append({"id": sid, "name": "虚构" + sid, "enabled": True,
                            "kind": "url", "url": f"http://127.0.0.1:{self.http.server_port}/{sid}",
                            "interval": 3600, "provider_mode": "auto"})
        settings = {"base": {"dns": {"enable": False}, "tun": {"enable": False}},
                    "sources": sources, "provider_updates": {"mode": "native-http" if native_http else "file"},
                    "tests": {"url": "http://127.0.0.1:9/fixture-health", "interval": 86400,
                              "timeout": 1000}, "require_verified_exit": True, "user_rules": []}
        generated = generate(self.root, settings, self.records)
        self.config = yaml.safe_load(generated.read_text(encoding="utf-8"))
        self.controller = available_port()
        self.config.update({"mode": "rule", "mixed-port": 0, "allow-lan": False,
                            "external-controller": f"127.0.0.1:{self.controller}",
                            "secret": "fictional-region-controller", "log-level": "silent",
                            "dns": {"enable": False}, "tun": {"enable": False},
                            "rules": ["MATCH,REJECT"]})
        self.config.pop("rule-providers", None)
        for provider in self.config["proxy-providers"].values():
            provider["health-check"] = {"enable": False}
        self.home = self.root / "isolated-core"
        self.home.mkdir()
        self.path = self.home / "config.yaml"
        self.path.write_text(yaml.safe_dump(self.config, allow_unicode=True, sort_keys=False), encoding="utf-8")
        self.session = requests.Session()
        self.session.trust_env = False
        self.session.headers["Authorization"] = "Bearer fictional-region-controller"

    def close(self):
        self.session.close()
        self.http.shutdown()
        self.http.server_close()
        self.thread.join(timeout=3)

    def api(self, path):
        response = self.session.get(f"http://127.0.0.1:{self.controller}" + path, timeout=3)
        response.raise_for_status()
        return response.json()

    def select(self, group, target):
        response = self.session.put(f"http://127.0.0.1:{self.controller}/proxies/" + quote(group, safe=""),
                                    json={"name": target}, timeout=3)
        response.raise_for_status()

    def wait_ready(self):
        managed = set(self.config["proxy-providers"])
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            try:
                providers = self.api("/providers/proxies")["providers"]
                if managed.issubset(providers) and all(providers[name].get("proxies") for name in managed):
                    return
            except (requests.RequestException, KeyError):
                pass
            time.sleep(.05)
        raise AssertionError("fictional region provider readiness timeout")

    def assert_regions(self, test):
        for region, label in REGIONS.items():
            ordinary = {r["name"] for r in self.records if r["region"] == region}
            chained = {name + " | 链" + region for name in ordinary}
            for strategy, expected in (("单跳", ordinary), ("链式", chained)):
                automatic_name = label + "自动" if strategy == "单跳" else label + "落地自动"
                entry_name = label if strategy == "单跳" else label + "落地"
                automatic = self.api("/proxies/" + quote(automatic_name, safe=""))
                entry = self.api("/proxies/" + quote(entry_name, safe=""))
                with test.subTest(region=region, strategy=strategy):
                    test.assertEqual(set(automatic["all"]), expected,
                                     "automatic group must expose all verified fictional candidates")
                    test.assertEqual(set(entry["all"]), expected | {automatic_name},
                                     "parent selector must expose direct manual candidates")
                    test.assertEqual(automatic.get("hidden"), True)
                    test.assertFalse(entry.get("hidden", False))
                    manual_node = sorted(expected)[0]
                    self.select(entry_name, manual_node)
                    test.assertEqual(self.api("/proxies/" + quote(entry_name, safe=""))["now"], manual_node)
                    self.select(entry_name, automatic_name)
                    test.assertEqual(self.api("/proxies/" + quote(entry_name, safe=""))["now"], automatic_name)


class RegionLoadingTests(unittest.TestCase):
    def run_mihomo(self, native_http):
        with tempfile.TemporaryDirectory() as directory:
            fixture = RegionLoadingFixture(directory, native_http)
            environment = os.environ.copy()
            environment["SAFE_PATHS"] = str(fixture.root)
            process = subprocess.Popen([str(MIHOMO), "-d", str(fixture.home), "-f", str(fixture.path)],
                                       env=environment,
                                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                       creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
            try:
                fixture.wait_ready()
                fixture.assert_regions(self)
            finally:
                process.terminate()
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait(timeout=5)
                fixture.close()

    @unittest.skipUnless(MIHOMO.is_file(), "installed Mihomo unavailable")
    def test_file_region_parents_and_automatic_groups_load_same_candidates(self):
        self.run_mihomo(False)

    @unittest.skipUnless(MIHOMO.is_file(), "installed Mihomo unavailable")
    def test_http_with_verified_file_snapshots_loads_region_manual_candidates(self):
        self.run_mihomo(True)

    @unittest.skipUnless(FLCLASH.is_file(), "installed FlClashCore unavailable")
    def test_flclash_core_region_parents_expose_manual_candidates(self):
        for mode in (False, True):
            with self.subTest(native_http=mode), tempfile.TemporaryDirectory() as directory:
                fixture = RegionLoadingFixture(directory, mode)
                try:
                    with Core(FLCLASH, fixture.home, fixture.root) as core:
                        self.assertIn(core.call("config.validate", {"path": str(fixture.path)}), [None, "", True])
                        core.call("config.setup", {"selected-map": {}, "options": {}})
                        fixture.wait_ready()
                        fixture.assert_regions(self)
                finally:
                    fixture.close()


if __name__ == "__main__":
    unittest.main()
