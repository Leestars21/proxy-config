"""Installed Mihomo integration with fictional loopback subscriptions only."""
import base64
import copy
import json
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest

import requests
import yaml

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from client import Core


CORE_PATH = os.environ.get("PROXY_CONFIG_TEST_MIHOMO")
CORE = Path(CORE_PATH) if CORE_PATH else None
FLCLASH_PATH = os.environ.get("PROXY_CONFIG_TEST_FLCLASH")
FLCLASH = Path(FLCLASH_PATH) if FLCLASH_PATH else None


def fictional_node(name="JP old", port=1080, kind="socks5"):
    node = {"name": name, "type": kind, "server": "192.0.2.10", "port": port}
    if kind == "ss":
        node.update(cipher="aes-128-gcm", password="fictional-password")
    return node


def free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


class NativeProviderIntegrationTests(unittest.TestCase):
    def setUp(self):
        flclash = self._testMethodName == "test_flclash_core_accepts_native_http_override_and_hidden_groups"
        executable = FLCLASH if flclash else CORE
        variable = "PROXY_CONFIG_TEST_FLCLASH" if flclash else "PROXY_CONFIG_TEST_MIHOMO"
        if executable is None:
            self.skipTest(f"set {variable} to opt into compatible core integration")
        self.assertTrue(executable.is_file(), f"{variable} must refer to an existing compatible executable")
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name)
        self.content = {}
        self.statuses = {}
        self.requests = {}
        owner = self

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                owner.requests[self.path] = owner.requests.get(self.path, 0) + 1
                status = owner.statuses.get(self.path, 200)
                self.send_response(status)
                self.end_headers()
                self.wfile.write(owner.content.get(self.path, b"proxies: []\n"))

            def log_message(self, *args):
                pass

        self.http = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.thread = threading.Thread(target=self.http.serve_forever, daemon=True)
        self.thread.start()
        self.controller = free_port()
        self.session = requests.Session()
        self.session.trust_env = False
        self.session.headers["Authorization"] = "Bearer fictional-test-controller"
        self.process = None

    def tearDown(self):
        if self.process is not None:
            self.process.terminate()
            try:
                self.process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.process.kill()
                self.process.wait(timeout=5)
        self.session.close()
        self.http.shutdown()
        self.http.server_close()
        self.thread.join(timeout=3)
        self.tmp.cleanup()

    def provider(self, key, nodes, **changes):
        text = yaml.safe_dump({"proxies": nodes}, allow_unicode=True, sort_keys=False).encode()
        self.content["/" + key] = text
        path = self.home / "cache" / (key + ".yaml")
        path.parent.mkdir(exist_ok=True)
        path.write_bytes(text)
        item = {"type": "http", "url": f"http://127.0.0.1:{self.http.server_port}/{key}", "proxy": "DIRECT",
                "path": str(path), "interval": 3600, "health-check": {"enable": False}}
        item.update(changes)
        return item

    def start(self, providers):
        config = {"mode": "rule", "mixed-port": 0, "allow-lan": False,
                  "tun": {"enable": False}, "dns": {"enable": False},
                  "external-controller": f"127.0.0.1:{self.controller}",
                  "secret": "fictional-test-controller", "log-level": "silent",
                  "proxies": [], "proxy-providers": providers,
                  "proxy-groups": [{"name": "fictional-all", "type": "select", "use": list(providers),
                                    "proxies": ["REJECT"], "empty-fallback": "REJECT"}],
                  "rules": ["DOMAIN,custom.invalid,REJECT", "MATCH,fictional-all"]}
        self.config = self.home / "config.yaml"
        self.config.write_text(yaml.safe_dump(config, sort_keys=False), encoding="utf-8")
        self.process = subprocess.Popen([str(CORE), "-d", str(self.home), "-f", str(self.config)],
                                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                       creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        deadline = time.monotonic() + 12
        while time.monotonic() < deadline:
            if self.process.poll() is not None:
                self.fail("fictional core exited before controller ready")
            try:
                response = self.api("GET", "/version")
                if response.status_code == 200:
                    # Provider initialization happens asynchronously after the controller.
                    time.sleep(.1)
                    return
            except requests.RequestException:
                pass
            time.sleep(.05)
        self.fail("fictional controller readiness timeout")

    def api(self, method, path):
        return self.session.request(method, f"http://127.0.0.1:{self.controller}" + path, timeout=5)

    def names(self, key):
        return [p["name"] for p in self.api("GET", "/providers/proxies/" + key).json()["proxies"]]

    def group_names(self):
        return self.api("GET", "/proxies/fictional-all").json()["all"]

    def update(self, key, payload):
        self.content["/" + key] = payload.encode() if isinstance(payload, str) else payload
        return self.api("PUT", "/providers/proxies/" + key)

    def test_dynamic_add_delete_rename_and_changed_parameters_preserve_main(self):
        providers = {"a": self.provider("a", [fictional_node("JP old"), fictional_node("US fixed")]),
                     "b": self.provider("b", [fictional_node("SG independent")])}
        self.start(providers)
        before = self.config.read_bytes()
        self.assertEqual(set(self.names("a")), {"JP old", "US fixed"})
        response = self.session.put(f"http://127.0.0.1:{self.controller}/proxies/fictional-all",
                                    json={"name": "US fixed"}, timeout=5)
        self.assertEqual(response.status_code, 204)
        payload = yaml.safe_dump({"proxies": [fictional_node("JP renamed"), fictional_node("US fixed", 2080),
                                               fictional_node("SG new")]})
        self.assertEqual(self.update("a", payload).status_code, 204)
        self.assertEqual(set(self.names("a")), {"JP renamed", "US fixed", "SG new"})
        self.assertEqual(set(self.group_names()), {"REJECT", "JP renamed", "US fixed", "SG new", "SG independent"})
        self.assertEqual(self.api("GET", "/proxies/fictional-all").json()["now"], "US fixed")
        self.assertEqual(self.names("b"), ["SG independent"])
        self.assertEqual(self.config.read_bytes(), before)
        cache = yaml.safe_load((self.home / "cache/a.yaml").read_text(encoding="utf-8"))
        self.assertEqual(next(p["port"] for p in cache["proxies"] if p["name"] == "US fixed"), 2080)

    def test_invalid_empty_and_http_failures_preserve_last_valid_cache(self):
        self.start({"a": self.provider("a", [fictional_node()])})
        previous = (self.home / "cache/a.yaml").read_bytes()
        for payload in ["proxies: []\n", "bad: yaml\n", "proxies: [{name: invalid, type: invented}]\n"]:
            with self.subTest(payload=payload):
                self.assertEqual(self.update("a", payload).status_code, 503)
                self.assertEqual(self.names("a"), ["JP old"])
                self.assertEqual((self.home / "cache/a.yaml").read_bytes(), previous)
        self.statuses["/a"] = 503
        self.assertEqual(self.update("a", "unavailable").status_code, 503)
        self.assertEqual(self.names("a"), ["JP old"])
        self.assertEqual((self.home / "cache/a.yaml").read_bytes(), previous)

    def test_yaml_full_config_uri_and_base64_are_native_formats(self):
        self.start({"a": self.provider("a", [fictional_node()])})
        uri = "socks5://fictional-user:fictional-password@192.0.2.20:1080#JP%20URI\n"
        full = yaml.safe_dump({"proxies": [fictional_node("JP full")],
                               "proxy-groups": [{"name": "ignored-source-group", "type": "select", "proxies": ["DIRECT"]}],
                               "rules": ["MATCH,DIRECT"]})
        cases = [(full, "JP full"), (uri, "JP URI"), (base64.b64encode(uri.encode()), "JP URI")]
        for payload, expected in cases:
            with self.subTest(expected=expected, encoded=isinstance(payload, bytes)):
                self.assertEqual(self.update("a", payload).status_code, 204)
                self.assertEqual(self.names("a"), [expected])
                self.assertNotIn("ignored-source-group", self.api("GET", "/proxies").json()["proxies"])

    def test_conditional_override_keeps_previously_normalized_names(self):
        expression = '(select(.name | contains(" | 标") | not) | .name) = .name + " | " + (.type | upcase)'
        provider = self.provider("a", [fictional_node("JP old"), fictional_node("US new")],
                                 override={"proxy-name": [{"pattern": "^JP old$", "target": "标JP | JP old | SOCKS5"}],
                                           "additional-prefix": "虚构机场 | ", "override-expr": [expression]})
        self.start({"a": provider})
        self.assertEqual(self.names("a"), ["虚构机场 | 标JP | JP old | SOCKS5", "虚构机场 | US new | SOCKS5"])
        self.assertEqual(self.update("a", yaml.safe_dump({"proxies": [fictional_node("JP old"), fictional_node("SG added")]})).status_code, 204)
        self.assertEqual(self.names("a"), ["虚构机场 | 标JP | JP old | SOCKS5", "虚构机场 | SG added | SOCKS5"])

    def test_exclude_type_filters_case_insensitive_pipe_separated_types(self):
        provider = self.provider("a", [fictional_node("keep socks"), fictional_node("drop http", kind="http"),
                                       fictional_node("drop ss", kind="ss")], **{"exclude-type": "HTTP|SS"})
        self.start({"a": provider})
        self.assertEqual(self.names("a"), ["keep socks"])

    def test_native_timer_updates_without_regeneration_or_manual_api(self):
        provider = self.provider("a", [fictional_node("JP old")], interval=1)
        self.start({"a": provider})
        before = self.config.read_bytes()
        self.content["/a"] = yaml.safe_dump({"proxies": [fictional_node("JP timer added")]}).encode()
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            if self.names("a") == ["JP timer added"]:
                break
            time.sleep(.1)
        self.assertEqual(self.names("a"), ["JP timer added"])
        self.assertIn("JP timer added", self.group_names())
        self.assertGreaterEqual(self.requests.get("/a", 0), 1)
        self.assertEqual(self.config.read_bytes(), before)

    @unittest.skipUnless(FLCLASH is not None, "set PROXY_CONFIG_TEST_FLCLASH to opt into FlClashCore integration")
    def test_flclash_core_accepts_native_http_override_and_hidden_groups(self):
        provider = self.provider("a", [fictional_node("JP original")],
                                 override={"additional-prefix": "虚构机场 | ",
                                           "override-expr": ['.name = .name + " | " + (.type | upcase)']})
        config = {"mode": "rule", "mixed-port": 0, "tun": {"enable": False}, "dns": {"enable": False},
                  "allow-lan": False, "external-controller": f"127.0.0.1:{self.controller}",
                  "secret": "fictional-test-controller", "proxies": [], "proxy-providers": {"a": provider},
                  "proxy-groups": [{"name": "fictional-helper", "type": "select", "hidden": True,
                                    "use": ["a"], "empty-fallback": "REJECT"},
                                   {"name": "fictional-entry", "type": "select", "proxies": ["fictional-helper"]}],
                  "rules": ["MATCH,fictional-entry"]}
        path = self.home / "config.yaml"
        path.write_text(yaml.safe_dump(config, allow_unicode=True, sort_keys=False), encoding="utf-8")
        with Core(FLCLASH, self.home, self.home) as core:
            validation = core.call("config.validate", {"path": str(path)})
            self.assertIn(validation, [None, "", True])
            core.call("config.setup", {"selected-map": {}, "options": {}})
            result = core.call("proxy.list")
            self.assertIsInstance(result, dict)
            self.assertIn("proxies", result)


if __name__ == "__main__":
    unittest.main()
