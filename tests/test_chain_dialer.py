"""Installed-core two-hop routing checks using fictional loopback services only."""
from __future__ import annotations

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import select
import socket
import socketserver
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import patch
from urllib.parse import quote

import requests
import yaml

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from client import Core
from candidate_detection import trace_with_front_connection

FLCLASH_PATH = os.environ.get("PROXY_CONFIG_TEST_FLCLASH")
FLCLASH = Path(FLCLASH_PATH) if FLCLASH_PATH else None
MIHOMO_PATH = os.environ.get("PROXY_CONFIG_TEST_MIHOMO")
MIHOMO = Path(MIHOMO_PATH) if MIHOMO_PATH else None
FRONT = "fictional-front"
LANDING = "fictional-landing"
CHAIN = LANDING + " | chain"
FRONT_GROUP = "fictional-front-selection"
ROUTE = "fictional-route"


def exact(sock, count):
    result = bytearray()
    while len(result) < count:
        chunk = sock.recv(count - len(result))
        if not chunk:
            raise ConnectionError("fictional peer closed")
        result.extend(chunk)
    return bytes(result)


class SocksForwarder(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, destination):
        self.destination = destination
        self.connections = []
        self.failures = 0
        owner = self

        class Handler(socketserver.BaseRequestHandler):
            def handle(self):
                remote = None
                try:
                    sock = self.request
                    sock.settimeout(5)
                    version, length = exact(sock, 2)
                    methods = exact(sock, length)
                    if version != 5 or 0 not in methods:
                        return
                    sock.sendall(b"\x05\x00")
                    version, command, reserved, family = exact(sock, 4)
                    if family == 1:
                        address = socket.inet_ntoa(exact(sock, 4))
                    elif family == 3:
                        address = exact(sock, exact(sock, 1)[0]).decode("ascii")
                    elif family == 4:
                        address = socket.inet_ntop(socket.AF_INET6, exact(sock, 16))
                    else:
                        return
                    port = struct.unpack("!H", exact(sock, 2))[0]
                    # Reject every destination except this fixture's next hop.
                    if version != 5 or command != 1 or (address, port) != owner.destination:
                        owner.failures += 1
                        sock.sendall(b"\x05\x02\x00\x01" + b"\x00" * 6)
                        return
                    remote = socket.create_connection(owner.destination, timeout=5)
                    owner.connections.append((address, port))
                    sock.sendall(b"\x05\x00\x00\x01" + b"\x00" * 6)
                    sock.settimeout(None)
                    remote.settimeout(None)
                    while True:
                        ready, _, _ = select.select([sock, remote], [], [], 5)
                        if not ready:
                            return
                        for source in ready:
                            data = source.recv(65536)
                            if not data:
                                return
                            (remote if source is sock else sock).sendall(data)
                except (OSError, ConnectionError):
                    owner.failures += 1
                finally:
                    if remote is not None:
                        remote.close()

        super().__init__(("127.0.0.1", 0), Handler)


def port():
    with socket.socket() as handle:
        handle.bind(("127.0.0.1", 0))
        return handle.getsockname()[1]


class ChainFixture:
    def __init__(self, home, node_dialer):
        self.home = Path(home)
        self.requests = 0
        owner = self

        class HttpHandler(BaseHTTPRequestHandler):
            def do_GET(self):
                owner.requests += 1
                # Keep the real sockets open long enough for process observation.
                time.sleep(.25)
                body = b"ip=198.51.100.7\nloc=JP\n"
                self.send_response(200)
                self.send_header("Content-Type", "text/plain")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args):
                pass

        self.http = ThreadingHTTPServer(("127.0.0.1", 0), HttpHandler)
        self.landing = SocksForwarder(self.http.server_address)
        self.front = SocksForwarder(self.landing.server_address)
        self.threads = []
        for server in (self.http, self.landing, self.front):
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            self.threads.append(thread)
        landing = {"name": LANDING, "type": "socks5", "server": "127.0.0.1", "port": self.landing.server_address[1]}
        override = {"additional-suffix": " | chain"}
        if node_dialer:
            landing["dialer-proxy"] = FRONT_GROUP
        else:
            override["dialer-proxy"] = FRONT_GROUP
        provider = self.home / "fictional-provider.yaml"
        provider.write_text(yaml.safe_dump({"proxies": [landing]}), encoding="utf-8")
        self.mixed, self.controller = port(), port()
        self.config = {"mode": "rule", "mixed-port": self.mixed, "port": 0, "socks-port": 0,
                       "external-controller": f"127.0.0.1:{self.controller}", "secret": "fictional-controller",
                       "log-level": "silent", "allow-lan": False, "dns": {"enable": False}, "tun": {"enable": False},
                       "proxies": [{"name": FRONT, "type": "socks5", "server": "127.0.0.1",
                                    "port": self.front.server_address[1]}],
                       "proxy-providers": {"fictional-chain": {"type": "file", "path": provider.as_posix(),
                                                                "override": override, "health-check": {"enable": False}}},
                       "proxy-groups": [{"name": FRONT_GROUP, "type": "select", "proxies": [FRONT]},
                                        {"name": ROUTE, "type": "select", "use": ["fictional-chain"], "proxies": ["REJECT"]}],
                       "rules": ["MATCH," + ROUTE]}
        self.path = self.home / "config.yaml"
        self.path.write_text(yaml.safe_dump(self.config, sort_keys=False), encoding="utf-8")
        self.session = requests.Session()
        self.session.trust_env = False
        self.session.headers["Authorization"] = "Bearer fictional-controller"
        self.url = f"http://127.0.0.1:{self.http.server_address[1]}/cdn-cgi/trace"

    def close(self):
        self.session.close()
        for server in (self.front, self.landing, self.http):
            server.shutdown()
            server.server_close()
        for thread in self.threads:
            thread.join(timeout=3)

    def api(self, method, path, payload=None):
        result = self.session.request(method, f"http://127.0.0.1:{self.controller}" + path, json=payload, timeout=3)
        result.raise_for_status()
        return result.json() if result.content else None

    def ready(self):
        deadline = time.monotonic() + 8
        while time.monotonic() < deadline:
            try:
                if CHAIN in self.api("GET", "/proxies/" + quote(ROUTE))["all"]:
                    return
            except (requests.RequestException, KeyError):
                pass
            time.sleep(.05)
        raise AssertionError("fictional chain provider did not load")

    def ordinary_request(self):
        with requests.Session() as session:
            session.trust_env = False
            response = session.get(self.url, proxies={"http": f"http://127.0.0.1:{self.mixed}"}, timeout=8)
            ok = response.status_code == 200 and "loc=JP" in response.text
        return {"ordinary_http_ok": ok, "ordinary_front_to_landing": bool(self.front.connections),
                "ordinary_landing_to_http": bool(self.landing.connections), "ordinary_front_connect_count": len(self.front.connections),
                "ordinary_landing_connect_count": len(self.landing.connections), "ordinary_http_request_count": self.requests}

    def outbound_probe(self, core):
        before = (len(self.front.connections), len(self.landing.connections), self.requests)
        result = core.call("probe.outboundIp", {"proxy-name": CHAIN, "urls": [self.url], "timeout": 5000}, timeout=8)
        chains = result.get("chains", []) if isinstance(result, dict) else []
        hits = result.get("hits", []) if isinstance(result, dict) else []
        labels = [item for item in chains if isinstance(item, str)] if isinstance(chains, list) else []
        hit_labels = [item.get("proxy") for item in hits if isinstance(item, dict)] if isinstance(hits, list) else []
        return {"probe_front_to_landing": len(self.front.connections) > before[0],
                "probe_landing_to_http": len(self.landing.connections) > before[1], "probe_http_requested": self.requests > before[2],
                "probe_chains_count": len(chains) if isinstance(chains, list) else 0,
                "probe_hits_count": len(hits) if isinstance(hits, list) else 0,
                "probe_chains_contains_front": FRONT in labels, "probe_chains_contains_landing": CHAIN in labels,
                "probe_hits_contains_front": FRONT in hit_labels, "probe_hits_contains_landing": CHAIN in hit_labels}

    def connection_trace(self, pid):
        before = (len(self.front.connections), len(self.landing.connections), self.requests)
        front = {"proxy": {"server": "127.0.0.1", "port": self.front.server_address[1]}}
        with patch("verification.TRACE", self.url):
            observed, elapsed, seen = trace_with_front_connection(self.config, pid, front)
        return {"trace_front_connection_seen": seen, "trace_loc_jp": observed.get("loc") == "JP", "trace_request_ms": elapsed,
                "trace_front_connect_count": len(self.front.connections) - before[0],
                "trace_landing_connect_count": len(self.landing.connections) - before[1],
                "trace_http_request_count": self.requests - before[2]}


class ChainDialerTests(unittest.TestCase):
    def flclash_case(self, node_dialer):
        self.assertTrue(FLCLASH.is_file(), "PROXY_CONFIG_TEST_FLCLASH must refer to an existing executable")
        with tempfile.TemporaryDirectory() as directory:
            fixture = ChainFixture(directory, node_dialer)
            try:
                with Core(FLCLASH, fixture.home, fixture.home) as core:
                    self.assertIn(core.call("config.validate", {"path": str(fixture.path)}), [None, "", True])
                    core.call("config.setup", {"selected-map": {}, "options": {}})
                    core.call("listener.start")
                    fixture.ready()
                    core.call("proxy.select", {"group-name": ROUTE, "proxy-name": CHAIN})
                    report = fixture.ordinary_request()
                    report.update(fixture.outbound_probe(core))
                    report.update(fixture.connection_trace(core.process.pid))
                    print(json.dumps({"core_flclash": True, "node_dialer": node_dialer, **report}, sort_keys=True))
                    self.assertTrue(report["ordinary_http_ok"])
                    self.assertTrue(report["ordinary_landing_to_http"])
                    self.assertTrue(report["ordinary_front_to_landing"], "chain HTTP request must traverse the front forwarder")
                    self.assertTrue(report["probe_front_to_landing"], "outbound probe must traverse the front forwarder")
                    self.assertTrue(report["probe_landing_to_http"])
                    self.assertTrue(report["probe_http_requested"])
                    self.assertTrue(report["trace_front_connection_seen"])
                    self.assertTrue(report["trace_loc_jp"])
                    self.assertGreaterEqual(report["trace_request_ms"], 0)
                    self.assertEqual(report["trace_front_connect_count"], 1)
                    self.assertEqual(report["trace_landing_connect_count"], 1)
                    self.assertEqual(report["trace_http_request_count"], 1)
            finally:
                fixture.close()

    @unittest.skipUnless(FLCLASH is not None, "set PROXY_CONFIG_TEST_FLCLASH to opt into FlClashCore integration")
    def test_flclash_provider_override_routes_real_http_through_two_forwarders(self):
        self.flclash_case(False)

    @unittest.skipUnless(FLCLASH is not None, "set PROXY_CONFIG_TEST_FLCLASH to opt into FlClashCore integration")
    def test_flclash_node_dialer_routes_real_http_through_two_forwarders(self):
        self.flclash_case(True)

    def mihomo_case(self, node_dialer):
        self.assertTrue(MIHOMO.is_file(), "PROXY_CONFIG_TEST_MIHOMO must refer to an existing compatible executable")
        with tempfile.TemporaryDirectory() as directory:
            fixture = ChainFixture(directory, node_dialer)
            environment = os.environ.copy()
            environment["SAFE_PATHS"] = str(fixture.home)
            process = subprocess.Popen([str(MIHOMO), "-d", str(fixture.home), "-f", str(fixture.path)],
                                       env=environment, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                       creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
            try:
                fixture.ready()
                fixture.api("PUT", "/proxies/" + quote(ROUTE), {"name": CHAIN})
                report = fixture.ordinary_request()
                report.update(fixture.connection_trace(process.pid))
                print(json.dumps({"core_flclash": False, "node_dialer": node_dialer, **report}, sort_keys=True))
                self.assertTrue(report["ordinary_http_ok"])
                self.assertTrue(report["ordinary_landing_to_http"])
                self.assertTrue(report["ordinary_front_to_landing"], "chain HTTP request must traverse the front forwarder")
                self.assertTrue(report["trace_front_connection_seen"])
                self.assertTrue(report["trace_loc_jp"])
                self.assertGreaterEqual(report["trace_request_ms"], 0)
                self.assertEqual(report["trace_front_connect_count"], 1)
                self.assertEqual(report["trace_landing_connect_count"], 1)
                self.assertEqual(report["trace_http_request_count"], 1)
            finally:
                if process.poll() is None:
                    process.terminate()
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait(timeout=5)
                fixture.close()

    @unittest.skipUnless(MIHOMO is not None, "set PROXY_CONFIG_TEST_MIHOMO to opt into compatible Mihomo integration")
    def test_mihomo_provider_override_routes_real_http_through_two_forwarders(self):
        self.mihomo_case(False)

    @unittest.skipUnless(MIHOMO is not None, "set PROXY_CONFIG_TEST_MIHOMO to opt into compatible Mihomo integration")
    def test_mihomo_node_dialer_routes_real_http_through_two_forwarders(self):
        self.mihomo_case(True)


if __name__ == "__main__":
    unittest.main()
