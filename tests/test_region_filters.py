"""Region filter regressions using fictional loopback providers only.

No real source, generated user YAML, cache, credential, or client state is read.
Installed-core tests use temporary homes inside the project tests directory.
"""
from __future__ import annotations

import copy
import json
from pathlib import Path
import re
import sys
import tempfile
import time
import unittest

import yaml

PROJECT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT))
from client import Core
from generator import _chain_allowed, _exact_filter


FLCLASH_CORE = Path(r"C:\Program Files\office91\FlClashCore.exe")
FICTIONAL_JP_NAMES = [
    "虚构甲 | JP | [A].+? (东京) | SOCKS5",
    "虚构乙 | JP | a\\b $^{} | SOCKS5",
]
FICTIONAL_US_NAME = "虚构甲 | US | [A].+? (纽约) | SOCKS5"


def fictional_record(name, **changes):
    record = {
        "id": "fictional-id", "source_id": "fictional-airport",
        "name": name, "region": "JP", "single": True, "chain": True,
        "proxy": {"name": name, "type": "socks5", "server": "127.0.0.1", "port": 9},
        "verification": {"exit_region": "JP", "chain_exit_region": "JP", "chain_compatible": True},
    }
    record.update(changes)
    return record


def named_objects(value):
    if isinstance(value, str):
        value = json.loads(value)
    result = {}

    def visit(item, key=None):
        if isinstance(item, dict):
            if item.get("name"):
                result[str(item["name"])] = item
            elif key and ("all" in item or "now" in item):
                result[str(key)] = item
            for child_key, child in item.items():
                visit(child, child_key)
        elif isinstance(item, list):
            for child in item:
                visit(child)

    visit(value)
    return result


class RegionFilterStaticTests(unittest.TestCase):
    def test_exact_filter_escapes_metacharacters_and_matches_entire_name(self):
        pattern = _exact_filter(FICTIONAL_JP_NAMES)
        for name in FICTIONAL_JP_NAMES:
            self.assertIsNotNone(re.fullmatch(pattern, name))
            self.assertIsNone(re.fullmatch(pattern, "prefix " + name))
            self.assertIsNone(re.fullmatch(pattern, name + " suffix"))
        self.assertIsNone(re.fullmatch(pattern, FICTIONAL_US_NAME))

    def test_chain_filter_uses_effective_suffix_names(self):
        names = [name + " | 链JP" for name in FICTIONAL_JP_NAMES]
        pattern = _exact_filter(names)
        for original, effective in zip(FICTIONAL_JP_NAMES, names):
            self.assertIsNotNone(re.fullmatch(pattern, effective))
            self.assertIsNone(re.fullmatch(pattern, original))
            self.assertIsNone(re.fullmatch(pattern, original + " | 链US"))

    def test_chain_requires_verified_region_and_actual_compatibility(self):
        record = fictional_record(FICTIONAL_JP_NAMES[0])
        self.assertTrue(_chain_allowed(record, "JP", True))
        for verification in [{}, {"exit_region": "JP"},
                             {"exit_region": "JP", "chain_exit_region": "US", "chain_compatible": True},
                             {"exit_region": "JP", "chain_exit_region": "JP", "chain_compatible": False}]:
            with self.subTest(verification=verification):
                altered = copy.deepcopy(record)
                altered["verification"] = verification
                self.assertFalse(_chain_allowed(altered, "JP", True))

    def test_source_native_dialer_is_not_added_to_cross_airport_chain(self):
        record = fictional_record(FICTIONAL_JP_NAMES[0])
        record["proxy"]["dialer-proxy"] = "fictional-source-front"
        self.assertFalse(_chain_allowed(record, "JP", True))


@unittest.skipUnless(FLCLASH_CORE.is_file(), "installed FlClashCore unavailable")
class RegionFilterInstalledCoreTests(unittest.TestCase):
    def minimal_config(self, home, prefix=""):
        names = FICTIONAL_JP_NAMES + [FICTIONAL_US_NAME]
        proxies = [fictional_record(name)["proxy"] for name in names]
        path = home / "fictional-provider.yaml"
        path.write_text(yaml.safe_dump({"proxies": proxies}, allow_unicode=True), encoding="utf-8")
        ordinary_names = [prefix + name for name in FICTIONAL_JP_NAMES]
        chain_names = [name + " | 链JP" for name in ordinary_names]
        base_override = {"additional-prefix": prefix} if prefix else {}
        chain_override = {**base_override, "additional-suffix": " | 链JP", "dialer-proxy": "前置节点选择"}
        config = {
            "mixed-port": 0, "port": 0, "socks-port": 0,
            "tun": {"enable": False}, "dns": {"enable": False}, "mode": "rule",
            "allow-lan": False, "log-level": "silent", "proxies": [],
            "proxy-providers": {
                "fictional-single": {"type": "file", "path": path.as_posix(),
                                     "health-check": {"enable": False}, "override": base_override},
                "fictional-jp-chain": {"type": "file", "path": path.as_posix(),
                                       "health-check": {"enable": False}, "override": chain_override},
            },
            "proxy-groups": [
                {"name": "前置节点选择", "type": "select", "use": ["fictional-single"],
                 "empty-fallback": "REJECT"},
                {"name": "日本自动", "type": "url-test", "hidden": True,
                 "use": ["fictional-single"], "filter": _exact_filter(ordinary_names),
                 "url": "http://127.0.0.1:9/generate_204", "interval": 3600,
                 "timeout": 1000, "lazy": True, "empty-fallback": "REJECT"},
                {"name": "日本", "type": "select", "proxies": ["日本自动"],
                 "use": ["fictional-single"], "filter": _exact_filter(ordinary_names),
                 "empty-fallback": "REJECT"},
                {"name": "日本链式自动", "type": "url-test", "hidden": True,
                 "use": ["fictional-jp-chain"], "filter": _exact_filter(chain_names),
                 "url": "http://127.0.0.1:9/generate_204", "interval": 3600,
                 "timeout": 1000, "lazy": True, "empty-fallback": "REJECT"},
                {"name": "日本链式代理", "type": "select", "proxies": ["日本链式自动"],
                 "use": ["fictional-jp-chain"], "filter": _exact_filter(chain_names),
                 "empty-fallback": "REJECT"},
                {"name": "日本空池", "type": "select", "proxies": ["REJECT"],
                 "use": ["fictional-jp-chain"], "filter": _exact_filter(["fictional-missing-node"]),
                 "empty-fallback": "REJECT"},
            ],
            "rules": ["MATCH,REJECT"],
        }
        (home / "config.yaml").write_text(yaml.safe_dump(config, allow_unicode=True, sort_keys=False), encoding="utf-8")
        return config, set(ordinary_names), set(chain_names)

    def test_native_prefix_suffix_and_exact_filters_preserve_manual_choices(self):
        for prefix in ["", "虚构来源 [P].+ | "]:
            with self.subTest(prefix=prefix):
                with tempfile.TemporaryDirectory(prefix=".region-filter-test-", dir=PROJECT / "tests") as directory:
                    home = Path(directory)
                    _, expected_single, expected_chain = self.minimal_config(home, prefix)
                    with Core(FLCLASH_CORE, home, home) as core:
                        validation = core.call("config.validate", {"path": str(home / "config.yaml")})
                        self.assertIn(validation, [None, "", True])
                        core.call("config.setup", {"selected-map": {}, "options": {}}, timeout=30)
                        deadline = time.monotonic() + 7
                        groups = {}
                        while time.monotonic() < deadline:
                            groups = named_objects(core.call("proxy.list"))
                            if expected_chain.issubset(set(groups.get("日本链式代理", {}).get("all") or [])):
                                break
                            time.sleep(.1)
                        providers = named_objects(core.call("provider.list"))
                        self.assertEqual(providers["fictional-single"]["count"], 3)
                        self.assertEqual(providers["fictional-jp-chain"]["count"], 3)
                        self.assertEqual(set(groups["日本自动"]["all"]), expected_single)
                        self.assertEqual(set(groups["日本"]["all"]), expected_single | {"日本自动"})
                        self.assertEqual(set(groups["日本链式自动"]["all"]), expected_chain)
                        self.assertEqual(set(groups["日本链式代理"]["all"]), expected_chain | {"日本链式自动"})
                        self.assertTrue(groups["日本自动"]["hidden"])
                        self.assertTrue(groups["日本链式自动"]["hidden"])
                        self.assertFalse(groups["日本"]["hidden"])
                        self.assertFalse(groups["日本链式代理"]["hidden"])
                        self.assertEqual(groups["日本空池"]["all"], ["REJECT"])
                        chosen = sorted(expected_chain)[0]
                        core.call("proxy.select", {"group-name": "日本链式代理", "proxy-name": chosen})
                        self.assertEqual(named_objects(core.call("proxy.list"))["日本链式代理"]["now"], chosen)


if __name__ == "__main__":
    unittest.main()
