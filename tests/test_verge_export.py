"""Fictional export coverage; no installed profile or private data is read."""
import contextlib
import copy
import io
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from client import LocalError
from generator import generate
from verge_export import check_core, export_verge


CORE_EXE = Path(r"C:\Program Files\Clash Verge\verge-mihomo.exe")


class VergeExportTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.original_home = self.root / "fictional-original-home"
        self.client_home = self.root / "fictional-verge-home"
        self.original_home.mkdir()
        self.client_home.mkdir()
        (self.client_home / "preserved.txt").write_text("client-owned", encoding="utf-8")
        self.settings = {"client": {"app_dir": str(self.original_home)}}
        self.proxy_file = self.root / "fictional-proxies.yaml"
        self.proxy_bytes = (b"proxies:\n- name: fictional-jp\n  type: socks5\n"
                            b"  server: 192.0.2.10\n  port: 1080\n"
                            b"  username: fictional-user\n  password: fictional-secret\n")
        self.proxy_file.write_bytes(self.proxy_bytes)
        self.rule_file = self.original_home / "rules" / "fictional.yaml"
        self.rule_file.parent.mkdir()
        self.rule_bytes = b"payload:\n- DOMAIN-SUFFIX,fictional.invalid\n"
        self.rule_file.write_bytes(self.rule_bytes)
        self.config = {
            "mode": "rule", "mixed-port": 17891, "allow-lan": False,
            "tun": {"enable": False, "stack": "mixed"},
            "dns": {"enable": True, "nameserver": ["192.0.2.53"]},
            "proxies": [],
            "proxy-providers": {"fictional-source": {
                "type": "file", "path": str(self.proxy_file), "interval": 300,
                "health-check": {"enable": False},
                "override": {"dialer-proxy": "fictional-front", "additional-suffix": " chain"},
            }},
            "rule-providers": {"fictional-rules": {
                "type": "http", "path": "rules/fictional.yaml", "behavior": "classical",
                "url": "https://fictional.invalid/rules", "interval": 86400,
            }},
            "proxy-groups": [{"name": "fictional-front", "type": "select", "proxies": ["DIRECT"]}],
            "rules": ["MATCH,DIRECT"],
        }
        self.config_path = self.root / "generated" / "fictional-version" / "config.yaml"
        self.config_path.parent.mkdir(parents=True)
        self.write_config()

    def tearDown(self):
        self.tmp.cleanup()

    def write_config(self):
        self.config_path.write_text(yaml.safe_dump(self.config, sort_keys=False), encoding="utf-8")

    def export(self):
        with patch("verge_export.installed_core", return_value=None):
            return export_verge(self.root, self.settings, self.config_path, client_home=self.client_home)

    def read_export(self, report):
        return yaml.safe_load(Path(report["config_to_import"]).read_text(encoding="utf-8"))

    def test_main_yaml_is_a_named_version_directly_in_output_root(self):
        report = self.export()
        published = Path(report["config_to_import"])
        self.assertEqual(published.parent, self.root / "output")
        self.assertEqual(published.name, f"Proxy Config-cli-verge-{report['fingerprint'][:12]}.yaml")
        self.assertEqual(list(published.parent.glob("*.yaml")), [published])
        self.assertFalse((self.root / "exports").exists())

    def test_data_root_uses_project_output_and_explicit_directory_takes_priority(self):
        data_root = self.root / "data"
        data_root.mkdir()
        with patch("verge_export.installed_core", return_value=None):
            default = export_verge(data_root, self.settings, self.config_path, client_home=self.client_home)
            self.settings["output_dir"] = "chosen-output"
            chosen = export_verge(data_root, self.settings, self.config_path, client_home=self.client_home)
        self.assertEqual(Path(default["config_to_import"]).parent, self.root / "output")
        self.assertEqual(Path(chosen["config_to_import"]).parent, self.root / "chosen-output")

    def test_new_content_version_keeps_previous_yaml(self):
        first = Path(self.export()["config_to_import"])
        before = first.read_bytes()
        self.config["mixed-port"] += 1
        self.write_config()
        second = Path(self.export()["config_to_import"])
        self.assertNotEqual(first, second)
        self.assertEqual(first.parent, second.parent)
        self.assertEqual(first.read_bytes(), before)
        self.assertEqual(len(list(first.parent.glob("*.yaml"))), 2)

    def test_modified_main_yaml_is_rejected_without_overwriting_it(self):
        published = Path(self.export()["config_to_import"])
        published.write_bytes(b"user modification\n")
        with self.assertRaisesRegex(LocalError, "^verge_export_version_conflict$"):
            self.export()
        self.assertEqual(published.read_bytes(), b"user modification\n")

    def test_preserves_native_providers_and_network_fields(self):
        report = self.export()
        exported = self.read_export(report)
        self.assertEqual(exported["proxies"], [])
        for key in ("dns", "tun", "mixed-port", "mode", "allow-lan", "rules", "proxy-groups"):
            self.assertEqual(exported[key], self.config[key])
        for section, name in (("proxy-providers", "fictional-source"), ("rule-providers", "fictional-rules")):
            expected = copy.deepcopy(self.config[section][name])
            actual = copy.deepcopy(exported[section][name])
            expected.pop("path")
            actual.pop("path")
            self.assertEqual(actual, expected)
        bundle = Path(report["config_to_import"]).parent
        proxy_path = bundle / exported["proxy-providers"]["fictional-source"]["path"]
        rule_path = bundle / exported["rule-providers"]["fictional-rules"]["path"]
        self.assertEqual(proxy_path.read_bytes(), self.proxy_bytes)
        self.assertEqual(rule_path.read_bytes(), self.rule_bytes)
        self.assertEqual(self.proxy_file.read_bytes(), self.proxy_bytes)
        self.assertEqual(report["provider_files"], 2)
        self.assertIsNone(report["validation"]["core_parse"])
        self.assertFalse(report["validation"]["gui_import_tested"])
        self.assertFalse(report["validation"]["network_tested"])

    def test_resolves_relative_rules_against_original_home(self):
        shadow = self.config_path.parent / "rules" / "fictional.yaml"
        shadow.parent.mkdir()
        shadow.write_text("payload: [wrong-generation-copy]", encoding="utf-8")
        report = self.export()
        exported = self.read_export(report)
        copied = Path(report["config_to_import"]).parent / exported["rule-providers"]["fictional-rules"]["path"]
        self.assertEqual(copied.read_bytes(), self.rule_bytes)

    def test_paths_stay_inside_export_home_without_client_writes(self):
        before = {p.relative_to(self.client_home): p.read_bytes() for p in self.client_home.rglob("*") if p.is_file()}
        report = self.export()
        bundle = Path(report["config_to_import"]).parent.resolve()
        exported = self.read_export(report)
        for section in ("proxy-providers", "rule-providers"):
            for value in exported[section].values():
                path = Path(value["path"])
                self.assertFalse(path.is_absolute())
                self.assertTrue((bundle / path).resolve().is_relative_to(bundle))
                self.assertEqual(path.parts[0], "flclash-unified")
        after = {p.relative_to(self.client_home): p.read_bytes() for p in self.client_home.rglob("*") if p.is_file()}
        self.assertEqual(before, after)
        self.assertFalse(report["client_files_changed"])
        self.assertNotIn("fictional-secret", json.dumps(report))
        self.assertNotIn("fictional.invalid/rules", json.dumps(report))

    def test_repeat_export_is_stable(self):
        first = self.export()
        folder = Path(first["config_to_import"]).parent
        before = {p.relative_to(folder): p.read_bytes() for p in folder.rglob("*") if p.is_file()}
        second = self.export()
        after = {p.relative_to(folder): p.read_bytes() for p in folder.rglob("*") if p.is_file()}
        self.assertEqual(first["config_to_import"], second["config_to_import"])
        self.assertEqual(before, after)
        self.assertEqual(len(list((folder / "flclash-unified").iterdir())), 1)

    def test_missing_cache_preserves_previous_export(self):
        report = self.export()
        published = Path(report["config_to_import"])
        before = published.read_bytes()
        self.proxy_file.unlink()
        with self.assertRaisesRegex(LocalError, "^verge_provider_cache_missing$"):
            self.export()
        self.assertEqual(published.read_bytes(), before)

    def test_dns_geosite_dependencies_stop_before_kernel_when_missing(self):
        original_dns = copy.deepcopy(self.config["dns"])
        cases = [
            {"nameserver-policy": {"geosite:fictional": "192.0.2.53"}},
            {"proxy-server-nameserver-policy": {"geosite:fictional": "192.0.2.53"}},
            {"fake-ip-filter": ["geosite:fictional"]},
            {"fallback-filter": {"geosite": ["fictional"]}},
        ]
        for change in cases:
            with self.subTest(change=change):
                self.config["dns"] = dict(original_dns, **change)
                self.write_config()
                with patch("verge_export.check_core") as core:
                    with self.assertRaisesRegex(LocalError, "^verge_local_geosite_missing$"):
                        self.export()
                    core.assert_not_called()

    def test_nested_and_provider_geoip_rules_stop_before_kernel(self):
        self.config["rules"] = ["AND,((GEOIP,CN),(NETWORK,TCP)),DIRECT", "MATCH,DIRECT"]
        self.write_config()
        with self.assertRaisesRegex(LocalError, "^verge_local_geoip_missing$"):
            self.export()
        self.config["rules"] = ["MATCH,DIRECT"]
        self.write_config()
        self.rule_file.write_bytes(b"payload:\n- GEOIP,CN\n")
        with self.assertRaisesRegex(LocalError, "^verge_local_geoip_missing$"):
            self.export()

    def test_missing_asn_database_stops_before_kernel(self):
        self.config["rules"] = ["IP-ASN,64500,DIRECT", "MATCH,DIRECT"]
        self.write_config()
        with patch("verge_export.check_core") as core:
            with self.assertRaisesRegex(LocalError, "^verge_local_asn_missing$"):
                self.export()
            core.assert_not_called()

    def test_modified_version_is_rejected(self):
        report = self.export()
        config_before = Path(report["config_to_import"]).read_bytes()
        exported = self.read_export(report)
        cache = Path(report["config_to_import"]).parent / exported["proxy-providers"]["fictional-source"]["path"]
        cache.write_bytes(b"user modification")
        with self.assertRaisesRegex(LocalError, "^verge_export_version_conflict$"):
            self.export()
        self.assertEqual(cache.read_bytes(), b"user modification")
        self.assertEqual(Path(report["config_to_import"]).read_bytes(), config_before)

    def test_inline_provider_remains_inline(self):
        self.config["proxy-providers"]["fictional-inline"] = {"type": "inline", "payload": [{"name": "fictional-direct", "type": "direct"}]}
        self.write_config()
        report = self.export()
        self.assertEqual(self.read_export(report)["proxy-providers"]["fictional-inline"], self.config["proxy-providers"]["fictional-inline"])
        self.assertEqual(report["provider_files"], 2)

    def test_missing_geoip_fails_locally_before_kernel(self):
        self.config["rules"] = ["GEOIP,CN,DIRECT", "MATCH,DIRECT"]
        self.write_config()
        with patch("verge_export.check_core") as kernel:
            with self.assertRaisesRegex(LocalError, "^verge_local_geoip_missing$"):
                self.export()
            kernel.assert_not_called()
        self.assertFalse(list((self.root / "output").glob("*.yaml")))

    def test_kernel_rejection_discards_sensitive_output(self):
        stream = io.StringIO()
        result = subprocess.CompletedProcess([], 1, b"fictional-secret-output", b"fictional-secret-error")
        with patch("verge_export.subprocess.run", return_value=result), contextlib.redirect_stdout(stream), contextlib.redirect_stderr(stream):
            with self.assertRaisesRegex(LocalError, "^verge_core_config_rejected$") as caught:
                check_core(Path("fictional-core.exe"), self.root, self.config_path)
        self.assertNotIn("fictional-secret", str(caught.exception))
        self.assertEqual(stream.getvalue(), "")

    def test_kernel_timeout_discards_sensitive_output(self):
        stream = io.StringIO()
        error = subprocess.TimeoutExpired("fictional-core", 45, output=b"fictional-secret-output", stderr=b"fictional-secret-error")
        with patch("verge_export.subprocess.run", side_effect=error), contextlib.redirect_stdout(stream), contextlib.redirect_stderr(stream):
            with self.assertRaisesRegex(LocalError, "^verge_core_validation_timeout$") as caught:
                check_core(Path("fictional-core.exe"), self.root, self.config_path)
        self.assertNotIn("fictional-secret", str(caught.exception))
        self.assertEqual(stream.getvalue(), "")

    def test_kernel_failure_preserves_previous_export(self):
        report = self.export()
        published = Path(report["config_to_import"])
        before = published.read_bytes()
        self.config["mixed-port"] = 17892
        self.write_config()
        with patch("verge_export.check_core", side_effect=LocalError("verge_core_config_rejected")):
            with self.assertRaisesRegex(LocalError, "^verge_core_config_rejected$"):
                export_verge(self.root, self.settings, self.config_path, core_exe=Path("fictional-core.exe"), client_home=self.client_home)
        self.assertEqual(published.read_bytes(), before)
        self.assertFalse(list(published.parent.glob(".verge-check-*")))

    @unittest.skipUnless(CORE_EXE.is_file(), "installed Verge Mihomo is unavailable")
    def test_generated_fictional_config_passes_installed_verge_core(self):
        rule_template = self.root / "fictional-rule-template.json"
        rule_template.write_text(json.dumps({"private_rules": [], "domain_suffixes": {}, "final_rules": ["MATCH,其他流量"]}, ensure_ascii=False), encoding="utf-8")
        settings = {
            "client": {"app_dir": str(self.original_home)},
            "base": {"mode": "rule", "mixed-port": 0, "dns": {"enable": False}, "tun": {"enable": False}},
            "sources": [{"id": "fictional-a", "name": "虚构机场甲", "enabled": True},
                        {"id": "fictional-b", "name": "虚构机场乙", "enabled": True}],
            "templates": {"rules": str(rule_template)},
        }
        records = []
        for index, region in enumerate(("JP", "US", "SG")):
            sid = "fictional-a" if index < 2 else "fictional-b"
            nid = "fictional-node-" + region
            records.append({
                "id": nid, "source_id": sid, "name": "虚构 | " + region + " | " + nid + " | VMess",
                "region": region, "protocol": "vmess", "single": True, "front": True, "chain": True,
                "proxy": {"name": nid, "type": "vmess", "server": "fictional.invalid", "port": 443,
                          "uuid": "00000000-0000-0000-0000-000000000000", "alterId": 0, "cipher": "auto"},
                "verification": {"exit_region": region, "chain_compatible": True},
            })
        generated = generate(self.root, settings, records)
        report = export_verge(self.root, settings, generated, core_exe=CORE_EXE, client_home=self.client_home)
        self.assertTrue(report["validation"]["core_parse"])
        self.assertFalse(report["validation"]["gui_import_tested"])
        self.assertFalse(report["validation"]["network_tested"])
        self.assertEqual(report["provider_files"], 0)
        config = yaml.safe_load(generated.read_text(encoding="utf-8"))
        self.assertTrue(all(provider["type"] == "inline" for provider in config["proxy-providers"].values()))


if __name__ == "__main__":
    unittest.main()
