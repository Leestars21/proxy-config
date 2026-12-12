"""Synthetic adapter transactions; no client data or subscriptions are read."""
from __future__ import annotations

import copy
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import yaml

from proxy_config import adapters


class AdapterTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        self.bundle = self.root / "bundle"
        self.bundle.mkdir()
        self.provider = self.bundle / "providers" / "fictional.yaml"
        self.provider.parent.mkdir()
        self.provider.write_text(yaml.safe_dump({"proxies": [
            {"name": "fictional-jp", "type": "socks5", "server": "192.0.2.10",
             "port": 1080, "username": "fictional-user", "password": "fictional-secret"}
        ]}), encoding="utf-8")
        self.config = {"mode": "rule", "tun": {"enable": False},
            "proxy-providers": {"fictional": {"type": "file", "path": "providers/fictional.yaml",
                "health-check": {"enable": False}}},
            "proxy-groups": [{"name": "fictional-main", "type": "select", "use": ["fictional"]}],
            "rules": ["MATCH,fictional-main"]}
        self.path = self.bundle / "config.yaml"
        self.write()
        self.valid = {"structural_ok": True, "core_ok": True, "errors": [], "target": "mihomo",
            "core_version": "fictional-v1", "gui_import_tested": False, "network_tested": False}

    def tearDown(self):
        self.temporary.cleanup()

    def write(self):
        self.path.write_text(yaml.safe_dump(self.config, allow_unicode=True), encoding="utf-8")

    def validate_structural(self):
        with patch.object(adapters, "installed_cores", return_value={}):
            return adapters.validate_bundle(self.path)

    def test_missing_core_is_incomplete_not_success(self):
        result = self.validate_structural()
        self.assertTrue(result["structural_ok"])
        self.assertIsNone(result["core_ok"])
        with patch.object(adapters, "validate_bundle", return_value=result):
            with self.assertRaisesRegex(adapters.AdapterError, "target_core_validation_required"):
                adapters.export_bundle(self.path, self.root / "export")
        self.assertFalse((self.root / "export").exists())

    def test_export_one_file_has_no_internal_directory_dependency(self):
        with patch.object(adapters, "validate_bundle", return_value=self.valid):
            result = adapters.export_bundle(self.path, self.root / "export", "verge")
        config = yaml.safe_load(Path(result["config_to_import"]).read_text(encoding="utf-8"))
        provider = config["proxy-providers"]["fictional"]
        self.assertEqual(provider["type"], "inline")
        self.assertNotIn("path", provider)
        self.assertEqual(provider["payload"][0]["password"], "fictional-secret")
        self.assertFalse(result["client_files_changed"])
        self.assertFalse(result["client_selection_changed"])
        self.assertNotIn("fictional-secret", json.dumps(result))
        exported = Path(result["config_to_import"])
        self.assertEqual(exported.parent, self.root / "export")
        self.assertEqual(exported.name, f"Proxy Config-python-verge-{result['fingerprint'][:12]}.yaml")
        self.assertEqual(len(list((self.root / "export").iterdir())), 1)

    def test_export_content_versions_coexist_and_modified_yaml_is_preserved(self):
        destination = self.root / "output"
        original = copy.deepcopy(self.config)
        with patch.object(adapters, "validate_bundle", return_value=self.valid), \
             patch.object(adapters, "installed_cores", return_value={}):
            first = Path(adapters.export_bundle(self.path, destination)["config_to_import"])
            before = first.read_bytes()
            self.config["rules"] = ["DOMAIN,fictional.invalid,DIRECT", "MATCH,fictional-main"]
            self.write()
            second = Path(adapters.export_bundle(self.path, destination)["config_to_import"])
            self.assertNotEqual(first, second)
            self.assertEqual(first.read_bytes(), before)
            self.assertEqual(len(list(destination.glob("*.yaml"))), 2)
            first.write_bytes(b"user modification\n")
            self.config = original
            self.write()
            with self.assertRaisesRegex(adapters.AdapterError, "^export_version_conflict$"):
                adapters.export_bundle(self.path, destination)
            self.assertEqual(first.read_bytes(), b"user modification\n")

    def test_native_dialer_and_override_preserved_inline(self):
        self.config["proxy-groups"].append({"name": "fictional-front", "type": "select", "proxies": ["DIRECT"]})
        self.config["proxy-providers"]["fictional"]["override"] = {"dialer-proxy": "fictional-front"}
        self.write()
        result = self.validate_structural()
        self.assertTrue(result["structural_ok"])
        inline = adapters._inline(self.config, self.path)
        self.assertEqual(inline["proxy-providers"]["fictional"]["override"], {"dialer-proxy": "fictional-front"})

    def test_path_traversal_and_symlink_escape_rejected(self):
        self.config["proxy-providers"]["fictional"]["path"] = "../outside.yaml"
        self.write()
        result = self.validate_structural()
        self.assertFalse(result["structural_ok"])
        self.assertIn("provider_path_outside_bundle", result["errors"])

    def test_duplicate_group_and_invalid_ref_and_match_order(self):
        self.config["proxy-groups"] += [{"name": "fictional-main", "type": "select", "proxies": ["missing"]}]
        self.config["rules"] = ["MATCH,fictional-main", "DOMAIN,fictional.invalid,fictional-main"]
        self.write()
        result = self.validate_structural()
        self.assertIn("group_name_duplicate", result["errors"])
        self.assertIn("group_reference_invalid", result["errors"])
        self.assertIn("match_not_last", result["errors"])

    def test_group_node_dialer_cycle_rejected(self):
        provider = yaml.safe_load(self.provider.read_text(encoding="utf-8"))
        provider["proxies"][0]["dialer-proxy"] = "fictional-main"
        self.provider.write_text(yaml.safe_dump(provider), encoding="utf-8")
        result = self.validate_structural()
        self.assertIn("group_or_dialer_cycle", result["errors"])

    def test_history_failed_validation_and_rollback_are_atomic(self):
        history = self.root / "history"
        with patch.object(adapters, "validate_bundle", return_value=self.valid):
            first = adapters.commit_version(self.path, history)
        original_current = (history / "current.json").read_bytes()
        self.config["rules"] = ["DOMAIN,fictional.invalid,DIRECT", "MATCH,fictional-main"]
        self.write()
        bad = dict(self.valid, core_ok=False, errors=["target_core_config_rejected"])
        with patch.object(adapters, "validate_bundle", return_value=bad):
            with self.assertRaises(adapters.AdapterError):
                adapters.commit_version(self.path, history)
            with self.assertRaises(adapters.AdapterError):
                adapters.rollback_version(history, first["version"])
        self.assertEqual(original_current, (history / "current.json").read_bytes())
        with patch.object(adapters, "validate_bundle", return_value=self.valid):
            second = adapters.commit_version(self.path, history)
            restored = adapters.rollback_version(history, first["version"])
        self.assertNotEqual(first["version"], second["version"])
        self.assertEqual(json.loads((history / "current.json").read_text(encoding="utf-8"))["version"], first["version"])
        self.assertTrue(restored["restored"])
        self.assertEqual(len(adapters.history_versions(history)), 2)

    def test_history_version_path_escape_rejected(self):
        with self.assertRaisesRegex(adapters.AdapterError, "history_version_invalid"):
            adapters.rollback_version(self.root / "history", "../data")

    def test_existing_history_tamper_not_blessed(self):
        history = self.root / "history"
        with patch.object(adapters, "validate_bundle", return_value=self.valid):
            first = adapters.commit_version(self.path, history)
            Path(first["config_path"]).write_text("modified: true\n", encoding="utf-8")
            with self.assertRaisesRegex(adapters.AdapterError, "history_version_modified"):
                adapters.commit_version(self.path, history)

    def test_geodata_missing_is_explicit_without_download(self):
        self.config["rules"] = ["GEOIP,CN,DIRECT", "MATCH,fictional-main"]
        with patch.dict(adapters.os.environ, {"APPDATA": str(self.root / "fictional-appdata")}):
            with self.assertRaisesRegex(adapters.AdapterError, "offline_geodata_assets_required"):
                adapters._geodata_assets(self.config, self.path, None)

    def test_geodata_is_materialized_before_offline_core_validation(self):
        self.config["rules"] = ["GEOIP,CN,DIRECT", "MATCH,fictional-main"]
        self.write()
        asset = self.root / "fictional-country.mmdb"
        asset.write_bytes(b"fictional-geodb-not-real")
        exe = self.root / "fictional-mihomo.exe"
        exe.write_bytes(b"fictional")
        observed = []
        def run(command, **kwargs):
            if "-t" in command:
                isolated = Path(command[command.index("-d") + 1])
                observed.append((isolated / "Country.mmdb").read_bytes())
            return adapters.subprocess.CompletedProcess(command, 0, b"Mihomo v1.0", b"")
        with patch.object(adapters, "_geodata_assets", return_value={"Country.mmdb": asset}), \
             patch.object(adapters.subprocess, "run", side_effect=run):
            result = adapters.validate_bundle(self.path, exe)
        self.assertTrue(result["core_ok"])
        self.assertEqual(result["geodata_files"], ["Country.mmdb"])
        self.assertEqual(observed, [b"fictional-geodb-not-real"])

    def test_geodata_export_preserves_existing_asset(self):
        asset = self.root / "fictional-country.mmdb"
        asset.write_bytes(b"fictional-geodb-not-real")
        destination = self.root / "export"
        with patch.object(adapters, "validate_bundle", return_value=self.valid), \
             patch.object(adapters, "_geodata_assets", return_value={"Country.mmdb": asset}):
            result = adapters.export_bundle(self.path, destination)
            self.assertEqual(result["geodata_files_required"], ["Country.mmdb"])
            self.assertFalse(result["standalone"])
            self.assertEqual((destination / "Country.mmdb").read_bytes(), asset.read_bytes())
            (destination / "Country.mmdb").write_bytes(b"user-modified")
            with self.assertRaisesRegex(adapters.AdapterError, "export_geodata_conflict"):
                adapters.export_bundle(self.path, destination)

    def test_frozen_flclash_worker_uses_internal_dispatch_and_exit_code(self):
        class Worker:
            returncode = 0
            def communicate(self, timeout):
                return b"", None
        calls = []
        def launch(command, **kwargs):
            calls.append(command)
            return Worker()
        with patch.object(adapters.sys, "frozen", True, create=True), \
             patch.object(adapters.subprocess, "Popen", side_effect=launch):
            result = adapters._flclash_check(Path("fictional-FlClashCore.exe"), self.root, self.path)
        self.assertTrue(result)
        self.assertEqual(calls[0][1], "--internal-flclash-check")
        self.assertNotIn("-m", calls[0])


if __name__ == "__main__":
    unittest.main()
