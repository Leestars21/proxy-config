"""Fictional first-import coverage for portable CLI output."""
import copy
import json
from pathlib import Path
import sys
import tempfile
import unittest
import yaml

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from generator import generate
from test_generator import node
from client import region_loading_report


class PortableOutputTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name) / "data"
        self.settings = {"sources": [{"id": "fictional", "name": "虚构来源", "enabled": True}]}
        self.records = [node("fictional", "JP" + str(index)) for index in range(43)]

    def build(self, settings=None):
        path = generate(self.root, settings or self.settings, self.records)
        return path, yaml.safe_load(path.read_text(encoding="utf-8"))

    def test_default_output_embeds_all_43_nodes_and_retains_snapshot_files(self):
        path, config = self.build()
        providers = config["proxy-providers"]
        self.assertTrue(providers)
        self.assertTrue(all(provider["type"] == "inline" and "path" not in provider for provider in providers.values()))
        self.assertEqual(len(providers["fictional-single"]["payload"]), 43)
        status = json.loads((self.root / "state/generation.json").read_text(encoding="utf-8"))
        self.assertEqual(status["output_provider_mode"], "inline")
        self.assertEqual(status["output_file_provider_count"], 0)
        self.assertTrue((self.root / "generated" / status["generation_id"] / "providers/fictional-single.yaml").is_file())

    def test_single_yaml_keeps_region_candidates_without_external_snapshot_directory(self):
        path, config = self.build()
        imported = Path(tempfile.mkdtemp(dir=self.root.parent)) / "imported.yaml"
        imported.write_bytes(path.read_bytes())
        self.assertFalse((imported.parent / "providers").exists())
        names = {record["name"] for record in self.records}
        loaded = {"日本": {"all": ["日本自动"] + sorted(names)}, "日本自动": {"all": sorted(names)},
                  "美国": {"all": ["REJECT"]}, "美国自动": {"all": ["REJECT"]},
                  "新加坡": {"all": ["REJECT"]}, "新加坡自动": {"all": ["REJECT"]}}
        for region in ["JP", "US", "SG"]:
            label = {"JP": "日本", "US": "美国", "SG": "新加坡"}[region]
            chain_names = [record["name"] + " | 链" + region for record in self.records if record["region"] == region]
            loaded[label + "落地"] = {"all": [label + "落地自动"] + chain_names}
            loaded[label + "落地自动"] = {"all": chain_names or ["REJECT"]}
        result = region_loading_report(config, loaded)
        self.assertEqual(result["日本"]["expected_nodes"], 43)
        self.assertTrue(result["日本"]["same_candidates"])

    def test_chain_override_survives_embedding(self):
        _, config = self.build()
        chain = config["proxy-providers"]["fictional-JP-chain"]
        self.assertEqual(chain["override"]["dialer-proxy"], "前置节点选择")
        self.assertEqual(chain["override"]["additional-suffix"], " | 链JP")
        self.assertEqual(len(chain["payload"]), 43)
        self.assertTrue(all("dialer-proxy" not in proxy for proxy in chain["payload"]))

    def test_http_provider_keeps_update_configuration(self):
        settings = copy.deepcopy(self.settings)
        settings["sources"][0].update({"kind": "url", "url": "https://example.invalid/fictional", "interval": 3600})
        settings["provider_updates"] = {"mode": "native-http", "interval": 3600}
        _, config = self.build(settings)
        provider = config["proxy-providers"]["fictional-http"]
        self.assertEqual(provider["type"], "http")
        self.assertEqual(provider["url"], "https://example.invalid/fictional")
        self.assertEqual(provider["interval"], 3600)
        self.assertIn("path", provider)
        self.assertNotIn("payload", provider)

    def test_explicit_file_mode_remains_available(self):
        settings = dict(self.settings, output_provider_mode="file")
        _, config = self.build(settings)
        for provider in config["proxy-providers"].values():
            self.assertEqual(provider["type"], "file")
            self.assertTrue(Path(provider["path"]).is_file())
            self.assertNotIn("payload", provider)

    def test_mode_change_creates_new_version_and_preserves_old_file(self):
        old_path, _ = self.build(dict(self.settings, output_provider_mode="file"))
        before = old_path.read_bytes()
        new_path, _ = self.build()
        self.assertNotEqual(old_path, new_path)
        self.assertEqual(old_path.read_bytes(), before)

    def test_invalid_output_mode_has_fixed_error_category(self):
        for mode in ["unsupported", None, [], {}]:
            with self.subTest(mode=mode), self.assertRaisesRegex(ValueError, "GEN_OUTPUT_PROVIDER_MODE_INVALID"):
                self.build(dict(self.settings, output_provider_mode=mode))
