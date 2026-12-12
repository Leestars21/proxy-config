"""Counts-only diagnostic tests with fictional sources and credentials."""
import contextlib
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from inspect_topology import inspect


class TopologyInspectionTests(unittest.TestCase):
    def test_reports_only_topology_counts(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "cache").mkdir()
            (root / "settings.json").write_text(json.dumps({"sources": [{"id": "fictional", "kind": "url"}]}), encoding="utf-8")
            config = {"proxies": [
                {"name": "fictional-private-front", "type": "socks5", "server": "192.0.2.1", "port": 1080,
                 "username": "fictional-user", "password": "fictional-secret"},
                {"name": "fictional-private-landing", "type": "http", "server": "192.0.2.2", "port": 8080,
                 "dialer-proxy": "fictional-private-selector"}],
                "proxy-groups": [{"name": "fictional-private-selector", "type": "select", "proxies": ["fictional-private-front"]}]}
            (root / "cache/fictional.yaml").write_text(yaml.safe_dump(config), encoding="utf-8")
            captured = io.StringIO()
            with contextlib.redirect_stdout(captured):
                report = inspect(root)
            source = report["sources"][0]
            self.assertEqual(source["nodes_with_dialer_proxy"], 1)
            self.assertEqual(source["dialer_targets_group"], 1)
            self.assertEqual(source["referenced_group_types"]["select"], 1)
            self.assertEqual(captured.getvalue(), "")
            serialized = json.dumps(report)
            for private in ("fictional-secret", "fictional-user", "fictional-private-front",
                            "fictional-private-landing", "fictional-private-selector", "192.0.2.1"):
                self.assertNotIn(private, serialized)

    def test_missing_data_is_reported_without_raw_errors(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "settings.json").write_text(json.dumps({"sources": [{"id": "fictional"}]}), encoding="utf-8")
            report = inspect(root)
            self.assertEqual(report["sources"][0]["status"], "no_local_data")
            self.assertFalse(report["raw_nodes_printed"])


if __name__ == "__main__":
    unittest.main()
