"""Fictional mock checks for bounded core provider loading acceptance."""
import contextlib
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import MagicMock, call, patch

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from client import LocalError, validate


class ValidateLoadingTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        provider = self.root / "fictional-provider.yaml"
        provider.write_text(yaml.safe_dump({"proxies": [{"name": "fictional-jp-node", "type": "socks5",
                                                        "server": "127.0.0.1", "port": 9,
                                                        "password": "fictional-password"}]}), encoding="utf-8")
        self.data = {"proxy-providers": {"fictional-provider": {"type": "file", "path": provider.as_posix()}},
                     "proxy-groups": [
                         {"name": "日本", "type": "select", "proxies": ["日本自动"], "use": ["fictional-provider"]},
                         {"name": "日本自动", "type": "url-test", "use": ["fictional-provider"]},
                     ]}
        self.settings = {"client": {"app_dir": str(self.root / "fictional-app"), "core_exe": "fictional-core.exe"}}
        self.missing = {"proxies": {"日本": {"all": ["日本自动"]}, "日本自动": {"all": []}}}
        self.complete = {"proxies": {"日本": {"all": ["日本自动", "fictional-jp-node"]},
                                     "日本自动": {"all": ["fictional-jp-node"]}}}

    def tearDown(self):
        self.tmp.cleanup()

    def mocked_core(self, snapshots):
        events = []
        remaining = iter(snapshots)
        core = MagicMock()

        def respond(method, *args, **kwargs):
            events.append(method)
            if method == "proxy.list":
                return next(remaining)
            if method == "provider.list":
                return {"fictional-provider": {"name": "fictional-provider", "raw": "fictional-private-provider-object"}}
            if method in {"config.validate", "config.setup"}:
                return None
            raise AssertionError("unexpected fictional core call")

        core.call.side_effect = respond
        manager = MagicMock()
        manager.__enter__.return_value = core
        return manager, core, events

    def test_initially_empty_region_pools_can_finish_loading_before_bounded_deadline(self):
        manager, core, events = self.mocked_core([self.missing, self.complete])
        output = io.StringIO()
        with patch("client.isolated_config", return_value=(self.root, self.data)) as isolate:
            with patch("client.Core", return_value=manager) as factory:
                with patch("client.time.monotonic", side_effect=[100.0, 100.1]) as monotonic:
                    with patch("client.time.sleep") as sleep:
                        with contextlib.redirect_stdout(output), contextlib.redirect_stderr(output):
                            report = validate(self.root, self.settings, self.root / "fictional-config.yaml")
        self.assertEqual(output.getvalue(), "")
        self.assertEqual(events, ["config.validate", "config.setup", "proxy.list", "proxy.list", "provider.list"])
        self.assertEqual(report["region_loading"], {"日本": {"expected_nodes": 1, "manual_nodes": 1,
                                                            "automatic_nodes": 1, "same_candidates": True}})
        self.assertTrue(report["syntax"])
        self.assertTrue(report["core_parse"])
        self.assertEqual(report["provider_count"], 1)
        self.assertEqual(monotonic.call_count, 2)
        sleep.assert_called_once_with(.1)
        core.call.assert_has_calls([call("proxy.list", timeout=5), call("proxy.list", timeout=5)], any_order=False)
        serialized = json.dumps(report)
        for private in ("fictional-jp-node", "fictional-password", "fictional-private-provider-object", "127.0.0.1"):
            self.assertNotIn(private, serialized)
        isolate.assert_called_once()
        factory.assert_called_once()

    def test_region_pools_still_missing_at_deadline_are_rejected(self):
        manager, core, events = self.mocked_core([self.missing, self.missing])
        output = io.StringIO()
        with patch("client.isolated_config", return_value=(self.root, self.data)):
            with patch("client.Core", return_value=manager):
                with patch("client.time.monotonic", side_effect=[100.0, 100.1, 110.1]) as monotonic:
                    with patch("client.time.sleep") as sleep:
                        with contextlib.redirect_stdout(output), contextlib.redirect_stderr(output):
                            with self.assertRaisesRegex(LocalError, "^core_region_candidates_missing$"):
                                validate(self.root, self.settings, self.root / "fictional-config.yaml")
        self.assertEqual(output.getvalue(), "")
        self.assertEqual(events, ["config.validate", "config.setup", "proxy.list", "proxy.list"])
        self.assertNotIn("provider.list", events)
        self.assertEqual(monotonic.call_count, 3)
        sleep.assert_called_once_with(.1)
        core.call.assert_has_calls([call("proxy.list", timeout=5), call("proxy.list", timeout=5)], any_order=False)
        manager.__exit__.assert_called_once()


if __name__ == "__main__":
    unittest.main()
