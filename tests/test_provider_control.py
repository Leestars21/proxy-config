"""Fictional native provider control checks; no real data or network access."""
import contextlib
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import MagicMock, patch

import requests
import yaml

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from client import LocalError
import provider_control
from verge_client import PROFILE_NAME


class ProviderControlTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.home = self.root / "fictional-verge-home"
        (self.home / "profiles").mkdir(parents=True)
        (self.root / "state").mkdir()
        self.settings = {"verge": {"home_dir": str(self.home)},
                         "provider_updates": {"interval": 7200}}
        self.secret = "fictional-controller-secret"
        self.sensitive = [self.secret, "fictional-token", "fictional-password",
                          "fictional-uuid", "fictional-private-node", "192.0.2.80"]
        self.config = {
            "proxy-providers": {
                "fictional-a-single": {"type": "http", "url": "https://fictional.invalid/?token=fictional-token"},
                "fictional-a-missing": {"type": "http", "url": "https://fictional.invalid/?token=fictional-token"},
                "fictional-b-single": {"type": "http", "url": "https://fictional.invalid/?token=fictional-token"},
                "fictional-a-file": {"type": "file", "path": "fictional.yaml"},
            },
            "proxy-groups": [{"name": name, "type": "select", "proxies": ["REJECT"]} for name in
                             ["统一代理", "前置节点选择", "AI 服务", "日本落地节点选择",
                              "美国落地节点选择", "新加坡落地节点选择"]],
        }
        self.validated = self.root / "fictional-validated.yaml"
        self.write_yaml(self.validated, self.config)
        self.write_yaml(self.home / "profiles/Lfictional.yaml", self.config)
        (self.root / "state/validated.json").write_text(
            json.dumps({"config": str(self.validated)}), encoding="utf-8")
        self.metadata = {"current": "Lfictional", "items": [
            {"uid": "Lfictional", "type": "local", "name": PROFILE_NAME, "file": "Lfictional.yaml"},
            {"uid": "Runrelated", "type": "remote", "name": "fictional unrelated source",
             "file": "Runrelated.yaml", "url": "https://fictional.invalid/?token=fictional-token"},
        ]}
        self.write_yaml(self.home / "profiles.yaml", self.metadata)
        self.runtime = self.home / "clash-verge.yaml"
        self.write_runtime()
        private_proxy = {"name": "fictional-private-node", "server": "192.0.2.80",
                         "password": "fictional-password", "uuid": "fictional-uuid"}
        self.providers = {
            "fictional-a-single": {"proxies": [private_proxy, private_proxy],
                                   "updatedAt": "2026-12-10T12:34:56Z"},
            "fictional-b-single": {"proxies": [private_proxy],
                                   "updatedAt": "https://fictional.invalid/?token=fictional-token"},
            "fictional-a-file": {"proxies": [private_proxy]},
            "unmanaged-fictional": {"proxies": [private_proxy]},
        }
        self.session = MagicMock(spec=requests.Session)
        self.session.headers = {}
        response = MagicMock()
        response.status_code = 200
        response.json.return_value = {"providers": self.providers}
        self.response = response
        self.session.get.return_value = response
        self.session.put.return_value.status_code = 204

    @staticmethod
    def write_yaml(path, value):
        path.write_text(yaml.safe_dump(value, allow_unicode=True, sort_keys=False), encoding="utf-8")

    def write_runtime(self, address="127.0.0.1:19090"):
        self.write_yaml(self.runtime, {"external-controller": address, "secret": self.secret})

    def invoke(self, **kwargs):
        output = io.StringIO()
        with patch("provider_control.requests.Session", return_value=self.session), \
                contextlib.redirect_stdout(output), contextlib.redirect_stderr(output):
            result = provider_control.native_status(self.root, self.settings, **kwargs)
        self.assertEqual(output.getvalue(), "")
        serialized = json.dumps(result, ensure_ascii=False)
        for value in self.sensitive:
            self.assertNotIn(value, serialized)
        return result

    def test_status_is_read_only_managed_and_redacted_without_environment_proxy(self):
        with patch.dict("os.environ", {"HTTP_PROXY": "http://fictional.invalid:8888",
                                      "HTTPS_PROXY": "http://fictional.invalid:8888"}):
            result = self.invoke()
        self.assertFalse(self.session.trust_env)
        self.assertEqual(self.session.headers["Authorization"], "Bearer " + self.secret)
        self.session.put.assert_not_called()
        self.session.get.assert_called_once_with("http://127.0.0.1:19090/providers/proxies", timeout=8)
        self.session.close.assert_called_once()
        rows = {row["provider_id"]: row for row in result["providers"]}
        self.assertEqual(set(rows), {"fictional-a-single", "fictional-a-missing", "fictional-b-single"})
        self.assertEqual(rows["fictional-a-single"]["nodes"], 2)
        self.assertEqual(rows["fictional-b-single"]["nodes"], 1)
        self.assertFalse(rows["fictional-a-missing"]["loaded"])
        self.assertEqual(result["automatic_interval_seconds"], 7200)
        self.assertFalse(result["manual_update_requested"])
        self.assertFalse(result["configuration_regenerated"])
        self.assertTrue(result["local_controller_only"])

    def test_update_source_only_puts_loaded_validated_http_provider(self):
        fresh = MagicMock()
        fresh.status_code = 200
        fresh.json.return_value = {"providers": {"fictional-a-single": {"proxies": [{}, {}, {}]}}}
        self.session.get.side_effect = [self.response, fresh]
        result = self.invoke(update=True, source="fictional-a")
        self.session.put.assert_called_once_with(
            "http://127.0.0.1:19090/providers/proxies/fictional-a-single", timeout=35)
        self.assertEqual({row["provider_id"] for row in result["providers"]},
                         {"fictional-a-single", "fictional-a-missing"})
        self.assertEqual(result["updated"], 1)
        self.assertEqual(result["failed"], 1)
        missing=next(row for row in result['providers'] if row['provider_id']=='fictional-a-missing')
        self.assertEqual(missing['error_category'],'provider_not_loaded_reactivate_project')
        row = next(row for row in result["providers"] if row["provider_id"] == "fictional-a-single")
        self.assertEqual(row["nodes"], 3)
        self.assertTrue(result["manual_update_requested"])
        self.assertFalse(self.session.trust_env)
        for call in self.session.get.call_args_list:
            self.assertEqual(call.args[0], "http://127.0.0.1:19090/providers/proxies")
            self.assertEqual(call.kwargs["timeout"], 8)

    def test_noncurrent_project_stops_before_creating_session_and_changes_no_files(self):
        self.metadata["current"] = "Runrelated"
        self.write_yaml(self.home / "profiles.yaml", self.metadata)
        before = {p: p.read_bytes() for p in self.root.rglob("*") if p.is_file()}
        output = io.StringIO()
        with patch("provider_control.requests.Session") as factory, \
                contextlib.redirect_stdout(output), contextlib.redirect_stderr(output):
            with self.assertRaisesRegex(LocalError, "^activate_project_profile_first$"):
                provider_control.native_status(self.root, self.settings, update=True)
        factory.assert_not_called()
        self.assertEqual(output.getvalue(), "")
        self.assertEqual(before, {p: p.read_bytes() for p in self.root.rglob("*") if p.is_file()})

    def test_untrusted_controller_never_creates_session(self):
        addresses = ["192.0.2.80:19090", "https://fictional.invalid:19090",
                     "http://fictional-user:fictional-password@127.0.0.1:19090",
                     "http://127.0.0.1:19090/path", "http://127.0.0.1:19090?token=fictional-token",
                     "http://127.0.0.1:19090#fictional-token", "127.0.0.1", "ftp://127.0.0.1:19090"]
        for address in addresses:
            with self.subTest(address=address):
                self.write_runtime(address)
                output = io.StringIO()
                with patch("provider_control.requests.Session") as factory, \
                        contextlib.redirect_stdout(output), contextlib.redirect_stderr(output):
                    with self.assertRaisesRegex(LocalError, "^local_controller_unavailable$"):
                        provider_control.native_status(self.root, self.settings, update=True)
                factory.assert_not_called()
                self.assertEqual(output.getvalue(), "")

    def test_http503_timeout_and_request_failures_only_report_categories(self):
        cases = [(None, 503, "http_503"),
                 (requests.Timeout("fictional-password fictional-token"), None, "provider_update_timeout"),
                 (requests.RequestException("fictional-uuid fictional-token"), None,
                  "provider_update_request_failed")]
        for error, status_code, category in cases:
            with self.subTest(category=category):
                self.session.put.side_effect = error
                self.session.put.return_value.status_code = status_code
                result = self.invoke(update=True, source="fictional-a")
                row = next(row for row in result["providers"] if row["provider_id"] == "fictional-a-single")
                self.assertFalse(row["updated"])
                self.assertEqual(row["error_category"], category)
                self.assertEqual(result["failed"], 2)
                self.assertEqual(result["updated"], 0)
        for error in [requests.HTTPError("503 fictional-token fictional-password"),
                      requests.Timeout("fictional-uuid fictional-token")]:
            with self.subTest(get_error=type(error).__name__):
                self.session.get.side_effect = error
                self.session.put.reset_mock()
                output = io.StringIO()
                with patch("provider_control.requests.Session", return_value=self.session), \
                        contextlib.redirect_stdout(output), contextlib.redirect_stderr(output):
                    with self.assertRaisesRegex(LocalError, "^native_provider_controller_request_failed$"):
                        provider_control.native_status(self.root, self.settings, update=True)
                self.session.put.assert_not_called()
                self.assertEqual(output.getvalue(), "")


if __name__ == "__main__":
    unittest.main()
