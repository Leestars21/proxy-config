"""Fictional client publishing checks; real profiles and providers are not read."""
import contextlib
import copy
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from urllib.parse import unquote, urlsplit
from unittest.mock import MagicMock, patch

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from client import LocalError
import verge_client
from verge_client import PROFILE_NAME, current_front_id, rollback_verge, status, sync_verge


GROUP_NAMES = ["统一代理", "前置节点选择", "AI 服务", "日本落地节点选择",
               "美国落地节点选择", "新加坡落地节点选择"]
NEW_VERSION = "a" * 20


class VergeClientTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.home = self.root / "fictional-verge-home"
        self.profiles = self.home / "profiles"
        self.profiles.mkdir(parents=True)
        self.settings = {"verge": {"home_dir": str(self.home)},
                         "client": {"app_dir": str(self.root / "fictional-flclash-home")}}
        self.old_provider = self.home / "flclash-unified" / "old-version" / "old.yaml"
        self.old_provider.parent.mkdir(parents=True)
        self.old_provider.write_bytes(b"proxies: []\n")
        self.managed = self.profiles / "Lfictional.yaml"
        self.old_config = {
            "mode": "rule", "mixed-port": 0, "tun": {"enable": False},
            "dns": {"enable": False}, "proxies": [],
            "proxy-providers": {"fictional-old": {"type": "file", "path": "./flclash-unified/old-version/old.yaml"}},
            "proxy-groups": [{"name": name, "type": "select", "proxies": ["REJECT"]} for name in GROUP_NAMES],
            "rules": ["MATCH,REJECT"],
        }
        self.old_bytes = yaml.safe_dump(self.old_config, allow_unicode=True, sort_keys=False).encode("utf-8")
        self.managed.write_bytes(self.old_bytes)
        self.other_profile = self.profiles / "Rfictional.yaml"
        self.other_bytes = b"proxies: []\nrules: [MATCH,DIRECT]\n"
        self.other_profile.write_bytes(self.other_bytes)
        self.runtime = self.home / "clash-verge.yaml"
        self.runtime_bytes = b"mixed-port: 18888\nsecret: fictional-runtime-secret\n"
        self.runtime.write_bytes(self.runtime_bytes)
        self.metadata = {
            "current": "Lfictional", "items": [
                {"uid": "Lfictional", "type": "local", "name": PROFILE_NAME, "file": self.managed.name,
                 "selected": [{"name": "AI 服务", "now": "fictional-fixed"}]},
                {"uid": "Rfictional", "type": "remote", "name": "unrelated fictional source", "file": self.other_profile.name,
                 "url": "https://fictional.invalid/subscription?token=fictional-token"},
            ],
        }
        self.metadata_path = self.home / "profiles.yaml"
        self.write_metadata()
        self.bundle = self.root / "output" / f"Proxy Config-cli-verge-{NEW_VERSION[:12]}.yaml"
        self.bundle.parent.mkdir()
        self.proxy_relative = f"flclash-unified/{NEW_VERSION}/proxy-providers/{'b' * 20}.yaml"
        self.rule_relative = f"flclash-unified/{NEW_VERSION}/rule-providers/{'c' * 20}.yaml"
        self.proxy_bytes = (b"proxies:\n- name: fictional-node\n  type: socks5\n  server: 192.0.2.20\n"
                            b"  port: 1080\n  username: fictional-user\n  password: fictional-password\n")
        self.rule_bytes = b"payload:\n- DOMAIN-SUFFIX,fictional.invalid\n"
        for relative, content in ((self.proxy_relative, self.proxy_bytes), (self.rule_relative, self.rule_bytes)):
            path = self.bundle.parent / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(content)
        self.new_config = copy.deepcopy(self.old_config)
        self.new_config["proxy-providers"] = {"fictional-new": {"type": "file", "path": "./" + self.proxy_relative}}
        self.new_config["rule-providers"] = {"fictional-rules": {"type": "file", "path": "./" + self.rule_relative,
                                                                 "behavior": "classical"}}
        self.bundle.write_text(yaml.safe_dump(self.new_config, allow_unicode=True, sort_keys=False), encoding="utf-8")
        self.export_result = {"config_to_import": str(self.bundle), "validation": {
            "core_parse": True, "gui_import_tested": False, "network_tested": False}}
        self.export_patch = patch("verge_client.export_verge", return_value=self.export_result)
        self.export_mock = self.export_patch.start()

    def tearDown(self):
        self.export_patch.stop()
        self.tmp.cleanup()

    def write_metadata(self):
        text = "# fictional client metadata comment must survive\n" + yaml.safe_dump(
            self.metadata, allow_unicode=True, sort_keys=False)
        self.metadata_path.write_text(text, encoding="utf-8")

    def sync(self):
        return sync_verge(self.root, self.settings, self.bundle)

    def snapshot(self):
        return {path.relative_to(self.home): path.read_bytes() for path in self.home.rglob("*") if path.is_file()}

    def front_fixture(self, address="127.0.0.1:19090"):
        self.settings["sources"] = [{"id": "fictional-source", "enabled": True}]
        self.front_records = [
            {"id": "fictional-front-id", "name": "fictional-selected-front", "source_id": "fictional-source",
             "front": True, "single": True},
            {"id": "fictional-alternative-id", "name": "fictional-alternative", "source_id": "fictional-source",
             "front": True, "single": True},
        ]
        state = self.root / "state"
        state.mkdir(exist_ok=True)
        (state / "nodes.json").write_text(json.dumps(self.front_records), encoding="utf-8")
        self.runtime.write_text(yaml.safe_dump({"external-controller": address, "secret": "fictional-controller-secret"}),
                                encoding="utf-8")

    def resolve_front(self, responses):
        opener = MagicMock()

        def response(request, timeout):
            self.assertEqual(timeout, 3)
            name = unquote(urlsplit(request.full_url).path.removeprefix("/proxies/"))
            item = responses[name]
            if isinstance(item, Exception):
                raise item
            content = item if isinstance(item, bytes) else json.dumps(item).encode("utf-8")
            return io.BytesIO(content)

        opener.open.side_effect = response
        output = io.StringIO()
        with patch("urllib.request.build_opener", return_value=opener) as builder, contextlib.redirect_stdout(output), contextlib.redirect_stderr(output):
            result = current_front_id(self.root, self.settings)
        self.assertEqual(output.getvalue(), "")
        return result, opener, builder

    def test_current_front_resolves_nested_auto_selection_without_environment_proxy(self):
        self.front_fixture()
        responses = {"前置节点选择": {"now": "前置自动选择"},
                     "前置自动选择": {"now": "fictional-selected-front"}}
        with patch.dict(os.environ, {"HTTP_PROXY": "http://fictional.invalid:8888", "HTTPS_PROXY": "http://fictional.invalid:8888"}):
            result, opener, builder = self.resolve_front(responses)
        self.assertEqual(result, "fictional-front-id")
        self.assertEqual(opener.open.call_count, 2)
        handler = builder.call_args.args[0]
        self.assertEqual(handler.proxies, {})
        for call in opener.open.call_args_list:
            request = call.args[0]
            self.assertEqual(urlsplit(request.full_url).hostname, "127.0.0.1")
            self.assertEqual(request.get_header("Authorization"), "Bearer fictional-controller-secret")
            self.assertNotIn("fictional-controller-secret", request.full_url)

    def test_current_front_non_project_profile_does_not_request_controller(self):
        self.front_fixture()
        self.metadata["current"] = "Rfictional"
        self.write_metadata()
        result, opener, builder = self.resolve_front({})
        self.assertIsNone(result)
        builder.assert_not_called()
        opener.open.assert_not_called()

    def test_current_front_rejects_external_or_credentialed_controller_without_request(self):
        addresses = ["192.0.2.20:9090", "https://fictional.invalid:9090", "http://127.0.0.1:9090/path",
                     "http://fictional-user:fictional-password@127.0.0.1:9090", "http://127.0.0.1:9090?token=fictional-token",
                     "http://127.0.0.1", "file://127.0.0.1:9090"]
        for address in addresses:
            with self.subTest(address=address):
                self.front_fixture(address)
                result, opener, builder = self.resolve_front({})
                self.assertIsNone(result)
                builder.assert_not_called()
                opener.open.assert_not_called()

    def test_current_front_unqualified_selection_has_no_automatic_alternative(self):
        changes = [{"front": False}, {"single": False}, {"excluded": True},
                   {"duplicate_of": "fictional-original"}, {"source_id": "fictional-disabled-source"}]
        for change in changes:
            with self.subTest(change=change):
                self.front_fixture()
                self.front_records[0].update(change)
                (self.root / "state/nodes.json").write_text(json.dumps(self.front_records), encoding="utf-8")
                responses = {"前置节点选择": {"now": "fictional-selected-front"},
                             "fictional-selected-front": {"type": "Socks5", "alive": False}}
                result, opener, _ = self.resolve_front(responses)
                self.assertIsNone(result)
                requested = [unquote(urlsplit(call.args[0].full_url).path) for call in opener.open.call_args_list]
                self.assertFalse(any("fictional-alternative" in name for name in requested))

    def test_current_front_disabled_source_is_not_reused(self):
        self.front_fixture()
        self.settings["sources"][0]["enabled"] = False
        result, _, _ = self.resolve_front({"前置节点选择": {"now": "fictional-selected-front"},
                                           "fictional-selected-front": {"type": "Socks5"}})
        self.assertIsNone(result)

    def test_current_front_cycle_direct_and_reject_stop_without_substitution(self):
        for selected in ("DIRECT", "REJECT", "前置节点选择"):
            with self.subTest(selected=selected):
                self.front_fixture()
                result, opener, _ = self.resolve_front({"前置节点选择": {"now": selected}})
                self.assertIsNone(result)
                self.assertEqual(opener.open.call_count, 1)

    def test_current_front_api_failure_or_invalid_shape_returns_none_without_output(self):
        cases = [OSError("fictional-controller-secret fictional-token"), b"not-json fictional-controller-secret",
                 [], {"all": ["fictional-alternative"]}, {"now": None}, {"now": "fictional-missing-node"}]
        for payload in cases:
            with self.subTest(payload_type=type(payload).__name__):
                self.front_fixture()
                result, opener, _ = self.resolve_front({"前置节点选择": payload})
                self.assertIsNone(result)
                requested = [unquote(urlsplit(call.args[0].full_url).path) for call in opener.open.call_args_list]
                self.assertFalse(any("fictional-alternative" in name for name in requested))

    def test_current_front_supports_ipv6_loopback_and_caps_nested_resolution(self):
        self.front_fixture("http://[::1]:19090")
        result, opener, _ = self.resolve_front({"前置节点选择": {"now": "fictional-selected-front"}})
        self.assertEqual(result, "fictional-front-id")
        self.assertEqual(urlsplit(opener.open.call_args.args[0].full_url).hostname, "::1")
        self.front_fixture()
        responses = {"前置节点选择": {"now": "fictional-group-0"}}
        responses.update({f"fictional-group-{i}": {"now": f"fictional-group-{i + 1}"} for i in range(20)})
        result, opener, _ = self.resolve_front(responses)
        self.assertIsNone(result)
        self.assertEqual(opener.open.call_count, 12)

    def test_sync_copies_providers_and_updates_only_managed_profile(self):
        metadata_before = self.metadata_path.read_bytes()
        report = self.sync()
        self.assertEqual(self.managed.read_bytes(), self.bundle.read_bytes())
        self.assertEqual((self.home / self.proxy_relative).read_bytes(), self.proxy_bytes)
        self.assertEqual((self.home / self.rule_relative).read_bytes(), self.rule_bytes)
        self.assertEqual(self.metadata_path.read_bytes(), metadata_before)
        self.assertEqual(self.other_profile.read_bytes(), self.other_bytes)
        self.assertEqual(self.runtime.read_bytes(), self.runtime_bytes)
        self.assertEqual(self.old_provider.read_bytes(), b"proxies: []\n")
        self.assertTrue(report["synced"])
        self.assertTrue(report["profile_uid_preserved"])
        self.assertTrue(report["original_profile_items_preserved"])
        self.assertEqual(report["provider_files"], 2)
        self.assertTrue(report["reload_required"])
        self.assertFalse(report["runtime_reloaded"])
        backup = Path(report["backup"])
        self.assertEqual((backup / "profile.yaml").read_bytes(), self.old_bytes)
        for secret in ("fictional-password", "fictional-token", "fictional-runtime-secret", "fictional.invalid"):
            self.assertNotIn(secret, json.dumps(report))

    def test_repeat_sync_does_not_duplicate_client_provider_files(self):
        self.sync()
        before = self.snapshot()
        self.sync()
        self.assertEqual(self.snapshot(), before)
        self.assertEqual(len(list((self.home / "flclash-unified" / NEW_VERSION).rglob("*.yaml"))), 2)
        self.assertEqual(len(list((self.root / "backups").glob("verge-apply-*"))), 2)

    def test_sync_preserves_existing_mutable_http_cache(self):
        relative="flclash-unified/http/proxy-providers/"+"d"*20+".yaml"
        seed=self.bundle.parent/relative
        seed.parent.mkdir(parents=True)
        seed.write_bytes(self.proxy_bytes)
        self.new_config['proxy-providers']={'fictional-http':{'type':'http','url':'https://fictional.invalid/sub',
            'path':'./'+relative,'interval':3600,'proxy':'DIRECT'}}
        self.bundle.write_text(yaml.safe_dump(self.new_config,allow_unicode=True),encoding='utf-8')
        self.sync()
        live=self.home/relative
        newer=self.proxy_bytes.replace(b'fictional-node',b'fictional-updated-node')
        live.write_bytes(newer)
        metadata=self.metadata_path.read_bytes()
        self.sync()
        self.assertEqual(live.read_bytes(),newer)
        self.assertEqual(self.metadata_path.read_bytes(),metadata)
        self.assertEqual(self.other_profile.read_bytes(),self.other_bytes)

    def test_http_provider_cannot_use_an_immutable_or_external_cache_path(self):
        self.new_config['proxy-providers']['fictional-new']['type']='http'
        self.bundle.write_text(yaml.safe_dump(self.new_config,allow_unicode=True),encoding='utf-8')
        with self.assertRaisesRegex(LocalError,'verge_export_path_invalid'):
            self.sync()
        self.assertEqual(self.managed.read_bytes(),self.old_bytes)

    def test_rollback_restores_old_profile_and_old_provider_reference(self):
        metadata_before = self.metadata_path.read_bytes()
        self.sync()
        report = rollback_verge(self.root, self.settings)
        self.assertEqual(self.managed.read_bytes(), self.old_bytes)
        old = yaml.safe_load(self.managed.read_text(encoding="utf-8"))
        self.assertTrue((self.home / old["proxy-providers"]["fictional-old"]["path"]).is_file())
        self.assertEqual(self.metadata_path.read_bytes(), metadata_before)
        self.assertEqual(self.other_profile.read_bytes(), self.other_bytes)
        self.assertEqual(self.runtime.read_bytes(), self.runtime_bytes)
        self.assertTrue(report["restored_project_profile"])
        self.assertTrue(report["reload_required"])
        self.assertFalse(report["runtime_reloaded"])

    def test_first_registration_prepares_only_providers_without_metadata_changes(self):
        self.metadata["items"] = self.metadata["items"][1:]
        self.write_metadata()
        before = self.metadata_path.read_bytes()
        report = self.sync()
        self.assertTrue(report["prepared"])
        self.assertFalse(report["synced"])
        self.assertTrue(report["registration_required"])
        self.assertEqual(self.metadata_path.read_bytes(), before)
        self.assertEqual(self.managed.read_bytes(), self.old_bytes)
        self.assertEqual(self.other_profile.read_bytes(), self.other_bytes)
        self.assertEqual(self.runtime.read_bytes(), self.runtime_bytes)
        self.assertEqual((self.home / self.proxy_relative).read_bytes(), self.proxy_bytes)
        self.assertEqual((self.home / self.rule_relative).read_bytes(), self.rule_bytes)

    def test_duplicate_managed_profiles_are_rejected(self):
        item = copy.deepcopy(self.metadata["items"][0])
        item.update(uid="Lduplicate", file="Lduplicate.yaml")
        (self.profiles / item["file"]).write_bytes(self.old_bytes)
        self.metadata["items"].append(item)
        self.write_metadata()
        before = self.snapshot()
        with self.assertRaisesRegex(LocalError, "^verge_project_profile_ambiguous$"):
            self.sync()
        self.assertEqual(self.snapshot(), before)

    def test_new_and_legacy_project_group_names_keep_registered_profile_identity(self):
        metadata_before = self.metadata_path.read_bytes()
        new_names = ["统一代理", "全机场手动选择", "固定出口模式", "前置节点选择", "AI 服务",
                     "日本", "美国", "新加坡", "其他", "日本落地", "美国落地", "新加坡落地"]
        for names in (GROUP_NAMES, new_names):
            with self.subTest(layout=names):
                config = copy.deepcopy(self.old_config)
                config["proxy-groups"] = [{"name": name, "type": "select", "proxies": ["REJECT"]} for name in names]
                self.managed.write_text(yaml.safe_dump(config, allow_unicode=True), encoding="utf-8")
                report = status(self.root, self.settings)
                self.assertTrue(report["project_profile_registered"])
                self.assertEqual(self.metadata_path.read_bytes(), metadata_before)

    def test_custom_region_aliases_recognize_current_layout_without_old_groups(self):
        config = copy.deepcopy(self.old_config)
        names = ["统一代理", "全机场手动选择", "固定出口模式", "前置节点选择", "AI 服务",
                 "东瀛", "美国", "新加坡", "其他", "东瀛落地", "美国落地", "新加坡落地"]
        config["proxy-groups"] = [{"name": name, "type": "select", "proxies": ["REJECT"]} for name in names]
        config["x-flclash-unified"] = {"group-aliases": {"日本": "东瀛", "日本落地": "东瀛落地"}}
        self.managed.write_text(yaml.safe_dump(config, allow_unicode=True), encoding="utf-8")
        self.assertTrue(status(self.root, self.settings)["project_profile_registered"])

    def test_shared_profile_file_is_rejected_without_overwriting_other_item(self):
        for filename in (self.managed.name, self.managed.name.upper()):
            with self.subTest(filename=filename):
                self.metadata["items"][1]["file"] = filename
                self.write_metadata()
                before = self.snapshot()
                with self.assertRaisesRegex(LocalError, "^verge_profile_file_shared$"):
                    self.sync()
                self.assertEqual(self.snapshot(), before)

    def test_remote_or_unmanaged_same_name_is_not_overwritten(self):
        for kind, content in (("remote", self.old_bytes), ("local", self.other_bytes)):
            with self.subTest(kind=kind):
                self.metadata["items"][0]["type"] = kind
                self.managed.write_bytes(content)
                self.write_metadata()
                before = self.metadata_path.read_bytes()
                report = self.sync()
                self.assertTrue(report["registration_required"])
                self.assertFalse(report["synced"])
                self.assertEqual(self.metadata_path.read_bytes(), before)
                self.assertEqual(self.managed.read_bytes(), content)
                self.assertEqual(self.other_profile.read_bytes(), self.other_bytes)
                self.assertEqual(self.runtime.read_bytes(), self.runtime_bytes)

    def test_profile_filename_cannot_escape_profiles_directory(self):
        for filename in ("../outside.yaml", "nested/profile.yaml", "nested\\profile.yaml", str(self.root / "outside.yaml")):
            with self.subTest(filename=filename):
                self.metadata["items"][0]["file"] = filename
                self.write_metadata()
                before = self.snapshot()
                with self.assertRaisesRegex(LocalError, "^verge_profile_filename_invalid$"):
                    self.sync()
                self.assertEqual(self.snapshot(), before)

    def test_provider_path_cannot_escape_managed_provider_directory(self):
        for relative in ("flclash-unified/../../outside.yaml", "flclash-unified/../unrelated.yaml"):
            with self.subTest(relative=relative):
                config = copy.deepcopy(self.new_config)
                config["proxy-providers"]["fictional-new"]["path"] = "./" + relative
                self.bundle.write_text(yaml.safe_dump(config, allow_unicode=True), encoding="utf-8")
                before = self.snapshot()
                with self.assertRaises(LocalError):
                    self.sync()
                self.assertEqual(self.snapshot(), before)

    def test_core_validation_must_pass_before_client_files_change(self):
        for value in (False, None):
            with self.subTest(value=value):
                self.export_result["validation"]["core_parse"] = value
                before = self.snapshot()
                with self.assertRaisesRegex(LocalError, "^verge_core_validation_required$"):
                    self.sync()
                self.assertEqual(self.snapshot(), before)

    def test_provider_copy_failure_keeps_profile_and_metadata(self):
        original_atomic = verge_client._atomic_bytes

        def fail_second_provider(path, content):
            if path == self.home / self.rule_relative:
                raise OSError("fictional failure")
            return original_atomic(path, content)

        metadata_before = self.metadata_path.read_bytes()
        with patch("verge_client._atomic_bytes", side_effect=fail_second_provider):
            with self.assertRaises(OSError):
                self.sync()
        self.assertEqual(self.managed.read_bytes(), self.old_bytes)
        self.assertEqual(self.metadata_path.read_bytes(), metadata_before)
        self.assertEqual(self.other_profile.read_bytes(), self.other_bytes)
        self.assertEqual(self.runtime.read_bytes(), self.runtime_bytes)

    def test_deployment_state_write_failure_restores_prior_profile(self):
        original_save = verge_client.save_json
        state_path = self.root / "state/verge-deployment.json"
        failed = False

        def fail_commit(path, data):
            nonlocal failed
            if Path(path) == state_path and not failed:
                failed = True
                raise OSError("fictional state write failure")
            return original_save(path, data)

        metadata_before = self.metadata_path.read_bytes()
        with patch("verge_client.save_json", side_effect=fail_commit):
            with self.assertRaisesRegex(LocalError, "^verge_deployment_state_write_failed$"):
                self.sync()
        self.assertTrue(failed)
        self.assertEqual(self.managed.read_bytes(), self.old_bytes)
        self.assertEqual(self.metadata_path.read_bytes(), metadata_before)
        self.assertEqual(self.other_profile.read_bytes(), self.other_bytes)
        self.assertEqual(self.runtime.read_bytes(), self.runtime_bytes)

    def test_rollback_missing_old_provider_preserves_current_profile(self):
        self.sync()
        current = self.managed.read_bytes()
        state_path = self.root / "state/verge-deployment.json"
        state_before = state_path.read_bytes()
        self.old_provider.unlink()
        calls_before = self.export_mock.call_count
        with self.assertRaisesRegex(LocalError, "^verge_provider_cache_missing$"):
            rollback_verge(self.root, self.settings)
        self.assertEqual(self.managed.read_bytes(), current)
        self.assertEqual(state_path.read_bytes(), state_before)
        self.assertEqual(self.export_mock.call_count, calls_before)

    def test_rollback_kernel_rejection_preserves_current_profile(self):
        self.sync()
        current = self.managed.read_bytes()
        state_path = self.root / "state/verge-deployment.json"
        state_before = state_path.read_bytes()
        self.export_result["validation"]["core_parse"] = False
        with self.assertRaisesRegex(LocalError, "^verge_core_validation_required$"):
            rollback_verge(self.root, self.settings)
        self.assertEqual(self.managed.read_bytes(), current)
        self.assertEqual(state_path.read_bytes(), state_before)
        self.assertEqual(self.export_mock.call_count, 2)

    def test_rollback_state_write_failure_restores_current_profile_and_state(self):
        self.sync()
        current = self.managed.read_bytes()
        state_path = self.root / "state/verge-deployment.json"
        state_before = state_path.read_bytes()
        original_save = verge_client.save_json
        failed = False

        def fail_commit(path, data):
            nonlocal failed
            if Path(path) == state_path and not failed:
                failed = True
                raise OSError("fictional rollback state write failure")
            return original_save(path, data)

        with patch("verge_client.save_json", side_effect=fail_commit):
            with self.assertRaisesRegex(LocalError, "^verge_deployment_state_write_failed$"):
                rollback_verge(self.root, self.settings)
        self.assertTrue(failed)
        self.assertEqual(self.managed.read_bytes(), current)
        self.assertEqual(state_path.read_bytes(), state_before)

    def test_concurrent_profile_edit_is_preserved(self):
        original_atomic = verge_client._atomic_bytes
        user_edit = self.old_bytes + b"# fictional concurrent user edit\n"

        def edit_during_copy(path, content):
            original_atomic(path, content)
            if path == self.home / self.proxy_relative:
                self.managed.write_bytes(user_edit)

        with patch("verge_client._atomic_bytes", side_effect=edit_during_copy):
            with self.assertRaisesRegex(LocalError, "^verge_profile_changed_during_sync$"):
                self.sync()
        self.assertEqual(self.managed.read_bytes(), user_edit)
        self.assertEqual(self.other_profile.read_bytes(), self.other_bytes)

    def test_existing_local_profile_edit_blocks_sync_and_rollback(self):
        self.sync()
        edited = self.managed.read_bytes() + b"# fictional user edit\n"
        self.managed.write_bytes(edited)
        for action in (self.sync, lambda: rollback_verge(self.root, self.settings)):
            with self.subTest(action=action):
                with self.assertRaisesRegex(LocalError, "^verge_project_profile_changed_locally$"):
                    action()
                self.assertEqual(self.managed.read_bytes(), edited)

    def test_existing_immutable_provider_conflict_keeps_profile(self):
        destination = self.home / self.proxy_relative
        destination.parent.mkdir(parents=True)
        destination.write_bytes(b"fictional modified provider\n")
        before = self.snapshot()
        with self.assertRaisesRegex(LocalError, "^verge_installed_provider_version_conflict$"):
            self.sync()
        self.assertEqual(self.snapshot(), before)

    def test_uid_binding_survives_client_display_name_change(self):
        self.sync()
        self.metadata["items"][0]["name"] = "renamed fictional project"
        self.write_metadata()
        before = self.metadata_path.read_bytes()
        report = self.sync()
        self.assertTrue(report["synced"])
        self.assertEqual(self.metadata_path.read_bytes(), before)

    def test_status_and_actions_do_not_print_private_values(self):
        output = io.StringIO()
        with patch("verge_client.installed_core", return_value=Path("fictional-core.exe")), contextlib.redirect_stdout(output):
            report = status(self.root, self.settings)
            sync_report = self.sync()
            rollback_report = rollback_verge(self.root, self.settings)
        self.assertEqual(output.getvalue(), "")
        combined = json.dumps([report, sync_report, rollback_report])
        self.assertTrue(report["project_profile_registered"])
        self.assertTrue(report["project_is_current"])
        self.assertFalse(report["client_files_changed"])
        for secret in ("fictional-password", "fictional-token", "fictional-runtime-secret", "fictional.invalid"):
            self.assertNotIn(secret, combined)

    @unittest.skipUnless(os.name == "nt", "Windows junction coverage")
    def test_internal_junction_is_rejected_before_provider_copy(self):
        owned = self.home / "fictional-junction-target"
        owned.mkdir()
        junction = self.home / "flclash-unified" / NEW_VERSION
        junction.parent.mkdir(exist_ok=True)
        task_env = dict(os.environ, FICTIONAL_LINK=str(junction), FICTIONAL_TARGET=str(owned))
        command = "$ErrorActionPreference = 'Stop'; New-Item -ItemType Junction -Path $env:FICTIONAL_LINK -Target $env:FICTIONAL_TARGET | Out-Null"
        result = subprocess.run([r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe", "-NoProfile", "-NonInteractive", "-Command", command],
                                env=task_env, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        if result.returncode != 0:
            self.skipTest("temporary junction creation unavailable")
        try:
            with self.assertRaisesRegex(LocalError, "^verge_destination_reparse_point$"):
                self.sync()
            self.assertEqual(self.managed.read_bytes(), self.old_bytes)
            self.assertEqual(list(owned.iterdir()), [])
        finally:
            junction.rmdir()


if __name__ == "__main__":
    unittest.main()
