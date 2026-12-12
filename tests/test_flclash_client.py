"""Fictional FlClash profile recognition and cache publishing checks only."""
import copy
import contextlib
import gc
import hashlib
import io
import json
from pathlib import Path
import sqlite3
import sys
import tempfile
import unittest
from unittest.mock import patch

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import client
from client import LocalError, deployed_profile, migrate_selected_map, publish, region_loading_report, stage_provider_cache


GROUP_NAMES = ["统一代理", "全机场手动选择", "固定出口模式", "前置节点选择", "AI 服务", "日本", "美国", "新加坡",
               "日本链式代理", "美国链式代理", "新加坡链式代理",
               "日本落地节点选择", "美国落地节点选择", "新加坡落地节点选择"]


class FlClashClientTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.app = self.root / "fictional-flclash"
        self.profile_dir = self.app / "profiles"
        self.profile_dir.mkdir(parents=True)
        self.settings = {"client": {"app_dir": str(self.app), "profile_name": "多机场统一代理"}}
        self.source_cache = self.root / "generated" / "providers" / "fictional-file.yaml"
        self.source_cache.parent.mkdir(parents=True)
        self.source_cache.write_text("proxies: []\n", encoding="utf-8")
        self.config = {"mode": "rule", "mixed-port": 0, "dns": {"enable": False}, "tun": {"enable": False},
                       "proxies": [], "proxy-providers": {
                           "fictional-provider": {"type": "file", "path": self.source_cache.as_posix()}},
                       "proxy-groups": [{"name": name, "type": "select", "proxies": ["REJECT"]}
                                        for name in GROUP_NAMES],
                       "rules": ["MATCH,DIRECT"]}
        self.generated = self.root / "generated" / "多机场统一代理.yaml"
        self.write_yaml(self.generated, self.config)
        generation = self.root / "state" / "generation.json"
        generation.parent.mkdir(parents=True)
        generation.write_text(json.dumps({"configuration": str(self.generated)}), encoding="utf-8")
        with sqlite3.connect(self.app / "database.sqlite") as connection:
            connection.execute('CREATE TABLE profiles(id INTEGER PRIMARY KEY,label TEXT,selected_map TEXT,"order" INTEGER)')
            connection.execute('INSERT INTO profiles VALUES(?,?,?,?)', (17, "虚构独立机场", "{}", 0))
        gc.collect()
        self.other_profile = self.profile_dir / "17.yaml"
        self.other_profile.write_text("rules: [MATCH,DIRECT]\n", encoding="utf-8")

    def tearDown(self):
        gc.collect()
        self.tmp.cleanup()

    @staticmethod
    def write_yaml(path, data):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(yaml.safe_dump(data, allow_unicode=True, sort_keys=False), encoding="utf-8")

    def add_profile(self, identifier, label, config=None):
        selection = json.dumps({"AI 服务": "虚构固定节点"}, ensure_ascii=False)
        with sqlite3.connect(self.app / "database.sqlite") as connection:
            connection.execute('INSERT INTO profiles VALUES(?,?,?,?)', (identifier, label, selection, identifier))
        gc.collect()
        self.write_yaml(self.profile_dir / (str(identifier) + ".yaml"), config or self.config)

    def bind_profile(self, identifier):
        state = self.root / "state" / "deployment.json"
        state.parent.mkdir(parents=True, exist_ok=True)
        state.write_text(json.dumps({"profile_id": identifier}), encoding="utf-8")

    def database_rows(self):
        connection = sqlite3.connect(self.app / "database.sqlite")
        try:
            return connection.execute('SELECT * FROM profiles ORDER BY "order"').fetchall()
        finally:
            connection.close()

    def cache_target(self, identifier, name, provider, section="proxy-providers"):
        url = provider.get("url", "")
        identity = name + "@" + url if url else section + "/" + name
        kind = "proxies" if section == "proxy-providers" else "rules"
        return self.profile_dir / "providers" / str(identifier) / kind / hashlib.md5(identity.encode()).hexdigest()

    def test_unique_project_structure_recognizes_user_renamed_profile_read_only(self):
        self.add_profile(731, "用户自定义的统一代理名称")
        before = self.database_rows()
        result = deployed_profile(self.settings, self.root)
        self.assertEqual(result["id"], 731)
        self.assertEqual(self.database_rows(), before)

    def test_bound_uid_survives_label_change_and_disambiguates_project_copies(self):
        self.add_profile(731, "用户自定义的统一代理名称")
        self.add_profile(732, "另一份虚构项目配置")
        self.bind_profile(731)
        self.assertEqual(deployed_profile(self.settings, self.root)["id"], 731)

    def test_stale_bound_uid_falls_back_to_unique_project_structure(self):
        self.add_profile(731, "用户自定义的统一代理名称")
        self.bind_profile(999)
        self.assertEqual(deployed_profile(self.settings, self.root)["id"], 731)

    def test_known_label_has_priority_over_unbound_structural_copy(self):
        self.add_profile(731, "多机场统一代理")
        self.add_profile(732, "另一份虚构项目配置")
        self.assertEqual(deployed_profile(self.settings, self.root)["id"], 731)

    def test_ambiguous_unbound_project_copies_fail_without_writes(self):
        self.add_profile(731, "第一份虚构项目配置")
        self.add_profile(732, "第二份虚构项目配置")
        before = self.database_rows()
        with self.assertRaises(LocalError):
            deployed_profile(self.settings, self.root)
        self.assertEqual(self.database_rows(), before)

    def test_regular_provider_profile_is_not_mistaken_for_project(self):
        ordinary = copy.deepcopy(self.config)
        ordinary["proxy-groups"] = [{"name": "ordinary group", "type": "select", "proxies": ["DIRECT"]}]
        self.add_profile(731, "普通虚构配置", ordinary)
        with self.assertRaises(LocalError):
            deployed_profile(self.settings, self.root)

    def test_publish_renamed_profile_preserves_database_other_profile_and_stages_missing_file_cache(self):
        self.add_profile(731, "用户自定义的统一代理名称")
        old = self.profile_dir / "731.yaml"
        old_bytes = old.read_bytes()
        before = self.database_rows()
        other_bytes = self.other_profile.read_bytes()
        changed = copy.deepcopy(self.config)
        changed["rules"] = ["MATCH,REJECT"]
        self.write_yaml(self.generated, changed)
        result = publish(self.root, self.settings, self.generated)
        self.assertTrue(result["published"])
        self.assertEqual(self.database_rows(), before)
        self.assertEqual(self.other_profile.read_bytes(), other_bytes)
        self.assertEqual(old.read_bytes(), self.generated.read_bytes())
        state = json.loads((self.root / "state" / "deployment.json").read_text(encoding="utf-8"))
        self.assertEqual(state["profile_id"], 731)
        self.assertEqual((Path(state["backup"]) / "profile.yaml").read_bytes(), old_bytes)
        target = self.cache_target(731, "fictional-provider", changed["proxy-providers"]["fictional-provider"])
        self.assertEqual(target.read_bytes(), self.source_cache.read_bytes())

    def test_existing_http_runtime_cache_is_preserved_while_file_cache_is_replaced(self):
        self.add_profile(731, "多机场统一代理")
        changed = copy.deepcopy(self.config)
        http_provider = {"type": "http", "path": self.source_cache.as_posix(),
                         "url": "https://fictional.invalid/subscription?token=fictional-token", "interval": 3600}
        changed["proxy-providers"]["fictional-http"] = http_provider
        self.write_yaml(self.generated, changed)
        http_target = self.cache_target(731, "fictional-http", http_provider)
        http_target.parent.mkdir(parents=True, exist_ok=True)
        original_http = b"proxies: []\n# fictional last valid HTTP cache\n"
        http_target.write_bytes(original_http)
        count = stage_provider_cache(self.settings, self.generated, 731)
        self.assertEqual(count, 2)
        self.assertEqual(http_target.read_bytes(), original_http)
        file_target = self.cache_target(731, "fictional-provider", changed["proxy-providers"]["fictional-provider"])
        self.assertEqual(file_target.read_bytes(), self.source_cache.read_bytes())

    def region_fixture(self):
        self.write_yaml(self.source_cache, {"proxies": [{"name": "fictional-jp-node", "type": "socks5",
                                                         "server": "127.0.0.1", "port": 9}]})
        data = copy.deepcopy(self.config)
        data["proxy-groups"] = [
            {"name": "日本", "type": "select", "proxies": ["日本自动"], "use": ["fictional-provider"]},
            {"name": "日本自动", "type": "url-test", "use": ["fictional-provider"]},
        ]
        return data

    def test_region_loading_rejects_empty_actual_groups_when_file_has_one_candidate(self):
        data = self.region_fixture()
        actual = {"proxies": [{"name": "日本", "all": ["日本自动"]}, {"name": "日本自动", "all": []}]}
        output = io.StringIO()
        with contextlib.redirect_stdout(output), contextlib.redirect_stderr(output):
            with self.assertRaisesRegex(LocalError, "^core_region_candidates_missing$"):
                region_loading_report(data, actual)
        self.assertEqual(output.getvalue(), "")

    def test_region_loading_returns_only_counts_when_parent_and_auto_candidates_match(self):
        data = self.region_fixture()
        actual = {"proxies": {"日本": {"all": ["日本自动", "fictional-jp-node"]},
                              "日本自动": {"all": ["fictional-jp-node"]}}}
        output = io.StringIO()
        with contextlib.redirect_stdout(output), contextlib.redirect_stderr(output):
            report = region_loading_report(data, actual)
        self.assertEqual(report, {"日本": {"expected_nodes": 1, "manual_nodes": 1,
                                         "automatic_nodes": 1, "same_candidates": True}})
        self.assertEqual(output.getvalue(), "")
        self.assertNotIn("fictional-jp-node", json.dumps(report))
        self.assertNotIn("127.0.0.1", json.dumps(report))

    def test_publish_migrates_old_group_keys_and_business_values_and_prefers_existing_new_key(self):
        self.add_profile(731, "多机场统一代理")
        config = copy.deepcopy(self.config)
        config["x-flclash-unified"] = {"group-aliases": {"日本单跳代理": "日本"}}
        self.write_yaml(self.source_cache, {"proxies": [
            {"name": name, "type": "socks5", "server": "192.0.2.10", "port": 1080}
            for name in ("fictional-jp-fixed", "fictional-preferred-new-key", "fictional-google-fixed")]})
        groups = {group["name"]: group for group in config["proxy-groups"]}
        groups["日本"].update(use=["fictional-provider"], filter="^fictional-")
        groups["AI 服务"]["proxies"] = ["日本", "REJECT"]
        config["proxy-groups"].append({"name": "Google 服务", "type": "select",
                                        "use": ["fictional-provider"], "filter": "^fictional-google-"})
        self.write_yaml(self.generated, config)
        for existing_new_key in (False, True):
            with self.subTest(existing_new_key=existing_new_key):
                selected = {"日本单跳代理": "fictional-jp-fixed", "AI 服务": "日本单跳代理",
                            "Google 服务": "fictional-google-fixed"}
                expected = {"日本": "fictional-jp-fixed", "AI 服务": "日本", "Google 服务": "fictional-google-fixed"}
                if existing_new_key:
                    selected["日本"] = "fictional-preferred-new-key"
                    expected["日本"] = "fictional-preferred-new-key"
                connection = sqlite3.connect(self.app / "database.sqlite")
                try:
                    connection.execute('UPDATE profiles SET selected_map=? WHERE id=731',
                                       (json.dumps(selected, ensure_ascii=False),))
                    connection.commit()
                finally:
                    connection.close()
                publish(self.root, self.settings, self.generated)
                rows = {row[0]: row for row in self.database_rows()}
                self.assertEqual(json.loads(rows[731][2]), expected)
                self.assertEqual(rows[731][1], "多机场统一代理")
                self.assertEqual(rows[17][2], "{}")

    def test_new_layout_recognizes_user_renamed_profile_without_legacy_groups(self):
        config = copy.deepcopy(self.config)
        names = ["统一代理", "全机场手动选择", "固定出口模式", "前置节点选择", "AI 服务",
                 "日本", "美国", "新加坡", "其他", "日本落地", "美国落地", "新加坡落地"]
        config["proxy-groups"] = [{"name": name, "type": "select", "proxies": ["REJECT"]} for name in names]
        self.add_profile(731, "虚构用户新名称", config)
        before = self.database_rows()
        self.assertEqual(deployed_profile(self.settings, self.root)["id"], 731)
        self.assertEqual(self.database_rows(), before)

    def test_region_loading_new_landing_names_keep_parent_and_automatic_pool_checks(self):
        data = self.region_fixture()
        data["proxy-groups"][0].update(name="日本落地", proxies=["日本落地自动"])
        data["proxy-groups"][1]["name"] = "日本落地自动"
        data["x-flclash-unified"] = {"group-aliases": {"日本链式代理": "日本落地", "日本链式自动": "日本落地自动"}}
        actual = {"proxies": {"日本落地": {"all": ["日本落地自动", "fictional-jp-node"]},
                              "日本落地自动": {"all": ["fictional-jp-node"]}}}
        self.assertEqual(region_loading_report(data, actual), {"日本落地": {
            "expected_nodes": 1, "manual_nodes": 1, "automatic_nodes": 1, "same_candidates": True}})
        actual["proxies"]["日本落地自动"]["all"] = []
        with self.assertRaisesRegex(LocalError, "^core_region_candidates_missing$"):
            region_loading_report(data, actual)

    def test_many_to_one_aliases_drop_self_selection_and_prefer_valid_current_key(self):
        config = copy.deepcopy(self.config)
        self.write_yaml(self.source_cache, {"proxies": [
            {"name": name, "type": "socks5", "server": "192.0.2.10", "port": 1080}
            for name in ("fictional-other-node", "fictional-preferred-other")]})
        config["proxy-groups"] = [
            {"name": "其他", "type": "select", "proxies": ["其他自动", "REJECT"], "use": ["fictional-provider"], "filter": "^fictional-"},
            {"name": "其他自动", "type": "url-test", "use": ["fictional-provider"], "filter": "^fictional-"},
            {"name": "日本落地", "type": "select", "proxies": ["REJECT"]},
            {"name": "AI 服务", "type": "select", "proxies": ["其他", "日本落地", "REJECT"]}]
        config["x-flclash-unified"] = {"group-aliases": {
            "香港": "其他", "欧洲": "其他", "地区待确认": "其他",
            "日本链式代理": "日本落地", "日本落地节点选择": "日本落地"}}
        selected = {"香港": "地区待确认", "欧洲": "fictional-other-node",
                    "其他": "fictional-preferred-other", "日本链式代理": "日本落地节点选择", "AI 服务": "香港"}
        migrated = migrate_selected_map(selected, config, self.generated)
        self.assertEqual(migrated, {"其他": "fictional-preferred-other", "AI 服务": "其他"})
        self.assertFalse(any(key == value for key, value in migrated.items()))
        selected["其他"] = "fictional-stale-node"
        self.assertEqual(migrate_selected_map(selected, config, self.generated), {"其他": "fictional-other-node", "AI 服务": "其他"})

    def test_alias_migration_keeps_filtered_new_http_nodes_and_provider_overrides(self):
        config = copy.deepcopy(self.config)
        self.write_yaml(self.source_cache, {"proxies": [{"name": "cached", "type": "socks5", "server": "192.0.2.10", "port": 1080}]})
        config["proxy-providers"]["fictional-provider"]["override"] = {"additional-prefix": "prefix-", "additional-suffix": "-suffix"}
        config["proxy-providers"]["fictional-http"] = {"type": "http", "path": str(self.root / "absent-fictional-cache.yaml")}
        config["proxy-groups"] = [{"name": "其他", "type": "select", "use": ["fictional-provider", "fictional-http"],
                                   "filter": "^(?:prefix-|new-)", "exclude-filter": "blocked"}]
        config["x-flclash-unified"] = {"group-aliases": {"香港": "其他"}}
        for value in ("prefix-cached-suffix", "new-fresh-node"):
            self.assertEqual(migrate_selected_map({"香港": value}, config, self.generated), {"其他": value})
        self.assertEqual(migrate_selected_map({"香港": "new-blocked-node"}, config, self.generated), {})
        self.assertEqual(migrate_selected_map({"香港": "unmatched-node"}, config, self.generated), {})
        config["proxy-groups"].append({"name": "new-group", "type": "select", "proxies": ["REJECT"]})
        self.assertEqual(migrate_selected_map({"香港": "new-group"}, config, self.generated), {})

    def test_publish_deployment_write_failure_restores_profile_caches_database_and_state_privately(self):
        self.add_profile(731, "多机场统一代理")
        self.bind_profile(731)
        selected = {"日本单跳代理": "fictional-fixed", "AI 服务": "日本单跳代理"}
        connection = sqlite3.connect(self.app / "database.sqlite")
        try:
            connection.execute('UPDATE profiles SET selected_map=? WHERE id=731',
                               (json.dumps(selected, ensure_ascii=False),))
            connection.commit()
        finally:
            connection.close()
        changed = copy.deepcopy(self.config)
        changed["rules"] = ["MATCH,REJECT"]
        changed["x-flclash-unified"] = {"group-aliases": {"日本单跳代理": "日本"}}
        second_source = self.source_cache.parent / "fictional-new-provider.yaml"
        second_source.write_bytes(b"proxies: []\n# fictional new provider\n")
        changed["proxy-providers"]["fictional-second"] = {"type": "file", "path": second_source.as_posix()}
        self.write_yaml(self.generated, changed)
        cache = self.cache_target(731, "fictional-provider", changed["proxy-providers"]["fictional-provider"])
        cache.parent.mkdir(parents=True)
        cache.write_bytes(b"proxies: []\n# fictional previous cache\n")
        new_cache = self.cache_target(731, "fictional-second", changed["proxy-providers"]["fictional-second"])
        before_files = {p.relative_to(self.app): p.read_bytes() for p in self.app.rglob("*")
                        if p.is_file() and p.name != "database.sqlite"}
        before_rows = self.database_rows()
        deployment = self.root / "state" / "deployment.json"
        before_state = deployment.read_bytes()
        original_atomic = client._atomic_bytes
        injected = []

        def failing_first_deployment_write(path, content):
            if path == deployment and not injected:
                injected.append(True)
                raise OSError("fictional private failure text must stay local")
            return original_atomic(path, content)

        output = io.StringIO()
        with patch("client._atomic_bytes", side_effect=failing_first_deployment_write):
            with contextlib.redirect_stdout(output), contextlib.redirect_stderr(output):
                with self.assertRaisesRegex(LocalError, "^flclash_publish_failed$") as error:
                    publish(self.root, self.settings, self.generated)
        self.assertTrue(injected)
        self.assertTrue(error.exception.__suppress_context__)
        self.assertEqual(output.getvalue(), "")
        self.assertEqual(deployment.read_bytes(), before_state)
        self.assertEqual(self.database_rows(), before_rows)
        after_files = {p.relative_to(self.app): p.read_bytes() for p in self.app.rglob("*")
                       if p.is_file() and p.name != "database.sqlite"}
        self.assertEqual(after_files, before_files)
        self.assertFalse(new_cache.exists())

    def test_missing_second_file_provider_is_rejected_before_any_cache_profile_or_database_write(self):
        self.add_profile(731, "多机场统一代理")
        self.bind_profile(731)
        changed = copy.deepcopy(self.config)
        changed["rules"] = ["MATCH,REJECT"]
        changed["proxy-providers"]["fictional-missing"] = {
            "type": "file", "path": (self.source_cache.parent / "fictional-missing.yaml").as_posix()}
        self.write_yaml(self.generated, changed)
        cache = self.cache_target(731, "fictional-provider", changed["proxy-providers"]["fictional-provider"])
        cache.parent.mkdir(parents=True)
        cache.write_bytes(b"proxies: []\n# fictional previous cache\n")
        before_files = {p.relative_to(self.app): p.read_bytes() for p in self.app.rglob("*") if p.is_file()}
        before_rows = self.database_rows()
        deployment = self.root / "state" / "deployment.json"
        before_state = deployment.read_bytes()
        output = io.StringIO()
        with contextlib.redirect_stdout(output), contextlib.redirect_stderr(output):
            with self.assertRaisesRegex(LocalError, "^flclash_provider_source_missing$"):
                publish(self.root, self.settings, self.generated)
        self.assertEqual(output.getvalue(), "")
        self.assertEqual(deployment.read_bytes(), before_state)
        self.assertEqual(self.database_rows(), before_rows)
        after_files = {p.relative_to(self.app): p.read_bytes() for p in self.app.rglob("*") if p.is_file()}
        self.assertEqual(after_files, before_files)
        self.assertFalse((self.root / "backups").exists())


if __name__ == "__main__":
    unittest.main()
