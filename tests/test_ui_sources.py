"""Synthetic source transition and encrypted storage checks; never use real profiles."""
import copy
from contextlib import closing
import json
import os
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest.mock import patch

import requests
import yaml

from proxy_config.discovery import discover_clients, import_profiles
from proxy_config.source_manager import (add_source, edit_source, public_nodes,
                                         public_sources, refresh_records, remove_source,
                                         set_override, update_sources)
from proxy_config.storage import StorageError, Vault


def node(name="日本 01", server="jp.example.invalid", password="fictional-password"):
    return {"name": name, "type": "ss", "server": server, "port": 443,
            "cipher": "aes-128-gcm", "password": password}


def workspace():
    return {"sources": [], "records": [], "groups": [], "overrides": {}, "settings": {}}


class SourceTests(unittest.TestCase):
    def seed(self):
        state = workspace()
        sid = add_source(state, {"name": "虚构机场", "kind": "node", "node": node()})
        self.assertEqual(0, update_sources(state)["failed"])
        return state, sid

    def test_fixed_ids_survive_new_deleted_rename_and_credentials(self):
        state, sid = self.seed()
        original_id = state["records"][0]["id"]
        state["groups"] = [{"mode": "fixed", "node_ids": [original_id]}]
        edit_source(state, sid, {"node": node(name="日本 新名称", password="fictional-changed")})
        state["records"][0]["verification"] = {"chain_compatible": True}
        report = update_sources(state)
        self.assertEqual(original_id, state["records"][0]["id"])
        self.assertEqual({}, state["records"][0]["verification"])
        self.assertEqual(1, report["sources"][0]["changes"]["changed"])
        self.assertEqual([original_id], state["groups"][0]["node_ids"])
        edit_source(state, sid, {"payload": {"proxies": [node(), node("美国 01", "us.example.invalid")]}})
        update_sources(state)
        self.assertEqual(2, len(state["records"]))
        self.assertEqual([original_id], state["groups"][0]["node_ids"])

    def test_failure_retains_last_good_payload_and_records(self):
        state, sid = self.seed()
        edit_source(state, sid, {"kind": "url", "url": "https://fictional.example.invalid/sub?token=secret-synthetic"})
        payload = copy.deepcopy(state["sources"][0]["payload"])
        record_id = state["records"][0]["id"]
        with patch("proxy_config.source_manager._fetch", side_effect=requests.Timeout("secret-synthetic")):
            report = update_sources(state)
        self.assertEqual("stale", state["sources"][0]["status"])
        self.assertEqual(payload, state["sources"][0]["payload"])
        self.assertEqual(record_id, state["records"][0]["id"])
        self.assertNotIn("secret-synthetic", json.dumps(report))

    def test_disabled_source_keeps_ids_and_can_be_reenabled(self):
        state, sid = self.seed()
        node_id = state["records"][0]["id"]
        edit_source(state, sid, {"enabled": False})
        self.assertEqual("disabled", update_sources(state)["sources"][0]["status"])
        self.assertFalse(public_nodes(state)[0]["enabled"])
        edit_source(state, sid, {"enabled": True})
        update_sources(state)
        self.assertEqual(node_id, state["records"][0]["id"])
        self.assertTrue(public_nodes(state)[0]["enabled"])

    def test_manual_exclusion_is_restorable_and_persistent(self):
        state, _ = self.seed()
        node_id = state["records"][0]["id"]
        set_override(state, node_id, {"exclude": True, "name": "我的出口", "region": "US"})
        update_sources(state)
        self.assertEqual(1, len(public_nodes(state)))
        self.assertFalse(public_nodes(state)[0]["enabled"])
        self.assertEqual("US", public_nodes(state)[0]["region"])
        set_override(state, node_id, {"exclude": False})
        refresh_records(state)
        self.assertTrue(public_nodes(state)[0]["enabled"])
        self.assertEqual(node_id, state["records"][0]["id"])

    def test_same_name_different_sources_and_invalid_notices(self):
        state, _ = self.seed()
        add_source(state, {"name": "虚构机场乙", "kind": "node", "payload": {"proxies": [node(), node("剩余流量:100GB")]}})
        update_sources(state)
        self.assertEqual(2, len(state["records"]))
        self.assertEqual(2, len({record["id"] for record in state["records"]}))
        self.assertEqual(1, state["sources"][1]["excluded_count"])

    def test_provider_native_dependency_is_closed_and_retained(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "front.yaml").write_text(yaml.safe_dump({"proxies": [node("前置", "front.example.invalid")]}), encoding="utf-8")
            landing = node("日本落地", "landing.example.invalid")
            landing["dialer-proxy"] = "机场前置组"
            payload = {"proxies": [landing], "proxy-providers": {"前置源": {"type": "file", "path": "front.yaml"}},
                       "proxy-groups": [{"name": "机场前置组", "type": "select", "use": ["前置源"]}]}
            path = root / "source.yaml"
            path.write_text(yaml.safe_dump(payload, allow_unicode=True), encoding="utf-8")
            state = workspace()
            add_source(state, {"name": "原生机场", "kind": "file", "path": str(path)})
            self.assertEqual(0, update_sources(state)["failed"])
            self.assertEqual(1, state["sources"][0]["topology"]["supported"])
            self.assertIn("前置源", state["sources"][0]["provider_payloads"])
            native = next(record for record in state["records"] if record.get("native_chain"))
            self.assertEqual("机场前置组", native["proxy"]["dialer-proxy"])
            self.assertFalse(native["single"])

    def test_public_views_do_not_contain_parameters(self):
        state, sid = self.seed()
        edit_source(state, sid, {"kind": "url", "url": "https://fictional.example.invalid/token-secret"})
        public = json.dumps([public_sources(state), public_nodes(state)], ensure_ascii=False)
        for value in ("fictional-password", "token-secret", "jp.example.invalid", '"proxy"'):
            self.assertNotIn(value, public)

    def test_remove_keeps_fixed_selection_for_missing_node_warning(self):
        state, sid = self.seed()
        node_id = state["records"][0]["id"]
        state["groups"] = [{"mode": "fixed", "node_ids": [node_id]}]
        remove_source(state, sid)
        self.assertEqual([], state["records"])
        self.assertEqual([node_id], state["groups"][0]["node_ids"])

    def test_ui_node_payload_edit_is_applied_without_recursive_cache_growth(self):
        state, sid = self.seed()
        edit_source(state, sid, {"payload": {"proxies": [node("美国新节点", "new.example.invalid")]}})
        update_sources(state)
        self.assertEqual("US", state["records"][0]["region"])
        size = len(json.dumps(state))
        update_sources(state)
        update_sources(state)
        self.assertLess(abs(len(json.dumps(state)) - size), 100)

    def test_provider_overrides_keep_dialer_and_names_and_failures_keep_cache(self):
        state = workspace()
        source_id = add_source(state, {"name": "虚构覆盖机场", "kind": "node", "payload": {
            "proxies": [node("机场前置", "front.example.invalid")],
            "proxy-providers": {"落地": {"type": "inline", "payload": [node("日本落地", "land.example.invalid")],
                 "override": {"additional-prefix": "前缀·", "additional-suffix": "·后缀", "dialer-proxy": "机场前置"}}},
            "proxy-groups": [{"name": "原生落地", "type": "select", "use": ["落地"]}]}})
        self.assertEqual(0, update_sources(state)["failed"])
        source = state["sources"][0]
        native = next(record for record in state["records"] if record.get("native_chain"))
        self.assertEqual("前缀·日本落地·后缀", native["original_name"])
        self.assertEqual("机场前置", native["proxy"]["dialer-proxy"])
        self.assertTrue(source["payload"]["source-providers-resolved"])
        before = copy.deepcopy(source["payload"])
        invalid = copy.deepcopy(source["original_payload"])
        invalid["proxy-providers"]["落地"]["override"]["proxy-name"] = [{"pattern": "x", "target": "y"}]
        edit_source(state, source_id, {"payload": invalid})
        report = update_sources(state)
        self.assertEqual(1, report["failed"])
        self.assertEqual("native_provider_expression_unsupported", source["error"])
        self.assertEqual(before, source["payload"])
        self.assertEqual("前缀·日本落地·后缀", next(r for r in state["records"] if r.get("native_chain"))["original_name"])


class DiscoveryTests(unittest.TestCase):
    def test_both_clients_readonly_selected_import_and_dedup(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            flclash = root / "flclash"
            verge = root / "verge"
            for home in (flclash, verge):
                (home / "profiles").mkdir(parents=True)
            with closing(sqlite3.connect(flclash / "database.sqlite")) as connection:
                connection.execute("CREATE TABLE profiles (id TEXT, type TEXT, label TEXT, url TEXT)")
                connection.execute("INSERT INTO profiles VALUES ('one','url','虚构甲','https://fictional.example.invalid/sub')")
                connection.commit()
            (flclash / "profiles/one.yaml").write_text(yaml.safe_dump({"proxies": [node()]}), encoding="utf-8")
            (verge / "profiles.yaml").write_text(yaml.safe_dump({"items": [{"uid": "two", "type": "local", "name": "虚构乙", "file": "two.yaml"}]}), encoding="utf-8")
            (verge / "profiles/two.yaml").write_text(yaml.safe_dump({"proxies": [node("美国 01", "us.example.invalid")]}), encoding="utf-8")
            originals = {p: p.read_bytes() for p in root.rglob("*") if p.is_file()}
            clients = discover_clients({"flclash": str(flclash), "verge": str(verge)})
            self.assertEqual([1, 1], [len(client["profiles"]) for client in clients])
            self.assertNotIn("fictional.example.invalid", json.dumps(clients))
            state = workspace()
            selections = [{"client_id": "flclash", "profile_id": "one"}, {"client_id": "verge", "profile_id": "two"}]
            result = import_profiles(state, selections, clients)
            self.assertEqual(2, result["count"])
            self.assertEqual(2, len(state["records"]))
            self.assertEqual(0, import_profiles(state, selections, clients)["count"])
            self.assertEqual(originals, {p: p.read_bytes() for p in originals})


@unittest.skipUnless(os.name == "nt", "Windows DPAPI integration")
class VaultTests(unittest.TestCase):
    def test_roundtrip_encrypted_and_corruption_does_not_overwrite(self):
        with tempfile.TemporaryDirectory() as directory:
            vault = Vault(directory)
            private = {"secret": "fictional-secret-not-plaintext", "sources": []}
            vault.save(private)
            self.assertEqual(private, vault.load())
            self.assertNotIn(b"fictional-secret-not-plaintext", vault.path.read_bytes())
            vault.path.write_bytes(b"bad-vault")
            with self.assertRaises(StorageError):
                vault.load()
            self.assertEqual(b"bad-vault", vault.path.read_bytes())


if __name__ == "__main__":
    unittest.main()
