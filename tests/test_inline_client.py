"""Fictional inline/file candidate reports and saved-selection migration."""
import copy
from pathlib import Path
import sys
import tempfile
import unittest

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from client import LocalError, migrate_selected_map, region_loading_report


def fictional_node(name, **extra):
    return {"name": name, "type": "socks5", "server": "192.0.2.10", "port": 1080, **extra}


def configuration(providers, label="日本", pattern="^fictional-jp-", explicit=(), top_level=()):
    automatic = label + "自动"
    groups = [
        {"name": label, "type": "select", "proxies": [automatic, *explicit],
         "use": list(providers), "filter": pattern},
        {"name": automatic, "type": "url-test", "proxies": list(explicit),
         "use": list(providers), "filter": pattern},
    ]
    return {"proxies": list(top_level), "proxy-providers": providers, "proxy-groups": groups}


def loaded_candidates(parent, automatic=None, label="日本"):
    automatic = parent if automatic is None else automatic
    return {"proxies": {
        label: {"all": [label + "自动", *parent]},
        label + "自动": {"all": list(automatic)},
    }}


class InlineClientTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.directory = Path(self.temporary.name)
        self.config_path = self.directory / "fictional-config.yaml"

    def tearDown(self):
        self.temporary.cleanup()

    def file_provider(self, name, nodes, **extra):
        path = self.directory / (name + ".yaml")
        path.write_text(yaml.safe_dump({"proxies": nodes}), encoding="utf-8")
        return {"type": "file", "path": path.as_posix(), **extra}

    def assert_complete(self, data, candidates, label="日本"):
        original = copy.deepcopy(data)
        report = region_loading_report(data, loaded_candidates(candidates, label=label))
        self.assertEqual(report, {label: {
            "expected_nodes": len(candidates), "manual_nodes": len(candidates),
            "automatic_nodes": len(candidates), "same_candidates": True,
        }})
        self.assertEqual(data, original)

    def test_inline_payload_matches_parent_and_automatic_without_truncation(self):
        candidates = ["fictional-jp-" + str(index) for index in range(43)]
        nodes = [fictional_node(name) for name in candidates]
        nodes.append(fictional_node("fictional-us-filtered"))
        data = configuration({"fictional-inline": {"type": "inline", "payload": nodes}})
        self.assert_complete(data, candidates)

    def test_empty_inline_runtime_pool_cannot_pass(self):
        data = configuration({"fictional-inline": {
            "type": "inline", "payload": [fictional_node("fictional-jp-one")],
        }})
        actual = loaded_candidates([])
        report = region_loading_report(data, actual, strict=False)
        self.assertEqual(report["日本"], {
            "expected_nodes": 1, "manual_nodes": 0, "automatic_nodes": 0,
            "same_candidates": False,
        })
        with self.assertRaisesRegex(LocalError, "^core_region_candidates_missing$"):
            region_loading_report(data, actual)

    def test_parent_and_automatic_must_both_have_the_complete_inline_pool(self):
        data = configuration({"fictional-inline": {
            "type": "inline", "payload": [fictional_node("fictional-jp-one")],
        }})
        for parent, automatic in [([], ["fictional-jp-one"]), (["fictional-jp-one"], [])]:
            with self.subTest(parent_complete=bool(parent), automatic_complete=bool(automatic)):
                actual = loaded_candidates(parent, automatic)
                self.assertFalse(region_loading_report(data, actual, strict=False)["日本"]["same_candidates"])
                with self.assertRaisesRegex(LocalError, "^core_region_candidates_missing$"):
                    region_loading_report(data, actual)

    def test_matching_counts_do_not_accept_a_different_node(self):
        data = configuration({"fictional-inline": {
            "type": "inline", "payload": [fictional_node("fictional-jp-one")],
        }})
        report = region_loading_report(data, loaded_candidates(["fictional-jp-wrong"]), strict=False)
        self.assertEqual(report["日本"]["expected_nodes"], 1)
        self.assertEqual(report["日本"]["manual_nodes"], 1)
        self.assertEqual(report["日本"]["automatic_nodes"], 1)
        self.assertFalse(report["日本"]["same_candidates"])

    def test_file_proxies_keep_existing_filtered_candidate_semantics(self):
        names = ["fictional-jp-one", "fictional-jp-two"]
        provider = self.file_provider("fictional-file", [
            *(fictional_node(name) for name in names), fictional_node("fictional-us-filtered"),
        ])
        self.assert_complete(configuration({"fictional-file": provider}), names)

    def test_explicit_top_level_nodes_are_counted_without_provider_dependencies(self):
        names = ["fictional-jp-one", "fictional-jp-two"]
        data = configuration({}, explicit=names, top_level=[fictional_node(name) for name in names])
        self.assert_complete(data, names)

    def test_explicit_top_level_reference_is_kept_outside_provider_filter(self):
        name = "fictional-custom-exit"
        data = configuration({}, explicit=[name, "DIRECT", "REJECT"],
                             top_level=[fictional_node(name), fictional_node("fictional-jp-unused")])
        actual = loaded_candidates([name, "DIRECT", "REJECT"])
        report = region_loading_report(data, actual)
        self.assertEqual(report["日本"], {
            "expected_nodes": 1, "manual_nodes": 1, "automatic_nodes": 1,
            "same_candidates": True,
        })

    def test_inline_file_and_explicit_candidates_form_one_deduplicated_pool(self):
        file = self.file_provider("fictional-file", [
            fictional_node("fictional-jp-shared"), fictional_node("fictional-jp-file"),
        ])
        data = configuration({
            "fictional-inline": {"type": "inline", "payload": [fictional_node("fictional-jp-shared")]},
            "fictional-file": file,
        }, explicit=["fictional-jp-top"], top_level=[fictional_node("fictional-jp-top")])
        self.assert_complete(data, ["fictional-jp-shared", "fictional-jp-file", "fictional-jp-top"])

    def test_native_and_chain_overrides_apply_prefix_and_suffix_for_inline_and_file(self):
        for label, suffix in [("日本", "-native"), ("日本落地", "-chain")]:
            for kind in ("inline", "file"):
                with self.subTest(label=label, kind=kind):
                    nodes = [fictional_node("fictional-jp-one", **{"dialer-proxy": "fictional-original-front"})]
                    override = {"additional-prefix": "native-", "additional-suffix": suffix,
                                "dialer-proxy": "fictional-front"}
                    provider = ({"type": "inline", "payload": nodes, "override": override}
                                if kind == "inline" else self.file_provider("fictional-file", nodes, override=override))
                    data = configuration({"fictional-provider": provider}, label=label,
                                         pattern="^native-fictional-jp-.*" + suffix + "$")
                    self.assert_complete(data, ["native-fictional-jp-one" + suffix], label=label)

    def test_inline_provider_exclude_filter_is_applied_to_effective_names(self):
        data = configuration({"fictional-inline": {
            "type": "inline", "payload": [fictional_node("one"), fictional_node("blocked")],
            "override": {"additional-prefix": "fictional-jp-", "additional-suffix": "-suffix"},
        }})
        for group in data["proxy-groups"]:
            group["exclude-filter"] = "blocked"
        self.assert_complete(data, ["fictional-jp-one-suffix"])

    def test_saved_inline_node_selection_survives_old_group_alias(self):
        data = configuration({"fictional-inline": {
            "type": "inline", "payload": [fictional_node("fictional-jp-one")],
        }})
        data["x-flclash-unified"] = {"group-aliases": {"日本单跳代理": "日本"}}
        original = copy.deepcopy(data)
        migrated = migrate_selected_map({"日本单跳代理": "fictional-jp-one"}, data, self.config_path)
        self.assertEqual(migrated, {"日本": "fictional-jp-one"})
        self.assertEqual(migrate_selected_map({"日本单跳代理": "日本自动"}, data, self.config_path),
                         {"日本": "日本自动"})
        self.assertEqual(data, original)

    def test_saved_inline_selection_uses_provider_prefix_suffix_and_exclusions(self):
        data = configuration({"fictional-inline": {
            "type": "inline", "payload": [fictional_node("one"), fictional_node("blocked")],
            "override": {"additional-prefix": "fictional-jp-", "additional-suffix": "-chain",
                         "dialer-proxy": "fictional-front"},
        }}, label="日本落地")
        for group in data["proxy-groups"]:
            group["exclude-filter"] = "blocked"
        data["x-flclash-unified"] = {"group-aliases": {"日本链式代理": "日本落地"}}
        self.assertEqual(migrate_selected_map({"日本链式代理": "fictional-jp-one-chain"}, data, self.config_path),
                         {"日本落地": "fictional-jp-one-chain"})
        for name in ("one", "fictional-jp-blocked-chain", "fictional-jp-absent-chain"):
            with self.subTest(selection=name):
                self.assertEqual(migrate_selected_map({"日本链式代理": name}, data, self.config_path), {})

    def test_saved_file_selection_still_resolves_relative_cache_path(self):
        provider = self.file_provider("fictional-file", [fictional_node("fictional-jp-one")])
        provider["path"] = Path(provider["path"]).relative_to(self.directory).as_posix()
        data = configuration({"fictional-file": provider})
        data["x-flclash-unified"] = {"group-aliases": {"日本单跳代理": "日本"}}
        self.assertEqual(migrate_selected_map({"日本单跳代理": "fictional-jp-one"}, data, self.config_path),
                         {"日本": "fictional-jp-one"})

    def test_saved_http_dynamic_node_need_not_exist_in_last_file_snapshot(self):
        data = configuration({"fictional-http": {
            "type": "http", "path": str(self.directory / "missing-fictional-cache.yaml"),
            "url": "https://fictional.invalid/subscription", "interval": 3600,
        }})
        for group in data["proxy-groups"]:
            group["exclude-filter"] = "blocked"
        data["proxy-groups"].append({"name": "fictional-unreferenced-group", "type": "select",
                                     "proxies": ["REJECT"]})
        data["x-flclash-unified"] = {"group-aliases": {"日本单跳代理": "日本"}}
        self.assertEqual(migrate_selected_map({"日本单跳代理": "fictional-jp-new"}, data, self.config_path),
                         {"日本": "fictional-jp-new"})
        for name in ("fictional-jp-blocked", "fictional-us-new", "fictional-unreferenced-group"):
            with self.subTest(selection=name):
                self.assertEqual(migrate_selected_map({"日本单跳代理": name}, data, self.config_path), {})

    def test_saved_top_level_selection_survives_without_providers(self):
        data = configuration({}, explicit=["fictional-custom-exit"],
                             top_level=[fictional_node("fictional-custom-exit")])
        data["x-flclash-unified"] = {"group-aliases": {"日本单跳代理": "日本"}}
        self.assertEqual(migrate_selected_map({"日本单跳代理": "fictional-custom-exit"}, data, self.config_path),
                         {"日本": "fictional-custom-exit"})

    def test_existing_valid_current_inline_selection_has_priority_over_alias(self):
        names = ["fictional-jp-current", "fictional-jp-old"]
        data = configuration({"fictional-inline": {
            "type": "inline", "payload": [fictional_node(name) for name in names],
        }})
        data["x-flclash-unified"] = {"group-aliases": {"日本单跳代理": "日本"}}
        selected = {"日本单跳代理": "fictional-jp-old", "日本": "fictional-jp-current"}
        self.assertEqual(migrate_selected_map(selected, data, self.config_path), {"日本": "fictional-jp-current"})


if __name__ == "__main__":
    unittest.main()
