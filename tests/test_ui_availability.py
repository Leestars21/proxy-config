"""Fictional availability records exercise compiler filters and table rows."""
import copy
from types import SimpleNamespace
import unittest

from proxy_config.app import App
from proxy_config.compiler import _availability, matching_nodes


def record(node_id, verification):
    return {"id": node_id, "source_id": "fictional", "source_name": "虚构来源",
            "name": "虚构 " + node_id, "original_name": "虚构 " + node_id,
            "region": "JP", "protocol": "SOCKS5", "single": True,
            "proxy": {"type": "socks5", "server": "192.0.2.1", "port": 1080},
            "verification": copy.deepcopy(verification)}


class Variable:
    def __init__(self, value):
        self.value = value

    def get(self):
        return self.value


class Table:
    def __init__(self):
        self.rows = {}

    def selection(self):
        return []

    def get_children(self):
        return list(self.rows)

    def delete(self, *items):
        for item in items:
            self.rows.pop(item, None)

    def insert(self, parent, position, iid, values):
        self.rows[iid] = values

    def exists(self, item):
        return item in self.rows

    def selection_set(self, items):
        pass


class AvailabilityTests(unittest.TestCase):
    def test_explicit_unmeasured_chain_status_precedes_false_compatibility(self):
        node = record("unmeasured", {"chain": False, "chain_compatible": False,
                                     "chain_probe_status": "unmeasured"})
        self.assertEqual(_availability(node, "chain"), "unmeasured")

    def test_legacy_boolean_and_mapping_evidence_keeps_existing_meaning(self):
        cases = [({}, "unmeasured"), ({"chain": True}, "passed"), ({"chain": False}, "failed"),
                 ({"chain_compatible": True}, "passed"), ({"chain_compatible": False}, "failed"),
                 ({"chain": {"status": "passed"}}, "passed"),
                 ({"chain": {"passed": False}}, "failed")]
        for evidence, expected in cases:
            with self.subTest(evidence=evidence):
                self.assertEqual(_availability(record("legacy", evidence), "chain"), expected)

    def test_explicit_failed_chain_remains_failed(self):
        node = record("failed", {"chain": False, "chain_compatible": False,
                                 "chain_probe_status": "failed"})
        self.assertEqual(_availability(node, "chain"), "failed")

    def test_dynamic_unmeasured_filter_includes_incomplete_chain_evidence(self):
        nodes = [record("partial", {"chain": False, "chain_compatible": False,
                                    "chain_probe_status": "unmeasured"}),
                 record("legacy-unmeasured", {}), record("failed", {"chain": False}),
                 record("passed", {"chain_compatible": True})]
        workspace = {"sources": [{"id": "fictional", "enabled": True}], "records": nodes}
        group = {"connection": "chain", "mode": "dynamic", "filter": {"availability": "unmeasured"}}
        self.assertEqual([node["id"] for node in matching_nodes(workspace, group)],
                         ["partial", "legacy-unmeasured"])
        group["filter"]["availability"] = "failed"
        self.assertEqual([node["id"] for node in matching_nodes(workspace, group)], ["failed"])

    def view(self, nodes, status="未检测"):
        filters = {"source": "全部机场", "region": "全部地区", "protocol": "全部协议",
                   "available": status, "line": "全部线路标注"}
        return SimpleNamespace(node_tree=Table(), node_filters={key: Variable(value) for key, value in filters.items()},
            state={"sources": [{"id": "fictional", "enabled": True}], "records": nodes}, search=Variable(""))

    def test_unmeasured_table_filter_finds_any_incomplete_path(self):
        nodes = [record("nothing-tested", {}),
                 record("chain-unmeasured", {"single": True, "chain": False, "chain_compatible": False,
                                             "chain_probe_status": "unmeasured"}),
                 record("single-unmeasured", {"chain": True, "chain_compatible": True}),
                 record("both-failed", {"single": False, "chain": False, "chain_compatible": False}),
                 record("both-passed", {"single": True, "chain": True, "chain_compatible": True}),
                 record("mixed-completed", {"single": False, "chain": True, "chain_compatible": True})]
        view = self.view(nodes)
        App.refresh_nodes(view)
        self.assertEqual(set(view.node_tree.rows), {"nothing-tested", "chain-unmeasured", "single-unmeasured"})
        self.assertEqual(view.node_tree.rows["chain-unmeasured"][6], "未检测")

    def test_unmeasured_chain_without_single_evidence_stays_visible(self):
        node = record("later-node", {"chain": False, "chain_compatible": False,
                                     "chain_probe_status": "unmeasured"})
        view = self.view([node])
        App.refresh_nodes(view)
        self.assertIn("later-node", view.node_tree.rows)
        self.assertEqual(view.node_tree.rows["later-node"][5:7], ("未检测", "未检测"))

    def test_all_statuses_table_preserves_failed_rows_and_labels(self):
        node = record("failed", {"single": False, "chain_compatible": False,
                                "chain_probe_status": "failed"})
        view = self.view([node], "全部状态")
        App.refresh_nodes(view)
        self.assertEqual(view.node_tree.rows["failed"][5:7], ("失败", "失败"))


if __name__ == "__main__":
    unittest.main()
