"""Fictional probe evidence state transitions; never contact real endpoints."""
from __future__ import annotations

import copy
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from proxy_config.model import default_workspace, group
from proxy_config.compiler import node_signature, compile_workspace
from proxy_config import probe
from node_engine import normalize_source


class ProbeTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        self.exe = self.root / "fictional-mihomo.exe"
        self.exe.write_bytes(b"not-a-real-executable")
        self.workspace = default_workspace()
        for source_id, region in (("front", "HK"), ("landing", "JP")):
            source = {"id": source_id, "name": "fictional-" + source_id, "enabled": True,
                      "kind": "node", "payload": {"proxies": [{"name": region + " fictional",
                          "type": "socks5", "server": "192.0.2.1" if source_id == "front" else "192.0.2.2",
                          "port": 1080}]}}
            self.workspace["sources"].append(source)
            records, _ = normalize_source(source, source["payload"], [], {})
            self.workspace["records"].extend(records)
        self.front, self.landing = self.workspace["records"]
        self.workspace["groups"] = [group("前置节点", "url-test", filter={"sources": ["front"]}),
                                    group("日本链式", connection="chain", filter={"regions": ["JP"]})]
        self.workspace["businesses"] = [{"id": "b", "name": "fictional-business", "enabled": True,
                                        "policy": "日本链式", "rules": ["MATCH"]}]
        self.version = subprocess.CompletedProcess([str(self.exe), "-v"], 0, b"Mihomo Meta v1.0", b"")

    def tearDown(self):
        self.temporary.cleanup()

    def call(self, measure, limit=12, **options):
        with patch.object(probe.subprocess, "run", return_value=self.version), \
             patch.object(probe, "_measure_route", side_effect=measure):
            return probe.probe_workspace(self.workspace, self.exe, limit=limit, **options)

    def add_landings(self, count):
        for index in range(2, count + 1):
            record = copy.deepcopy(self.landing)
            record.update(id=f"fictional-landing-{index}", name=f"日本 fictional {index}",
                          connection_hash=f"fictional-connection-{index}",
                          endpoint_hash=f"fictional-endpoint-{index}", verification={})
            record["proxy"].update(name=record["name"], port=1080 + index)
            self.workspace["records"].append(record)

    def passed(self, *args):
        return {"passed": True, "exit_region": "JP", "duration_ms": 80,
                "route_confirmed": True, "route_evidence": "isolated_complete_path"}

    def test_full_single_and_custom_path_have_separate_signature_evidence(self):
        result = self.call(self.passed)
        verification = self.landing["verification"]
        self.assertEqual(result["attempted"], 2)
        self.assertEqual(result["single_passed"], 1)
        self.assertEqual(result["chain_passed"], 1)
        self.assertTrue(verification["single"])
        self.assertTrue(verification["chain_compatible"])
        path = verification["chain_paths"][self.front["id"]]
        self.assertEqual(path["front_signature"], node_signature(self.front))
        self.assertEqual(path["landing_signature"], node_signature(self.landing))
        self.assertEqual(path["route_evidence"], "isolated_complete_path")
        compiled = compile_workspace(self.workspace, self.root / "compiled")
        self.assertEqual(compiled["summary"]["custom_chain_instances"], 1)
        self.assertFalse(result["client_selection_changed"])

    def test_wrong_exit_region_never_approves_chain(self):
        def wrong(*args):
            return dict(self.passed(), exit_region="US")
        result = self.call(wrong)
        self.assertEqual(result["eligible_chain_nodes"], 0)
        self.assertFalse(self.landing["verification"]["chain_compatible"])
        self.assertFalse(self.landing["verification"]["chain_paths"][self.front["id"]]["compatible"])

    def test_region_correction_rechecks_cached_exit_without_relabeling_it(self):
        self.call(self.passed)
        self.workspace["overrides"][self.landing["id"]] = {"region": "US"}
        self.workspace["groups"][1]["filter"]["regions"] = ["US"]
        result = self.call(lambda *args: self.fail("unchanged paths should stay cached"))
        verification = self.landing["verification"]
        self.assertEqual(result["attempted"], 0)
        self.assertEqual(result["path_status"], {"passed": 1, "failed": 1, "unmeasured": 0})
        self.assertEqual(verification["chain_probe_status"], "failed")
        self.assertFalse(verification["chain_compatible"])
        self.assertNotIn("chain_exit_region", verification)
        self.assertEqual(verification["chain_paths"][self.front["id"]]["exit_region"], "JP")
        retried = self.call(lambda *args: dict(self.passed(), exit_region="US"), retry_failed=True)
        self.assertEqual(retried["attempted"], 1)
        self.assertEqual(retried["eligible_chain_nodes"], 1)
        self.assertEqual(verification["chain_exit_region"], "US")

    def test_unknown_region_never_certifies_cached_chain(self):
        self.call(self.passed)
        self.workspace["overrides"][self.landing["id"]] = {"region": "UNKNOWN"}
        self.workspace["groups"][1]["filter"]["regions"] = ["UNKNOWN"]
        result = self.call(lambda *args: self.fail("unchanged paths should stay cached"))
        self.assertEqual(result["eligible_chain_nodes"], 0)
        self.assertFalse(self.landing["verification"]["chain_compatible"])
        self.assertNotIn("chain_exit_region", self.landing["verification"])

    def test_unconfirmed_path_never_approves_chain(self):
        def unconfirmed(*args):
            return dict(self.passed(), route_confirmed=False)
        result = self.call(unconfirmed)
        self.assertEqual(result["passed"], 0)
        self.assertIn("probe_complete_route_not_confirmed", result["errors"])
        self.assertFalse(self.landing["verification"]["chain"])

    def test_single_success_cannot_prove_chain_when_route_limit_reached(self):
        result = self.call(self.passed, limit=1)
        self.assertEqual(result["status"], "partial")
        self.assertEqual(result["remaining"], 1)
        self.assertTrue(self.landing["verification"]["single"])
        self.assertFalse(self.landing["verification"]["chain_compatible"])

    def test_connection_changes_invalidate_path_in_compiler(self):
        self.call(self.passed)
        self.front["proxy"]["port"] = 1081
        compiled = compile_workspace(self.workspace, self.root / "changed")
        self.assertEqual(compiled["summary"]["custom_chain_instances"], 0)

    def test_batches_resume_all_routes_and_do_not_restart_first_nodes(self):
        self.add_landings(8)
        calls = []
        def measure(exe, landing, front, *args):
            calls.append((landing["id"], front["id"] if front else None))
            return self.passed()
        first = self.call(measure)
        second = self.call(measure)
        third = self.call(measure)
        self.assertEqual((first["attempted"], second["attempted"], third["attempted"]), (12, 4, 0))
        self.assertEqual((first["remaining"], second["remaining"], third["remaining"]), (4, 0, 0))
        self.assertEqual(len(calls), 16)
        self.assertEqual(len(set(calls)), 16)
        self.assertEqual(second["eligible_chain_nodes"], 8)
        self.assertEqual(third["path_status"], {"passed": 16, "failed": 0, "unmeasured": 0})

    def test_front_change_only_retests_its_chain_routes(self):
        self.call(self.passed)
        self.front["proxy"]["port"] = 1081
        calls = []
        def measure(exe, landing, front, *args):
            calls.append(front["id"] if front else None)
            return self.passed()
        result = self.call(measure)
        self.assertEqual(result["attempted"], 1)
        self.assertEqual(calls, [self.front["id"]])
        self.assertEqual(result["path_status"]["unmeasured"], 0)

    def test_landing_change_retests_both_independent_paths(self):
        self.call(self.passed)
        self.landing["proxy"]["port"] = 1082
        result = self.call(self.passed)
        self.assertEqual(result["attempted"], 2)
        self.assertEqual(result["eligible_chain_nodes"], 1)

    def test_test_url_change_invalidates_cached_path_measurements(self):
        self.call(self.passed)
        result = self.call(self.passed, test_url="https://trace.example.invalid/new")
        self.assertEqual(result["attempted"], 2)

    def test_failures_are_cached_separately_and_explicitly_retried(self):
        self.add_landings(2)
        def fail_chain(exe, landing, front, *args):
            if front is not None:
                raise probe.ProbeError("probe_trace_timeout")
            return self.passed()
        first = self.call(fail_chain, limit=2)
        second = self.call(self.passed)
        self.assertEqual(first["path_status"], {"passed": 1, "failed": 1, "unmeasured": 2})
        self.assertEqual(second["attempted"], 2)
        self.assertEqual(second["path_status"], {"passed": 3, "failed": 1, "unmeasured": 0})
        self.assertEqual(second["status"], "completed")
        retried = self.call(self.passed, retry_failed=True)
        self.assertEqual(retried["attempted"], 1)
        self.assertEqual(retried["path_status"], {"passed": 4, "failed": 0, "unmeasured": 0})

    def test_unmeasured_paths_precede_failed_retries(self):
        self.add_landings(2)
        def fail(*args):
            raise probe.ProbeError("probe_trace_timeout")
        self.call(fail, limit=2)
        calls = []
        def measure(exe, landing, front, *args):
            calls.append(landing["id"])
            return self.passed()
        result = self.call(measure, limit=2, retry_failed=True)
        self.assertEqual(calls, ["fictional-landing-2", "fictional-landing-2"])
        self.assertEqual(result["remaining"], 2)

    def test_self_dialing_is_not_counted_as_an_unfinished_job(self):
        self.workspace["groups"][0]["type"] = "select"
        self.workspace["groups"][0]["filter"] = {"sources": ["landing"]}
        result = self.call(self.passed)
        self.assertEqual(result["attempted"], 1)
        self.assertEqual(result["total_paths"], 1)
        self.assertEqual(result["remaining"], 0)
        self.assertEqual(result["status"], "completed")
        self.assertFalse(self.landing["verification"]["chain_compatible"])

    def test_time_budget_keeps_unattempted_paths_unmeasured(self):
        with patch.object(probe.time, "monotonic", side_effect=[0, probe.TOTAL_SECONDS + 1]):
            result = self.call(self.passed)
        self.assertEqual(result["attempted"], 0)
        self.assertEqual(result["remaining"], 2)
        self.assertEqual(result["status"], "partial")
        self.assertEqual(result["path_status"], {"passed": 0, "failed": 0, "unmeasured": 2})
        self.assertEqual(self.landing["verification"]["chain_probe_status"], "unmeasured")

    def test_native_landing_is_not_recombined(self):
        self.landing["proxy"]["dialer-proxy"] = "source-native-front"
        result = self.call(self.passed)
        self.assertEqual(result["attempted"], 0)
        self.assertFalse(self.landing.get("verification"))

    def test_demo_never_starts_process_or_network(self):
        self.workspace["demo"] = True
        with patch.object(probe, "_measure_route") as measure:
            result = probe.probe_workspace(self.workspace, None)
        self.assertEqual(result["status"], "demo")
        measure.assert_not_called()

    def test_active_connections_require_both_outbounds(self):
        one = {"connections": [{"metadata": {"host": "fictional.invalid"}, "chains": ["probe-landing"]}]}
        both = {"connections": [{"metadata": {"host": "fictional.invalid"}, "chains": ["probe-landing", "probe-front"]}]}
        expected = {"probe-front", "probe-landing"}
        self.assertFalse(probe._route_connection(one, expected, "fictional.invalid"))
        self.assertTrue(probe._route_connection(both, expected, "fictional.invalid"))


if __name__ == "__main__":
    unittest.main()
