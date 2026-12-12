"""Discovery regression tests use only synthetic nodes and mocked networking."""
import copy
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch
import yaml

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from candidate_detection import detect_candidates, DiscoveryProbe, _fair_queue, probe_node_names
from client import LocalError
from generator import generate
from sources import load_json, save_json


def node(nid, region="JP", sid="a", **changes):
    value = {"id": nid, "source_id": sid, "name": "模拟 " + nid, "region": region,
             "single": True, "front": nid.startswith("front"), "chain": True,
             "connection_hash": "connection-" + nid, "endpoint_hash": "endpoint-" + nid,
             "verification": {}, "proxy": {"name": "模拟 " + nid, "type": "ss", "server": "example.invalid",
                                           "port": 9, "password": "synthetic-private-password", "cipher": "aes-128-gcm"}}
    value.update(changes)
    return value


class FakeProbe:
    outcomes = {}
    calls = []
    selected_front = "front-a"

    def __init__(self, root, settings, records):
        self.records = records

    def __enter__(self):
        return self

    def __exit__(self, *args):
        pass

    def choose_front(self, records, front_id=None):
        nid = front_id or self.selected_front
        found = next((r for r in records if r["id"] == nid and r["front"]), None)
        if found is None:
            raise LocalError("requested_front_not_eligible")
        return found

    def landing(self, record, front):
        self.calls.append((record["id"], front["id"]))
        return copy.deepcopy(self.outcomes.get(record["id"], {"status": "passed", "observed_region": record["region"],
                                                               "two_node_hits": True, "chain_ms": 42}))


class FrontSelectionTests(unittest.TestCase):
    def probe(self, records, outcomes=None):
        probe = object.__new__(DiscoveryProbe)
        probe.settings = {}
        probe.names = {r["name"] for r in records}
        probe.core = Mock()
        outcomes = outcomes or {}
        probe.core.batch.side_effect = lambda queries, **kwargs: [
            outcomes.get(query[1]["proxy-name"]) for query in queries]
        return probe

    def test_later_batch_is_checked_when_first_twelve_fronts_fail(self):
        records = [node("front-" + str(i).zfill(2), "HK") for i in range(13)]
        probe = self.probe(records, {records[-1]["name"]: {"value": 42}})
        selected = probe.choose_front(records)
        self.assertEqual(selected["id"], records[-1]["id"])
        self.assertEqual(probe.core.batch.call_count, 2)
        self.assertEqual(probe.front_detection, {"total": 13, "tested": 13, "unmeasured": 0,
                                               "complete": True, "basis": "first_reachable_batch"})
        probe.core.call.assert_called_once_with("proxy.select", {
            "group-name": "前置节点选择", "proxy-name": records[-1]["name"]})

    def test_all_fronts_must_be_tested_before_claiming_none_is_reachable(self):
        records = [node("front-" + str(i).zfill(2), "HK") for i in range(25)]
        probe = self.probe(records)
        with self.assertRaisesRegex(LocalError, "^no_reachable_front_candidate$"):
            probe.choose_front(records)
        self.assertEqual(probe.core.batch.call_count, 3)
        self.assertEqual(probe.front_detection, {"total": 25, "tested": 25, "unmeasured": 0,
                                               "complete": True, "basis": "all_candidates_failed"})
        probe.core.call.assert_not_called()

    def test_first_reachable_batch_reports_untested_fronts(self):
        records = [node("front-" + str(i).zfill(2), "HK") for i in range(25)]
        probe = self.probe(records, {records[0]["name"]: {"value": 50}, records[1]["name"]: {"value": 20}})
        self.assertEqual(probe.choose_front(records)["id"], records[1]["id"])
        self.assertEqual(probe.core.batch.call_count, 1)
        self.assertEqual(probe.front_detection, {"total": 25, "tested": 12, "unmeasured": 13,
                                               "complete": False, "basis": "first_reachable_batch"})

    def test_time_budget_keeps_remaining_fronts_unmeasured(self):
        records = [node("front-" + str(i).zfill(2), "HK") for i in range(13)]
        probe = self.probe(records)
        with patch("candidate_detection.time.monotonic", side_effect=[0, 0, 60]):
            with self.assertRaisesRegex(LocalError, "^front_detection_incomplete$"):
                probe.choose_front(records)
        self.assertEqual(probe.front_detection, {"total": 13, "tested": 12, "unmeasured": 1,
                                               "complete": False, "basis": "time_budget_exhausted"})
        self.assertEqual(probe.core.batch.call_args.kwargs["timeout"], 60)
        probe.core.call.assert_not_called()

    def test_incomplete_batch_is_not_reported_as_all_fronts_failed(self):
        records = [node("front-" + str(i).zfill(2), "HK") for i in range(13)]
        probe = self.probe(records)
        probe.core.batch.side_effect = LocalError("core_response_timeout")
        with self.assertRaisesRegex(LocalError, "^front_detection_incomplete$"):
            probe.choose_front(records)
        self.assertEqual(probe.front_detection, {"total": 13, "tested": 0, "unmeasured": 13,
                                               "complete": False, "basis": "time_budget_exhausted"})
        probe.core.call.assert_not_called()

    def test_explicit_front_is_tested_without_automatic_fallback(self):
        records = [node("front-" + str(i).zfill(2), "HK") for i in range(13)]
        probe = self.probe(records, {records[-1]["name"]: {"value": 42}})
        self.assertEqual(probe.choose_front(records, records[-1]["id"])["id"], records[-1]["id"])
        queries = probe.core.batch.call_args.args[0]
        self.assertEqual([q[1]["proxy-name"] for q in queries], [records[-1]["name"]])
        self.assertEqual(probe.core.batch.call_args.kwargs, {})
        self.assertEqual(probe.front_detection, {"total": 1, "tested": 1, "unmeasured": 0,
                                               "complete": True, "basis": "explicit_front"})
        probe = self.probe(records)
        with self.assertRaisesRegex(LocalError, "^requested_front_unreachable$"):
            probe.choose_front(records, records[-1]["id"])
        probe.core.call.assert_not_called()

    def test_front_batches_rotate_sources_before_taking_more_from_large_source(self):
        records = [node("front-a-" + str(i).zfill(2), "HK", "a") for i in range(13)]
        records += [node("front-b", "HK", "b")]
        probe = self.probe(records, {records[-1]["name"]: {"value": 42}})
        self.assertEqual(probe.choose_front(records)["id"], records[-1]["id"])
        queries = probe.core.batch.call_args.args[0]
        self.assertEqual([q[1]["proxy-name"] for q in queries[:2]], [records[0]["name"], records[-1]["name"]])


class CandidateDetectionTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.settings = {"sources": [{"id": "a", "enabled": True}, {"id": "b", "enabled": True}],
                         "client": {}, "overrides": {}}
        self.records = [node("front-a", "HK"), node("jp-1"), node("jp-2"), node("us-1", "US"), node("sg-1", "SG", "b")]
        save_json(self.root / "state" / "nodes.json", self.records)
        FakeProbe.outcomes, FakeProbe.calls, FakeProbe.selected_front = {}, [], "front-a"
        self.mock = patch("candidate_detection.DiscoveryProbe", FakeProbe)
        self.mock.start()

    def tearDown(self):
        self.mock.stop()
        self.temp.cleanup()

    def state(self):
        return load_json(self.root / "state" / "candidate-detection.json", {})

    def nodes(self):
        return load_json(self.root / "state" / "nodes.json", [])

    def test_budgeted_batches_resume_without_stopping_at_first_success(self):
        first = detect_candidates(self.root, self.settings, limit=2)
        second = detect_candidates(self.root, self.settings, limit=2)
        third = detect_candidates(self.root, self.settings, limit=2)
        self.assertEqual((first["attempted"], second["attempted"], third["attempted"]), (2, 2, 0))
        self.assertEqual(second["remaining_unmeasured"], 0)
        self.assertEqual(len(FakeProbe.calls), 4)
        self.assertEqual(len({nid for nid, _ in FakeProbe.calls}), 4)

    def test_many_sources_do_not_starve_later_regions_in_small_batches(self):
        records=[node('jp-'+str(i),'JP',str(i)) for i in range(12)]
        records += [node('us-'+str(i),'US',str(i)) for i in range(12)]
        records += [node('sg-one','SG','last')]
        self.assertEqual([r['region'] for r in _fair_queue(records)[:3]],['JP','US','SG'])

    def test_nested_dialer_can_be_confirmed_without_two_node_probe_metadata(self):
        FakeProbe.outcomes['jp-1']={'status':'passed','observed_region':'JP','two_node_hits':False,
                                  'two_layers_confirmed':True,'front_tcp_connection_observed':True,
                                  'route_evidence':'isolated_front_tcp_and_landing_probe','chain_ms':50}
        report=detect_candidates(self.root,self.settings,limit=1)
        self.assertEqual(report['passed'],1)
        self.assertEqual(report['route_evidence'],{'isolated_front_tcp_and_landing_probe':1})
        self.assertTrue(self.nodes()[1]['verification']['chain_compatible'])

    def test_probe_names_match_known_route_fields_without_request_echoes(self):
        probe={'chains':['actual-landing'],'hits':[{'proxy':'actual-landing'}],
               'proxy-name':'requested-front','message':'requested-front'}
        self.assertEqual(probe_node_names(probe),{'actual-landing'})

    def test_real_single_exit_evidence_can_update_even_when_chain_is_unconfirmed(self):
        FakeProbe.outcomes['jp-1']={'status':'failed','reason':'two_layers_unconfirmed',
                                  'single_hop_tested':True,'single_exit_region':'JP',
                                  'single_exit_ip_hash':'synthetic-single-ip-hash'}
        report=detect_candidates(self.root,self.settings,limit=1)
        record=self.nodes()[1]
        self.assertEqual(report['single_exit_verified'],1)
        self.assertEqual(record['verification']['exit_region'],'JP')
        self.assertFalse(record['verification']['chain_compatible'])
        self.assertNotIn('chain_exit_region',record['verification'])

    def test_failures_are_separate_from_untested_and_require_explicit_retry(self):
        FakeProbe.outcomes["jp-1"] = {"status": "failed", "reason": "chain_network_failed"}
        result = detect_candidates(self.root, self.settings, limit=1)
        self.assertEqual(result["regions"]["JP"], {"passed": 0, "failed": 1, "unmeasured": 1, "not_suitable": 0})
        detect_candidates(self.root, self.settings, limit=100)
        self.assertEqual(sum(nid == "jp-1" for nid, _ in FakeProbe.calls), 1)
        FakeProbe.outcomes.clear()
        retried = detect_candidates(self.root, self.settings, retry_failed=True)
        self.assertEqual(retried["passed"], 1)
        self.assertEqual(self.state()["entries"]["jp-1"]["attempts"], 2)

    def test_explicit_front_change_invalidates_all_chain_evidence_before_budget(self):
        detect_candidates(self.root, self.settings, limit=100)
        records = self.nodes() + [node("front-b", "HK", "b")]
        save_json(self.root / "state" / "nodes.json", records)
        result = detect_candidates(self.root, self.settings, limit=1, front_id="front-b")
        self.assertTrue(result["front_changed"])
        self.assertEqual(result["remaining_unmeasured"], 3)
        unmeasured = [r for r in self.nodes() if r["id"] in {"jp-2", "us-1", "sg-1"}]
        self.assertTrue(all("chain_compatible" not in r["verification"] for r in unmeasured))
        self.assertEqual(FakeProbe.calls[-1][1], "front-b")

    def test_front_parameter_change_invalidates_previous_success(self):
        detect_candidates(self.root, self.settings, limit=100)
        records = self.nodes()
        records[0]["proxy"]["port"] = 19
        save_json(self.root / "state" / "nodes.json", records)
        result = detect_candidates(self.root, self.settings, limit=1)
        self.assertTrue(result["front_changed"])
        self.assertEqual(result["remaining_unmeasured"], 3)

    def test_node_parameter_change_retests_only_the_changed_landing(self):
        detect_candidates(self.root, self.settings, limit=100)
        records = self.nodes()
        records[2]["proxy"]["port"] = 19
        save_json(self.root / "state" / "nodes.json", records)
        result = detect_candidates(self.root, self.settings, limit=100)
        self.assertEqual(result["attempted"], 1)
        self.assertFalse(result["front_changed"])
        self.assertEqual(FakeProbe.calls[-1][0], "jp-2")

    def test_chain_exit_evidence_does_not_overwrite_single_hop_exit(self):
        self.records[1]["verification"] = {"exit_region": "US", "exit_checked_at": "single-time",
                                             "exit_ip_hash": "single-ip-hash"}
        self.records[1]["exit_region"] = {"value": "US", "verified": True}
        save_json(self.root / "state" / "nodes.json", self.records)
        FakeProbe.outcomes["jp-1"] = {"status": "passed", "observed_region": "JP", "two_node_hits": True,
                                      "chain_ms": 42, "exit_ip_hash": "chain-ip-hash"}
        detect_candidates(self.root, self.settings, limit=1)
        landing = self.nodes()[1]
        self.assertEqual(landing["exit_region"], {"value": "US", "verified": True})
        self.assertEqual(landing["verification"]["exit_region"], "US")
        self.assertEqual(landing["verification"]["exit_checked_at"], "single-time")
        self.assertEqual(landing["verification"]["exit_ip_hash"], "single-ip-hash")
        self.assertEqual(landing["verification"]["chain_exit_region"], "JP")
        self.assertEqual(landing["verification"]["chain_exit_ip_hash"], "chain-ip-hash")
        self.assertTrue(landing["verification"]["chain_compatible"])
        (self.root / "base.yaml").write_text(yaml.safe_dump({"mode": "rule", "rules": ["MATCH,REJECT"]}), encoding="utf-8")
        settings = copy.deepcopy(self.settings)
        settings["base"] = "base.yaml"
        for source in settings["sources"]:
            source["name"] = "模拟机场 " + source["id"]
        config = yaml.safe_load(generate(self.root, settings, self.nodes()).read_text(encoding="utf-8"))
        groups = {g["name"]: g for g in config["proxy-groups"]}
        self.assertEqual(groups["日本"]["proxies"], ["REJECT"])
        self.assertIn("use", groups["日本落地"])
        self.assertFalse(groups["日本落地"].get("hidden", False))
        self.assertNotIn("日本落地节点选择", groups)
        self.assertTrue(any(key.endswith("JP-chain") for key in config["proxy-providers"]))

    def test_front_change_clears_only_chain_exit_evidence(self):
        self.records[1]["verification"] = {"exit_region": "US", "exit_ip_hash": "single-ip-hash"}
        self.records[1]["exit_region"] = {"value": "US", "verified": True}
        save_json(self.root / "state" / "nodes.json", self.records)
        detect_candidates(self.root, self.settings, limit=100)
        records = self.nodes() + [node("front-b", "HK", "b")]
        save_json(self.root / "state" / "nodes.json", records)
        detect_candidates(self.root, self.settings, limit=1, regions=["SG"], front_id="front-b")
        landing = self.nodes()[1]
        self.assertEqual(landing["verification"]["exit_region"], "US")
        self.assertEqual(landing["verification"]["exit_ip_hash"], "single-ip-hash")
        self.assertEqual(landing["exit_region"], {"value": "US", "verified": True})
        self.assertNotIn("chain_exit_region", landing["verification"])
        self.assertNotIn("chain_compatible", landing["verification"])

    def test_native_dialers_and_manual_exclusion_are_never_recombined(self):
        records = self.records + [node("native-us", "US", inherited_dialer=True,
                                      proxy={"name": "模拟原生", "dialer-proxy": "模拟原生前置"})]
        save_json(self.root / "state" / "nodes.json", records)
        self.settings["overrides"]["jp-1"] = {"chain": False}
        result = detect_candidates(self.root, self.settings, limit=100)
        self.assertEqual(result["regions"]["US"]["not_suitable"], 1)
        self.assertEqual(result["regions"]["JP"]["not_suitable"], 1)
        self.assertFalse(any(nid in {"native-us", "jp-1"} for nid, _ in FakeProbe.calls))

    def test_old_chain_false_is_retestable_when_user_has_not_excluded_it(self):
        self.records[1]["chain"] = False
        self.records[1]["verification"] = {"chain_compatible": False}
        save_json(self.root / "state" / "nodes.json", self.records)
        detect_candidates(self.root, self.settings, limit=1)
        landing = next(r for r in self.nodes() if r["id"] == "jp-1")
        self.assertTrue(landing["chain"])
        self.assertTrue(landing["verification"]["chain_compatible"])

    def test_region_mismatch_or_unconfirmed_two_layers_never_passes(self):
        FakeProbe.outcomes = {
            "jp-1": {"status": "passed", "observed_region": "US", "two_node_hits": True},
            "us-1": {"status": "passed", "observed_region": "US", "two_node_hits": False}}
        report = detect_candidates(self.root, self.settings, limit=100)
        self.assertEqual(report["failed"], 2)
        self.assertFalse(self.nodes()[1]["verification"]["chain_compatible"])

    def test_self_dialing_is_excluded_and_not_left_pending_forever(self):
        self.records[0]["region"] = "JP"
        save_json(self.root / "state" / "nodes.json", self.records)
        report = detect_candidates(self.root, self.settings, limit=100)
        self.assertEqual(report["regions"]["JP"]["not_suitable"], 1)
        self.assertEqual(report["remaining_unmeasured"], 0)
        self.assertFalse(any(nid == "front-a" for nid, _ in FakeProbe.calls))

    def test_report_is_redacted_and_does_not_claim_gui_selection(self):
        result = detect_candidates(self.root, self.settings, limit=1)
        serialized = json.dumps(result, ensure_ascii=False)
        for forbidden in ("synthetic-private-password", "example.invalid", "模拟", "front-a", "jp-1"):
            self.assertNotIn(forbidden, serialized)
        self.assertFalse(result["gui_selection_read"])
        self.assertNotIn("front_id", result)

    def test_front_detection_counts_are_copied_into_success_report(self):
        counts = {"total": 25, "tested": 12, "unmeasured": 13, "complete": False,
                  "basis": "first_reachable_batch"}
        with patch.object(FakeProbe, "front_detection", counts, create=True):
            result = detect_candidates(self.root, self.settings, limit=1)
        self.assertEqual(result["front_detection"], counts)
        self.assertIsNot(result["front_detection"], counts)
        self.assertFalse(result["gui_selection_read"])

    def test_front_budget_failure_saves_counts_without_starting_landings(self):
        class IncompleteProbe(FakeProbe):
            def choose_front(self, records, front_id=None):
                self.front_detection = {"total": 13, "tested": 12, "unmeasured": 1,
                                        "complete": False, "basis": "time_budget_exhausted"}
                raise LocalError("front_detection_incomplete")
        with patch("candidate_detection.DiscoveryProbe", IncompleteProbe):
            with self.assertRaisesRegex(LocalError, "^front_detection_incomplete$"):
                detect_candidates(self.root, self.settings, limit=100)
        result = load_json(self.root / "state" / "candidate-detection-report.json", {})
        self.assertEqual(result["status"], "partial")
        self.assertEqual(result["attempted"], 0)
        self.assertEqual(result["error_categories"], {"front_detection_incomplete": 1})
        self.assertEqual(result["front_detection"]["unmeasured"], 1)
        self.assertEqual(FakeProbe.calls, [])

    def test_regions_and_limit_are_validated(self):
        for limit in (0, 101, "12"):
            with self.assertRaisesRegex(LocalError, "candidate_limit"):
                detect_candidates(self.root, self.settings, limit=limit)
        with self.assertRaisesRegex(LocalError, "candidate_regions_invalid"):
            detect_candidates(self.root, self.settings, regions=["HK"])

    def test_requested_missing_front_stops_without_fallback_or_attempt(self):
        with self.assertRaisesRegex(LocalError, "requested_front_not_eligible"):
            detect_candidates(self.root, self.settings, front_id="missing-front")
        self.assertEqual(FakeProbe.calls, [])

    def test_probe_generation_preserves_main_generation_and_disables_background_health(self):
        save_json(self.root / "state" / "generation.json", {"sentinel": "preserved"})
        (self.root / "base.yaml").write_text(yaml.safe_dump({"mode": "rule", "rules": ["MATCH,REJECT"]}), encoding="utf-8")
        settings = copy.deepcopy(self.settings)
        settings["base"] = "base.yaml"
        settings["client"]["app_dir"] = str(self.root / "synthetic-app")
        for source in settings["sources"]:
            source["name"] = "模拟机场 " + source["id"]
        probe = DiscoveryProbe(self.root, settings, self.records)
        self.assertEqual(load_json(self.root / "state" / "generation.json", {}), {"sentinel": "preserved"})
        self.assertTrue(probe.home.is_relative_to(self.root / "runtime" / "candidate-discovery"))
        self.assertTrue(all(p["health-check"] == {"enable": False} for p in probe.data["proxy-providers"].values()))
        self.assertEqual(probe.data["tun"], {"enable": False})


if __name__ == "__main__":
    unittest.main()
