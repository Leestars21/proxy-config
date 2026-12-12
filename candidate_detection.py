"""Budgeted on-device chain discovery; returned reports contain counts only."""
from __future__ import annotations

import copy
import hashlib
import json
from pathlib import Path
import socket
import threading
import time

import yaml

from client import Core, LocalError, isolated_config
from generator import generate
from sources import load_json, save_json
from verification import TRACE, safe_api, trace_http

REGIONS = ("JP", "US", "SG")
FRONT_BATCH_SIZE = 12
FRONT_DETECTION_SECONDS = 60


def trace_with_front_connection(data,pid,front):
    """Observe this isolated core's TCP dial, never the client's live process."""
    import psutil
    proxy=front["proxy"]
    try:
        endpoints={item[4][0] for item in socket.getaddrinfo(proxy["server"],int(proxy["port"]),0,socket.SOCK_STREAM)}
    except OSError:
        endpoints=set()
    safe_api(data,"DELETE","/connections")
    stop=threading.Event()
    seen=[]
    process=psutil.Process(pid)
    def watch():
        while not stop.is_set():
            try:
                for connection in process.net_connections(kind="tcp"):
                    if connection.raddr and connection.raddr.ip in endpoints and connection.raddr.port==int(proxy["port"]):
                        seen.append(True)
            except (psutil.Error,OSError):
                pass
            stop.wait(.01)
    observer=threading.Thread(target=watch,daemon=True)
    observer.start()
    started=time.perf_counter()
    try:
        observed=trace_http(int(data["mixed-port"]))
        return observed,round((time.perf_counter()-started)*1000),bool(seen)
    finally:
        stop.set()
        observer.join(timeout=2)


def probe_node_names(probe):
    if not isinstance(probe,dict):return set()
    names={name for name in probe.get("chains",[]) if isinstance(name,str)}
    names.update(hit["proxy"] for hit in probe.get("hits",[]) if isinstance(hit,dict) and isinstance(hit.get("proxy"),str))
    return names


def _signature(record):
    value = [record["id"], record.get("connection_hash"), record.get("endpoint_hash"), record.get("proxy")]
    return hashlib.sha256(json.dumps(value, sort_keys=True, default=str).encode()).hexdigest()


def _structural_candidate(record, settings):
    if record.get("inherited_dialer") or record.get("proxy", {}).get("dialer-proxy"):
        return False
    if record.get("region") not in REGIONS or record.get("excluded") or record.get("duplicate_of"):
        return False
    return settings.get("overrides", {}).get(record["id"], {}).get("chain") is not False


def _clear_chain_evidence(record):
    verification = record.setdefault("verification", {})
    for key in ("chain_compatible", "chain_front_id", "chain_front_signature", "chain_checked_at", "chain_ms", "chain",
                "chain_exit_region", "chain_exit_checked_at", "chain_exit_ip_hash","chain_route_evidence","chain_request_ms"):
        verification.pop(key, None)


def _fair_queue(records):
    # Rotate both regions and sources so one large airport cannot consume a batch.
    pools = {}
    for record in sorted(records, key=lambda r: (r["source_id"], r["id"])):
        pools.setdefault((record["region"], record["source_id"]), []).append(record)
    keys={region:sorted(key for key in pools if key[0]==region) for region in REGIONS}
    result = []
    while any(pools.values()):
        for index in range(max((len(value) for value in keys.values()),default=0)):
            for region in REGIONS:
                if index<len(keys[region]):
                    key=keys[region][index]
                    if pools[key]:result.append(pools[key].pop(0))
    return result


class DiscoveryProbe:
    """A temporary installed core; it never changes the client's selections."""
    def __init__(self, root, settings, records):
        self.root, self.settings = Path(root), settings
        self.work = self.root / "runtime" / "candidate-discovery"
        temporary = copy.deepcopy(settings)
        temporary["require_verified_exit"] = False
        temporary.setdefault("provider_updates",{})["mode"]="file"
        for key in ("base", "reference_rules", "reference_profile"):
            if temporary.get(key) and not Path(temporary[key]).is_absolute():
                temporary[key] = str(self.root / temporary[key])
        for key, value in temporary.get("templates", {}).items():
            if not Path(value).is_absolute():
                temporary["templates"][key] = str(self.root / value)
        # Source-owned chains are never part of a newly assembled chain probe.
        testing = copy.deepcopy([r for r in records if not r.get("inherited_dialer")
                                 and not r.get("proxy", {}).get("dialer-proxy")])
        for record in testing:
            _clear_chain_evidence(record)
            if _structural_candidate(record, settings):
                record["chain"] = True
                # The measured country, rather than an earlier front, decides this attempt.
                record["verification"].pop("exit_region", None)
        path = generate(self.work, temporary, testing)
        self.home, self.data = isolated_config(self.work, path, settings["client"]["app_dir"])
        self.data["mode"]="rule"
        uses = list(self.data.get("proxy-providers", {}))
        for provider in self.data.get("proxy-providers", {}).values():
            provider["health-check"] = {"enable": False}
        for group in self.data.get("proxy-groups", []):
            if group.get("type") in {"url-test", "fallback", "load-balance"}:
                group["lazy"] = True
                group["interval"] = 86400
        self.data["proxy-groups"].insert(0, {"name": "候选检测路径", "type": "select", "use": uses,
                                                  "proxies": ["REJECT"], "empty-fallback": "REJECT"})
        self.data["rules"].insert(0, "DOMAIN,www.cloudflare.com,候选检测路径")
        (self.home / "config.yaml").write_text(yaml.safe_dump(self.data, allow_unicode=True, sort_keys=False), encoding="utf-8")

    def __enter__(self):
        self.core = Core(self.settings["client"]["core_exe"], self.home, self.root)
        try:
            self.core.call("config.setup", {"selected-map": {}, "options": {}})
            self.core.call("listener.start")
            proxies = safe_api(self.data, "GET", "/proxies").get("proxies", {})
            providers = safe_api(self.data, "GET", "/providers/proxies").get("providers", {})
            self.names = set(proxies) | {p["name"] for v in providers.values() for p in v.get("proxies", []) if p.get("name")}
        except Exception:
            self.core.close()
            raise LocalError("candidate_core_setup_failed") from None
        return self

    def __exit__(self, *args):
        self.core.close()

    def choose_front(self, records, front_id=None):
        fronts = [r for r in records if r.get("front") and r.get("single") and not r.get("duplicate_of")
                  and not r.get("proxy", {}).get("dialer-proxy") and r["name"] in self.names]
        allowed = set(map(str, self.settings.get("front", {}).get("include_sources", [])))
        excluded = set(self.settings.get("front", {}).get("exclude_ids", []))
        fronts = [r for r in fronts if r["id"] not in excluded and (not allowed or r["source_id"] in allowed)]
        if front_id:
            fronts = [r for r in fronts if r["id"] == front_id]
            self.front_detection = {"total": len(fronts), "tested": 0, "unmeasured": len(fronts),
                                    "complete": not fronts, "basis": "explicit_front"}
            if not fronts:
                raise LocalError("requested_front_not_eligible")
        else:
            # Rotate every source before testing successive bounded batches.
            grouped = {}
            for record in sorted(fronts, key=lambda r: (r["source_id"], r["id"])):
                grouped.setdefault(record["source_id"], []).append(record)
            fronts = []
            while any(grouped.values()):
                for values in grouped.values():
                    if values:
                        fronts.append(values.pop(0))
            self.front_detection = {"total": len(fronts), "tested": 0, "unmeasured": len(fronts),
                                    "complete": not fronts, "basis": "no_eligible_candidates"}
        if not fronts:
            raise LocalError("no_reachable_front_candidate")
        deadline = time.monotonic() + FRONT_DETECTION_SECONDS
        for offset in range(0, len(fronts), FRONT_BATCH_SIZE):
            remaining = deadline - time.monotonic()
            if not front_id and remaining <= 0:
                self.front_detection["basis"] = "time_budget_exhausted"
                raise LocalError("front_detection_incomplete")
            batch = fronts[offset:offset + FRONT_BATCH_SIZE]
            timeout = 5000 if front_id else max(1, min(5000, int(remaining * 1000)))
            queries = [("proxy.testDelay", {"proxy-name": r["name"],
                        "test-url": self.settings.get("tests", {}).get("url", TRACE), "timeout": timeout}) for r in batch]
            try:
                values = self.core.batch(queries) if front_id else self.core.batch(queries, timeout=remaining)
            except LocalError as error:
                if not front_id and str(error) == "core_response_timeout":
                    self.front_detection["basis"] = "time_budget_exhausted"
                    raise LocalError("front_detection_incomplete") from None
                raise
            self.front_detection["tested"] += len(values)
            self.front_detection["unmeasured"] = len(fronts) - self.front_detection["tested"]
            self.front_detection["complete"] = self.front_detection["unmeasured"] == 0
            alive = [(r, v["value"]) for r, v in zip(batch, values) if isinstance(v, dict)
                     and isinstance(v.get("value"), (int, float)) and v["value"] >= 0]
            if alive:
                if not front_id:
                    self.front_detection["basis"] = "first_reachable_batch"
                front = min(alive, key=lambda item: item[1])[0]
                self.core.call("proxy.select", {"group-name": "前置节点选择", "proxy-name": front["name"]})
                return front
        if not self.front_detection["complete"]:
            self.front_detection["basis"] = "responses_incomplete"
            raise LocalError("front_detection_incomplete")
        if not front_id:
            self.front_detection["basis"] = "all_candidates_failed"
        raise LocalError("requested_front_unreachable" if front_id else "no_reachable_front_candidate")

    def landing(self, record, front):
        name = record["name"] + " | 链" + record["region"]
        if name not in self.names:
            return {"status": "failed", "reason": "candidate_not_loaded"}
        single={"single_hop_tested":True}
        try:
            self.core.call("proxy.select", {"group-name":"候选检测路径","proxy-name":record["name"]})
            observed_single=trace_http(int(self.data["mixed-port"]))
            single.update(single_exit_region=observed_single["loc"],
                          single_exit_ip_hash=hashlib.sha256(observed_single["ip"].encode()).hexdigest())
        except Exception:
            single["single_error_category"]="single_exit_unconfirmed"
        try:
            self.core.call("proxy.select", {"group-name": "候选检测路径", "proxy-name": name})
            observed,request_ms,front_seen=trace_with_front_connection(self.data,self.core.process.pid,front)
            delay = self.core.call("proxy.testDelay", {"proxy-name": name,
                         "test-url": self.settings.get("tests", {}).get("url", TRACE), "timeout": 8000}, timeout=12)
            probe = self.core.call("probe.outboundIp", {"proxy-name": name, "urls": [TRACE], "timeout": 12000}, timeout=18)
            probe_names=probe_node_names(probe)
            two_hits = front["name"] in probe_names and name in probe_names
            route_confirmed=two_hits or (front_seen and name in probe_names)
            result = {"status": "passed", "observed_region": observed["loc"],
                      "exit_ip_hash": hashlib.sha256(observed["ip"].encode()).hexdigest(),
                      "two_node_hits": two_hits,"two_layers_confirmed":route_confirmed,
                      "front_tcp_connection_observed":front_seen,"complete_request_ms":request_ms,
                      "route_evidence":"probe_two_nodes" if two_hits else ("isolated_front_tcp_and_landing_probe" if route_confirmed else "unconfirmed"),
                      "chain_ms": delay.get("value") if isinstance(delay, dict) else None}
            result.update(single)
            if observed["loc"] != record["region"]:
                result.update(status="failed", reason="exit_region_mismatch")
            elif not route_confirmed:
                result.update(status="failed", reason="two_layers_unconfirmed")
            elif not isinstance(result["chain_ms"], (int, float)) or result["chain_ms"] < 0:
                result.update(status="failed", reason="complete_chain_delay_failed")
            return result
        except Exception:
            return {"status": "failed", "reason": "chain_network_failed",**single}


def _counts(records, entries, signatures, front_signature, regions):
    result = {region: {"unmeasured": 0, "passed": 0, "failed": 0, "not_suitable": 0} for region in regions}
    for record in records:
        region = record.get("region")
        if region not in result:
            continue
        if record["id"] not in signatures:
            result[region]["not_suitable"] += 1
            continue
        entry = entries.get(record["id"], {})
        fresh = entry.get("node_signature") == signatures[record["id"]] and entry.get("front_signature") == front_signature
        status = entry.get("status") if fresh else "unmeasured"
        result[region][status if status in {"passed", "failed"} else "unmeasured"] += 1
    return result


def detect_candidates(root, settings, limit=12, regions=None, retry_failed=False, front_id=None):
    """Discover up to limit landings and persist progress after every attempt.

    front_id is a private local node ID. Without it, a saved eligible front is
    reused; automatic selection checks source-balanced batches of 12 within a
    separate 60-second budget and selects the first reachable batch's best node.
    This is an isolated test selection, not the GUI selection of FlClash/Verge.
    """
    root = Path(root)
    if not isinstance(limit, int) or not 1 <= limit <= 100:
        raise LocalError("candidate_limit_must_be_1_to_100")
    regions = tuple(regions or REGIONS)
    if not regions or any(region not in REGIONS for region in regions):
        raise LocalError("candidate_regions_invalid")
    all_records = load_json(root / "state" / "nodes.json", [])
    enabled = {str(s["id"]) for s in settings.get("sources", []) if s.get("enabled", True)}
    records = [r for r in all_records if r.get("source_id") in enabled]
    if not records:
        raise LocalError("initialize_first")
    state_path = root / "state" / "candidate-detection.json"
    state = load_json(state_path, {"entries": {}})
    entries = state.setdefault("entries", {})
    eligible = [r for r in records if _structural_candidate(r, settings)]
    signatures = {r["id"]: _signature(r) for r in eligible}
    if not front_id:
        saved = state.get("front_id")
        front_id = saved if any(r["id"] == saved and r.get("front") and r.get("single") for r in records) else None
    report = {"scope": "isolated installed-core candidate discovery", "limit": limit, "attempted": 0,
              "passed": 0, "failed": 0, "front_selection": "explicit_or_saved" if front_id else "bounded_auto",
              "gui_selection_read": False, "front_changed": False, "regions": {}, "error_categories": {},
              "single_hop_tested":0,"single_exit_verified":0,"route_evidence":{}}
    with DiscoveryProbe(root, settings, records) as probe:
        try:
            front = probe.choose_front(records, front_id)
        except LocalError as error:
            category = str(error)
            if category in {"requested_front_not_eligible", "requested_front_unreachable",
                            "no_reachable_front_candidate", "front_detection_incomplete"}:
                report["status"] = "partial" if category == "front_detection_incomplete" else "failed"
                report["error_categories"][category] = 1
                if isinstance(getattr(probe, "front_detection", None), dict):
                    report["front_detection"] = copy.deepcopy(probe.front_detection)
                save_json(root / "state" / "candidate-detection-report.json", report)
            raise
        if isinstance(getattr(probe, "front_detection", None), dict):
            report["front_detection"] = copy.deepcopy(probe.front_detection)
        front_signature = _signature(front)
        report["front_changed"] = state.get("front_signature") != front_signature
        state["front_id"], state["front_signature"] = front["id"], front_signature
        for record in eligible:
            entry = entries.get(record["id"], {})
            if entry.get("front_signature") != front_signature or entry.get("node_signature") != signatures[record["id"]]:
                _clear_chain_evidence(record)
        # The selected front cannot dial itself as a landing. Count it as
        # unsuitable for this context instead of leaving an endless pending item.
        signatures = {r["id"]: signatures[r["id"]] for r in eligible
                      if r.get("endpoint_hash") != front.get("endpoint_hash")}
        pending = []
        for record in eligible:
            if record["region"] not in regions or record["id"] not in signatures:
                continue
            entry = entries.get(record["id"], {})
            fresh = entry.get("front_signature") == front_signature and entry.get("node_signature") == signatures[record["id"]]
            if not fresh or entry.get("status") not in {"passed", "failed"} or (retry_failed and entry.get("status") == "failed"):
                pending.append(record)
        save_json(root / "state" / "nodes.json", all_records)
        save_json(state_path, state)
        for record in _fair_queue(pending)[:limit]:
            outcome = probe.landing(record, front)
            now = time.strftime("%Y-%m-%d %H:%M:%S")
            confirmed=outcome.get("two_layers_confirmed") is True or outcome.get("two_node_hits") is True
            passed = outcome.get("status") == "passed" and outcome.get("observed_region") == record["region"] and confirmed
            status = "passed" if passed else "failed"
            verification = record.setdefault("verification", {})
            if outcome.get("single_hop_tested"):
                report["single_hop_tested"]+=1
            if outcome.get("single_exit_region"):
                report["single_exit_verified"]+=1
                verification.update(exit_region=outcome["single_exit_region"],exit_checked_at=now)
                if outcome.get("single_exit_ip_hash"):
                    verification["exit_ip_hash"]=outcome["single_exit_ip_hash"]
                record["exit_region"]={"value":outcome["single_exit_region"],"verified":True}
            verification.update(chain_compatible=passed, chain_front_id=front["id"],
                                chain_front_signature=front_signature, chain_checked_at=now)
            if outcome.get("route_evidence") in {"probe_two_nodes","isolated_front_tcp_and_landing_probe","unconfirmed"}:
                evidence=outcome["route_evidence"]
                verification["chain_route_evidence"]=evidence
                report["route_evidence"][evidence]=report["route_evidence"].get(evidence,0)+1
            if "complete_request_ms" in outcome:verification["chain_request_ms"]=outcome["complete_request_ms"]
            if outcome.get("observed_region"):
                verification["chain_exit_region"] = outcome["observed_region"]
                verification["chain_exit_checked_at"] = now
            if "chain_ms" in outcome:
                verification["chain_ms"] = outcome["chain_ms"]
            if "exit_ip_hash" in outcome:
                verification["chain_exit_ip_hash"] = outcome["exit_ip_hash"]
            record["chain"] = _structural_candidate(record, settings)
            old = entries.get(record["id"], {})
            entry = {"status": status, "node_signature": signatures[record["id"]], "front_signature": front_signature,
                     "checked_at": now, "attempts": old.get("attempts", 0) + 1}
            if status == "failed":
                reason = outcome.get("reason", "chain_verification_failed")
                if reason not in {"candidate_not_loaded", "exit_region_mismatch", "two_layers_unconfirmed", "complete_chain_delay_failed", "chain_network_failed"}:
                    reason = "chain_verification_failed"
                entry["reason"] = reason
                report["error_categories"][reason] = report["error_categories"].get(reason, 0) + 1
            entries[record["id"]] = entry
            report["attempted"] += 1
            report[status] += 1
            save_json(root / "state" / "nodes.json", all_records)
            save_json(state_path, state)
        report["regions"] = _counts(records, entries, signatures, front_signature, regions)
        report["remaining_unmeasured"] = sum(v["unmeasured"] for v in report["regions"].values())
    save_json(root / "state" / "candidate-detection-report.json", report)
    return report
