"""Explicit, bounded, local full-route measurements using an installed Mihomo.

This diagnostic starts only an isolated test process and terminates it after
each route. It never reads or switches the client's active configuration.
Raw configurations, controller replies, trace IPs and exceptions are not logged.
"""
from __future__ import annotations

import copy
from datetime import datetime, timezone
import os
from pathlib import Path
import secrets
import socket
import subprocess
import sys
import tempfile
import time
from urllib.parse import urlsplit

import requests
import yaml

from .compiler import _effective_fronts, _front_records, _records, node_signature


TRACE_URL = "https://www.cloudflare.com/cdn-cgi/trace"
TOTAL_SECONDS = 120
ROUTE_SECONDS = 12
MAX_FRONTS = 6
MAX_ROUTES = 48


class ProbeError(ValueError):
    """Only safe fixed categories are passed to the application."""


def _port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as channel:
        channel.bind(("127.0.0.1", 0))
        return channel.getsockname()[1]


def _controller(session, address: str, secret: str, path: str, timeout=1) -> dict:
    response = session.get(address + path, headers={"Authorization": "Bearer " + secret}, timeout=timeout)
    response.raise_for_status()
    if len(response.content) > 4 * 1024 * 1024:
        raise ProbeError("probe_controller_response_large")
    value = response.json()
    if not isinstance(value, dict):
        raise ProbeError("probe_controller_response_invalid")
    return value


def _route_connection(reply: dict, expected: set[str], hostname: str) -> bool:
    for connection in reply.get("connections") or []:
        if not isinstance(connection, dict):
            continue
        metadata = connection.get("metadata") or {}
        if metadata.get("host") not in (None, "", hostname):
            continue
        chains = connection.get("chains") or []
        if isinstance(chains, list) and expected.issubset(set(chains)):
            return True
    return False


def _measure_route(exe: Path, landing: dict, front: dict | None, test_url: str,
                   runtime_base: Path, timeout: float) -> dict:
    proxy_port, controller_port = _port(), _port()
    while controller_port == proxy_port:
        controller_port = _port()
    secret = secrets.token_hex(24)
    proxies = []
    landing_proxy = copy.deepcopy(landing["proxy"])
    landing_proxy["name"] = "probe-landing"
    landing_proxy.pop("dialer-proxy", None)
    if front is not None:
        front_proxy = copy.deepcopy(front["proxy"])
        front_proxy["name"] = "probe-front"
        front_proxy.pop("dialer-proxy", None)
        proxies.append(front_proxy)
        landing_proxy["dialer-proxy"] = "probe-front"
    proxies.append(landing_proxy)
    config = {"mode": "rule", "log-level": "silent", "allow-lan": False,
              "bind-address": "127.0.0.1", "mixed-port": proxy_port,
              "external-controller": f"127.0.0.1:{controller_port}", "secret": secret,
              "tun": {"enable": False}, "dns": {"enable": False},
              "proxies": proxies, "rules": ["MATCH,probe-landing"]}
    runtime_base.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="route-", dir=runtime_base) as temporary:
        home = Path(temporary)
        path = home / "config.yaml"
        path.write_text(yaml.safe_dump(config, allow_unicode=True, sort_keys=False), encoding="utf-8")
        process = subprocess.Popen([str(exe), "-d", str(home), "-f", str(path)],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        try:
            deadline = time.monotonic() + timeout
            controller_url = f"http://127.0.0.1:{controller_port}"
            with requests.Session() as controller_session, requests.Session() as route_session:
                controller_session.trust_env = False
                route_session.trust_env = False
                while True:
                    if process.poll() is not None:
                        raise ProbeError("probe_runtime_start_failed")
                    if time.monotonic() >= deadline:
                        raise ProbeError("probe_runtime_start_timeout")
                    try:
                        _controller(controller_session, controller_url, secret, "/version", timeout=.5)
                        break
                    except requests.RequestException:
                        time.sleep(.08)
                started = time.monotonic()
                remaining = max(.2, deadline - started)
                proxy_url = f"http://127.0.0.1:{proxy_port}"
                response = route_session.get(test_url, proxies={"http": proxy_url, "https": proxy_url},
                    timeout=(min(4, remaining), remaining), stream=True)
                try:
                    response.raise_for_status()
                    expected = {"probe-landing", "probe-front"} if front is not None else {"probe-landing"}
                    reply = _controller(controller_session, controller_url, secret, "/connections", timeout=1)
                    route_confirmed = _route_connection(reply, expected, urlsplit(test_url).hostname or "")
                    content = bytearray()
                    for chunk in response.iter_content(chunk_size=4096):
                        content.extend(chunk)
                        if len(content) > 64 * 1024:
                            raise ProbeError("probe_trace_response_large")
                        if time.monotonic() >= deadline:
                            raise ProbeError("probe_trace_timeout")
                    duration = round((time.monotonic() - started) * 1000)
                    trace = {}
                    for line in content.decode("utf-8", errors="ignore").splitlines():
                        if "=" in line:
                            key, value = line.split("=", 1)
                            if key == "loc":
                                trace[key] = value.strip().upper()
                    region = trace.get("loc")
                    if not region or len(region) != 2 or not region.isalpha():
                        raise ProbeError("probe_trace_region_missing")
                    if not route_confirmed:
                        raise ProbeError("probe_complete_route_not_confirmed")
                    return {"passed": True, "exit_region": region, "duration_ms": duration,
                            "route_confirmed": True, "route_evidence": "isolated_complete_path"}
                finally:
                    response.close()
        except ProbeError:
            raise
        except requests.Timeout:
            raise ProbeError("probe_trace_timeout") from None
        except requests.RequestException:
            raise ProbeError("probe_trace_request_failed") from None
        except (OSError, ValueError, KeyError, TypeError):
            raise ProbeError("probe_runtime_error") from None
        finally:
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait(timeout=3)


def probe_workspace(workspace: dict, core_path, front_group="前置节点", limit=12,
                    test_url=TRACE_URL, runtime_root=None, retry_failed=False) -> dict:
    """Measure singles and front/landing routes, storing signature-bound evidence.

    ``limit`` counts complete route attempts, including independent singles.
    Every candidate in the selected front group needs current passing evidence
    before a landing is admitted to a dynamic custom-chain pool.
    """
    if workspace.get("demo"):
        return {"status": "demo", "attempted": 0, "passed": 0, "failed": 0,
                "message": "演示数据不进行网络检测，模拟证据不能用于真实配置。"}
    exe = Path(core_path) if core_path else None
    if exe is None or not exe.is_file():
        raise ProbeError("probe_installed_mihomo_required")
    if exe.name.lower() == "flclashcore.exe":
        raise ProbeError("probe_flclash_runtime_unsupported_choose_installed_mihomo")
    try:
        version = subprocess.run([str(exe), "-v"], capture_output=True, timeout=5,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        identity = (version.stdout + version.stderr).decode("utf-8", errors="ignore").lower()
    except (OSError, subprocess.TimeoutExpired):
        raise ProbeError("probe_installed_mihomo_required") from None
    if version.returncode != 0 or not any(marker in identity for marker in ("mihomo", "clash meta")):
        raise ProbeError("probe_mihomo_cli_required")
    parsed = urlsplit(test_url)
    if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password:
        raise ProbeError("probe_https_trace_required")
    if not isinstance(limit, int) or not 1 <= limit <= MAX_ROUTES:
        raise ProbeError("probe_limit_invalid")
    fronts = _front_records(workspace, front_group)
    if not fronts:
        raise ProbeError("probe_front_group_empty")
    if len(fronts) > MAX_FRONTS:
        raise ProbeError("probe_front_pool_too_large_use_fixed_selection")
    originals = {record["id"]: record for record in workspace.get("records", [])}
    records = [r for r in _records(workspace) if r.get("single", True) and not r.get("proxy", {}).get("dialer-proxy")]
    # Focus on selected custom-chain regions without inventing exit attributes.
    target_regions = {region for group in workspace.get("groups", []) if group.get("connection") == "chain"
                      for region in (group.get("filter") or {}).get("regions", [])}
    if target_regions:
        records = [r for r in records if r.get("region") in target_regions]
    report = {"status": "completed", "attempted": 0, "passed": 0, "failed": 0,
              "single_passed": 0, "chain_passed": 0, "eligible_chain_nodes": 0,
              "front_candidates": len(fronts), "remaining": 0, "errors": [],
              "client_selection_changed": False, "system_proxy_changed": False,
              "measurement": "full_https_request_ms", "gui_import_tested": False}
    deadline = time.monotonic() + TOTAL_SECONDS
    application_root = (Path(sys.executable).resolve().parent if getattr(sys, "frozen", False) else
                        Path(__file__).resolve().parents[1])
    runtime_base = Path(runtime_root) if runtime_root is not None else (
        Path(os.environ["PROXY_CONFIG_DATA_DIR"]) / "probes" if os.environ.get("PROXY_CONFIG_DATA_DIR") else
        application_root / "data" / "proxy-config" / "probes")
    timestamp = datetime.now(timezone.utc).isoformat()
    signatures = {record["id"]: node_signature(record) for record in records + fronts}
    effective = {record["id"]: [front for front in _effective_fronts(workspace, front_group, record)
                 if front["id"] != record["id"] and not (record.get("endpoint_hash") and
                 front.get("endpoint_hash") == record["endpoint_hash"])] for record in records}

    def measured(landing, front=None):
        verification = originals[landing["id"]].get("verification", {})
        if front is None:
            return (isinstance(verification.get("single"), bool)
                    and verification.get("single_signature") == signatures[landing["id"]]
                    and verification.get("single_test_url", TRACE_URL) == test_url
                    and (not verification["single"] or
                         verification.get("single_route_evidence") == "isolated_complete_path"))
        path = verification.get("chain_paths", {}).get(front["id"], {})
        return (isinstance(path.get("passed"), bool)
                and isinstance(path.get("compatible"), bool)
                and path.get("landing_signature") == signatures[landing["id"]]
                and path.get("front_signature") == signatures[front["id"]]
                and path.get("test_url", TRACE_URL) == test_url
                and (not path["passed"] or path.get("route_evidence") == "isolated_complete_path"))

    def successful(landing, front=None):
        if not measured(landing, front):
            return False
        verification = originals[landing["id"]]["verification"]
        if front is None:
            return verification["single"]
        path = verification["chain_paths"][front["id"]]
        return (path["passed"] and path["compatible"]
                and landing.get("region") not in {None, "", "UNKNOWN"}
                and path.get("exit_region") == landing.get("region"))

    jobs = [(record, front) for record in records for front in [None] + effective[record["id"]]]
    pending = [(record, front) for record, front in jobs if not measured(record, front)]
    if retry_failed:
        # New and stale paths go first so failures cannot starve later nodes.
        pending.extend((record, front) for record, front in jobs
                       if measured(record, front) and not successful(record, front))
    report["total_paths"] = len(jobs)
    report["skipped_completed"] = len(jobs) - len(pending)
    report["retry_failed"] = bool(retry_failed)
    def run(landing, front=None):
        if report["attempted"] >= limit or time.monotonic() >= deadline:
            return None
        report["attempted"] += 1
        try:
            result = _measure_route(exe, landing, front, test_url, runtime_base,
                                    min(ROUTE_SECONDS, max(.2, deadline - time.monotonic())))
            if result.get("passed") is not True or not result.get("route_confirmed"):
                raise ProbeError("probe_complete_route_not_confirmed")
            report["passed"] += 1
            return result
        except ProbeError as error:
            report["failed"] += 1
            if str(error) not in report["errors"]:
                report["errors"].append(str(error))
            return {"passed": False, "error": str(error)}
        except (OSError, subprocess.SubprocessError):
            report["failed"] += 1
            if "probe_runtime_error" not in report["errors"]:
                report["errors"].append("probe_runtime_error")
            return {"passed": False, "error": "probe_runtime_error"}
    for record, front in pending:
        result = run(record, front)
        if result is None:
            break
        original = originals[record["id"]]
        verification = original.setdefault("verification", {})
        if front is None:
            verification.update({"single": result["passed"], "single_checked_at": timestamp,
                                 "single_signature": signatures[record["id"]], "single_test_url": test_url})
            if result["passed"]:
                verification.update({"single_ms": result["duration_ms"], "exit_region": result["exit_region"],
                                     "single_route_evidence": "isolated_complete_path"})
                verification.pop("single_error", None)
                report["single_passed"] += 1
            else:
                verification["single_error"] = result["error"]
            continue
        path = {"passed": result["passed"], "compatible": False, "checked_at": timestamp,
                "front_signature": signatures[front["id"]], "landing_signature": signatures[record["id"]],
                "test_url": test_url}
        if result["passed"]:
            path.update({"compatible": result["exit_region"] == record.get("region"),
                         "exit_region": result["exit_region"], "chain_ms": result["duration_ms"],
                         "route_evidence": "isolated_complete_path"})
            report["chain_passed"] += 1
        else:
            path["error"] = result["error"]
        verification.setdefault("chain_paths", {})[front["id"]] = path

    for record in records:
        verification = originals[record["id"]].setdefault("verification", {})
        usable_fronts = effective[record["id"]]
        compatible = bool(usable_fronts) and all(successful(record, front) for front in usable_fronts)
        verification["chain_compatible"] = compatible
        verification["chain"] = compatible
        verification["chain_probe_status"] = ("passed" if compatible else "failed"
            if any(measured(record, front) and not successful(record, front) for front in usable_fronts)
            else "unmeasured")
        if compatible:
            verification["chain_exit_region"] = record.get("region")
            report["eligible_chain_nodes"] += 1
        else:
            verification.pop("chain_exit_region", None)
    report["remaining"] = len(pending) - report["attempted"]
    report["path_status"] = {
        "passed": sum(successful(record, front) for record, front in jobs),
        "failed": sum(measured(record, front) and not successful(record, front) for record, front in jobs),
        "unmeasured": sum(not measured(record, front) for record, front in jobs)}
    if report["remaining"]:
        report["status"] = "partial"
    return report
