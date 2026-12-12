//! Explicit, bounded full-path measurements using an already-installed Mihomo.
//! Test processes are isolated, loopback-only and never modify a client's state.

use crate::adapters::{check_cancel, command, core_version, yaml_bytes, ProcessGuard};
use crate::compiler::{matching_nodes, node_signature};
use reqwest::blocking::{Client, Response};
use serde_json::{json, Value};
use std::collections::{BinaryHeap, HashMap, HashSet};
use std::fs;
use std::io::Read;
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::AtomicBool;
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

type LocalResult<T> = Result<T, String>;
const TRACE_URL: &str = "https://www.cloudflare.com/cdn-cgi/trace";
const ROUTE_SECONDS: u64 = 12;
const TOTAL_SECONDS: u64 = 120;

fn id(record: &Value) -> &str {
    record.get("id").and_then(Value::as_str).unwrap_or("")
}

fn all_singles(workspace: &Value) -> Vec<Value> {
    matching_nodes(
        workspace,
        &json!({"name":"probe-local-selection","type":"select","mode":"dynamic",
        "connection":"single","filter":{},"node_ids":[],"references":[]}),
    )
    .into_iter()
    .filter(|r| {
        r.pointer("/proxy/dialer-proxy").is_none_or(Value::is_null)
            && r.get("single").and_then(Value::as_bool).unwrap_or(true)
    })
    .collect()
}

fn front_records(
    workspace: &Value,
    name: &str,
    singles: &[Value],
    visiting: &mut HashSet<String>,
) -> Vec<Value> {
    if let Some(record) = singles
        .iter()
        .find(|r| id(r) == name || r.get("name").and_then(Value::as_str) == Some(name))
    {
        return vec![record.clone()];
    }
    if !visiting.insert(name.to_owned()) {
        return Vec::new();
    }
    let Some(group) = workspace
        .get("groups")
        .and_then(Value::as_array)
        .and_then(|groups| {
            groups
                .iter()
                .find(|g| g.get("name").and_then(Value::as_str) == Some(name))
        })
    else {
        return Vec::new();
    };
    if group
        .get("connection")
        .and_then(Value::as_str)
        .unwrap_or("single")
        != "single"
    {
        return Vec::new();
    }
    let mut members = matching_nodes(workspace, group);
    for reference in group
        .get("references")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
    {
        members.extend(front_records(workspace, reference, singles, visiting));
    }
    visiting.remove(name);
    let mut seen = HashSet::new();
    members
        .into_iter()
        .filter(|r| {
            r.pointer("/proxy/dialer-proxy").is_none_or(Value::is_null)
                && seen.insert(id(r).to_owned())
        })
        .collect()
}

fn same_endpoint(a: &Value, b: &Value) -> bool {
    id(a) == id(b)
        || a.get("endpoint_hash")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .is_some_and(|endpoint| {
                b.get("endpoint_hash").and_then(Value::as_str) == Some(endpoint)
            })
}

fn automatic_front(workspace: &Value, name: &str) -> bool {
    crate::compiler::front_uses_automatic_selection(workspace, name)
}

fn port() -> LocalResult<u16> {
    let listener = TcpListener::bind(("127.0.0.1", 0)).map_err(|_| "probe_loopback_port_failed")?;
    Ok(listener
        .local_addr()
        .map_err(|_| "probe_loopback_port_failed")?
        .port())
}

fn controller(client: &Client, address: &str, secret: &str, path: &str) -> LocalResult<Value> {
    let response = client
        .get(format!("{address}{path}"))
        .bearer_auth(secret)
        .send()
        .map_err(|_| "probe_controller_request_failed")?
        .error_for_status()
        .map_err(|_| "probe_controller_request_failed")?;
    let mut content = Vec::new();
    response
        .take(4 * 1024 * 1024 + 1)
        .read_to_end(&mut content)
        .map_err(|_| "probe_controller_response_invalid")?;
    if content.len() > 4 * 1024 * 1024 {
        return Err("probe_controller_response_large".into());
    }
    serde_json::from_slice(&content).map_err(|_| "probe_controller_response_invalid".into())
}

fn route_confirmed(reply: &Value, expected: &[&str], hostname: &str) -> bool {
    reply
        .get("connections")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .any(|connection| {
            let host = connection
                .pointer("/metadata/host")
                .and_then(Value::as_str)
                .unwrap_or("");
            if host != hostname {
                return false;
            }
            let chains: HashSet<_> = connection
                .get("chains")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .collect();
            expected.iter().all(|name| chains.contains(name))
        })
}

fn trace_region(content: &[u8]) -> LocalResult<String> {
    let region = String::from_utf8_lossy(content)
        .lines()
        .find_map(|line| {
            line.strip_prefix("loc=")
                .map(|value| value.trim().to_ascii_uppercase())
        })
        .ok_or("probe_trace_region_missing")?;
    if region.len() != 2 || !region.bytes().all(|b| b.is_ascii_alphabetic()) {
        return Err("probe_trace_region_missing".into());
    }
    Ok(region)
}

fn send_with_cancel(
    client: Client,
    url: String,
    deadline: Instant,
    cancel: &AtomicBool,
) -> LocalResult<Response> {
    let (sender, receiver) = mpsc::sync_channel(1);
    // The request has a hard client deadline. On cancellation the owning test
    // process is killed, which closes the loopback proxy and ends this request.
    thread::spawn(move || {
        let response = client
            .get(url)
            .send()
            .map_err(|_| "probe_trace_request_failed".to_string())
            .and_then(|r| {
                r.error_for_status()
                    .map_err(|_| "probe_trace_request_failed".to_string())
            });
        let _ = sender.send(response);
    });
    loop {
        check_cancel(cancel)?;
        if Instant::now() >= deadline {
            return Err("probe_trace_timeout".into());
        }
        match receiver.recv_timeout(Duration::from_millis(50)) {
            Ok(result) => return result,
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                return Err("probe_trace_request_failed".into())
            }
        }
    }
}

fn measure(
    core: &Path,
    landing: &Value,
    front: Option<&Value>,
    runtime: &Path,
    timeout: Duration,
    cancel: &AtomicBool,
) -> LocalResult<Value> {
    check_cancel(cancel)?;
    let proxy_port = port()?;
    let mut controller_port = port()?;
    while proxy_port == controller_port {
        controller_port = port()?;
    }
    let secret = uuid::Uuid::new_v4().to_string();
    let mut proxies = Vec::new();
    let mut landing_proxy = landing
        .get("proxy")
        .filter(|v| v.is_object())
        .ok_or("probe_node_invalid")?
        .clone();
    landing_proxy["name"] = json!("probe-landing");
    landing_proxy
        .as_object_mut()
        .ok_or("probe_node_invalid")?
        .remove("dialer-proxy");
    if let Some(front) = front {
        let mut proxy = front
            .get("proxy")
            .filter(|v| v.is_object())
            .ok_or("probe_front_invalid")?
            .clone();
        proxy["name"] = json!("probe-front");
        proxy
            .as_object_mut()
            .ok_or("probe_front_invalid")?
            .remove("dialer-proxy");
        proxies.push(proxy);
        landing_proxy["dialer-proxy"] = json!("probe-front");
    }
    proxies.push(landing_proxy);
    let config = json!({"mode":"rule","log-level":"silent","allow-lan":false,"bind-address":"127.0.0.1",
        "mixed-port":proxy_port,"external-controller":format!("127.0.0.1:{controller_port}"),"secret":secret,
        "tun":{"enable":false},"dns":{"enable":false},"proxies":proxies,"rules":["MATCH,probe-landing"]});
    fs::create_dir_all(runtime).map_err(|_| "probe_runtime_directory_failed")?;
    let temporary = tempfile::Builder::new()
        .prefix("route-")
        .tempdir_in(runtime)
        .map_err(|_| "probe_runtime_directory_failed")?;
    let config_path = temporary.path().join("config.yaml");
    fs::write(&config_path, yaml_bytes(&config)?).map_err(|_| "probe_runtime_write_failed")?;
    let mut command = command(core);
    command
        .arg("-d")
        .arg(temporary.path())
        .arg("-f")
        .arg(&config_path)
        .stdout(Stdio::null());
    let mut process =
        ProcessGuard::new(command.spawn().map_err(|_| "probe_runtime_start_failed")?)?;
    let deadline = Instant::now() + timeout;
    let control_client = Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(1))
        .build()
        .map_err(|_| "probe_http_client_failed")?;
    let control_url = format!("http://127.0.0.1:{controller_port}");
    loop {
        check_cancel(cancel)?;
        if process
            .child
            .try_wait()
            .map_err(|_| "probe_runtime_process_failed")?
            .is_some()
        {
            return Err("probe_runtime_start_failed".into());
        }
        if Instant::now() >= deadline {
            return Err("probe_runtime_start_timeout".into());
        }
        if controller(&control_client, &control_url, &secret, "/version").is_ok() {
            break;
        }
        thread::sleep(Duration::from_millis(80));
    }
    let proxy = reqwest::Proxy::all(format!("http://127.0.0.1:{proxy_port}"))
        .map_err(|_| "probe_http_client_failed")?;
    let route_client = Client::builder()
        .no_proxy()
        .proxy(proxy)
        .connect_timeout(Duration::from_secs(3))
        .timeout(deadline.saturating_duration_since(Instant::now()))
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|_| "probe_http_client_failed")?;
    let started = Instant::now();
    let mut response = send_with_cancel(route_client, TRACE_URL.to_owned(), deadline, cancel)?;
    let active = controller(&control_client, &control_url, &secret, "/connections")?;
    let expected: &[&str] = if front.is_some() {
        &["probe-landing", "probe-front"]
    } else {
        &["probe-landing"]
    };
    if !route_confirmed(&active, expected, "www.cloudflare.com") {
        return Err("probe_complete_route_not_confirmed".into());
    }
    let mut content = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        check_cancel(cancel)?;
        if Instant::now() >= deadline {
            return Err("probe_trace_timeout".into());
        }
        let count = response
            .read(&mut chunk)
            .map_err(|_| "probe_trace_request_failed")?;
        if count == 0 {
            break;
        }
        content.extend_from_slice(&chunk[..count]);
        if content.len() > 64 * 1024 {
            return Err("probe_trace_response_large".into());
        }
    }
    let region = trace_region(&content)?;
    Ok(
        json!({"passed":true,"route_confirmed":true,"exit_region":region,
        "duration_ms":started.elapsed().as_millis() as u64,"route_evidence":"isolated_complete_path"}),
    )
}

fn checked_at() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn measurement_order(previous: Option<u64>) -> u64 {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64;
    now.max(previous.unwrap_or(0).saturating_add(1))
}

fn retry_order(proof: &Value, millis: &str, seconds: &str) -> u64 {
    proof[millis]
        .as_u64()
        .unwrap_or_else(|| proof[seconds].as_u64().unwrap_or(0).saturating_mul(1000))
}

fn exit_matches_region(exit: &Value, region: &Value) -> bool {
    let Some(exit) = exit.as_str() else {
        return false;
    };
    exit.len() == 2
        && exit.bytes().all(|b| b.is_ascii_uppercase())
        && !["XX", "ZZ"].contains(&exit)
        && region.as_str() == Some(exit)
}

fn keep_oldest_retry(
    retries: &mut BinaryHeap<(u64, Option<usize>)>,
    candidate: (u64, Option<usize>),
    limit: usize,
) {
    if retries.len() < limit {
        retries.push(candidate);
    } else if retries.peek().is_some_and(|newest| candidate < *newest) {
        retries.pop();
        retries.push(candidate);
    }
}

fn apply_single(original: &mut Value, measured_record: &Value, result: &Value) {
    if !original.get("verification").is_some_and(Value::is_object) {
        original["verification"] = json!({});
    }
    let verification = &mut original["verification"];
    let order = measurement_order(Some(retry_order(
        verification,
        "single_checked_at_ms",
        "single_checked_at",
    )));
    verification["single"] = json!(result
        .get("passed")
        .and_then(Value::as_bool)
        .unwrap_or(false));
    verification["single_checked_at"] = json!(checked_at());
    verification["single_checked_at_ms"] = json!(order);
    verification["single_signature"] = json!(node_signature(measured_record));
    if result["passed"] == true {
        verification["single_ms"] = result["duration_ms"].clone();
        verification["exit_region"] = result["exit_region"].clone();
        verification["single_route_evidence"] = json!("isolated_complete_path");
        verification.as_object_mut().unwrap().remove("single_error");
    } else {
        verification["single_error"] = result
            .get("error")
            .cloned()
            .unwrap_or(json!("probe_trace_request_failed"));
        for key in ["single_ms", "exit_region", "single_route_evidence"] {
            verification.as_object_mut().unwrap().remove(key);
        }
    }
}

fn apply_chain(original: &mut Value, landing: &Value, front: &Value, result: &Value) -> bool {
    if !original.get("verification").is_some_and(Value::is_object) {
        original["verification"] = json!({});
    }
    let verification = &mut original["verification"];
    if !verification
        .get("chain_paths")
        .is_some_and(Value::is_object)
    {
        verification["chain_paths"] = json!({});
    }
    let passed = result["passed"] == true && result["route_confirmed"] == true;
    let compatible = passed && exit_matches_region(&result["exit_region"], &landing["region"]);
    let order = measurement_order(Some(retry_order(
        &verification["chain_paths"][id(front)],
        "checked_at_ms",
        "checked_at",
    )));
    let mut evidence = json!({"passed":passed,"compatible":compatible,"checked_at":checked_at(),
        "checked_at_ms":order,
        "front_signature":node_signature(front),"landing_signature":node_signature(landing)});
    if passed {
        evidence["exit_region"] = result["exit_region"].clone();
        evidence["chain_ms"] = result["duration_ms"].clone();
        evidence["route_evidence"] = json!("isolated_complete_path");
    } else {
        evidence["error"] = result
            .get("error")
            .cloned()
            .unwrap_or(json!("probe_complete_route_not_confirmed"));
    }
    verification["chain_paths"][id(front)] = evidence;
    compatible
}

fn single_current(record: &Value, signature: &str) -> bool {
    let proof = &record["verification"];
    proof["single_signature"].as_str() == Some(signature)
        && proof["single_checked_at"].as_u64().is_some()
        && proof["single"].as_bool().is_some()
        && (proof["single"] == false || proof["single_route_evidence"] == "isolated_complete_path")
}

fn path_current(
    record: &Value,
    front: &Value,
    landing_signature: &str,
    front_signature: &str,
) -> bool {
    let proof = &record["verification"]["chain_paths"][id(front)];
    proof["landing_signature"].as_str() == Some(landing_signature)
        && proof["front_signature"].as_str() == Some(front_signature)
        && proof["checked_at"].as_u64().is_some()
        && proof["passed"].as_bool().is_some()
        && (proof["passed"] == false
            || (proof["route_evidence"] == "isolated_complete_path"
                && proof["exit_region"].is_string()))
}

fn path_compatible(
    record: &Value,
    front: &Value,
    landing_signature: &str,
    front_signature: &str,
) -> bool {
    let proof = &record["verification"]["chain_paths"][id(front)];
    path_current(record, front, landing_signature, front_signature)
        && proof["passed"] == true
        && exit_matches_region(&proof["exit_region"], &record["region"])
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
struct RouteJob {
    retry: bool,
    checked_at_ms: u64,
    priority: usize,
    landing: usize,
    front: Option<usize>,
}

struct ProbePlan {
    jobs: Vec<RouteJob>,
    total_paths: usize,
    skipped_completed: usize,
    pending: usize,
    passed: usize,
    failed: usize,
    unmeasured: usize,
    compatible: Vec<bool>,
    landing_signatures: Vec<String>,
    front_signatures: Vec<String>,
}

fn plan_routes(
    records: &[Value],
    fronts: &[Value],
    automatic: bool,
    limit: usize,
    retry_failed: bool,
    cancel: &AtomicBool,
    deadline: Instant,
) -> LocalResult<ProbePlan> {
    check_cancel(cancel)?;
    if !(1..=48).contains(&limit) {
        return Err("probe_limit_invalid".into());
    }
    let mut plan = ProbePlan {
        jobs: Vec::new(),
        total_paths: 0,
        skipped_completed: 0,
        pending: 0,
        passed: 0,
        failed: 0,
        unmeasured: 0,
        compatible: Vec::new(),
        landing_signatures: records.iter().map(node_signature).collect(),
        front_signatures: fronts.iter().map(node_signature).collect(),
    };
    let mut jobs = BinaryHeap::new();
    for (landing, record) in records.iter().enumerate() {
        check_cancel(cancel)?;
        if Instant::now() >= deadline {
            return Err("probe_planning_timeout".into());
        }
        let signature = &plan.landing_signatures[landing];
        let mut completed = 0usize;
        let mut fresh = Vec::new();
        let mut retries = BinaryHeap::new();
        plan.total_paths += 1;
        if single_current(record, signature) {
            completed += 1;
            if record["verification"]["single"] == true {
                plan.passed += 1;
            } else {
                plan.failed += 1;
            }
            if retry_failed && record["verification"]["single"] == false {
                keep_oldest_retry(
                    &mut retries,
                    (
                        retry_order(
                            &record["verification"],
                            "single_checked_at_ms",
                            "single_checked_at",
                        ),
                        None,
                    ),
                    limit,
                );
                plan.pending += 1;
            } else {
                plan.skipped_completed += 1;
            }
        } else {
            fresh.push(None);
            plan.pending += 1;
            plan.unmeasured += 1;
        }
        let mut compatible = true;
        let mut has_front = false;
        for (index, candidate) in fronts.iter().enumerate() {
            if index % 64 == 0 {
                check_cancel(cancel)?;
                if Instant::now() >= deadline {
                    return Err("probe_planning_timeout".into());
                }
            }
            if same_endpoint(record, candidate) {
                if !automatic {
                    compatible = false;
                }
                continue;
            }
            has_front = true;
            plan.total_paths += 1;
            if path_current(record, candidate, signature, &plan.front_signatures[index]) {
                completed += 1;
                if path_compatible(record, candidate, signature, &plan.front_signatures[index]) {
                    plan.passed += 1;
                } else {
                    plan.failed += 1;
                    compatible = false;
                }
                if retry_failed
                    && !path_compatible(record, candidate, signature, &plan.front_signatures[index])
                {
                    keep_oldest_retry(
                        &mut retries,
                        (
                            retry_order(
                                &record["verification"]["chain_paths"][id(candidate)],
                                "checked_at_ms",
                                "checked_at",
                            ),
                            Some(index),
                        ),
                        limit,
                    );
                    plan.pending += 1;
                } else {
                    plan.skipped_completed += 1;
                }
            } else {
                compatible = false;
                plan.unmeasured += 1;
                plan.pending += 1;
                if fresh.len() < limit {
                    fresh.push(Some(index));
                }
            }
        }
        plan.compatible.push(has_front && compatible);
        // Keep only this batch's small set of indexes. New and invalidated
        // routes precede retries; less-tested landings precede old large pools.
        let fresh = fresh.into_iter().map(|front| (0, front)).collect();
        for (retry, routes) in [(false, fresh), (true, retries.into_sorted_vec())] {
            for (ordinal, (checked_at_ms, front)) in routes.into_iter().enumerate() {
                let job = RouteJob {
                    retry,
                    checked_at_ms,
                    priority: completed.saturating_add(ordinal),
                    landing,
                    front,
                };
                if jobs.len() < limit {
                    jobs.push(job);
                } else if jobs.peek().is_some_and(|worst| job < *worst) {
                    jobs.pop();
                    jobs.push(job);
                }
            }
        }
    }
    plan.jobs = jobs.into_sorted_vec();
    Ok(plan)
}

fn select_landings(
    singles: Vec<Value>,
    selected: &[String],
    regions: &HashSet<String>,
) -> Vec<Value> {
    let selected: HashSet<&str> = selected.iter().map(String::as_str).collect();
    singles
        .into_iter()
        .filter(|record| {
            if !selected.is_empty() {
                selected.contains(id(record))
            } else {
                regions.is_empty()
                    || record["region"]
                        .as_str()
                        .is_some_and(|region| regions.contains(region))
            }
        })
        .collect()
}

fn set_chain_flags(record: &mut Value, status: &str, exit: Option<Value>) {
    if !record["verification"].is_object() {
        record["verification"] = json!({});
    }
    let compatible = status == "passed";
    record["verification"]["chain_compatible"] = json!(compatible);
    record["verification"]["chain"] = json!(compatible);
    record["verification"]["chain_probe_status"] = json!(status);
    if compatible {
        record["verification"]["chain_exit_region"] = exit.unwrap_or(Value::Null);
    } else {
        record["verification"]
            .as_object_mut()
            .unwrap()
            .remove("chain_exit_region");
    }
}

fn refresh_chain(
    record: &mut Value,
    fronts: &[Value],
    signature: &str,
    front_signatures: &[String],
    automatic: bool,
) -> bool {
    let mut compatible = true;
    let mut has_front = false;
    let mut unmeasured = false;
    let mut verified_exit = None;
    for (index, front) in fronts.iter().enumerate() {
        if same_endpoint(record, front) {
            if !automatic {
                compatible = false;
            }
            continue;
        }
        has_front = true;
        let current = path_current(record, front, signature, &front_signatures[index]);
        let passed = path_compatible(record, front, signature, &front_signatures[index]);
        unmeasured |= !current;
        if current {
            record["verification"]["chain_paths"][id(front)]["compatible"] = json!(passed);
        }
        if passed {
            verified_exit =
                Some(record["verification"]["chain_paths"][id(front)]["exit_region"].clone());
        }
        compatible &= passed;
    }
    compatible &= has_front;
    let status = if unmeasured {
        "unmeasured"
    } else if compatible {
        "passed"
    } else {
        "failed"
    };
    set_chain_flags(record, status, verified_exit);
    compatible
}

fn runtime_root(workspace: &Value) -> LocalResult<PathBuf> {
    if let Some(raw) = workspace.get("_runtime_root").and_then(Value::as_str) {
        return Ok(PathBuf::from(raw));
    }
    if let Some(root) = std::env::var_os("PROXY_CONFIG_DATA_DIR") {
        return Ok(PathBuf::from(root).join("probes"));
    }
    let exe = std::env::current_exe().map_err(|_| "probe_runtime_directory_failed")?;
    Ok(exe
        .parent()
        .ok_or("probe_runtime_directory_failed")?
        .join("data/proxy-config/probes"))
}

pub fn probe_workspace(
    workspace: &mut Value,
    front: &str,
    limit: usize,
    selected_ids: &[String],
    retry_failed: bool,
    core: &Path,
    cancel: &AtomicBool,
    progress: &dyn Fn(String),
) -> LocalResult<Value> {
    check_cancel(cancel)?;
    if workspace
        .get("demo")
        .and_then(Value::as_bool)
        .unwrap_or(false)
    {
        return Ok(json!({"status":"demo","attempted":0,"passed":0,"failed":0,
            "message":"演示模式不执行网络检测，虚构证据不能用于真实配置。"}));
    }
    if !core.is_file() {
        return Err("probe_installed_mihomo_required".into());
    }
    if core
        .file_name()
        .and_then(|s| s.to_str())
        .is_some_and(|s| s.eq_ignore_ascii_case("FlClashCore.exe"))
    {
        return Err("probe_flclash_runtime_unsupported_choose_installed_mihomo".into());
    }
    if core_version(core, cancel)?.is_none() {
        return Err("probe_mihomo_cli_required".into());
    }
    if !(1..=48).contains(&limit) {
        return Err("probe_limit_invalid".into());
    }
    let singles = all_singles(workspace);
    let fronts = front_records(workspace, front, &singles, &mut HashSet::new());
    if fronts.is_empty() {
        return Err("probe_front_group_empty".into());
    }
    let regions: HashSet<String> = workspace
        .get("groups")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter(|g| g.get("connection").and_then(Value::as_str) == Some("chain"))
        .flat_map(|g| {
            g.pointer("/filter/regions")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .map(str::to_owned)
        })
        .collect();
    let records = select_landings(singles, selected_ids, &regions);
    if records.is_empty() {
        return Err("probe_landing_selection_empty".into());
    }
    let automatic = automatic_front(workspace, front);
    let deadline = Instant::now() + Duration::from_secs(TOTAL_SECONDS);
    progress("按当前参数签名准备未测与失败重试队列".into());
    let plan = plan_routes(
        &records,
        &fronts,
        automatic,
        limit,
        retry_failed,
        cancel,
        deadline,
    )?;
    let indices: HashMap<String, usize> = workspace["records"]
        .as_array()
        .ok_or("probe_node_disappeared")?
        .iter()
        .enumerate()
        .map(|(index, record)| (id(record).to_owned(), index))
        .collect();
    let runtime = runtime_root(workspace)?;
    let mut attempted = 0usize;
    let mut passed = 0usize;
    let mut failed = 0usize;
    let mut single_passed = 0usize;
    let mut chain_passed = 0usize;
    let mut retried_failed = 0usize;
    let mut path_passed = plan.passed;
    let mut path_failed = plan.failed;
    let mut unmeasured = plan.unmeasured;
    let mut errors = HashSet::new();
    for job in &plan.jobs {
        check_cancel(cancel)?;
        if Instant::now() >= deadline {
            break;
        }
        let landing = &records[job.landing];
        let candidate = job.front.map(|index| &fronts[index]);
        progress(format!(
            "检测{} {}/{}",
            if candidate.is_some() {
                "完整链式路径"
            } else {
                "单跳"
            },
            attempted + 1,
            plan.jobs.len()
        ));
        attempted += 1;
        let result = match measure(
            core,
            landing,
            candidate,
            &runtime,
            Duration::from_secs(ROUTE_SECONDS)
                .min(deadline.saturating_duration_since(Instant::now())),
            cancel,
        ) {
            Ok(result) => result,
            Err(code) if code == "operation_cancelled" => return Err(code),
            Err(code) => {
                errors.insert(code.clone());
                json!({"passed":false,"error":code})
            }
        };
        let index = *indices.get(id(landing)).ok_or("probe_node_disappeared")?;
        let compatible = if let Some(candidate) = candidate {
            apply_chain(
                &mut workspace["records"][index],
                landing,
                candidate,
                &result,
            )
        } else {
            apply_single(&mut workspace["records"][index], landing, &result);
            result["passed"] == true
        };
        if job.retry {
            retried_failed += 1;
            path_failed = path_failed.saturating_sub(1);
        } else {
            unmeasured = unmeasured.saturating_sub(1);
        }
        if compatible {
            passed += 1;
            path_passed += 1;
            if candidate.is_some() {
                chain_passed += 1;
            } else {
                single_passed += 1;
            }
        } else {
            failed += 1;
            path_failed += 1;
            if result["passed"] == true {
                errors.insert("probe_exit_region_mismatch".into());
            }
        }
    }
    let mut eligible = plan.compatible.clone();
    for landing in 0..records.len() {
        check_cancel(cancel)?;
        let index = *indices
            .get(id(&records[landing]))
            .ok_or("probe_node_disappeared")?;
        eligible[landing] = refresh_chain(
            &mut workspace["records"][index],
            &fronts,
            &plan.landing_signatures[landing],
            &plan.front_signatures,
            automatic,
        );
    }
    let remaining = plan.pending.saturating_sub(attempted);
    let mut errors: Vec<_> = errors.into_iter().collect();
    errors.sort();
    Ok(
        json!({"status":if remaining>0{"partial"}else{"completed"},"attempted":attempted,"passed":passed,"failed":failed,
        "single_passed":single_passed,"chain_passed":chain_passed,"eligible_chain_nodes":eligible.iter().filter(|value| **value).count(),
        "front_candidates":fronts.len(),"selected_landings":records.len(),"total_paths":plan.total_paths,
        "skipped_completed":plan.skipped_completed,"queued":plan.jobs.len(),"retried_failed":retried_failed,
        "path_status":{"passed":path_passed,"failed":path_failed,"unmeasured":unmeasured},
        "remaining":remaining,"errors":errors,"client_selection_changed":false,"system_proxy_changed":false,
        "measurement":"full_https_request_ms","gui_import_tested":false}),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    fn record(id: &str, region: &str) -> Value {
        json!({"id":id,"source_id":"fictional","name":id,"region":region,
        "protocol":"SOCKS5","single":true,"proxy":{"name":id,"type":"socks5","server":"192.0.2.10","port":1080},"verification":{}})
    }
    fn fronts(count: usize) -> Vec<Value> {
        (0..count)
            .map(|index| {
                let mut front = record(&format!("front-{index}"), "HK");
                front["proxy"]["port"] = json!(2000 + index);
                front["endpoint_hash"] = json!(format!("fake-endpoint-{index}"));
                front
            })
            .collect()
    }
    fn prove_single(record: &mut Value, passed: bool) {
        let measured = record.clone();
        apply_single(
            record,
            &measured,
            &json!({"passed":passed,"route_confirmed":passed,"exit_region":"JP","duration_ms":42,"error":"probe_trace_request_failed"}),
        );
    }
    fn prove_chain(record: &mut Value, front: &Value, passed: bool) {
        let measured = record.clone();
        apply_chain(
            record,
            &measured,
            front,
            &json!({"passed":passed,"route_confirmed":passed,"exit_region":"JP","duration_ms":84,"error":"probe_trace_request_failed"}),
        );
    }
    fn plan(records: &[Value], fronts: &[Value], limit: usize, retry: bool) -> ProbePlan {
        plan_routes(
            records,
            fronts,
            true,
            limit,
            retry,
            &AtomicBool::new(false),
            Instant::now() + Duration::from_secs(5),
        )
        .unwrap()
    }
    #[test]
    fn completed_success_and_failure_are_both_skipped() {
        let fronts = fronts(2);
        let mut landing = record("landing", "JP");
        prove_single(&mut landing, true);
        prove_chain(&mut landing, &fronts[0], false);
        prove_chain(&mut landing, &fronts[1], true);
        let plan = plan(&[landing], &fronts, 48, false);
        assert!(plan.jobs.is_empty());
        assert_eq!(plan.total_paths, 3);
        assert_eq!(plan.skipped_completed, 3);
        assert_eq!(
            (plan.passed, plan.failed, plan.unmeasured, plan.pending),
            (2, 1, 0, 0)
        );
    }
    #[test]
    fn explicit_retry_only_requeues_failed_current_results() {
        let fronts = fronts(2);
        let mut landing = record("landing", "JP");
        prove_single(&mut landing, true);
        prove_chain(&mut landing, &fronts[0], false);
        prove_chain(&mut landing, &fronts[1], true);
        let plan = plan(&[landing], &fronts, 48, true);
        assert_eq!(plan.jobs.len(), 1);
        assert_eq!(plan.jobs[0].front, Some(0));
        assert!(plan.jobs[0].retry);
        assert_eq!(plan.skipped_completed, 2);
        assert_eq!(plan.pending, 1);
    }
    #[test]
    fn consecutive_failure_retries_reach_paths_beyond_the_first_batch() {
        let fronts = fronts(52);
        let mut landing = record("landing", "JP");
        prove_single(&mut landing, true);
        for front in &fronts {
            prove_chain(&mut landing, front, false);
            landing["verification"]["chain_paths"][id(front)]["checked_at_ms"] = json!(1);
        }
        let first = plan(&[landing.clone()], &fronts, 48, true);
        assert_eq!(first.jobs.len(), 48);
        for job in &first.jobs {
            prove_chain(&mut landing, &fronts[job.front.unwrap()], false);
        }
        let second = plan(&[landing], &fronts, 4, true);
        assert_eq!(
            second
                .jobs
                .iter()
                .map(|job| job.front.unwrap())
                .collect::<Vec<_>>(),
            vec![48, 49, 50, 51]
        );
        assert!(second.jobs.iter().all(|job| job.retry));
    }
    #[test]
    fn retry_order_uses_legacy_seconds_and_advances_equal_milliseconds() {
        assert_eq!(
            retry_order(&json!({"checked_at":7}), "checked_at_ms", "checked_at"),
            7000
        );
        assert_eq!(
            retry_order(
                &json!({"checked_at":7,"checked_at_ms":9001}),
                "checked_at_ms",
                "checked_at"
            ),
            9001
        );
        assert!(measurement_order(Some(u64::MAX - 1)) >= u64::MAX - 1);
    }
    #[test]
    fn corrected_region_refreshes_success_even_when_another_front_failed() {
        let fronts = fronts(2);
        let mut landing = record("landing", "US");
        prove_single(&mut landing, true);
        prove_chain(&mut landing, &fronts[0], true);
        prove_chain(&mut landing, &fronts[1], false);
        assert_eq!(
            landing["verification"]["chain_paths"][id(&fronts[0])]["compatible"],
            false
        );
        landing["region"] = json!("JP");
        let plan = plan(&[landing.clone()], &fronts, 48, false);
        assert!(plan.jobs.is_empty());
        assert_eq!(plan.compatible, vec![false]);
        assert!(!refresh_chain(
            &mut landing,
            &fronts,
            &plan.landing_signatures[0],
            &plan.front_signatures,
            true
        ));
        assert_eq!(
            landing["verification"]["chain_paths"][id(&fronts[0])]["compatible"],
            true
        );
        assert_eq!(
            landing["verification"]["chain_paths"][id(&fronts[1])]["compatible"],
            false
        );
    }
    #[test]
    fn legacy_boolean_without_complete_route_evidence_never_certifies_a_region() {
        let front = record("front", "HK");
        let mut landing = record("landing", "JP");
        let landing_signature = node_signature(&landing);
        landing["verification"]["chain_paths"][id(&front)] = json!({"passed":true,"compatible":true,"checked_at":1,
            "front_signature":node_signature(&front),"landing_signature":landing_signature,"exit_region":"JP"});
        assert!(!path_compatible(
            &landing,
            &front,
            &node_signature(&landing),
            &node_signature(&front)
        ));
    }
    #[test]
    fn unknown_or_changed_region_does_not_inherit_success_qualification() {
        let front = record("front", "HK");
        let mut landing = record("landing", "JP");
        prove_chain(&mut landing, &front, true);
        landing["region"] = json!("US");
        assert!(!path_compatible(
            &landing,
            &front,
            &node_signature(&landing),
            &node_signature(&front)
        ));
        for region in ["UNKNOWN", "XX", "ZZ"] {
            landing["region"] = json!(region);
            landing["verification"]["chain_paths"][id(&front)]["exit_region"] = json!(region);
            assert!(!path_compatible(
                &landing,
                &front,
                &node_signature(&landing),
                &node_signature(&front)
            ));
        }
    }
    #[test]
    fn explicit_retry_requeues_complete_routes_with_region_mismatch() {
        let fronts = fronts(1);
        let mut landing = record("landing", "US");
        prove_single(&mut landing, true);
        prove_chain(&mut landing, &fronts[0], true);
        assert_eq!(
            landing["verification"]["chain_paths"][id(&fronts[0])]["passed"],
            true
        );
        let plan = plan(&[landing], &fronts, 48, true);
        assert_eq!(plan.jobs.len(), 1);
        assert_eq!(plan.jobs[0].front, Some(0));
        assert!(plan.jobs[0].retry);
        assert_eq!(plan.failed, 1);
    }
    #[test]
    fn full_pool_status_distinguishes_missing_failed_and_confirmed_paths() {
        let fronts = fronts(2);
        let mut landing = record("landing", "JP");
        prove_chain(&mut landing, &fronts[0], false);
        let signature = node_signature(&landing);
        let signatures = fronts.iter().map(node_signature).collect::<Vec<_>>();
        assert!(!refresh_chain(
            &mut landing,
            &fronts,
            &signature,
            &signatures,
            true
        ));
        assert_eq!(landing["verification"]["chain_probe_status"], "unmeasured");
        prove_chain(&mut landing, &fronts[1], false);
        assert!(!refresh_chain(
            &mut landing,
            &fronts,
            &signature,
            &signatures,
            true
        ));
        assert_eq!(landing["verification"]["chain_probe_status"], "failed");
        for front in &fronts {
            prove_chain(&mut landing, front, true);
        }
        assert!(refresh_chain(
            &mut landing,
            &fronts,
            &signature,
            &signatures,
            true
        ));
        assert_eq!(landing["verification"]["chain_probe_status"], "passed");
        assert_eq!(landing["verification"]["chain_exit_region"], "JP");
    }
    #[test]
    fn invalidated_front_requeues_only_its_path() {
        let mut fronts = fronts(2);
        let mut landing = record("landing", "JP");
        prove_single(&mut landing, true);
        for front in &fronts {
            prove_chain(&mut landing, front, true);
        }
        fronts[0]["proxy"]["port"] = json!(9000);
        let plan = plan(&[landing], &fronts, 48, false);
        assert_eq!(plan.jobs.len(), 1);
        assert_eq!(plan.jobs[0].front, Some(0));
        assert!(!plan.jobs[0].retry);
        assert_eq!(plan.skipped_completed, 2);
        assert_eq!(plan.unmeasured, 1);
    }
    #[test]
    fn invalidated_landing_requeues_single_and_all_its_paths() {
        let fronts = fronts(2);
        let mut landing = record("landing", "JP");
        prove_single(&mut landing, true);
        for front in &fronts {
            prove_chain(&mut landing, front, true);
        }
        landing["proxy"]["port"] = json!(9001);
        let plan = plan(&[landing], &fronts, 48, false);
        assert_eq!(plan.jobs.len(), 3);
        assert_eq!(plan.skipped_completed, 0);
        assert_eq!(plan.unmeasured, 3);
        assert!(plan.jobs.iter().any(|job| job.front.is_none()));
    }
    #[test]
    fn resume_reaches_thirteenth_front_after_twelve_failed_paths() {
        let fronts = fronts(15);
        let mut landing = record("landing", "JP");
        prove_single(&mut landing, true);
        for front in &fronts[..12] {
            prove_chain(&mut landing, front, false);
        }
        let first = plan(&[landing.clone()], &fronts, 1, false);
        assert_eq!(first.jobs[0].front, Some(12));
        assert_eq!(first.skipped_completed, 13);
        assert_eq!(first.pending, 3);
        prove_chain(&mut landing, &fronts[12], true);
        let second = plan(&[landing], &fronts, 1, false);
        assert_eq!(second.jobs[0].front, Some(13));
        assert_eq!(second.pending, 2);
    }
    #[test]
    fn new_landings_are_not_starved_by_old_large_front_pools() {
        let fronts = fronts(15);
        let mut old = record("old", "JP");
        prove_single(&mut old, true);
        for front in &fronts[..12] {
            prove_chain(&mut old, front, false);
        }
        let plan = plan(&[old, record("new", "JP")], &fronts, 2, false);
        assert_eq!(plan.jobs.len(), 2);
        assert!(plan.jobs.iter().all(|job| job.landing == 1));
        assert!(plan.jobs.iter().any(|job| job.front.is_none()));
    }
    #[test]
    fn fresh_routes_precede_explicit_failure_retries() {
        let fronts = fronts(2);
        let mut landing = record("landing", "JP");
        prove_single(&mut landing, true);
        prove_chain(&mut landing, &fronts[0], false);
        let plan = plan(&[landing], &fronts, 1, true);
        assert_eq!(plan.jobs[0].front, Some(1));
        assert!(!plan.jobs[0].retry);
        assert_eq!(plan.pending, 2);
    }
    #[test]
    fn selected_landings_do_not_filter_the_front_pool_or_follow_other_regions() {
        let selected = vec!["us".to_owned()];
        let regions = HashSet::from(["JP".to_owned()]);
        let landings = select_landings(
            vec![record("jp", "JP"), record("us", "US")],
            &selected,
            &regions,
        );
        assert_eq!(landings.len(), 1);
        assert_eq!(id(&landings[0]), "us");
        let fronts = fronts(20);
        assert_eq!(plan(&landings, &fronts, 48, false).total_paths, 21);
    }
    #[test]
    fn single_evidence_never_skips_an_unmeasured_chain() {
        let fronts = fronts(1);
        let mut landing = record("landing", "JP");
        prove_single(&mut landing, true);
        let plan = plan(&[landing], &fronts, 48, false);
        assert_eq!(plan.skipped_completed, 1);
        assert_eq!(plan.jobs.len(), 1);
        assert_eq!(plan.jobs[0].front, Some(0));
    }
    #[test]
    fn planning_honors_cancellation_and_deadline() {
        let landing = [record("landing", "JP")];
        let fronts = fronts(1);
        assert_eq!(
            plan_routes(
                &landing,
                &fronts,
                true,
                48,
                false,
                &AtomicBool::new(true),
                Instant::now() + Duration::from_secs(5)
            )
            .err()
            .unwrap(),
            "operation_cancelled"
        );
        assert_eq!(
            plan_routes(
                &landing,
                &fronts,
                true,
                48,
                false,
                &AtomicBool::new(false),
                Instant::now() - Duration::from_secs(1)
            )
            .err()
            .unwrap(),
            "probe_planning_timeout"
        );
    }
    #[test]
    fn trace_persists_only_region() {
        assert_eq!(
            trace_region(b"ip=192.0.2.1\nloc=JP\ntls=TLSv1.3\n").unwrap(),
            "JP"
        );
        assert!(trace_region(b"loc=unknown\n").is_err());
    }
    #[test]
    fn actual_path_needs_both_nodes() {
        let one = json!({"connections":[{"metadata":{"host":"www.cloudflare.com"},"chains":["probe-landing"]}]});
        let both = json!({"connections":[{"metadata":{"host":"www.cloudflare.com"},"chains":["probe-landing","probe-front"]}]});
        assert!(!route_confirmed(
            &one,
            &["probe-landing", "probe-front"],
            "www.cloudflare.com"
        ));
        assert!(route_confirmed(
            &both,
            &["probe-landing", "probe-front"],
            "www.cloudflare.com"
        ));
    }
    #[test]
    fn route_evidence_requires_the_trace_hostname() {
        for host in ["", "fictional.invalid"] {
            let reply = json!({"connections":[{"metadata":{"host":host},"chains":["probe-landing","probe-front"]}]});
            assert!(!route_confirmed(
                &reply,
                &["probe-landing", "probe-front"],
                "www.cloudflare.com"
            ));
        }
    }
    #[test]
    fn single_never_proves_chain() {
        let landing = record("landing", "JP");
        let mut original = landing.clone();
        apply_single(
            &mut original,
            &landing,
            &json!({"passed":true,"exit_region":"JP","duration_ms":50}),
        );
        assert_eq!(original["verification"]["single"], true);
        assert!(original.pointer("/verification/chain_compatible").is_none());
    }
    #[test]
    fn chain_evidence_is_signature_bound_and_region_specific() {
        let landing = record("landing", "JP");
        let front = record("front", "HK");
        let mut original = landing.clone();
        assert!(apply_chain(
            &mut original,
            &landing,
            &front,
            &json!({"passed":true,"route_confirmed":true,"exit_region":"JP","duration_ms":80})
        ));
        let evidence = &original["verification"]["chain_paths"]["front"];
        assert_eq!(evidence["front_signature"], node_signature(&front));
        assert_eq!(evidence["landing_signature"], node_signature(&landing));
        assert_eq!(evidence["route_evidence"], "isolated_complete_path");
        assert!(!apply_chain(
            &mut original,
            &landing,
            &front,
            &json!({"passed":true,"route_confirmed":true,"exit_region":"US","duration_ms":80})
        ));
    }
    #[test]
    fn unconfirmed_chain_never_approved() {
        let landing = record("landing", "JP");
        let front = record("front", "HK");
        let mut original = landing.clone();
        assert!(!apply_chain(
            &mut original,
            &landing,
            &front,
            &json!({"passed":true,"route_confirmed":false,"exit_region":"JP","duration_ms":80})
        ));
    }
    #[test]
    fn automatic_front_excludes_self_manual_preserves_selection() {
        let landing = record("landing", "JP");
        let other = record("other", "HK");
        let candidates = [landing.clone(), other];
        let automatic = plan_routes(
            &[landing.clone()],
            &candidates,
            true,
            48,
            false,
            &AtomicBool::new(false),
            Instant::now() + Duration::from_secs(5),
        )
        .unwrap();
        let manual = plan_routes(
            &[landing],
            &candidates,
            false,
            48,
            false,
            &AtomicBool::new(false),
            Instant::now() + Duration::from_secs(5),
        )
        .unwrap();
        assert_eq!(automatic.total_paths, 2);
        assert_eq!(manual.total_paths, 2);
        assert!(automatic.jobs.iter().all(|job| job.front != Some(0)));
        assert!(manual.jobs.iter().all(|job| job.front != Some(0)));
        assert_eq!(automatic.compatible, vec![false]);
        assert_eq!(manual.compatible, vec![false]);
    }
    #[test]
    fn demo_never_starts_kernel() {
        let mut workspace = json!({"demo":true});
        let report = probe_workspace(
            &mut workspace,
            "front",
            12,
            &[],
            false,
            Path::new("does-not-exist"),
            &AtomicBool::new(false),
            &|_| {},
        )
        .unwrap();
        assert_eq!(report["attempted"], 0);
    }
    #[test]
    fn cancellation_precedes_network() {
        let mut workspace = json!({});
        assert_eq!(
            probe_workspace(
                &mut workspace,
                "front",
                12,
                &[],
                false,
                Path::new("does-not-exist"),
                &AtomicBool::new(true),
                &|_| {}
            )
            .unwrap_err(),
            "operation_cancelled"
        );
    }
}
