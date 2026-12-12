//! Native local validation, self-contained export and immutable history.
//! Private configuration and kernel output never enter an error string.

use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub type LocalResult<T> = Result<T, String>;
const MAX_FILE: u64 = 64 * 1024 * 1024;
const BUILTINS: &[&str] = &["DIRECT", "REJECT", "REJECT-DROP", "PASS", "COMPATIBLE"];

pub(crate) fn check_cancel(cancel: &AtomicBool) -> LocalResult<()> {
    if cancel.load(Ordering::Relaxed) {
        Err("operation_cancelled".into())
    } else {
        Ok(())
    }
}

pub(crate) fn read_yaml(path: &Path) -> LocalResult<Value> {
    if fs::metadata(path).map_err(|_| "bundle_file_missing")?.len() > MAX_FILE {
        return Err("bundle_too_large".into());
    }
    let text = fs::read_to_string(path).map_err(|_| "bundle_file_read_failed")?;
    let value: Value = serde_yaml::from_str(text.trim_start_matches('\u{feff}'))
        .map_err(|_| "bundle_yaml_invalid")?;
    if !value.is_object() {
        return Err("bundle_yaml_invalid".into());
    }
    Ok(value)
}

pub(crate) fn yaml_bytes(value: &Value) -> LocalResult<Vec<u8>> {
    serde_yaml::to_string(value)
        .map(String::into_bytes)
        .map_err(|_| "bundle_yaml_encode_failed".into())
}

fn safe_child(root: &Path, raw: &str) -> LocalResult<PathBuf> {
    let relative = Path::new(raw);
    if raw.is_empty()
        || raw.contains(['\0', ':'])
        || relative.is_absolute()
        || raw.starts_with("\\\\")
        || raw.starts_with("//")
        || raw.as_bytes().get(1) == Some(&b':')
        || relative.components().any(|p| {
            matches!(
                p,
                Component::ParentDir | Component::Prefix(_) | Component::RootDir
            )
        })
    {
        return Err("provider_path_outside_bundle".into());
    }
    let base = root
        .canonicalize()
        .map_err(|_| "bundle_directory_missing")?;
    let child = base
        .join(relative)
        .canonicalize()
        .map_err(|_| "provider_file_missing")?;
    if !child.starts_with(&base) || !child.is_file() {
        return Err("provider_path_outside_bundle".into());
    }
    Ok(child)
}

struct Bundle {
    config: Value,
    bytes: Vec<u8>,
    files: BTreeMap<String, Vec<u8>>,
}

fn bundle(path: &Path) -> LocalResult<Bundle> {
    let config = read_yaml(path)?;
    let bytes = fs::read(path).map_err(|_| "bundle_file_read_failed")?;
    let root = path
        .parent()
        .ok_or("bundle_directory_missing")?
        .canonicalize()
        .map_err(|_| "bundle_directory_missing")?;
    let mut files = BTreeMap::new();
    let mut total = bytes.len();
    for section in ["proxy-providers", "rule-providers"] {
        let Some(providers) = config.get(section) else {
            continue;
        };
        let providers = providers.as_object().ok_or("provider_section_invalid")?;
        for provider in providers.values() {
            if !provider.is_object() {
                return Err("provider_definition_invalid".into());
            }
            match provider.get("type").and_then(Value::as_str) {
                Some("inline") => {
                    if !provider.get("payload").is_some_and(Value::is_array) {
                        return Err("inline_provider_payload_invalid".into());
                    }
                }
                Some("file" | "http") => {
                    let raw = provider
                        .get("path")
                        .and_then(Value::as_str)
                        .ok_or("provider_path_invalid")?;
                    let file = safe_child(&root, raw)?;
                    read_yaml(&file)?;
                    let content = fs::read(&file).map_err(|_| "provider_file_read_failed")?;
                    total += content.len();
                    if total > 256 * 1024 * 1024 {
                        return Err("bundle_too_large".into());
                    }
                    let relative = file
                        .strip_prefix(&root)
                        .map_err(|_| "provider_path_outside_bundle")?
                        .to_string_lossy()
                        .replace('\\', "/");
                    files.insert(relative, content);
                }
                _ => return Err("provider_type_invalid".into()),
            }
        }
    }
    Ok(Bundle {
        config,
        bytes,
        files,
    })
}

fn inline(config: &Value, path: &Path) -> LocalResult<Value> {
    let mut result = config.clone();
    let root = path.parent().ok_or("bundle_directory_missing")?;
    for section in ["proxy-providers", "rule-providers"] {
        let Some(providers) = result.get_mut(section) else {
            continue;
        };
        for definition in providers
            .as_object_mut()
            .ok_or("provider_section_invalid")?
            .values_mut()
        {
            if definition.get("type").and_then(Value::as_str) == Some("inline") {
                continue;
            }
            let raw = definition
                .get("path")
                .and_then(Value::as_str)
                .ok_or("provider_path_invalid")?;
            let payload = read_yaml(&safe_child(root, raw)?)?;
            let key = if section == "proxy-providers" {
                "proxies"
            } else {
                "payload"
            };
            let content = payload
                .get(key)
                .filter(|v| v.is_array())
                .ok_or("provider_payload_invalid")?
                .clone();
            let object = definition
                .as_object_mut()
                .ok_or("provider_definition_invalid")?;
            object.insert("type".into(), json!("inline"));
            object.insert("payload".into(), content);
            for key in ["path", "url", "proxy", "header", "interval"] {
                object.remove(key);
            }
        }
    }
    Ok(result)
}

fn strings(value: Option<&Value>) -> LocalResult<Vec<String>> {
    match value {
        None => Ok(Vec::new()),
        Some(value) => value
            .as_array()
            .ok_or("group_members_invalid")?
            .iter()
            .map(|v| {
                v.as_str()
                    .map(str::to_owned)
                    .ok_or_else(|| "group_members_invalid".into())
            })
            .collect(),
    }
}

fn has_cycle(graph: &HashMap<String, HashSet<String>>) -> bool {
    let mut done = HashSet::new();
    for root in graph.keys() {
        if done.contains(root) {
            continue;
        }
        let mut active = HashSet::new();
        let mut stack = vec![(root.clone(), false)];
        while let Some((node, leaving)) = stack.pop() {
            if leaving {
                active.remove(&node);
                done.insert(node);
                continue;
            }
            if done.contains(&node) {
                continue;
            }
            if !active.insert(node.clone()) {
                return true;
            }
            stack.push((node.clone(), true));
            if let Some(children) = graph.get(&node) {
                for child in children {
                    if active.contains(child) {
                        return true;
                    }
                    if graph.contains_key(child) && !done.contains(child) {
                        stack.push((child.clone(), false));
                    }
                }
            }
        }
    }
    false
}

fn structure(config: &Value) -> LocalResult<Vec<String>> {
    let groups = config
        .get("proxy-groups")
        .and_then(Value::as_array)
        .ok_or("groups_invalid")?;
    let mut errors = HashSet::new();
    let mut group_names = HashSet::new();
    let mut graph: HashMap<String, HashSet<String>> = HashMap::new();
    for group in groups {
        let name = group
            .get("name")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .ok_or("group_name_invalid")?;
        if !group_names.insert(name.to_owned()) {
            errors.insert("group_name_duplicate".to_owned());
        }
        graph.entry(name.to_owned()).or_default();
    }
    let mut nodes = config
        .get("proxies")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let direct_nodes: HashSet<String> = nodes
        .iter()
        .filter_map(|node| node.get("name").and_then(Value::as_str).map(str::to_owned))
        .collect();
    let mut providers: HashMap<String, HashSet<String>> = HashMap::new();
    if let Some(definitions) = config.get("proxy-providers") {
        for (name, definition) in definitions.as_object().ok_or("provider_section_invalid")? {
            let payload = definition
                .get("payload")
                .and_then(Value::as_array)
                .ok_or("provider_payload_invalid")?;
            let prefix = definition
                .pointer("/override/additional-prefix")
                .and_then(Value::as_str)
                .unwrap_or("");
            let suffix = definition
                .pointer("/override/additional-suffix")
                .and_then(Value::as_str)
                .unwrap_or("");
            let mut members = HashSet::new();
            for original in payload {
                let mut proxy = original.clone();
                let raw = proxy
                    .get("name")
                    .and_then(Value::as_str)
                    .ok_or("proxy_name_invalid")?;
                let name = format!("{prefix}{raw}{suffix}");
                proxy["name"] = json!(name);
                if let Some(dialer) = definition.pointer("/override/dialer-proxy") {
                    proxy["dialer-proxy"] = dialer.clone();
                }
                members.insert(name);
                nodes.push(proxy);
            }
            providers.insert(name.to_owned(), members);
        }
    }
    let mut node_names = HashSet::new();
    for proxy in &nodes {
        let name = proxy
            .get("name")
            .and_then(Value::as_str)
            .ok_or("proxy_name_invalid")?;
        if !node_names.insert(name.to_owned()) {
            errors.insert("proxy_name_duplicate".to_owned());
        }
        if group_names.contains(name) {
            errors.insert("group_proxy_name_collision".to_owned());
        }
        graph.entry(name.to_owned()).or_default();
    }
    let known: HashSet<String> = group_names
        .iter()
        .chain(node_names.iter())
        .cloned()
        .chain(BUILTINS.iter().map(|s| s.to_string()))
        .collect();
    for proxy in &nodes {
        if let Some(dialer) = proxy.get("dialer-proxy").and_then(Value::as_str) {
            if !known.contains(dialer) {
                errors.insert("dialer_reference_invalid".into());
            }
            if !BUILTINS.contains(&dialer) {
                graph
                    .entry(proxy["name"].as_str().unwrap_or_default().to_owned())
                    .or_default()
                    .insert(dialer.to_owned());
            }
        }
    }
    for group in groups {
        let name = group["name"].as_str().unwrap_or_default();
        let references = strings(group.get("proxies"))?;
        let uses = strings(group.get("use"))?;
        let filter = regex::Regex::new(group.get("filter").and_then(Value::as_str).unwrap_or(".*"))
            .map_err(|_| "group_filter_invalid")?;
        let exclude = group
            .get("exclude-filter")
            .and_then(Value::as_str)
            .map(regex::Regex::new)
            .transpose()
            .map_err(|_| "group_filter_invalid")?;
        let mut candidates = references.len();
        for reference in references {
            if !known.contains(&reference) {
                errors.insert("group_reference_invalid".into());
            }
            if node_names.contains(&reference) && !direct_nodes.contains(&reference) {
                errors.insert("provider_node_requires_group_selector".into());
            }
            if !BUILTINS.contains(&reference.as_str()) {
                graph.entry(name.into()).or_default().insert(reference);
            }
        }
        for provider in uses {
            match providers.get(&provider) {
                Some(members) => {
                    for member in members {
                        if filter.is_match(member)
                            && !exclude
                                .as_ref()
                                .is_some_and(|pattern| pattern.is_match(member))
                        {
                            candidates += 1;
                            graph
                                .entry(name.into())
                                .or_default()
                                .insert(member.to_owned());
                        }
                    }
                }
                None => {
                    errors.insert("provider_reference_invalid".into());
                }
            }
        }
        if candidates == 0 {
            errors.insert("group_empty".into());
        }
    }
    if has_cycle(&graph) {
        errors.insert("group_or_dialer_cycle".into());
    }
    let rules = config
        .get("rules")
        .and_then(Value::as_array)
        .ok_or("rules_invalid")?;
    let mut matches = 0;
    for (index, rule) in rules.iter().enumerate() {
        let text = rule.as_str().ok_or("rule_invalid")?;
        let tokens: Vec<_> = text.rsplitn(3, ',').collect();
        let target = if tokens.first().is_some_and(|s| s.trim() == "no-resolve") {
            tokens.get(1)
        } else {
            tokens.first()
        };
        if !target.is_some_and(|s| known.contains(s.trim())) {
            errors.insert("rule_reference_invalid".into());
        }
        if text.starts_with("MATCH,") {
            matches += 1;
            if index + 1 != rules.len() {
                errors.insert("match_not_last".into());
            }
        }
    }
    if matches != 1 {
        errors.insert("match_count_invalid".into());
    }
    let mut errors: Vec<_> = errors.into_iter().collect();
    errors.sort();
    Ok(errors)
}

pub(crate) struct ProcessGuard {
    pub child: Child,
    #[cfg(windows)]
    _job: windows_job::Job,
}
impl ProcessGuard {
    pub(crate) fn new(mut child: Child) -> LocalResult<Self> {
        #[cfg(windows)]
        {
            let job = match windows_job::Job::new(&child) {
                Ok(job) => job,
                Err(error) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(error);
                }
            };
            Ok(Self { child, _job: job })
        }
        #[cfg(not(windows))]
        {
            Ok(Self { child })
        }
    }
}
impl Drop for ProcessGuard {
    fn drop(&mut self) {
        if self.child.try_wait().ok().flatten().is_none() {
            let _ = self.child.kill();
        }
        let _ = self.child.wait();
    }
}

pub(crate) fn command(core: &Path) -> Command {
    let mut command = Command::new(core);
    command.stdin(Stdio::null()).stderr(Stdio::null());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        command.creation_flags(0x08000000); // CREATE_NO_WINDOW
    }
    command
}

fn run_cli(
    core: &Path,
    args: &[String],
    timeout: Duration,
    capture: bool,
    cancel: &AtomicBool,
) -> LocalResult<(bool, Vec<u8>)> {
    check_cancel(cancel)?;
    let mut command = command(core);
    command.args(args).stdout(if capture {
        Stdio::piped()
    } else {
        Stdio::null()
    });
    let mut process = ProcessGuard::new(command.spawn().map_err(|_| "target_core_start_failed")?)?;
    let deadline = Instant::now() + timeout;
    loop {
        check_cancel(cancel)?;
        if let Some(status) = process
            .child
            .try_wait()
            .map_err(|_| "target_core_process_failed")?
        {
            let mut output = Vec::new();
            if capture {
                if let Some(stdout) = process.child.stdout.take() {
                    stdout
                        .take(8192)
                        .read_to_end(&mut output)
                        .map_err(|_| "target_core_version_failed")?;
                }
            }
            return Ok((status.success(), output));
        }
        if Instant::now() >= deadline {
            return Err("target_core_validation_timeout".into());
        }
        thread::sleep(Duration::from_millis(30));
    }
}

pub(crate) fn core_version(core: &Path, cancel: &AtomicBool) -> LocalResult<Option<String>> {
    if core
        .file_name()
        .and_then(|s| s.to_str())
        .is_some_and(|s| s.eq_ignore_ascii_case("FlClashCore.exe"))
    {
        return Ok(None);
    }
    let (success, output) = run_cli(core, &["-v".into()], Duration::from_secs(8), true, cancel)?;
    if !success {
        return Err("target_core_version_failed".into());
    }
    let text = String::from_utf8_lossy(&output);
    let pattern = regex::Regex::new(r"(?i)(?:Mihomo(?:\s+Meta)?|Clash[ .]Meta|Clash)\s+(?:version\s+)?([vV]?\d[A-Za-z0-9._+\-]{0,79})")
        .map_err(|_| "internal_version_pattern")?;
    Ok(pattern
        .captures(&text)
        .and_then(|m| m.get(1))
        .map(|m| m.as_str().to_owned()))
}

pub fn installed_cores() -> Value {
    let program = PathBuf::from(
        std::env::var_os("ProgramFiles").unwrap_or_else(|| "C:\\Program Files".into()),
    );
    let local = PathBuf::from(std::env::var_os("LOCALAPPDATA").unwrap_or_default());
    let first = |paths: Vec<PathBuf>| {
        paths
            .into_iter()
            .find(|p| p.is_file())
            .map(|p| p.to_string_lossy().into_owned())
    };
    let verge = first(vec![
        program.join("Clash Verge/verge-mihomo.exe"),
        local.join("Programs/Clash Verge/verge-mihomo.exe"),
    ]);
    let flclash = first(vec![
        program.join("FlClash/FlClashCore.exe"),
        program.join("office91/FlClashCore.exe"),
    ]);
    json!({"verge":verge,"mihomo":verge,"flclash":flclash})
}

fn core_cli_path(path: &Path) -> String {
    let text = path.to_string_lossy();
    #[cfg(windows)]
    {
        // Rust canonical paths use a verbatim prefix. Mihomo joins GeoDB
        // names with '/', which is invalid inside that Windows namespace.
        if let Some(unc) = text.strip_prefix(r"\\?\UNC\") {
            return format!(r"\\{unc}");
        }
        if let Some(drive) = text.strip_prefix(r"\\?\") {
            let bytes = drive.as_bytes();
            if bytes.first().is_some_and(u8::is_ascii_alphabetic)
                && bytes.get(1) == Some(&b':')
                && bytes.get(2) == Some(&b'\\')
            {
                return drive.to_owned();
            }
        }
    }
    text.into_owned()
}

fn assets(
    config: &Value,
    config_path: &Path,
    core: Option<&Path>,
) -> LocalResult<BTreeMap<String, PathBuf>> {
    let serialized =
        String::from_utf8(yaml_bytes(config)?).map_err(|_| "bundle_yaml_encode_failed")?;
    let has = |kind: &str| {
        regex::Regex::new(&format!(r"(?i)\b{kind}\s*,")).is_ok_and(|p| p.is_match(&serialized))
    };
    let geoip = has("GEOIP")
        || (config
            .pointer("/dns/fallback")
            .is_some_and(|v| v.as_array().is_some_and(|a| !a.is_empty()))
            && config
                .pointer("/dns/fallback-filter/geoip")
                .and_then(Value::as_bool)
                .unwrap_or(true));
    let mut requirements = Vec::new();
    if geoip {
        requirements.push(
            if config
                .get("geodata-mode")
                .and_then(Value::as_bool)
                .unwrap_or(false)
            {
                ("geoip.dat", vec!["geoip.dat", "GEOIP.dat"])
            } else {
                ("Country.mmdb", vec!["Country.mmdb"])
            },
        );
    }
    if has("GEOSITE") {
        requirements.push(("geosite.dat", vec!["geosite.dat", "GEOSITE.dat"]));
    }
    if has("IP-ASN") {
        requirements.push(("GeoLite2-ASN.mmdb", vec!["GeoLite2-ASN.mmdb"]));
    }
    let root = config_path.parent().ok_or("bundle_directory_missing")?;
    let mut directories = vec![root.to_owned(), root.join("assets")];
    if let Ok(executable) = std::env::current_exe() {
        if let Some(directory) = executable.parent() {
            directories.push(directory.to_owned());
            directories.push(directory.join("assets"));
        }
    }
    if let Some(core) = core.and_then(Path::parent) {
        directories.push(core.to_owned());
    }
    if let Some(appdata) = std::env::var_os("APPDATA") {
        directories.push(PathBuf::from(&appdata).join("io.github.clash-verge-rev.clash-verge-rev"));
        directories.push(PathBuf::from(&appdata).join("com.follow/clash"));
        directories.push(PathBuf::from(appdata).join("com.follow/flclash"));
    }
    let mut found = BTreeMap::new();
    for (name, alternatives) in requirements {
        let path = directories
            .iter()
            .flat_map(|d| alternatives.iter().map(move |a| d.join(a)))
            .find(|p| p.is_file())
            .ok_or("offline_geodata_assets_required")?;
        found.insert(name.into(), path);
    }
    Ok(found)
}

pub fn validate_bundle(
    config: &Path,
    core: Option<&Path>,
    target: &str,
    cancel: &AtomicBool,
) -> LocalResult<Value> {
    check_cancel(cancel)?;
    if !["mihomo", "verge", "flclash"].contains(&target) {
        return Err("target_invalid".into());
    }
    let bundle = bundle(config)?;
    let checked = inline(&bundle.config, config)?;
    let errors = structure(&checked)?;
    let mut report = json!({"target":target,"structural_ok":errors.is_empty(),"core_ok":null,"core_version":null,
        "errors":errors,"warnings":[],"gui_import_tested":false,"network_tested":false,"method":"structural_only"});
    if report["structural_ok"] == false {
        return Ok(report);
    }
    let auto = installed_cores();
    let automatic = auto.get(target).and_then(Value::as_str).map(PathBuf::from);
    let Some(core) = core.or(automatic.as_deref()).filter(|p| p.is_file()) else {
        report["warnings"] = json!(["target_core_not_found"]);
        return Ok(report);
    };
    let native = core
        .file_name()
        .and_then(|s| s.to_str())
        .is_some_and(|s| s.eq_ignore_ascii_case("FlClashCore.exe"));
    if native != (target == "flclash") {
        report["errors"] = json!([if target == "flclash" {
            "flclash_target_core_required"
        } else {
            "mihomo_cli_core_required"
        }]);
        return Ok(report);
    }
    if !native {
        match core_version(core, cancel) {
            Ok(Some(version)) => report["core_version"] = json!(version),
            Ok(None) => {
                report["errors"] = json!(["mihomo_cli_core_required"]);
                report["core_ok"] = json!(false);
                return Ok(report);
            }
            Err(code) if code == "operation_cancelled" => return Err(code),
            Err(code) => {
                report["errors"] = json!([code]);
                report["core_ok"] = json!(false);
                return Ok(report);
            }
        }
    }
    let root = config.parent().ok_or("bundle_directory_missing")?;
    let temporary = tempfile::Builder::new()
        .prefix(".proxy-config-check-")
        .tempdir_in(root)
        .map_err(|_| "validation_staging_failed")?;
    let files = match assets(&checked, config, Some(core)) {
        Ok(files) => files,
        Err(code) => {
            report["errors"] = json!([code]);
            return Ok(report);
        }
    };
    for (name, path) in &files {
        check_cancel(cancel)?;
        fs::copy(path, temporary.path().join(name)).map_err(|_| "geodata_copy_failed")?;
    }
    report["geodata_files"] = json!(files.keys().collect::<Vec<_>>());
    let test_path = temporary.path().join("config.yaml");
    fs::write(&test_path, yaml_bytes(&checked)?).map_err(|_| "validation_staging_failed")?;
    let result = if native {
        report["method"] = json!("installed_flclash_native_config_validate");
        report["warnings"] = json!([
            "flclash_core_version_not_exposed",
            "flclash_provider_loading_unverified"
        ]);
        native_flclash(core, temporary.path(), &test_path, cancel)
    } else {
        report["method"] = json!("installed_mihomo_-t_inline");
        run_cli(
            core,
            &[
                "-t".into(),
                "-d".into(),
                core_cli_path(temporary.path()),
                "-f".into(),
                core_cli_path(&test_path),
            ],
            Duration::from_secs(30),
            false,
            cancel,
        )
        .map(|r| r.0)
    };
    match result {
        Ok(ok) => {
            report["core_ok"] = json!(ok);
            if !ok {
                report["errors"] = json!(["target_core_config_rejected"]);
            }
        }
        Err(code) if code == "operation_cancelled" => return Err(code),
        Err(code) => {
            report["core_ok"] = json!(false);
            report["errors"] = json!([code]);
        }
    }
    Ok(report)
}

fn require_valid(value: &Value) -> LocalResult<()> {
    if value.get("structural_ok") != Some(&json!(true))
        || value
            .get("errors")
            .and_then(Value::as_array)
            .is_some_and(|v| !v.is_empty())
    {
        return Err("configuration_validation_failed".into());
    }
    if value.get("core_ok") != Some(&json!(true)) {
        return Err("target_core_validation_required".into());
    }
    Ok(())
}

pub(crate) fn atomic_write(path: &Path, bytes: &[u8]) -> LocalResult<()> {
    let root = path.parent().ok_or("output_directory_missing")?;
    fs::create_dir_all(root).map_err(|_| "output_directory_create_failed")?;
    let pending = root.join(format!(".pending-{}", uuid::Uuid::new_v4()));
    let result = (|| {
        let mut file = fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&pending)
            .map_err(|_| "output_write_failed")?;
        file.write_all(bytes).map_err(|_| "output_write_failed")?;
        file.sync_all().map_err(|_| "output_write_failed")?;
        drop(file);
        replace_file(&pending, path)
    })();
    let _ = fs::remove_file(&pending);
    result
}

#[cfg(not(windows))]
fn replace_file(from: &Path, to: &Path) -> LocalResult<()> {
    fs::rename(from, to).map_err(|_| "output_commit_failed".into())
}
#[cfg(windows)]
fn replace_file(from: &Path, to: &Path) -> LocalResult<()> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Storage::FileSystem::{
        MoveFileExW, MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH,
    };
    let from: Vec<u16> = from.as_os_str().encode_wide().chain(Some(0)).collect();
    let to: Vec<u16> = to.as_os_str().encode_wide().chain(Some(0)).collect();
    if unsafe {
        MoveFileExW(
            from.as_ptr(),
            to.as_ptr(),
            MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
        )
    } == 0
    {
        Err("output_commit_failed".into())
    } else {
        Ok(())
    }
}

fn fingerprint(config: &[u8], files: &BTreeMap<String, Vec<u8>>) -> String {
    let mut hash = Sha256::new();
    hash.update((config.len() as u64).to_le_bytes());
    hash.update(config);
    for (name, content) in files {
        hash.update((name.len() as u64).to_le_bytes());
        hash.update(name.as_bytes());
        hash.update((content.len() as u64).to_le_bytes());
        hash.update(content);
    }
    hex::encode(hash.finalize())
}

fn legacy_fingerprint(config: &[u8], files: &BTreeMap<String, Vec<u8>>) -> String {
    let mut hash = Sha256::new();
    hash.update(config);
    for (name, content) in files {
        hash.update(name.as_bytes());
        hash.update(content);
    }
    hex::encode(hash.finalize())
}

fn is_regular(metadata: &fs::Metadata) -> bool {
    if metadata.file_type().is_symlink() {
        return false;
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if metadata.file_attributes() & 0x400 != 0 {
            return false;
        }
    }
    true
}

fn planned_directory(path: &Path) -> LocalResult<PathBuf> {
    let mut existing = if path.is_absolute() {
        path.to_owned()
    } else {
        std::env::current_dir()
            .map_err(|_| "history_directory_missing")?
            .join(path)
    };
    let mut suffix = Vec::new();
    loop {
        match fs::symlink_metadata(&existing) {
            Ok(metadata) => {
                if !metadata.is_dir() || !is_regular(&metadata) {
                    return Err("history_links_forbidden".into());
                }
                let mut resolved = existing
                    .canonicalize()
                    .map_err(|_| "history_directory_missing")?;
                for part in suffix.into_iter().rev() {
                    resolved.push(part);
                }
                return Ok(resolved);
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                suffix.push(
                    existing
                        .file_name()
                        .ok_or("history_path_invalid")?
                        .to_owned(),
                );
                if !existing.pop() {
                    return Err("history_path_invalid".into());
                }
            }
            Err(_) => return Err("history_directory_missing".into()),
        }
    }
}

fn history_file(root: &Path, raw: &str) -> LocalResult<PathBuf> {
    let relative = Path::new(raw);
    if raw.is_empty()
        || raw.contains(['\0', ':'])
        || relative.is_absolute()
        || raw.starts_with("\\\\")
        || raw.starts_with("//")
        || raw.as_bytes().get(1) == Some(&b':')
        || relative.components().any(|part| {
            matches!(
                part,
                Component::ParentDir | Component::Prefix(_) | Component::RootDir
            )
        })
    {
        return Err("provider_path_outside_bundle".into());
    }
    let mut requested = root.to_owned();
    for component in Path::new(raw).components() {
        if let Component::Normal(part) = component {
            requested.push(part);
            if !is_regular(&fs::symlink_metadata(&requested).map_err(|_| "history_file_missing")?) {
                return Err("history_links_forbidden".into());
            }
        }
    }
    let file = safe_child(root, raw)?;
    if fs::metadata(&file)
        .map_err(|_| "history_file_missing")?
        .len()
        > MAX_FILE
    {
        return Err("bundle_too_large".into());
    }
    Ok(file)
}

struct VerifiedHistory {
    bundle: Bundle,
    manifest: Value,
    legacy: bool,
}

fn verified_history(path: &Path, id: &str, cancel: &AtomicBool) -> LocalResult<VerifiedHistory> {
    check_cancel(cancel)?;
    let metadata = fs::symlink_metadata(path).map_err(|_| "history_version_missing")?;
    if !is_regular(&metadata) {
        return Err("history_links_forbidden".into());
    }
    if !metadata.is_dir() {
        return Err("history_version_invalid".into());
    }
    let manifest_path = history_file(path, "manifest.json")?;
    let manifest: Value =
        serde_json::from_slice(&fs::read(manifest_path).map_err(|_| "history_manifest_missing")?)
            .map_err(|_| "history_manifest_invalid")?;
    if manifest["version"].as_str() != Some(id) {
        return Err("history_manifest_invalid".into());
    }
    let config = history_file(path, "config.yaml")?;
    let value = read_yaml(&config)?;
    for section in ["proxy-providers", "rule-providers"] {
        for provider in value
            .get(section)
            .and_then(Value::as_object)
            .into_iter()
            .flat_map(|providers| providers.values())
        {
            if matches!(
                provider.get("type").and_then(Value::as_str),
                Some("file" | "http")
            ) {
                history_file(
                    path,
                    provider
                        .get("path")
                        .and_then(Value::as_str)
                        .ok_or("provider_path_invalid")?,
                )?;
            }
        }
    }
    let mut source = bundle(&config)?;
    let legacy = manifest.get("files").is_none()
        || manifest.get("digest").and_then(Value::as_str) == Some("python-v1");
    if manifest.get("files").is_some() {
        let mut files = BTreeMap::new();
        let mut total = source.bytes.len();
        for raw in strings(manifest.get("files"))? {
            check_cancel(cancel)?;
            let file = history_file(path, &raw)?;
            let bytes = fs::read(file).map_err(|_| "history_file_read_failed")?;
            total += bytes.len();
            if total > 256 * 1024 * 1024 {
                return Err("bundle_too_large".into());
            }
            files.insert(raw, bytes);
        }
        if source
            .files
            .iter()
            .any(|(name, bytes)| files.get(name) != Some(bytes))
        {
            return Err("history_version_modified".into());
        }
        source.files = files;
    }
    let digest = if legacy {
        legacy_fingerprint(&source.bytes, &source.files)
    } else {
        fingerprint(&source.bytes, &source.files)
    };
    if &digest[..20] != id {
        return Err("history_version_modified".into());
    }
    Ok(VerifiedHistory {
        bundle: source,
        manifest,
        legacy,
    })
}

fn timestamp() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn import_steps(target: &str, path: &Path, geodata: bool) -> Value {
    let client = match target {
        "flclash" => "FlClash",
        "verge" => "Clash Verge Rev",
        _ => "Mihomo 兼容客户端",
    };
    let mut steps = vec![
        format!("在{client}中导入本地配置：{}", path.display()),
        "节点 provider 已内嵌，无需复制客户端内部 provider 目录。".into(),
        "由你在客户端选择该配置并重新加载；本应用不会替换原机场或切换线路。".into(),
        "后续更新重新生成、校验并导出，再通过客户端本地配置编辑或重新导入流程更新本项目条目。"
            .into(),
    ];
    if geodata {
        steps.push("配置含 GEOIP/GEOSITE 等规则；配套 GeoDB 已导出。通用 Mihomo 的 HomeDir 设为此导出目录；桌面客户端需具有相应本地 GeoDB，尚未验证其实际资源加载。".into());
    }
    json!(steps)
}

pub fn export_bundle(
    config: &Path,
    destination: &Path,
    core: Option<&Path>,
    target: &str,
    cancel: &AtomicBool,
) -> LocalResult<Value> {
    let validation = validate_bundle(config, core, target, cancel)?;
    require_valid(&validation)?;
    let source = bundle(config)?;
    let standalone = inline(&source.config, config)?;
    let automatic = installed_cores();
    let automatic = automatic
        .get(target)
        .and_then(Value::as_str)
        .map(PathBuf::from);
    let mut files = BTreeMap::new();
    for (name, path) in assets(&standalone, config, core.or(automatic.as_deref()))? {
        check_cancel(cancel)?;
        files.insert(name, fs::read(path).map_err(|_| "geodata_read_failed")?);
    }
    let text = yaml_bytes(&standalone)?;
    let digest = fingerprint(&text, &files);
    let path = write_export(destination, target, &digest, &text, &files, cancel)?;
    Ok(
        json!({"exported":true,"config_to_import":path,"fingerprint":digest,"validation":validation,
        "standalone":files.is_empty(),"provider_files_required":0,"geodata_files_required":files.keys().collect::<Vec<_>>(),
        "client_files_changed":false,"client_selection_changed":false,"next_steps":import_steps(target,&path,!files.is_empty())}),
    )
}

fn export_file_exists(path: &Path, content: &[u8], conflict: &str) -> LocalResult<bool> {
    match fs::symlink_metadata(path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Ok(metadata)
            if metadata.is_file()
                && !metadata.file_type().is_symlink()
                && fs::read(path).ok().as_deref() == Some(content) =>
        {
            Ok(true)
        }
        _ => Err(conflict.into()),
    }
}

fn write_export(
    destination: &Path,
    target: &str,
    digest: &str,
    text: &[u8],
    files: &BTreeMap<String, Vec<u8>>,
    cancel: &AtomicBool,
) -> LocalResult<PathBuf> {
    check_cancel(cancel)?;
    fs::create_dir_all(destination).map_err(|_| "export_directory_create_failed")?;
    if !fs::symlink_metadata(destination)
        .is_ok_and(|metadata| metadata.is_dir() && !metadata.file_type().is_symlink())
    {
        return Err("export_directory_invalid".into());
    }
    let path = destination.join(format!("Proxy Config-rust-{target}-{}.yaml", &digest[..12]));
    let mut missing = Vec::new();
    for (name, content) in files {
        let asset = destination.join(name);
        let conflict = "export_geodata_conflict_choose_new_directory";
        if !export_file_exists(&asset, content, conflict)? {
            missing.push((asset, content.as_slice(), conflict));
        }
    }
    if !export_file_exists(&path, text, "export_version_conflict")? {
        // Commit the main YAML after every required GeoDB file is available.
        missing.push((path.clone(), text, "export_version_conflict"));
    }
    let mut staged = Vec::new();
    for (target, content, conflict) in missing {
        check_cancel(cancel)?;
        let mut file = tempfile::Builder::new()
            .prefix(".pending-export-")
            .tempfile_in(destination)
            .map_err(|_| "export_staging_failed")?;
        file.write_all(content).map_err(|_| "export_write_failed")?;
        file.flush().map_err(|_| "export_write_failed")?;
        staged.push((target, content, conflict, file));
    }
    check_cancel(cancel)?;
    for (target, content, conflict, file) in staged {
        if file.persist_noclobber(&target).is_err()
            && !export_file_exists(&target, content, conflict)?
        {
            return Err("export_commit_failed".into());
        }
    }
    Ok(path)
}

pub fn commit_version(
    config: &Path,
    history: &Path,
    core: Option<&Path>,
    target: &str,
    cancel: &AtomicBool,
) -> LocalResult<Value> {
    let validation = validate_bundle(config, core, target, cancel)?;
    require_valid(&validation)?;
    let mut source = bundle(config)?;
    let automatic = installed_cores();
    let automatic = automatic
        .get(target)
        .and_then(Value::as_str)
        .map(PathBuf::from);
    for (name, path) in assets(&source.config, config, core.or(automatic.as_deref()))? {
        check_cancel(cancel)?;
        source
            .files
            .insert(name, fs::read(path).map_err(|_| "geodata_read_failed")?);
    }
    let digest = fingerprint(&source.bytes, &source.files);
    let version = &digest[..20];
    fs::create_dir_all(history).map_err(|_| "history_directory_create_failed")?;
    let final_dir = history.join(version);
    if final_dir.exists() {
        let manifest = fs::read(final_dir.join("manifest.json"))
            .ok()
            .filter(|bytes| bytes.len() as u64 <= MAX_FILE)
            .and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok());
        let expected_files = json!(source.files.keys().collect::<Vec<_>>());
        if !fs::symlink_metadata(&final_dir)
            .is_ok_and(|metadata| metadata.is_dir() && !metadata.file_type().is_symlink())
            || !manifest.as_ref().is_some_and(|value| {
                value["version"].as_str() == Some(version) && value["files"] == expected_files
            })
            || fs::read(final_dir.join("config.yaml")).ok().as_deref()
                != Some(source.bytes.as_slice())
            || source.files.iter().any(|(name, content)| {
                fs::read(final_dir.join(name)).ok().as_deref() != Some(content.as_slice())
            })
        {
            return Err("history_version_modified".into());
        }
    } else {
        let temporary = tempfile::Builder::new()
            .prefix(".pending-history-")
            .tempdir_in(history)
            .map_err(|_| "history_staging_failed")?;
        let stage = temporary.path().join(version);
        fs::create_dir(&stage).map_err(|_| "history_staging_failed")?;
        fs::write(stage.join("config.yaml"), &source.bytes).map_err(|_| "history_write_failed")?;
        for (name, content) in &source.files {
            check_cancel(cancel)?;
            let path = stage.join(name);
            fs::create_dir_all(path.parent().ok_or("history_path_invalid")?)
                .map_err(|_| "history_write_failed")?;
            fs::write(path, content).map_err(|_| "history_write_failed")?;
        }
        let manifest = json!({"format":2,"digest":"length-prefixed-sha256","version":version,"target":target,"created":timestamp().to_string(),"created_unix":timestamp(),
            "validation":validation,"groups":source.config["proxy-groups"].as_array().map_or(0,Vec::len),
            "providers":source.config["proxy-providers"].as_object().map_or(0,serde_json::Map::len),
            "rules":source.config["rules"].as_array().map_or(0,Vec::len),"files":source.files.keys().collect::<Vec<_>>()});
        fs::write(
            stage.join("manifest.json"),
            serde_json::to_vec_pretty(&manifest).map_err(|_| "history_manifest_encode_failed")?,
        )
        .map_err(|_| "history_write_failed")?;
        check_cancel(cancel)?;
        fs::rename(stage, &final_dir).map_err(|_| "history_commit_failed")?;
    }
    check_cancel(cancel)?;
    atomic_write(
        &history.join("current.json"),
        &serde_json::to_vec(&json!({"version":version,"target":target}))
            .map_err(|_| "history_manifest_encode_failed")?,
    )?;
    Ok(
        json!({"version":version,"config_path":final_dir.join("config.yaml"),"validation":validation,"client_files_changed":false}),
    )
}

fn valid_id(id: &str) -> bool {
    id.len() == 20
        && id
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

pub fn history_versions(history: &Path) -> LocalResult<Value> {
    if !history.exists() {
        return Ok(json!([]));
    }
    let mut rows = Vec::new();
    for entry in fs::read_dir(history).map_err(|_| "history_read_failed")? {
        let Ok(entry) = entry else { continue };
        let path = entry.path();
        let Some(id) = path.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        if !valid_id(id)
            || !entry
                .file_type()
                .is_ok_and(|t| t.is_dir() && !t.is_symlink())
        {
            continue;
        }
        let Ok(bytes) = fs::read(path.join("manifest.json")) else {
            continue;
        };
        let Ok(manifest) = serde_json::from_slice::<Value>(&bytes) else {
            continue;
        };
        if manifest.get("version").and_then(Value::as_str) != Some(id) {
            continue;
        }
        let mut row = serde_json::Map::new();
        for key in [
            "version",
            "target",
            "created",
            "created_unix",
            "groups",
            "providers",
            "rules",
        ] {
            row.insert(
                key.into(),
                manifest.get(key).cloned().unwrap_or(Value::Null),
            );
        }
        rows.push(Value::Object(row));
    }
    rows.sort_by(|a, b| {
        b["created_unix"]
            .as_u64()
            .unwrap_or(0)
            .cmp(&a["created_unix"].as_u64().unwrap_or(0))
            .then_with(|| {
                b["created"]
                    .as_str()
                    .unwrap_or("")
                    .cmp(a["created"].as_str().unwrap_or(""))
            })
    });
    Ok(Value::Array(rows))
}

pub fn rollback_version(
    history: &Path,
    id: &str,
    core: Option<&Path>,
    target: &str,
    cancel: &AtomicBool,
) -> LocalResult<Value> {
    check_cancel(cancel)?;
    if !valid_id(id) {
        return Err("history_version_invalid".into());
    }
    let root = history
        .canonicalize()
        .map_err(|_| "history_directory_missing")?;
    let path = root.join(id);
    let verified = verified_history(&path, id, cancel)?;
    let config = path.join("config.yaml");
    let validation = validate_bundle(&config, core, target, cancel)?;
    require_valid(&validation)?;
    check_cancel(cancel)?;
    atomic_write(
        &root.join("current.json"),
        &serde_json::to_vec(&json!({"version":id,"target":target}))
            .map_err(|_| "history_manifest_encode_failed")?,
    )?;
    Ok(
        json!({"restored":true,"version":id,"config_path":config,"validation":validation,"legacy_history":verified.legacy,"client_files_changed":false,
        "next_steps":["历史版本已设为本应用当前配置。导出此版本后，由你在客户端重新导入或应用；编辑模型保持当前设置。"]}),
    )
}

pub fn import_history(
    source: &Path,
    destination: &Path,
    cancel: &AtomicBool,
) -> LocalResult<Value> {
    check_cancel(cancel)?;
    let source_meta = match fs::symlink_metadata(source) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Ok(
                json!({"imported":0,"skipped":0,"errors":0,"error_codes":[],"source_current_changed":false,"destination_current_changed":false}),
            )
        }
        Err(_) => return Err("history_directory_missing".into()),
    };
    if !source_meta.is_dir() || !is_regular(&source_meta) {
        return Err("history_links_forbidden".into());
    }
    let source = source
        .canonicalize()
        .map_err(|_| "history_directory_missing")?;
    let destination = planned_directory(destination)?;
    if source.starts_with(&destination) || destination.starts_with(&source) {
        return Err("history_import_overlapping_directories".into());
    }
    fs::create_dir_all(&destination).map_err(|_| "history_directory_create_failed")?;
    if !is_regular(&fs::symlink_metadata(&destination).map_err(|_| "history_directory_missing")?) {
        return Err("history_links_forbidden".into());
    }
    let destination = destination
        .canonicalize()
        .map_err(|_| "history_directory_missing")?;
    if source.starts_with(&destination) || destination.starts_with(&source) {
        return Err("history_import_overlapping_directories".into());
    }
    let mut imported = 0usize;
    let mut skipped = 0usize;
    let mut errors = 0usize;
    let mut codes = HashSet::new();
    for entry in fs::read_dir(&source).map_err(|_| "history_read_failed")? {
        check_cancel(cancel)?;
        let entry = match entry {
            Ok(entry) => entry,
            Err(_) => {
                errors += 1;
                codes.insert("history_entry_read_failed".to_owned());
                continue;
            }
        };
        let path = entry.path();
        let Some(id) = path
            .file_name()
            .and_then(|name| name.to_str())
            .filter(|id| valid_id(id))
        else {
            skipped += 1;
            continue;
        };
        let result = (|| -> LocalResult<bool> {
            let verified = verified_history(&path, id, cancel)?;
            let final_dir = destination.join(id);
            if final_dir.exists() {
                let existing = verified_history(&final_dir, id, cancel)?;
                if existing.bundle.bytes != verified.bundle.bytes
                    || existing.bundle.files != verified.bundle.files
                {
                    return Err("history_import_conflict".into());
                }
                return Ok(false);
            }
            let temporary = tempfile::Builder::new()
                .prefix(".pending-history-import-")
                .tempdir_in(&destination)
                .map_err(|_| "history_staging_failed")?;
            let stage = temporary.path().join(id);
            fs::create_dir(&stage).map_err(|_| "history_staging_failed")?;
            fs::write(stage.join("config.yaml"), &verified.bundle.bytes)
                .map_err(|_| "history_write_failed")?;
            for (raw, bytes) in &verified.bundle.files {
                check_cancel(cancel)?;
                let output = stage.join(raw);
                fs::create_dir_all(output.parent().ok_or("history_path_invalid")?)
                    .map_err(|_| "history_write_failed")?;
                fs::write(output, bytes).map_err(|_| "history_write_failed")?;
            }
            let mut manifest = serde_json::Map::new();
            for key in [
                "version",
                "target",
                "created",
                "created_unix",
                "groups",
                "providers",
                "rules",
            ] {
                if let Some(value) = verified.manifest.get(key) {
                    manifest.insert(key.into(), value.clone());
                }
            }
            manifest.insert("format".into(), json!(2));
            manifest.insert(
                "digest".into(),
                json!(if verified.legacy {
                    "python-v1"
                } else {
                    "length-prefixed-sha256"
                }),
            );
            manifest.insert(
                "files".into(),
                json!(verified.bundle.files.keys().collect::<Vec<_>>()),
            );
            fs::write(
                stage.join("manifest.json"),
                serde_json::to_vec_pretty(&manifest)
                    .map_err(|_| "history_manifest_encode_failed")?,
            )
            .map_err(|_| "history_write_failed")?;
            check_cancel(cancel)?;
            fs::rename(stage, final_dir).map_err(|_| "history_commit_failed")?;
            Ok(true)
        })();
        match result {
            Ok(true) => imported += 1,
            Ok(false) => skipped += 1,
            Err(code) if code == "operation_cancelled" => return Err(code),
            Err(code) => {
                errors += 1;
                codes.insert(code);
            }
        }
    }
    let mut codes: Vec<_> = codes.into_iter().collect();
    codes.sort();
    Ok(
        json!({"imported":imported,"skipped":skipped,"errors":errors,"error_codes":codes,"source_current_changed":false,"destination_current_changed":false}),
    )
}

#[cfg(not(windows))]
fn native_flclash(_: &Path, _: &Path, _: &Path, _: &AtomicBool) -> LocalResult<bool> {
    Err("flclash_native_validation_windows_required".into())
}

#[cfg(windows)]
fn native_flclash(
    core: &Path,
    home: &Path,
    config: &Path,
    cancel: &AtomicBool,
) -> LocalResult<bool> {
    native_pipe::validate(core, home, config, cancel)
}

#[cfg(windows)]
mod native_pipe {
    use super::*;
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Foundation::{
        CloseHandle, GetLastError, ERROR_IO_PENDING, ERROR_PIPE_CONNECTED, HANDLE,
        INVALID_HANDLE_VALUE, WAIT_OBJECT_0, WAIT_TIMEOUT,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        ReadFile, WriteFile, FILE_FLAG_OVERLAPPED, PIPE_ACCESS_DUPLEX,
    };
    use windows_sys::Win32::System::Pipes::{
        ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, PIPE_READMODE_BYTE,
        PIPE_TYPE_BYTE, PIPE_WAIT,
    };
    use windows_sys::Win32::System::Threading::{CreateEventW, WaitForSingleObject};
    use windows_sys::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};

    struct Handle(HANDLE);
    impl Drop for Handle {
        fn drop(&mut self) {
            unsafe {
                CloseHandle(self.0);
            }
        }
    }
    fn event() -> LocalResult<Handle> {
        let handle = unsafe { CreateEventW(std::ptr::null(), 1, 0, std::ptr::null()) };
        if handle.is_null() {
            Err("flclash_pipe_event_failed".into())
        } else {
            Ok(Handle(handle))
        }
    }
    fn wait(
        handle: HANDLE,
        overlapped: &mut OVERLAPPED,
        deadline: Instant,
        cancel: &AtomicBool,
    ) -> LocalResult<u32> {
        loop {
            if cancel.load(Ordering::Relaxed) || Instant::now() >= deadline {
                unsafe {
                    CancelIoEx(handle, overlapped);
                }
                let mut transferred = 0;
                // Complete cancellation before the OVERLAPPED storage is freed.
                unsafe {
                    GetOverlappedResult(handle, overlapped, &mut transferred, 1);
                }
                return Err(if cancel.load(Ordering::Relaxed) {
                    "operation_cancelled"
                } else {
                    "target_core_validation_timeout"
                }
                .into());
            }
            match unsafe { WaitForSingleObject(overlapped.hEvent, 50) } {
                WAIT_OBJECT_0 => {
                    let mut transferred = 0;
                    if unsafe { GetOverlappedResult(handle, overlapped, &mut transferred, 0) } == 0
                    {
                        return Err("flclash_pipe_io_failed".into());
                    }
                    return Ok(transferred);
                }
                WAIT_TIMEOUT => {}
                _ => {
                    unsafe {
                        CancelIoEx(handle, overlapped);
                    }
                    let mut transferred = 0;
                    unsafe {
                        GetOverlappedResult(handle, overlapped, &mut transferred, 1);
                    }
                    return Err("flclash_pipe_wait_failed".into());
                }
            }
        }
    }
    fn transfer(
        handle: HANDLE,
        buffer: &mut [u8],
        writing: bool,
        deadline: Instant,
        cancel: &AtomicBool,
    ) -> LocalResult<()> {
        let mut position = 0;
        while position < buffer.len() {
            check_cancel(cancel)?;
            if Instant::now() >= deadline {
                return Err("target_core_validation_timeout".into());
            }
            let event = event()?;
            let mut overlapped: OVERLAPPED = unsafe { std::mem::zeroed() };
            overlapped.hEvent = event.0;
            let mut transferred = 0;
            let length = (buffer.len() - position).min(u32::MAX as usize) as u32;
            let ok = if writing {
                unsafe {
                    WriteFile(
                        handle,
                        buffer[position..].as_ptr(),
                        length,
                        &mut transferred,
                        &mut overlapped,
                    )
                }
            } else {
                unsafe {
                    ReadFile(
                        handle,
                        buffer[position..].as_mut_ptr(),
                        length,
                        &mut transferred,
                        &mut overlapped,
                    )
                }
            };
            if ok == 0 {
                if unsafe { GetLastError() } != ERROR_IO_PENDING {
                    return Err("flclash_pipe_io_failed".into());
                }
                transferred = wait(handle, &mut overlapped, deadline, cancel)?;
            }
            if transferred == 0 {
                return Err("flclash_pipe_closed".into());
            }
            position += transferred as usize;
        }
        Ok(())
    }
    fn call(
        handle: HANDLE,
        number: u32,
        method: &str,
        arguments: Value,
        deadline: Instant,
        cancel: &AtomicBool,
        home: &Path,
    ) -> LocalResult<Value> {
        let body = serde_json::to_vec(
            &json!({"id":number.to_string(),"method":method,"arguments":arguments}),
        )
        .map_err(|_| "flclash_request_encode_failed")?;
        let mut frame = (body.len() as u32).to_le_bytes().to_vec();
        frame.extend(body);
        transfer(handle, &mut frame, true, deadline, cancel)?;
        loop {
            check_cancel(cancel)?;
            if Instant::now() >= deadline {
                return Err("target_core_validation_timeout".into());
            }
            let mut header = [0u8; 4];
            transfer(handle, &mut header, false, deadline, cancel)?;
            let size = u32::from_le_bytes(header) as usize;
            if size > MAX_FILE as usize {
                return Err("flclash_response_large".into());
            }
            let mut bytes = vec![0u8; size];
            transfer(handle, &mut bytes, false, deadline, cancel)?;
            let reply: Value =
                serde_json::from_slice(&bytes).map_err(|_| "flclash_response_invalid")?;
            if reply["id"].as_str() != Some(&number.to_string())
                && reply["id"].as_u64() != Some(number as u64)
            {
                continue;
            }
            if reply.get("error").is_some_and(truthy) {
                return Err("flclash_core_request_failed".into());
            }
            let result = if let Some(raw) = reply["file"].as_str() {
                let path = PathBuf::from(raw);
                let canonical = path
                    .canonicalize()
                    .map_err(|_| "flclash_response_file_missing")?;
                if !canonical.starts_with(
                    home.canonicalize()
                        .map_err(|_| "flclash_response_file_invalid")?,
                ) {
                    return Err("flclash_response_file_outside_test_home".into());
                }
                if fs::metadata(&canonical)
                    .map_err(|_| "flclash_response_file_missing")?
                    .len()
                    > MAX_FILE
                {
                    return Err("flclash_response_large".into());
                }
                serde_json::from_slice(
                    &fs::read(canonical).map_err(|_| "flclash_response_file_read_failed")?,
                )
                .map_err(|_| "flclash_response_invalid")?
            } else {
                reply.get("result").cloned().unwrap_or(Value::Null)
            };
            if result.get("error").is_some_and(truthy) {
                return Err("flclash_core_config_rejected".into());
            }
            return Ok(result);
        }
    }
    fn truthy(value: &Value) -> bool {
        match value {
            Value::Null => false,
            Value::Bool(value) => *value,
            Value::String(value) => !value.is_empty(),
            Value::Array(value) => !value.is_empty(),
            Value::Object(value) => !value.is_empty(),
            Value::Number(value) => value.as_f64().is_some_and(|v| v != 0.0),
        }
    }
    pub fn validate(
        core: &Path,
        home: &Path,
        config: &Path,
        cancel: &AtomicBool,
    ) -> LocalResult<bool> {
        check_cancel(cancel)?;
        let name = format!(r"\\.\pipe\proxy-config-validate-{}", uuid::Uuid::new_v4());
        let wide: Vec<u16> = std::ffi::OsStr::new(&name)
            .encode_wide()
            .chain(Some(0))
            .collect();
        let handle = unsafe {
            CreateNamedPipeW(
                wide.as_ptr(),
                PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
                1,
                1024 * 1024,
                1024 * 1024,
                0,
                std::ptr::null(),
            )
        };
        if handle == INVALID_HANDLE_VALUE {
            return Err("flclash_pipe_create_failed".into());
        }
        let pipe = Handle(handle);
        let mut command = super::command(core);
        command
            .arg(&name)
            .env("SAFE_PATHS", home)
            .stdout(Stdio::null());
        let _process = ProcessGuard::new(command.spawn().map_err(|_| "target_core_start_failed")?)?;
        let deadline = Instant::now() + Duration::from_secs(30);
        let event = event()?;
        let mut overlapped: OVERLAPPED = unsafe { std::mem::zeroed() };
        overlapped.hEvent = event.0;
        if unsafe { ConnectNamedPipe(pipe.0, &mut overlapped) } == 0 {
            match unsafe { GetLastError() } {
                ERROR_PIPE_CONNECTED => {}
                ERROR_IO_PENDING => {
                    wait(pipe.0, &mut overlapped, deadline, cancel)?;
                }
                _ => return Err("flclash_pipe_connect_failed".into()),
            }
        }
        call(
            pipe.0,
            1,
            "core.init",
            json!({"home-dir":home,"version":0}),
            deadline,
            cancel,
            home,
        )?;
        let result = call(
            pipe.0,
            2,
            "config.validate",
            json!({"path":config}),
            deadline,
            cancel,
            home,
        )?;
        unsafe {
            DisconnectNamedPipe(pipe.0);
        }
        Ok(result.is_null() || result == json!(true) || result == json!(""))
    }
}

#[cfg(windows)]
mod windows_job {
    use super::*;
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
    use windows_sys::Win32::System::JobObjects::{
        AssignProcessToJobObject, CreateJobObjectW, JobObjectExtendedLimitInformation,
        SetInformationJobObject, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
        JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
    };
    pub(super) struct Job(HANDLE);
    impl Job {
        pub(super) fn new(child: &Child) -> LocalResult<Self> {
            let raw = unsafe { CreateJobObjectW(std::ptr::null(), std::ptr::null()) };
            if raw.is_null() {
                return Err("target_core_job_create_failed".into());
            }
            let job = Self(raw);
            let mut limits: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { std::mem::zeroed() };
            limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            if unsafe {
                SetInformationJobObject(
                    raw,
                    JobObjectExtendedLimitInformation,
                    &limits as *const _ as *const std::ffi::c_void,
                    std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
                )
            } == 0
                || unsafe { AssignProcessToJobObject(raw, child.as_raw_handle() as HANDLE) } == 0
            {
                return Err("target_core_job_assign_failed".into());
            }
            Ok(job)
        }
    }
    impl Drop for Job {
        fn drop(&mut self) {
            unsafe {
                CloseHandle(self.0);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(windows)]
    #[test]
    fn mihomo_cli_uses_normal_paths_for_canonical_windows_history() {
        assert_eq!(
            core_cli_path(Path::new(r"\\?\D:\fictional\配置\config.yaml")),
            r"D:\fictional\配置\config.yaml"
        );
        assert_eq!(
            core_cli_path(Path::new(r"\\?\UNC\fictional-server\share\config.yaml")),
            r"\\fictional-server\share\config.yaml"
        );
    }
    #[cfg(windows)]
    #[test]
    fn mihomo_cli_keeps_ordinary_and_device_paths_unchanged() {
        for path in [
            r"D:\fictional\config.yaml",
            r"\\fictional-server\share\config.yaml",
            r"relative\config.yaml",
            r"\\?\GLOBALROOT\Device\fictional",
        ] {
            assert_eq!(core_cli_path(Path::new(path)), path);
        }
    }
    fn fixture(root: &Path) -> PathBuf {
        fs::create_dir_all(root.join("providers")).unwrap();
        fs::write(
            root.join("providers/fake.yaml"),
            b"proxies:\n- name: fictional-jp\n  type: socks5\n  server: 192.0.2.10\n  port: 1080\n",
        )
        .unwrap();
        let value = json!({"mode":"rule","proxy-providers":{"fake":{"type":"file","path":"providers/fake.yaml"}},
            "proxy-groups":[{"name":"fake-main","type":"select","use":["fake"]}],"rules":["MATCH,fake-main"]});
        let path = root.join("config.yaml");
        fs::write(&path, yaml_bytes(&value).unwrap()).unwrap();
        path
    }
    fn history_fixture(root: &Path, legacy: bool) -> String {
        fs::create_dir_all(root).unwrap();
        let source_dir = root.join("source");
        fs::create_dir_all(&source_dir).unwrap();
        let config = fixture(&source_dir);
        let source = bundle(&config).unwrap();
        let digest = if legacy {
            legacy_fingerprint(&source.bytes, &source.files)
        } else {
            fingerprint(&source.bytes, &source.files)
        };
        let id = digest[..20].to_owned();
        let version = root.join(&id);
        fs::create_dir(&version).unwrap();
        fs::write(version.join("config.yaml"), &source.bytes).unwrap();
        for (name, bytes) in &source.files {
            let path = version.join(name);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, bytes).unwrap();
        }
        let mut manifest = json!({"version":id,"target":"mihomo","created":"2026-12-11T00:00:00+00:00","groups":1,"providers":1,"rules":1});
        if !legacy {
            manifest["files"] = json!(source.files.keys().collect::<Vec<_>>());
        }
        fs::write(
            version.join("manifest.json"),
            serde_json::to_vec(&manifest).unwrap(),
        )
        .unwrap();
        id
    }
    #[test]
    fn overlapping_history_import_does_not_create_source_directory() {
        let temp = tempfile::tempdir().unwrap();
        let old = temp.path().join("old");
        history_fixture(&old, true);
        let destination = old.join("new/nested");
        assert_eq!(
            import_history(&old, &destination, &AtomicBool::new(false)).unwrap_err(),
            "history_import_overlapping_directories"
        );
        assert!(!old.join("new").exists());
    }
    #[test]
    fn legacy_history_retains_original_python_digest() {
        let temp = tempfile::tempdir().unwrap();
        let id = history_fixture(temp.path(), true);
        let verified =
            verified_history(&temp.path().join(&id), &id, &AtomicBool::new(false)).unwrap();
        assert!(verified.legacy);
        assert_eq!(
            &legacy_fingerprint(&verified.bundle.bytes, &verified.bundle.files)[..20],
            id
        );
    }
    #[test]
    fn history_import_is_read_only_and_copies_only_verified_files() {
        let temp = tempfile::tempdir().unwrap();
        let old = temp.path().join("old");
        let id = history_fixture(&old, true);
        fs::write(old.join("current.json"), b"{\"version\":\"old-current\"}").unwrap();
        fs::write(
            old.join(&id).join("private-unknown.txt"),
            b"fictional-private-value",
        )
        .unwrap();
        let destination = temp.path().join("new");
        let result = import_history(&old, &destination, &AtomicBool::new(false)).unwrap();
        assert_eq!(result["imported"], 1);
        assert_eq!(result["errors"], 0);
        assert!(!destination.join(&id).join("private-unknown.txt").exists());
        assert!(!destination.join("current.json").exists());
        assert_eq!(
            fs::read(old.join("current.json")).unwrap(),
            b"{\"version\":\"old-current\"}"
        );
        assert!(
            verified_history(&destination.join(&id), &id, &AtomicBool::new(false))
                .unwrap()
                .legacy
        );
        assert_eq!(
            import_history(&old, &destination, &AtomicBool::new(false)).unwrap()["imported"],
            0
        );
    }
    #[test]
    fn history_import_rejects_modified_destination_without_overwrite() {
        let temp = tempfile::tempdir().unwrap();
        let old = temp.path().join("old");
        let id = history_fixture(&old, false);
        let destination = temp.path().join("new");
        import_history(&old, &destination, &AtomicBool::new(false)).unwrap();
        let file = destination.join(&id).join("config.yaml");
        fs::write(&file, b"mode: global\nproxy-groups: []\nrules: []\n").unwrap();
        let result = import_history(&old, &destination, &AtomicBool::new(false)).unwrap();
        assert_eq!(result["errors"], 1);
        assert_eq!(result["imported"], 0);
        assert_eq!(
            fs::read(file).unwrap(),
            b"mode: global\nproxy-groups: []\nrules: []\n"
        );
    }
    #[test]
    fn history_import_rejects_manifest_traversal() {
        let temp = tempfile::tempdir().unwrap();
        let old = temp.path().join("old");
        let id = history_fixture(&old, false);
        let manifest = old.join(&id).join("manifest.json");
        let mut value: Value = serde_json::from_slice(&fs::read(&manifest).unwrap()).unwrap();
        value["files"] = json!(["../private.yaml"]);
        fs::write(&manifest, serde_json::to_vec(&value).unwrap()).unwrap();
        let result =
            import_history(&old, &temp.path().join("new"), &AtomicBool::new(false)).unwrap();
        assert_eq!(result["errors"], 1);
        assert_eq!(
            result["error_codes"],
            json!(["provider_path_outside_bundle"])
        );
    }
    #[test]
    fn inline_has_no_client_directory_dependency() {
        let temp = tempfile::tempdir().unwrap();
        let path = fixture(temp.path());
        let source = bundle(&path).unwrap();
        let value = inline(&source.config, &path).unwrap();
        assert_eq!(value["proxy-providers"]["fake"]["type"], "inline");
        assert!(value["proxy-providers"]["fake"].get("path").is_none());
        assert!(structure(&value).unwrap().is_empty());
    }
    #[test]
    fn compiled_demo_exports_all_normal_and_landing_candidates_in_one_file() {
        let temp = tempfile::tempdir().unwrap();
        let draft = temp.path().join("draft");
        let report =
            crate::compiler::compile_workspace(&crate::model::demo_workspace(), &draft, "flclash")
                .unwrap();
        let path = PathBuf::from(report["config_path"].as_str().unwrap());
        let source = bundle(&path).unwrap();
        assert!(!source.files.is_empty());
        let standalone = inline(&source.config, &path).unwrap();
        for (name, definition) in source.config["proxy-providers"].as_object().unwrap() {
            assert_eq!(definition["type"], "file");
            let provider_path = definition["path"].as_str().unwrap();
            let payload = read_yaml(&safe_child(&draft, provider_path).unwrap()).unwrap();
            let exported = &standalone["proxy-providers"][name];
            assert_eq!(exported["type"], "inline");
            assert!(exported.get("path").is_none());
            assert_eq!(exported["payload"], payload["proxies"]);
        }
        assert_eq!(standalone["proxy-groups"], source.config["proxy-groups"]);
        assert_eq!(standalone["rules"], source.config["rules"]);
        for name in [
            "日本",
            "美国",
            "新加坡",
            "日本落地",
            "日本落地自动",
            "美国落地",
            "美国落地自动",
            "新加坡落地",
            "新加坡落地自动",
        ] {
            assert!(
                report["summary"]["group_candidates"][name]
                    .as_u64()
                    .unwrap()
                    > 0
            );
            let group = standalone["proxy-groups"]
                .as_array()
                .unwrap()
                .iter()
                .find(|group| group["name"] == name)
                .unwrap();
            let providers = group["use"].as_array().unwrap();
            assert!(!providers.is_empty());
            assert!(providers
                .iter()
                .all(
                    |provider| !standalone["proxy-providers"][provider.as_str().unwrap()]
                        ["payload"]
                        .as_array()
                        .unwrap()
                        .is_empty()
                ));
        }
        let output = temp.path().join("output");
        fs::create_dir(&output).unwrap();
        let exported_path = output.join("self-contained.yaml");
        fs::write(&exported_path, yaml_bytes(&standalone).unwrap()).unwrap();
        let imported = bundle(&exported_path).unwrap();
        assert!(imported.files.is_empty());
        assert_eq!(imported.config, standalone);
        assert!(structure(&imported.config).unwrap().is_empty());
    }
    #[test]
    fn rejects_traversal() {
        let temp = tempfile::tempdir().unwrap();
        assert_eq!(
            safe_child(temp.path(), "../outside.yaml").unwrap_err(),
            "provider_path_outside_bundle"
        );
        assert_eq!(
            safe_child(temp.path(), "C:/Users/demo/outside.yaml").unwrap_err(),
            "provider_path_outside_bundle"
        );
    }
    #[test]
    fn detects_dialer_group_cycle() {
        let value = json!({"proxy-providers":{"fake":{"type":"inline","payload":[{"name":"node","type":"socks5","dialer-proxy":"main"}]}},"proxy-groups":[{"name":"main","type":"select","use":["fake"]}],"rules":["MATCH,main"]});
        assert!(structure(&value)
            .unwrap()
            .contains(&"group_or_dialer_cycle".into()));
    }
    #[test]
    fn detects_empty_invalid_and_rule_priority() {
        let value = json!({"proxy-groups":[{"name":"main","type":"select","proxies":["missing"]},{"name":"empty","type":"select","proxies":[]}],"rules":["MATCH,main","DOMAIN,fictional.invalid,DIRECT"]});
        let errors = structure(&value).unwrap();
        for expected in ["group_reference_invalid", "group_empty", "match_not_last"] {
            assert!(errors.contains(&expected.to_string()));
        }
    }
    #[test]
    fn provider_node_cannot_be_referenced_as_a_root_proxy() {
        let value = json!({"proxy-providers":{"fake":{"type":"inline","payload":[{"name":"node","type":"socks5"}]}},"proxy-groups":[{"name":"main","type":"select","proxies":["node"]}],"rules":["MATCH,main"]});
        assert!(structure(&value)
            .unwrap()
            .contains(&"provider_node_requires_group_selector".into()));
    }
    #[test]
    fn group_and_node_names_must_not_collide() {
        let value = json!({"proxies":[{"name":"main","type":"socks5"}],"proxy-groups":[{"name":"main","type":"select","proxies":["DIRECT"]}],"rules":["MATCH,main"]});
        assert!(structure(&value)
            .unwrap()
            .contains(&"group_proxy_name_collision".into()));
    }
    #[test]
    fn immutable_fingerprint_includes_provider_changes() {
        let mut files = BTreeMap::from([("provider.yaml".into(), b"fictional-v1".to_vec())]);
        let a = fingerprint(b"fictional-config", &files);
        files.insert("provider.yaml".into(), b"fictional-v2".to_vec());
        assert_ne!(a, fingerprint(b"fictional-config", &files));
    }
    #[test]
    fn atomic_pointer_preserves_valid_json() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("current.json");
        atomic_write(&path, b"{\"version\":\"first\"}").unwrap();
        atomic_write(&path, b"{\"version\":\"second\"}").unwrap();
        assert_eq!(fs::read(path).unwrap(), b"{\"version\":\"second\"}");
    }
    #[test]
    fn cancellation_prevents_generation() {
        let cancel = AtomicBool::new(true);
        assert_eq!(
            validate_bundle(Path::new("does-not-exist"), None, "mihomo", &cancel).unwrap_err(),
            "operation_cancelled"
        );
    }
    #[test]
    fn invalid_history_id_cannot_change_pointer() {
        let temp = tempfile::tempdir().unwrap();
        let cancel = AtomicBool::new(false);
        assert_eq!(
            rollback_version(temp.path(), "../private", None, "mihomo", &cancel).unwrap_err(),
            "history_version_invalid"
        );
        assert!(!temp.path().join("current.json").exists());
    }
    #[test]
    fn missing_explicit_core_cannot_export() {
        let temp = tempfile::tempdir().unwrap();
        let source = temp.path().join("source");
        fs::create_dir(&source).unwrap();
        let path = fixture(&source);
        let out = temp.path().join("export");
        let error = export_bundle(
            &path,
            &out,
            Some(Path::new("fictional-missing-core.exe")),
            "mihomo",
            &AtomicBool::new(false),
        )
        .unwrap_err();
        assert_eq!(error, "target_core_validation_required");
        assert!(!out.exists());
    }
    #[test]
    fn flat_export_reuses_files_and_keeps_both_versions() {
        let temp = tempfile::tempdir().unwrap();
        let output = temp.path().join("output");
        let cancel = AtomicBool::new(false);
        let files = BTreeMap::new();
        let first = b"mode: rule\nproxy-groups: []\nrules: []\n";
        let first_digest = fingerprint(first, &files);
        let path = write_export(&output, "flclash", &first_digest, first, &files, &cancel)
            .unwrap();
        assert_eq!(path.parent(), Some(output.as_path()));
        assert_eq!(
            path.file_name().unwrap().to_str().unwrap(),
            format!("Proxy Config-rust-flclash-{}.yaml", &first_digest[..12])
        );
        let modified = fs::metadata(&path).unwrap().modified().unwrap();
        assert_eq!(
            write_export(&output, "flclash", &first_digest, first, &files, &cancel).unwrap(),
            path
        );
        assert_eq!(fs::metadata(&path).unwrap().modified().unwrap(), modified);
        let second = b"mode: global\nproxy-groups: []\nrules: []\n";
        let second_digest = fingerprint(second, &files);
        let second_path =
            write_export(&output, "flclash", &second_digest, second, &files, &cancel)
                .unwrap();
        assert_ne!(path, second_path);
        assert_eq!(fs::read(path).unwrap(), first);
        assert_eq!(fs::read(second_path).unwrap(), second);
        assert_eq!(fs::read_dir(&output).unwrap().count(), 2);
        assert!(fs::read_dir(output)
            .unwrap()
            .all(|entry| entry.unwrap().file_type().unwrap().is_file()));
    }
    #[test]
    fn flat_export_preserves_modified_version_and_old_trial_files() {
        let temp = tempfile::tempdir().unwrap();
        let output = temp.path().join("output");
        fs::create_dir_all(output.join("old-version")).unwrap();
        let trial = output.join("多机场统一代理.yaml");
        fs::write(&trial, b"# fictional old trial\n").unwrap();
        let old_version = output.join("old-version/Proxy Config-flclash.yaml");
        fs::write(&old_version, b"# fictional old directory\n").unwrap();
        let files = BTreeMap::new();
        let text = b"mode: rule\nproxy-groups: []\nrules: []\n";
        let digest = fingerprint(text, &files);
        let cancel = AtomicBool::new(false);
        let path = write_export(&output, "flclash", &digest, text, &files, &cancel).unwrap();
        fs::write(&path, b"# fictional manual change\n").unwrap();
        assert_eq!(
            write_export(&output, "flclash", &digest, text, &files, &cancel).unwrap_err(),
            "export_version_conflict"
        );
        assert_eq!(fs::read(path).unwrap(), b"# fictional manual change\n");
        assert_eq!(fs::read(trial).unwrap(), b"# fictional old trial\n");
        assert_eq!(fs::read(old_version).unwrap(), b"# fictional old directory\n");
    }
    #[test]
    fn flat_export_reuses_geodata_and_stops_before_conflicting_changes() {
        let temp = tempfile::tempdir().unwrap();
        let output = temp.path().join("output");
        fs::create_dir(&output).unwrap();
        let asset = output.join("Country.mmdb");
        fs::write(&asset, b"fictional-geodata-one").unwrap();
        let modified = fs::metadata(&asset).unwrap().modified().unwrap();
        let files = BTreeMap::from([("Country.mmdb".into(), b"fictional-geodata-one".to_vec())]);
        let text = b"mode: rule\nproxy-groups: []\nrules: []\n";
        let digest = fingerprint(text, &files);
        let cancel = AtomicBool::new(false);
        let path = write_export(&output, "mihomo", &digest, text, &files, &cancel).unwrap();
        assert_eq!(fs::metadata(&asset).unwrap().modified().unwrap(), modified);
        let changed_files = BTreeMap::from([
            ("Country.mmdb".into(), b"fictional-geodata-two".to_vec()),
            ("GEOSITE.dat".into(), b"fictional-new-geosite".to_vec()),
        ]);
        let changed_digest = fingerprint(text, &changed_files);
        assert_eq!(
            write_export(&output, "mihomo", &changed_digest, text, &changed_files, &cancel)
                .unwrap_err(),
            "export_geodata_conflict_choose_new_directory"
        );
        assert_eq!(fs::read(asset).unwrap(), b"fictional-geodata-one");
        assert_eq!(fs::read(path).unwrap(), text);
        assert!(!output.join("GEOSITE.dat").exists());
        assert_eq!(fs::read_dir(output).unwrap().count(), 2);
    }
    #[test]
    fn cancelled_flat_export_creates_no_output() {
        let temp = tempfile::tempdir().unwrap();
        let output = temp.path().join("output");
        let text = b"mode: rule\nproxy-groups: []\nrules: []\n";
        let files = BTreeMap::new();
        assert_eq!(
            write_export(
                &output,
                "flclash",
                &fingerprint(text, &files),
                text,
                &files,
                &AtomicBool::new(true),
            )
            .unwrap_err(),
            "operation_cancelled"
        );
        assert!(!output.exists());
    }
    #[test]
    fn failed_generation_preserves_history_pointer() {
        let temp = tempfile::tempdir().unwrap();
        let source = temp.path().join("source");
        fs::create_dir(&source).unwrap();
        let path = fixture(&source);
        let mut value = read_yaml(&path).unwrap();
        value["rules"] = json!(["MATCH,missing-policy"]);
        fs::write(&path, yaml_bytes(&value).unwrap()).unwrap();
        let history = temp.path().join("history");
        fs::create_dir(&history).unwrap();
        fs::write(history.join("current.json"), b"{\"version\":\"previous\"}").unwrap();
        assert_eq!(
            commit_version(&path, &history, None, "mihomo", &AtomicBool::new(false)).unwrap_err(),
            "configuration_validation_failed"
        );
        assert_eq!(
            fs::read(history.join("current.json")).unwrap(),
            b"{\"version\":\"previous\"}"
        );
    }
    #[test]
    fn modified_history_rejected_before_pointer_change() {
        let temp = tempfile::tempdir().unwrap();
        let source = temp.path().join("source");
        fs::create_dir(&source).unwrap();
        let config = fixture(&source);
        let source = bundle(&config).unwrap();
        let digest = fingerprint(&source.bytes, &source.files);
        let id = &digest[..20];
        let history = temp.path().join("history");
        let version = history.join(id);
        fs::create_dir_all(&version).unwrap();
        fs::write(version.join("config.yaml"), &source.bytes).unwrap();
        for (name, content) in &source.files {
            let file = version.join(name);
            fs::create_dir_all(file.parent().unwrap()).unwrap();
            fs::write(file, content).unwrap();
        }
        fs::write(
            version.join("manifest.json"),
            serde_json::to_vec(
                &json!({"version":id,"files":source.files.keys().collect::<Vec<_>>()}),
            )
            .unwrap(),
        )
        .unwrap();
        fs::write(history.join("current.json"), b"{\"version\":\"previous\"}").unwrap();
        let mut value = read_yaml(&version.join("config.yaml")).unwrap();
        value["mode"] = json!("global");
        fs::write(version.join("config.yaml"), yaml_bytes(&value).unwrap()).unwrap();
        assert_eq!(
            rollback_version(&history, id, None, "mihomo", &AtomicBool::new(false)).unwrap_err(),
            "history_version_modified"
        );
        assert_eq!(
            fs::read(history.join("current.json")).unwrap(),
            b"{\"version\":\"previous\"}"
        );
    }
    #[cfg(windows)]
    #[test]
    fn installed_verge_static_validation_uses_only_fictional_bundle() {
        let cores = installed_cores();
        let Some(core) = cores["verge"].as_str() else {
            return;
        };
        let temp = tempfile::tempdir().unwrap();
        let path = fixture(temp.path());
        let report = validate_bundle(
            &path,
            Some(Path::new(core)),
            "verge",
            &AtomicBool::new(false),
        )
        .unwrap();
        assert_eq!(report["core_ok"], true);
        assert_eq!(report["gui_import_tested"], false);
    }
    #[cfg(windows)]
    #[test]
    fn corrupt_existing_history_manifest_cannot_replace_current() {
        let cores = installed_cores();
        let Some(core) = cores["verge"].as_str() else {
            return;
        };
        let temp = tempfile::tempdir().unwrap();
        let source = temp.path().join("source");
        fs::create_dir(&source).unwrap();
        let path = fixture(&source);
        let history = temp.path().join("history");
        let cancel = AtomicBool::new(false);
        let version =
            commit_version(&path, &history, Some(Path::new(core)), "verge", &cancel).unwrap();
        let id = version["version"].as_str().unwrap();
        fs::write(history.join(id).join("manifest.json"), b"{}").unwrap();
        fs::write(history.join("current.json"), b"{\"version\":\"previous\"}").unwrap();
        assert_eq!(
            commit_version(&path, &history, Some(Path::new(core)), "verge", &cancel).unwrap_err(),
            "history_version_modified"
        );
        assert_eq!(
            fs::read(history.join("current.json")).unwrap(),
            b"{\"version\":\"previous\"}"
        );
    }
    #[cfg(windows)]
    #[test]
    fn installed_flclash_native_validation_uses_only_fictional_bundle() {
        let cores = installed_cores();
        let Some(core) = cores["flclash"].as_str() else {
            return;
        };
        let temp = tempfile::tempdir().unwrap();
        let path = fixture(temp.path());
        let report = validate_bundle(
            &path,
            Some(Path::new(core)),
            "flclash",
            &AtomicBool::new(false),
        )
        .unwrap();
        assert_eq!(report["core_ok"], true);
        assert_eq!(report["gui_import_tested"], false);
    }
}
