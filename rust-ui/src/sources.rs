//! Local-only subscription parsing, provider closure and transactional source updates.
use crate::identity::{safe_display, text, truth};
use base64::Engine;
use regex::Regex;
use serde_json::{json, Map, Value};
use std::collections::{HashMap, HashSet};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::OnceLock;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use url::Url;

pub const MAX_BYTES: usize = 25_000_000;
const UPDATE_SECONDS: u64 = 90;

pub fn public_name(value: &str) -> String {
    static UUID: OnceLock<Regex> = OnceLock::new();
    let value = safe_display(value);
    let regex = UUID.get_or_init(|| Regex::new(r"(?i)\b[0-9a-f]{8}-[0-9a-f-]{27,}\b").unwrap());
    regex
        .replace_all(&value, "[标识已隐藏]")
        .chars()
        .take(160)
        .collect()
}

/// Public expiry date. Source-generated ISO timestamps and Unix seconds use UTC.
/// Unknown or malformed values are never displayed verbatim.
pub fn expiry_display(value: &Value) -> String {
    let seconds = value.as_u64().or_else(|| {
        value
            .as_str()
            .and_then(|value| value.trim().parse::<u64>().ok())
    });
    if let Some(seconds) = seconds {
        return if seconds > 0 && seconds < 253402300800 {
            utc(seconds)[..10].to_owned()
        } else {
            "未知".into()
        };
    }
    let Some(value) = value.as_str().map(str::trim) else {
        return "未知".into();
    };
    let Some(date) = value.get(..10) else {
        return "未知".into();
    };
    if value.len() != 10 && !matches!(value.as_bytes().get(10), Some(b'T') | Some(b' ')) {
        return "未知".into();
    }
    let bytes = date.as_bytes();
    if bytes[4] != b'-'
        || bytes[7] != b'-'
        || bytes
            .iter()
            .enumerate()
            .any(|(i, b)| i != 4 && i != 7 && !b.is_ascii_digit())
    {
        return "未知".into();
    }
    let year = date[..4].parse::<u32>().unwrap_or(0);
    let month = date[5..7].parse::<usize>().unwrap_or(0);
    let day = date[8..10].parse::<u32>().unwrap_or(0);
    if year == 0 || !(1..=12).contains(&month) {
        return "未知".into();
    }
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let days = [
        31,
        if leap { 29 } else { 28 },
        31,
        30,
        31,
        30,
        31,
        31,
        30,
        31,
        30,
        31,
    ];
    if day == 0 || day > days[month - 1] {
        return "未知".into();
    }
    date.to_owned()
}

fn utc(seconds: u64) -> String {
    // Gregorian conversion from Unix days; timestamps are public metadata only.
    let z = (seconds / 86400) as i64 + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let mut year = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = mp + if mp < 10 { 3 } else { -9 };
    year += if month <= 2 { 1 } else { 0 };
    let remainder = seconds % 86400;
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}+00:00",
        remainder / 3600,
        remainder / 60 % 60,
        remainder % 60
    )
}

fn now() -> String {
    utc(SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs())
}

fn index(workspace: &Value, id: &str) -> Result<usize, String> {
    let sources = workspace["sources"]
        .as_array()
        .ok_or("workspace_sources_invalid")?;
    let matches: Vec<_> = sources
        .iter()
        .enumerate()
        .filter(|(_, s)| text(s, "id") == id)
        .map(|(i, _)| i)
        .collect();
    if matches.len() == 1 {
        Ok(matches[0])
    } else {
        Err("source_not_found".into())
    }
}

fn validate_source(source: &Value) -> Result<(), String> {
    if text(source, "name").trim().is_empty() {
        return Err("source_name_required".into());
    }
    match text(source, "kind") {
        "url" => {
            valid_url(text(source, "url"))?;
        }
        "file" if text(source, "path").trim().is_empty() => {
            return Err("source_path_required".into())
        }
        "file" => {}
        "node"
            if !["node", "text", "payload", "input_payload"]
                .iter()
                .any(|key| source.get(key).is_some()) =>
        {
            return Err("node_required".into())
        }
        "node" => {}
        _ => return Err("source_kind_invalid".into()),
    }
    Ok(())
}

fn valid_url(value: &str) -> Result<Url, String> {
    let url = Url::parse(value).map_err(|_| "invalid_subscription_url".to_string())?;
    if !["http", "https"].contains(&url.scheme()) || url.host_str().is_none() {
        return Err("invalid_subscription_url".into());
    }
    Ok(url)
}

pub fn add_source(workspace: &mut Value, mut source: Value) -> Result<String, String> {
    if !source.is_object() {
        return Err("source_format_invalid".into());
    }
    if source.get("kind").is_none() {
        source["kind"] = json!("url");
    }
    validate_source(&source)?;
    let id = format!("src-{}", &uuid::Uuid::new_v4().simple().to_string()[..16]);
    source["id"] = json!(id);
    source["name"] = json!(public_name(text(&source, "name")));
    if source.get("enabled").is_none() {
        source["enabled"] = json!(true);
    }
    if source.get("interval").is_none() {
        source["interval"] = json!(3600);
    }
    source["status"] = json!("not_checked");
    if text(&source, "kind") == "node" {
        if let Some(payload) = source.as_object_mut().unwrap().remove("payload") {
            source["input_payload"] = payload;
        }
    }
    if workspace.get("sources").is_none() {
        workspace["sources"] = json!([]);
    }
    workspace["sources"]
        .as_array_mut()
        .ok_or("workspace_sources_invalid")?
        .push(source);
    Ok(id)
}

pub fn edit_source(workspace: &mut Value, id: &str, changes: Value) -> Result<(), String> {
    let i = index(workspace, id)?;
    let mut candidate = workspace["sources"][i].clone();
    let changes = changes.as_object().ok_or("source_changes_invalid")?;
    for key in [
        "name", "enabled", "kind", "url", "path", "node", "text", "interval",
    ] {
        if let Some(value) = changes.get(key) {
            candidate[key] = value.clone();
        }
    }
    if let Some(payload) = changes
        .get("payload")
        .or_else(|| changes.get("input_payload"))
    {
        candidate.as_object_mut().unwrap().remove("node");
        candidate.as_object_mut().unwrap().remove("text");
        candidate["input_payload"] = payload.clone();
    } else if changes.contains_key("text") {
        candidate.as_object_mut().unwrap().remove("node");
        candidate.as_object_mut().unwrap().remove("input_payload");
    } else if changes.contains_key("node") {
        candidate.as_object_mut().unwrap().remove("text");
        candidate.as_object_mut().unwrap().remove("input_payload");
    }
    validate_source(&candidate)?;
    candidate["name"] = json!(public_name(text(&candidate, "name")));
    workspace["sources"][i] = candidate;
    Ok(())
}

pub fn remove_source(workspace: &mut Value, id: &str) -> Result<(), String> {
    let i = index(workspace, id)?;
    workspace["sources"].as_array_mut().unwrap().remove(i);
    if let Some(records) = workspace["records"].as_array_mut() {
        records.retain(|r| text(r, "source_id") != id);
    }
    // Fixed group references intentionally survive to appear as missing in validation.
    Ok(())
}

fn overrides(workspace: &Value) -> Value {
    let mut result = workspace["overrides"]
        .as_object()
        .cloned()
        .unwrap_or_default();
    for value in result.values_mut() {
        if let Some(value) = value.as_object_mut() {
            value.remove("exclude");
        }
    }
    Value::Object(result)
}

fn decode64(value: &str) -> Result<String, String> {
    let mut compact: String = value.chars().filter(|ch| !ch.is_whitespace()).collect();
    while compact.len() % 4 != 0 {
        compact.push('=');
    }
    let bytes = base64::engine::general_purpose::URL_SAFE
        .decode(&compact)
        .or_else(|_| base64::engine::general_purpose::STANDARD.decode(&compact))
        .map_err(|_| "subscription_base64_invalid".to_string())?;
    String::from_utf8(bytes)
        .map(|v| v.trim_start_matches('\u{feff}').to_owned())
        .map_err(|_| "subscription_encoding_invalid".into())
}

fn unquote(value: &str) -> String {
    // form_urlencoded decodes percent escapes; preserve a literal '+' outside queries.
    url::form_urlencoded::parse(format!("v={}", value.replace('+', "%2B")).as_bytes())
        .next()
        .map(|(_, v)| v.into_owned())
        .unwrap_or_default()
}

fn number(value: &Value, key: &str, default: u64) -> u64 {
    value[key]
        .as_u64()
        .or_else(|| value[key].as_str().and_then(|v| v.parse().ok()))
        .unwrap_or(default)
}

pub fn uri_proxy(line: &str) -> Result<Value, String> {
    let (scheme, body) = line
        .split_once("://")
        .ok_or("invalid_uri_subscription_line")?;
    let scheme = scheme.to_lowercase();
    if scheme == "vmess" {
        let d: Value = serde_json::from_str(&decode64(body)?)
            .map_err(|_| "subscription_parse_error".to_string())?;
        let mut p = json!({"name":d["ps"].as_str().unwrap_or("VMess"),"type":"vmess","server":d["add"],"port":number(&d,"port",0),"uuid":d["id"],"alterId":number(&d,"aid",0),"cipher":d["scy"].as_str().unwrap_or("auto")});
        let network = d["net"].as_str().unwrap_or("tcp");
        if network != "tcp" {
            p["network"] = json!(network);
        }
        if text(&d, "tls") == "tls" {
            p["tls"] = json!(true);
        }
        for (from, to) in [("sni", "servername"), ("fp", "client-fingerprint")] {
            if truth(&d[from]) {
                p[to] = d[from].clone();
            }
        }
        if truth(&d["alpn"]) {
            p["alpn"] = json!(text(&d, "alpn").split(',').collect::<Vec<_>>());
        }
        match network {
            "ws" => {
                p["ws-opts"] = json!({"path":d["path"].as_str().unwrap_or("/"),"headers":{"Host":d["host"].as_str().unwrap_or("")}})
            }
            "grpc" => {
                p["grpc-opts"] = json!({"grpc-service-name":d["path"].as_str().unwrap_or("")})
            }
            "tcp" if text(&d, "type") == "http" => {
                p["network"] = json!("http");
                p["http-opts"] = json!({"path":[d["path"].as_str().unwrap_or("/")],"headers":{"Host":[d["host"].as_str().unwrap_or("")]}});
            }
            _ => {}
        }
        return Ok(p);
    }
    if scheme == "ss" {
        let (main, fragment) = body.split_once('#').unwrap_or((body, ""));
        let (main, query) = main.split_once('?').unwrap_or((main, ""));
        let main = if main.contains('@') {
            main.to_owned()
        } else {
            decode64(main)?
        };
        let (user, endpoint) = main.rsplit_once('@').ok_or("subscription_parse_error")?;
        let user = if user.contains(':') {
            unquote(user)
        } else {
            decode64(user)?
        };
        let (cipher, password) = user.split_once(':').ok_or("subscription_parse_error")?;
        let endpoint = Url::parse(&format!("ss://{endpoint}"))
            .map_err(|_| "subscription_parse_error".to_string())?;
        let mut p = json!({"name":if fragment.is_empty(){"Shadowsocks".into()}else{unquote(fragment)},"type":"ss","server":endpoint.host_str(),"port":endpoint.port(),"cipher":cipher,"password":password,"udp":true});
        if let Some((_, plugin)) =
            url::form_urlencoded::parse(query.as_bytes()).find(|(key, _)| key == "plugin")
        {
            let mut parts = plugin.split(';');
            p["plugin"] = json!(parts.next().unwrap_or(""));
            let mut opts = Map::new();
            for part in parts {
                let (key, value) = part.split_once('=').unwrap_or((part, ""));
                opts.insert(
                    key.into(),
                    if value.is_empty() {
                        json!(true)
                    } else {
                        json!(value)
                    },
                );
            }
            p["plugin-opts"] = Value::Object(opts);
        }
        return Ok(p);
    }
    if scheme == "ssr" {
        let raw = decode64(body)?;
        let (main, query) = raw.split_once("/?").unwrap_or((&raw, ""));
        let parts: Vec<_> = main.rsplitn(6, ':').collect();
        if parts.len() != 6 {
            return Err("subscription_parse_error".into());
        }
        let q: HashMap<String, String> = url::form_urlencoded::parse(query.as_bytes())
            .into_owned()
            .collect();
        let mut p = json!({"name":if let Some(name)=q.get("remarks"){decode64(name)?}else{"ShadowsocksR".into()},"type":"ssr","server":parts[5],"port":parts[4].parse::<u16>().map_err(|_|"subscription_parse_error")?,"protocol":parts[3],"cipher":parts[2],"obfs":parts[1],"password":decode64(parts[0])?});
        for (from, to) in [
            ("protoparam", "protocol-param"),
            ("obfsparam", "obfs-param"),
        ] {
            if let Some(value) = q.get(from) {
                p[to] = json!(decode64(value)?);
            }
        }
        return Ok(p);
    }
    if ![
        "vless",
        "trojan",
        "hysteria2",
        "hy2",
        "hysteria",
        "socks5",
        "socks",
        "http",
        "https",
        "tuic",
    ]
    .contains(&scheme.as_str())
    {
        return Err("unsupported_uri_scheme".into());
    }
    let u = Url::parse(line).map_err(|_| "subscription_parse_error".to_string())?;
    let typ = match scheme.as_str() {
        "hy2" => "hysteria2",
        "socks" => "socks5",
        "https" => "http",
        value => value,
    };
    let q: HashMap<String, String> = u.query_pairs().into_owned().collect();
    let get = |key: &str, default: &str| q.get(key).cloned().unwrap_or_else(|| default.to_owned());
    let mut p = json!({"name":u.fragment().map(unquote).filter(|s|!s.is_empty()).unwrap_or_else(||typ.to_uppercase()),"type":typ,"server":u.host_str(),"port":u.port_or_known_default()});
    match typ {
        "vless" => p["uuid"] = json!(unquote(u.username())),
        "trojan" | "hysteria2" => p["password"] = json!(unquote(u.username())),
        "hysteria" => p["auth-str"] = json!(unquote(u.username())),
        "tuic" => {
            p["uuid"] = json!(unquote(u.username()));
            p["password"] = json!(unquote(u.password().unwrap_or("")));
        }
        _ => {
            if !u.username().is_empty() {
                p["username"] = json!(unquote(u.username()));
            }
            if let Some(pass) = u.password() {
                p["password"] = json!(unquote(pass));
            }
        }
    }
    if scheme == "https"
        || ["tls", "reality"].contains(&get("security", "").as_str())
        || typ == "trojan"
    {
        p["tls"] = json!(true);
    }
    let sni = get("sni", &get("peer", ""));
    if !sni.is_empty() {
        p["sni"] = json!(sni);
    }
    for (from, to) in [("fp", "client-fingerprint"), ("flow", "flow")] {
        if let Some(value) = q.get(from) {
            p[to] = json!(value);
        }
    }
    if let Some(alpn) = q.get("alpn") {
        p["alpn"] = json!(alpn.split(',').collect::<Vec<_>>());
    }
    if get("allowInsecure", "") == "1" || get("insecure", "") == "1" {
        p["skip-cert-verify"] = json!(true);
    }
    if get("security", "") == "reality" {
        p["reality-opts"] = json!({"public-key":get("pbk",""),"short-id":get("sid","")});
    }
    let network = get("type", &get("network", "tcp"));
    if !["tcp", "none"].contains(&network.as_str()) {
        p["network"] = json!(network);
    }
    match network.as_str() {
        "ws" => p["ws-opts"] = json!({"path":get("path","/"),"headers":{"Host":get("host","")}}),
        "grpc" => p["grpc-opts"] = json!({"grpc-service-name":get("serviceName","")}),
        "xhttp" => {
            p["xhttp-opts"] =
                json!({"path":get("path","/"),"host":get("host",""),"mode":get("mode","auto")})
        }
        _ => {}
    }
    if typ == "hysteria2" && q.contains_key("obfs") {
        p["obfs"] = json!(get("obfs", ""));
        p["obfs-password"] = json!(get("obfs-password", ""));
    }
    p["udp"] = json!(get("udp", "true").to_lowercase() != "false");
    Ok(p)
}

pub fn parse_payload(input: &str) -> Result<Value, String> {
    let input = input.trim_start_matches('\u{feff}').trim();
    if input.is_empty() || input.len() > MAX_BYTES {
        return Err("empty_or_oversized_subscription".into());
    }
    if let Ok(mut parsed) = serde_yaml::from_str::<Value>(input) {
        if parsed.is_object()
            && (parsed.get("proxies").is_some() || parsed["proxy-providers"].is_object())
        {
            if parsed.get("proxies").is_none() {
                parsed["proxies"] = json!([]);
            }
            if !parsed["proxies"].is_array() {
                return Err("invalid_proxy_list".into());
            }
            return Ok(parsed);
        }
        if parsed
            .as_array()
            .is_some_and(|nodes| nodes.iter().all(Value::is_object))
        {
            return Ok(json!({"proxies":parsed}));
        }
    }
    let decoded;
    let raw = if input.contains("://") {
        input
    } else {
        decoded = decode64(input).map_err(|_| "unsupported_subscription_format".to_string())?;
        &decoded
    };
    let mut nodes = Vec::new();
    for line in raw
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
    {
        nodes.push(uri_proxy(line)?);
    }
    if nodes.is_empty() {
        return Err("no_subscription_nodes".into());
    }
    Ok(json!({"proxies":nodes}))
}

pub struct Operation<'a> {
    cancel: &'a AtomicBool,
    deadline: Instant,
}

impl<'a> Operation<'a> {
    pub fn new(cancel: &'a AtomicBool) -> Self {
        Self {
            cancel,
            deadline: Instant::now() + Duration::from_secs(UPDATE_SECONDS),
        }
    }
    pub(crate) fn check(&self) -> Result<(), String> {
        if self.cancel.load(Ordering::Relaxed) {
            return Err("operation_cancelled".into());
        }
        if Instant::now() >= self.deadline {
            return Err("operation_deadline_exceeded".into());
        }
        Ok(())
    }
}

pub fn read_file(path: &Path, operation: &Operation<'_>) -> Result<String, String> {
    operation.check()?;
    let info = std::fs::metadata(path).map_err(|_| "local_source_missing".to_string())?;
    if !info.is_file() {
        return Err("local_source_missing".into());
    }
    if info.len() == 0 || info.len() > MAX_BYTES as u64 {
        return Err("empty_or_oversized_subscription".into());
    }
    let file = std::fs::File::open(path).map_err(|_| "local_read_or_encoding_error".to_string())?;
    let mut bytes = Vec::new();
    read_limited(file, &mut bytes, operation)?;
    String::from_utf8(bytes).map_err(|_| "local_read_or_encoding_error".into())
}

fn read_limited(
    mut reader: impl Read,
    bytes: &mut Vec<u8>,
    operation: &Operation<'_>,
) -> Result<(), String> {
    let mut chunk = [0u8; 65536];
    loop {
        operation.check()?;
        let n = reader
            .read(&mut chunk)
            .map_err(|_| "subscription_read_failed".to_string())?;
        if n == 0 {
            break;
        }
        if bytes.len() + n > MAX_BYTES {
            return Err("empty_or_oversized_subscription".into());
        }
        bytes.extend_from_slice(&chunk[..n]);
    }
    operation.check()?;
    if bytes.is_empty() {
        return Err("empty_or_oversized_subscription".into());
    }
    Ok(())
}

fn userinfo(value: &str) -> Value {
    let regex = Regex::new(r"(?i)\b(upload|download|total|expire)\s*=\s*(\d+)").unwrap();
    let values: HashMap<String, u64> = regex
        .captures_iter(value)
        .filter_map(|capture| Some((capture[1].to_lowercase(), capture[2].parse().ok()?)))
        .collect();
    if values.is_empty() {
        return json!({"traffic_available":false});
    }
    let upload = *values.get("upload").unwrap_or(&0);
    let download = *values.get("download").unwrap_or(&0);
    let used = upload.saturating_add(download);
    let total = *values.get("total").unwrap_or(&0);
    let mut result = json!({"traffic_available":true,"upload":upload,"download":download,"used":used,"total":total,"remaining":total.saturating_sub(used)});
    if let Some(expire) = values
        .get("expire")
        .filter(|expire| **expire > 0 && **expire < 253402300800)
    {
        result["expire"] = json!(utc(*expire));
    }
    result
}

fn fetch(value: &str, operation: &Operation<'_>) -> Result<(String, Value), String> {
    operation.check()?;
    let url = valid_url(value)?;
    let remaining = operation
        .deadline
        .saturating_duration_since(Instant::now())
        .min(Duration::from_secs(25));
    let client = reqwest::blocking::Client::builder()
        .no_proxy()
        .timeout(remaining)
        .connect_timeout(remaining.min(Duration::from_secs(5)))
        .redirect(reqwest::redirect::Policy::limited(5))
        .build()
        .map_err(|_| "request_initialization_failed".to_string())?;
    let response = client
        .get(url)
        .header("User-Agent", "Clash.Meta")
        .send()
        .map_err(|error| {
            if error.is_timeout() {
                "request_timeout".to_string()
            } else {
                "request_failed".to_string()
            }
        })?;
    operation.check()?;
    if !response.status().is_success() {
        return Err(format!("http_{}", response.status().as_u16()));
    }
    if response
        .content_length()
        .is_some_and(|n| n > MAX_BYTES as u64)
    {
        return Err("empty_or_oversized_subscription".into());
    }
    let metadata = userinfo(
        response
            .headers()
            .get("subscription-userinfo")
            .and_then(|h| h.to_str().ok())
            .unwrap_or(""),
    );
    let mut bytes = Vec::new();
    read_limited(response, &mut bytes, operation)?;
    let raw = String::from_utf8(bytes).map_err(|_| "subscription_encoding_invalid".to_string())?;
    Ok((raw, metadata))
}

fn filters(value: &Value, key: &str) -> Result<Vec<Regex>, String> {
    text(value, key)
        .split('`')
        .filter(|part| !part.is_empty())
        .map(|part| Regex::new(part).map_err(|_| "native_provider_filter_invalid".to_string()))
        .collect()
}

fn include_name(name: &str, includes: &[Regex], excludes: &[Regex]) -> bool {
    (includes.is_empty() || includes.iter().any(|r| r.is_match(name)))
        && !excludes.iter().any(|r| r.is_match(name))
}

pub fn close_providers(
    payload: &Value,
    base: Option<&Path>,
    operation: &Operation<'_>,
) -> Result<Value, String> {
    operation.check()?;
    let definitions = match payload.get("proxy-providers") {
        None | Some(Value::Null) => Map::new(),
        Some(value) => value
            .as_object()
            .cloned()
            .ok_or("provider_format_invalid")?,
    };
    if definitions.len() > 256 {
        return Err("provider_count_limit_exceeded".into());
    }
    let mut closed = payload.clone();
    let mut proxies = closed["proxies"]
        .as_array()
        .cloned()
        .ok_or("invalid_proxy_list")?;
    let mut members: HashMap<String, Vec<String>> = HashMap::new();
    let mut caches = Map::new();
    for (name, provider) in &definitions {
        operation.check()?;
        if !provider.is_object() {
            return Err("provider_format_invalid".into());
        }
        let mut provider_payload = provider["payload"]
            .as_array()
            .map(|nodes| json!({"proxies":nodes}));
        if provider_payload.is_none() {
            if let Some(base) = base {
                let path = text(provider, "path");
                if !path.is_empty() {
                    if let Ok(candidate) = confined_yaml(base, path) {
                        if candidate.is_file() {
                            provider_payload =
                                Some(parse_payload(&read_file(&candidate, operation)?)?);
                        }
                    }
                }
            }
        }
        if provider_payload.is_none() && !text(provider, "url").is_empty() {
            provider_payload = Some(parse_payload(&fetch(text(provider, "url"), operation)?.0)?);
        }
        let provider_payload = provider_payload.ok_or("native_provider_unresolved")?;
        let nodes = provider_payload["proxies"]
            .as_array()
            .ok_or("provider_format_invalid")?;
        let correction = provider
            .get("override")
            .filter(|v| !v.is_null())
            .cloned()
            .unwrap_or_else(|| json!({}));
        if !correction.is_object() {
            return Err("native_provider_override_invalid".into());
        }
        if truth(&provider["override-expr"])
            || correction.get("proxy-name").is_some()
            || correction.get("override-expr").is_some()
        {
            return Err("native_provider_expression_unsupported".into());
        }
        let includes = filters(provider, "filter")?;
        let excludes = filters(provider, "exclude-filter")?;
        let excluded_types: HashSet<_> = text(provider, "exclude-type")
            .split(['|', ','])
            .map(str::to_lowercase)
            .collect();
        let mut selected = Vec::new();
        for raw in nodes.iter().filter(|node| node.is_object()) {
            operation.check()?;
            let mut proxy = raw.clone();
            let original = text(&proxy, "name").to_owned();
            for (key, value) in correction.as_object().unwrap() {
                if !["additional-prefix", "additional-suffix"].contains(&key.as_str()) {
                    proxy[key] = value.clone();
                }
            }
            proxy["name"] = json!(format!(
                "{}{}{}",
                text(&correction, "additional-prefix"),
                original,
                text(&correction, "additional-suffix")
            ));
            if !include_name(text(&proxy, "name"), &includes, &excludes)
                || excluded_types.contains(&text(&proxy, "type").to_lowercase())
            {
                continue;
            }
            if !text(&proxy, "name").is_empty() {
                selected.push(text(&proxy, "name").to_owned());
            }
            proxies.push(proxy);
        }
        members.insert(name.clone(), selected);
        caches.insert(name.clone(), provider_payload);
    }
    let direct_names: Vec<String> = payload["proxies"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|p| p["name"].as_str().map(str::to_owned))
        .collect();
    let all_provider_names: Vec<String> = members.values().flatten().cloned().collect();
    let mut groups = payload["proxy-groups"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    for group in groups.iter_mut().filter(|group| group.is_object()) {
        operation.check()?;
        let mut names: Vec<String> = group["proxies"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .map(str::to_owned)
            .collect();
        for provider in group["use"].as_array().into_iter().flatten() {
            let provider = provider
                .as_str()
                .ok_or("native_provider_reference_invalid")?;
            names.extend(
                members
                    .get(provider)
                    .ok_or("native_provider_reference_invalid")?
                    .iter()
                    .cloned(),
            );
        }
        if truth(&group["include-all"]) || truth(&group["include-all-proxies"]) {
            names.extend(direct_names.iter().cloned());
        }
        if truth(&group["include-all"]) || truth(&group["include-all-providers"]) {
            names.extend(all_provider_names.iter().cloned());
        }
        let includes = filters(group, "filter")?;
        let excludes = filters(group, "exclude-filter")?;
        let excluded_types: HashSet<_> = text(group, "exclude-type")
            .split(['|', ','])
            .map(str::to_lowercase)
            .collect();
        let node_types: HashMap<_, _> = proxies
            .iter()
            .map(|proxy| (text(proxy, "name"), text(proxy, "type").to_lowercase()))
            .collect();
        let mut seen = HashSet::new();
        names.retain(|name| {
            include_name(name, &includes, &excludes)
                && !node_types
                    .get(name.as_str())
                    .is_some_and(|typ| excluded_types.contains(typ))
                && seen.insert(name.clone())
        });
        group["proxies"] = json!(names);
        for key in [
            "use",
            "include-all",
            "include-all-proxies",
            "include-all-providers",
            "filter",
            "exclude-filter",
            "exclude-type",
        ] {
            group.as_object_mut().unwrap().remove(key);
        }
    }
    closed["proxies"] = json!(proxies);
    closed["proxy-groups"] = json!(groups);
    closed["source-provider-definitions"] = Value::Object(definitions);
    closed["source-provider-payloads"] = Value::Object(caches);
    closed["source-providers-resolved"] = json!(true);
    closed["source-original-payload"] = payload.clone();
    Ok(closed)
}

pub fn confined_yaml(base: &Path, filename: &str) -> Result<PathBuf, String> {
    let root =
        std::fs::canonicalize(base).map_err(|_| "client_profile_path_invalid".to_string())?;
    let candidate = root.join(filename);
    let candidate = if candidate.exists() {
        std::fs::canonicalize(&candidate).map_err(|_| "client_profile_path_invalid".to_string())?
    } else {
        if Path::new(filename).is_absolute()
            || Path::new(filename).components().any(|p| {
                matches!(
                    p,
                    std::path::Component::ParentDir | std::path::Component::Prefix(_)
                )
            })
        {
            return Err("client_profile_path_invalid".into());
        }
        candidate
    };
    let extension = candidate
        .extension()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_lowercase();
    if !candidate.starts_with(&root) || !["yaml", "yml"].contains(&extension.as_str()) {
        return Err("client_profile_path_invalid".into());
    }
    Ok(candidate)
}

fn read_source(source: &Value, operation: &Operation<'_>) -> Result<(Value, Value), String> {
    let mut base = None;
    let mut metadata = json!({});
    let original = match text(source, "kind") {
        "url" => {
            let (raw, info) = fetch(text(source, "url"), operation)?;
            metadata = info;
            parse_payload(&raw)?
        }
        "file" => {
            let path = PathBuf::from(text(source, "path"));
            base = path.parent().map(|parent| {
                if parent.as_os_str().is_empty() {
                    PathBuf::from(".")
                } else {
                    parent.to_path_buf()
                }
            });
            parse_payload(&read_file(&path, operation)?)?
        }
        "node" if source["node"].is_object() => json!({"proxies":[source["node"].clone()]}),
        "node" if !text(source, "text").trim().is_empty() => parse_payload(text(source, "text"))?,
        "node" if source["input_payload"].is_object() => source["input_payload"].clone(),
        "node" if source["original_payload"].is_object() => source["original_payload"].clone(),
        "node" if source["payload"].is_object() => source["payload"].clone(),
        "node" => return Err("node_required".into()),
        _ => return Err("source_kind_invalid".into()),
    };
    Ok((
        close_providers(&original, base.as_deref(), operation)?,
        metadata,
    ))
}

fn commit_payload(
    workspace: &mut Value,
    i: usize,
    payload: Value,
    metadata: Value,
) -> Result<usize, String> {
    let source = workspace["sources"][i].clone();
    let sid = text(&source, "id");
    let prior: Vec<_> = workspace["records"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|r| text(r, "source_id") == sid)
        .cloned()
        .collect();
    let mut records =
        crate::identity::normalize_source(&source, &payload, &prior, &overrides(workspace))?;
    if records.is_empty() {
        return Err("no_valid_nodes".into());
    }
    let topology = crate::native::native_topology(
        &source,
        &payload,
        &mut records,
        source
            .get("native_topology")
            .or_else(|| source.get("topology")),
    )?;
    if !records.iter().any(|r| truth(&r["single"]))
        && topology["supported"].as_u64().unwrap_or(0) == 0
    {
        return Err("no_valid_nodes".into());
    }
    let old_ids: HashSet<_> = prior.iter().map(|r| text(r, "id").to_owned()).collect();
    let new_ids: HashSet<_> = records.iter().map(|r| text(r, "id").to_owned()).collect();
    let changes = json!({"added":new_ids.difference(&old_ids).count(),"deleted":old_ids.difference(&new_ids).count(),"renamed":records.iter().filter(|r|truth(&r["renamed"])).count(),"changed":records.iter().filter(|r|truth(&r["connection_changed"])).count()});
    let count = records.len();
    let original = payload
        .get("source-original-payload")
        .cloned()
        .unwrap_or_else(|| payload.clone());
    let providers = payload
        .get("source-provider-payloads")
        .cloned()
        .unwrap_or_else(|| json!({}));
    let excluded = payload["proxies"]
        .as_array()
        .map(Vec::len)
        .unwrap_or(0)
        .saturating_sub(count);
    let source = &mut workspace["sources"][i];
    for (key, value) in [
        ("payload", payload),
        ("original_payload", original),
        ("provider_payloads", providers),
        ("native_topology", topology.clone()),
        ("topology", topology),
        ("metadata", metadata),
        ("status", json!("ok")),
        ("error", Value::Null),
        ("checked_at", json!(now())),
        ("last_valid_at", json!(now())),
        ("changes", changes),
        ("excluded_count", json!(excluded)),
    ] {
        source[key] = value;
    }
    if !workspace["records"].is_array() {
        workspace["records"] = json!([]);
    }
    let output = workspace["records"].as_array_mut().unwrap();
    output.retain(|r| text(r, "source_id") != sid);
    output.extend(records);
    Ok(count)
}

pub fn seed_source(
    workspace: &mut Value,
    id: &str,
    payload: &Value,
    base: Option<&Path>,
    operation: &Operation<'_>,
) -> Result<usize, String> {
    let i = index(workspace, id)?;
    let payload = close_providers(payload, base, operation)?;
    operation.check()?;
    commit_payload(workspace, i, payload, json!({}))
}

pub fn update_sources(
    workspace: &mut Value,
    source_id: Option<&str>,
    cancel: &AtomicBool,
    progress: &dyn Fn(String),
) -> Result<Value, String> {
    let ids = source_id.map(|id| vec![id.to_owned()]);
    update_selected_sources(workspace, ids.as_deref(), cancel, progress)
}

pub fn update_sources_selected(
    workspace: &mut Value,
    source_ids: &[String],
    cancel: &AtomicBool,
    progress: &dyn Fn(String),
) -> Result<Value, String> {
    update_selected_sources(workspace, Some(source_ids), cancel, progress)
}

fn update_selected_sources(
    workspace: &mut Value,
    source_ids: Option<&[String]>,
    cancel: &AtomicBool,
    progress: &dyn Fn(String),
) -> Result<Value, String> {
    if let Some(ids) = source_ids {
        for id in ids {
            index(workspace, id)?;
        }
    }
    let operation = Operation::new(cancel);
    operation.check()?;
    let mut candidate = workspace.clone();
    let len = candidate["sources"]
        .as_array()
        .ok_or("workspace_sources_invalid")?
        .len();
    let mut reports = Vec::new();
    for i in 0..len {
        operation.check()?;
        let source = candidate["sources"][i].clone();
        let sid = text(&source, "id").to_owned();
        if source_ids.is_some_and(|ids| !ids.iter().any(|id| *id == sid)) {
            continue;
        }
        progress(format!("source_update:{}/{}", i + 1, len));
        let prior = candidate["records"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|r| text(r, "source_id") == sid)
            .count();
        if source["enabled"].as_bool() == Some(false) {
            reports.push(json!({"source_id":sid,"status":"disabled","count":prior}));
            continue;
        }
        let result = read_source(&source, &operation).and_then(|(payload, metadata)| {
            operation.check()?;
            commit_payload(&mut candidate, i, payload, metadata)
        });
        if let Err(error) = result {
            if ["operation_cancelled", "operation_deadline_exceeded"].contains(&error.as_str()) {
                return Err(error);
            }
            candidate["sources"][i]["status"] =
                json!(if prior == 0 { "unavailable" } else { "stale" });
            candidate["sources"][i]["error"] = json!(error);
            candidate["sources"][i]["checked_at"] = json!(now());
        }
        let updated = &candidate["sources"][i];
        let count = candidate["records"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|r| text(r, "source_id") == sid)
            .count();
        reports.push(json!({"source_id":sid,"status":updated["status"],"count":count,"error":updated["error"],"changes":updated["changes"],"using_last_valid":updated["status"]=="stale"}));
    }
    operation.check()?;
    let report = json!({"sources":reports,"nodes":candidate["records"].as_array().map(Vec::len).unwrap_or(0),"updated":reports.iter().filter(|r|r["status"]=="ok").count(),"failed":reports.iter().filter(|r|["stale","unavailable"].contains(&text(r,"status"))).count()});
    *workspace = candidate;
    Ok(report)
}

pub fn edit_nodes(workspace: &mut Value, ids: &[String], changes: &Value) -> Result<(), String> {
    let changes = changes.as_object().ok_or("node_changes_invalid")?;
    let mut affected = HashSet::new();
    for id in ids {
        let record = workspace["records"]
            .as_array()
            .into_iter()
            .flatten()
            .find(|r| text(r, "id") == id)
            .ok_or("node_not_found")?;
        affected.insert(text(record, "source_id").to_owned());
    }
    let mut candidate = workspace.clone();
    if !candidate["overrides"].is_object() {
        candidate["overrides"] = json!({});
    }
    for id in ids {
        if !candidate["overrides"][id].is_object() {
            candidate["overrides"][id] = json!({});
        }
        for key in [
            "name", "region", "exclude", "enabled", "front", "chain", "line",
        ] {
            if let Some(value) = changes.get(key) {
                candidate["overrides"][id][key] = value.clone();
            }
        }
    }
    let corrections = overrides(&candidate);
    let mut records = candidate["records"].as_array().cloned().unwrap_or_default();
    for sid in affected {
        let i = index(&candidate, &sid)?;
        let source = candidate["sources"][i].clone();
        if !source["payload"].is_object() {
            continue;
        }
        let mut normalized =
            crate::identity::normalize_source(&source, &source["payload"], &records, &corrections)?;
        let topology = crate::native::native_topology(
            &source,
            &source["payload"],
            &mut normalized,
            source
                .get("native_topology")
                .or_else(|| source.get("topology")),
        )?;
        candidate["sources"][i]["native_topology"] = topology.clone();
        candidate["sources"][i]["topology"] = topology;
        records.retain(|r| text(r, "source_id") != sid);
        records.extend(normalized);
    }
    candidate["records"] = json!(records);
    *workspace = candidate;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    fn workspace() -> Value {
        json!({"version":1,"sources":[],"records":[],"groups":[],"overrides":{}})
    }
    fn node(name: &str) -> Value {
        json!({"name":name,"type":"ss","server":"example.invalid","port":443,"cipher":"aes-128-gcm","password":"fictional-password"})
    }
    fn update(w: &mut Value) -> Value {
        update_sources(w, None, &AtomicBool::new(false), &|_| {}).unwrap()
    }

    #[test]
    fn yaml_uri_and_base64_formats() {
        let uri = "vless://00000000-0000-0000-0000-000000000001@example.invalid:443?security=tls&type=ws&path=%2Fmock#Japan";
        let p = uri_proxy(uri).unwrap();
        assert_eq!(p["ws-opts"]["path"], "/mock");
        assert_eq!(p["tls"], true);
        let b64 = base64::engine::general_purpose::STANDARD.encode(uri);
        assert_eq!(
            parse_payload(&b64).unwrap()["proxies"]
                .as_array()
                .unwrap()
                .len(),
            1
        );
        assert_eq!(
            parse_payload("proxy-providers: {}\n").unwrap()["proxies"],
            json!([])
        );
        assert_eq!(
            parse_payload("proxies: invalid").unwrap_err(),
            "invalid_proxy_list"
        );
    }

    #[test]
    fn ss_and_vmess_credentials_stay_in_local_payload() {
        let user =
            base64::engine::general_purpose::STANDARD.encode("aes-128-gcm:fictional-password");
        let p = uri_proxy(&format!("ss://{user}@example.invalid:443#Mock")).unwrap();
        assert_eq!(p["cipher"], "aes-128-gcm");
        assert_eq!(p["password"], "fictional-password");
        let vm = json!({"ps":"Mock","add":"example.invalid","port":"443","id":"00000000-0000-0000-0000-000000000001","net":"grpc","path":"mock"});
        let p = uri_proxy(&format!(
            "vmess://{}",
            base64::engine::general_purpose::STANDARD.encode(vm.to_string())
        ))
        .unwrap();
        assert_eq!(p["grpc-opts"]["grpc-service-name"], "mock");
    }

    #[test]
    fn fixed_ids_rename_change_disable_and_delete() {
        let mut w = workspace();
        let sid = add_source(
            &mut w,
            json!({"name":"Mock","kind":"node","payload":{"proxies":[node("日本 A")]}}),
        )
        .unwrap();
        update(&mut w);
        let id = w["records"][0]["id"].as_str().unwrap().to_owned();
        w["groups"] = json!([{"node_ids":[id.clone()]}]);
        let mut changed = node("日本 Renamed");
        edit_source(
            &mut w,
            &sid,
            json!({"payload":{"proxies":[changed.clone()]}}),
        )
        .unwrap();
        update(&mut w);
        assert_eq!(w["records"][0]["id"], id);
        assert_eq!(w["sources"][0]["changes"]["renamed"], 1);
        changed["password"] = json!("fictional-changed");
        w["records"][0]["verification"] = json!({"single":{"status":"passed"}});
        edit_source(&mut w, &sid, json!({"payload":{"proxies":[changed]}})).unwrap();
        update(&mut w);
        assert_eq!(w["records"][0]["id"], id);
        assert_eq!(w["records"][0]["verification"], json!({}));
        edit_source(&mut w, &sid, json!({"enabled":false})).unwrap();
        update(&mut w);
        assert_eq!(w["records"].as_array().unwrap().len(), 1);
        remove_source(&mut w, &sid).unwrap();
        assert_eq!(w["groups"][0]["node_ids"][0], id);
    }

    #[test]
    fn failed_edit_keeps_last_valid_cache() {
        let mut w = workspace();
        let sid = add_source(
            &mut w,
            json!({"name":"Mock","kind":"node","payload":{"proxies":[node("Japan")]}}),
        )
        .unwrap();
        update(&mut w);
        let cached = w["sources"][0]["payload"].clone();
        let records = w["records"].clone();
        edit_source(&mut w, &sid, json!({"text":"bad content"})).unwrap();
        let r = update(&mut w);
        assert_eq!(r["failed"], 1);
        assert_eq!(w["sources"][0]["status"], "stale");
        assert_eq!(w["sources"][0]["payload"], cached);
        assert_eq!(w["records"], records);
    }

    #[test]
    fn added_and_removed_nodes_do_not_expand_fixed_membership() {
        let mut w = workspace();
        let mut second = node("USA");
        second["server"] = json!("second.invalid");
        let sid = add_source(
            &mut w,
            json!({"name":"Mock","kind":"node","payload":{"proxies":[node("Japan"),second]}}),
        )
        .unwrap();
        update(&mut w);
        let fixed = w["records"][0]["id"].clone();
        let removed = w["records"][1]["id"].clone();
        w["groups"] = json!([{"mode":"fixed","node_ids":[fixed.clone(),removed.clone()]},{"mode":"dynamic","filter":{"regions":["JP"]}}]);
        let groups = w["groups"].clone();
        let mut added = node("Japan New");
        added["server"] = json!("new.invalid");
        edit_source(
            &mut w,
            &sid,
            json!({"payload":{"proxies":[node("Japan"),added]}}),
        )
        .unwrap();
        update(&mut w);
        assert_eq!(w["groups"], groups);
        assert_eq!(w["sources"][0]["changes"]["added"], 1);
        assert_eq!(w["sources"][0]["changes"]["deleted"], 1);
        assert!(!w["records"]
            .as_array()
            .unwrap()
            .iter()
            .any(|record| record["id"] == removed));
        assert!(w["records"]
            .as_array()
            .unwrap()
            .iter()
            .any(|record| record["id"] == fixed));
    }

    #[test]
    fn cancellation_discards_entire_update() {
        let mut w = workspace();
        add_source(
            &mut w,
            json!({"name":"Mock","kind":"node","node":node("Japan")}),
        )
        .unwrap();
        let before = w.clone();
        let cancel = AtomicBool::new(true);
        assert_eq!(
            update_sources(&mut w, None, &cancel, &|_| {}).unwrap_err(),
            "operation_cancelled"
        );
        assert_eq!(w, before);
        let cancel = AtomicBool::new(false);
        assert_eq!(
            update_sources(&mut w, None, &cancel, &|_| cancel
                .store(true, Ordering::Relaxed))
            .unwrap_err(),
            "operation_cancelled"
        );
        assert_eq!(w, before);
    }

    #[test]
    fn batch_exclude_is_recoverable_and_keeps_manual_region() {
        let mut w = workspace();
        let mut n2 = node("USA");
        n2["server"] = json!("second.invalid");
        add_source(
            &mut w,
            json!({"name":"Mock","kind":"node","payload":{"proxies":[node("Japan"),n2]}}),
        )
        .unwrap();
        update(&mut w);
        let ids = w["records"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| text(r, "id").to_owned())
            .collect::<Vec<_>>();
        edit_nodes(&mut w, &ids, &json!({"exclude":true,"region":"SG"})).unwrap();
        assert_eq!(w["records"].as_array().unwrap().len(), 2);
        for id in &ids {
            assert_eq!(w["overrides"][id]["exclude"], true);
        }
        edit_nodes(&mut w, &ids, &json!({"exclude":false})).unwrap();
        update(&mut w);
        assert!(w["records"]
            .as_array()
            .unwrap()
            .iter()
            .all(|r| r["region"] == "SG"));
    }

    #[test]
    fn providers_close_without_losing_original_dialer() {
        let mut front = node("Front");
        front["server"] = json!("front.invalid");
        let mut exit = node("Japan Exit");
        exit["dialer-proxy"] = json!("Native Front");
        let original = json!({"proxies":[front],"proxy-providers":{"Pool":{"type":"inline","payload":[exit],"override":{"additional-prefix":"P "}}},"proxy-groups":[{"name":"Native Front","type":"select","proxies":["Front"]},{"name":"Native Exit","type":"select","use":["Pool"]}]});
        let cancel = AtomicBool::new(false);
        let closed = close_providers(&original, None, &Operation::new(&cancel)).unwrap();
        assert_eq!(
            closed["proxy-groups"][1]["proxies"],
            json!(["P Japan Exit"])
        );
        assert_eq!(closed["proxies"][1]["dialer-proxy"], "Native Front");
        assert_eq!(closed["source-original-payload"], original);
        let mut w = workspace();
        add_source(
            &mut w,
            json!({"name":"Mock","kind":"node","payload":original}),
        )
        .unwrap();
        update(&mut w);
        assert_eq!(w["sources"][0]["native_topology"]["supported"], 1);
        assert!(w["records"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["native_chain"] == true));
    }

    #[test]
    fn unsupported_provider_expression_fails_with_fixed_category() {
        let cancel = AtomicBool::new(false);
        let p = json!({"proxies":[],"proxy-providers":{"P":{"payload":[node("Japan")],"override":{"proxy-name":"secret expression"}}}});
        assert_eq!(
            close_providers(&p, None, &Operation::new(&cancel)).unwrap_err(),
            "native_provider_expression_unsupported"
        );
        assert_eq!(
            public_name("https://example.invalid/private-token").contains("private-token"),
            false
        );
    }

    #[test]
    fn traffic_metadata_and_path_confinement() {
        let m = userinfo("upload=2; download=3; total=20; expire=1893456000");
        assert_eq!(m["remaining"], 15);
        assert_eq!(m["expire"], "2030-01-01T00:00:00+00:00");
        let dir = tempfile::tempdir().unwrap();
        assert!(confined_yaml(dir.path(), "../private.yaml").is_err());
        assert!(confined_yaml(dir.path(), "cache.json").is_err());
    }

    #[test]
    fn expiry_dates_accept_iso_and_unix_and_reject_invalid_private_values() {
        assert_eq!(
            expiry_display(&json!("2026-12-11T12:34:56+00:00")),
            "2026-12-11"
        );
        assert_eq!(expiry_display(&json!(1893456000u64)), "2030-01-01");
        assert_eq!(expiry_display(&json!("1893456000")), "2030-01-01");
        assert_eq!(expiry_display(&json!("2000-02-29")), "2000-02-29");
        for invalid in [
            json!(null),
            json!(0),
            json!(-1),
            json!(253402300800u64),
            json!("2026-02-30"),
            json!("1900-02-29"),
            json!("2026-13-01"),
            json!("https://example.invalid/mock-secret"),
            json!("2026-12-11private-token"),
        ] {
            assert_eq!(expiry_display(&invalid), "未知");
        }
    }

    #[test]
    fn repeated_public_names_redact_identifiers_and_bound_unicode_length() {
        let name="日本 00000000-0000-0000-0000-000000000001 user@example.invalid https://example.invalid/mock-secret";
        let first = public_name(name);
        assert!(first.contains("日本"));
        assert!(!first.contains("00000000"));
        assert!(!first.contains("user@example"));
        assert!(!first.contains("mock-secret"));
        for _ in 0..100 {
            assert_eq!(public_name(name), first);
        }
        assert_eq!(public_name(&"日".repeat(200)).chars().count(), 160);
    }
}
