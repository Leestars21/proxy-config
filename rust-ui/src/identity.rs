//! Local identity and canonicalization compatible with the existing Python state.
use regex::Regex;
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::sync::OnceLock;

pub fn text<'a>(value: &'a Value, key: &str) -> &'a str {
    value.get(key).and_then(Value::as_str).unwrap_or("")
}

pub fn truth(value: &Value) -> bool {
    match value {
        Value::Null => false,
        Value::Bool(value) => *value,
        Value::String(value) => !value.is_empty(),
        Value::Array(value) => !value.is_empty(),
        Value::Object(value) => !value.is_empty(),
        Value::Number(value) => value.as_f64().unwrap_or(0.0) != 0.0,
    }
}

fn quote(value: &str, ascii: bool) -> String {
    let mut result = String::from("\"");
    for ch in value.chars() {
        match ch {
            '"' => result.push_str("\\\""),
            '\\' => result.push_str("\\\\"),
            '\u{8}' => result.push_str("\\b"),
            '\u{c}' => result.push_str("\\f"),
            '\n' => result.push_str("\\n"),
            '\r' => result.push_str("\\r"),
            '\t' => result.push_str("\\t"),
            ch if (ch as u32) < 0x20 || (ascii && (ch as u32) > 0x7e) => {
                let mut encoded = [0u16; 2];
                for part in ch.encode_utf16(&mut encoded) {
                    result.push_str(&format!("\\u{:04x}", part));
                }
            }
            ch => result.push(ch),
        }
    }
    result.push('"');
    result
}

fn float_literal(number: &serde_json::Number) -> String {
    let raw = number.to_string();
    let negative = raw.starts_with('-');
    let unsigned = raw.trim_start_matches('-');
    let (mantissa, exponent) = unsigned
        .split_once(['e', 'E'])
        .map_or((unsigned, 0), |(a, b)| (a, b.parse::<i32>().unwrap_or(0)));
    let point = mantissa.find('.').unwrap_or(mantissa.len()) as i32;
    let digits: String = mantissa.chars().filter(|ch| *ch != '.').collect();
    let first = digits.bytes().position(|ch| ch != b'0');
    if first.is_none() {
        return if negative { "-0.0" } else { "0.0" }.into();
    }
    let first = first.unwrap();
    let significant = digits[first..].trim_end_matches('0');
    let order = exponent + point - first as i32 - 1;
    let sign = if negative { "-" } else { "" };
    if !(-4..16).contains(&order) {
        let fraction = if significant.len() > 1 {
            format!(".{}", &significant[1..])
        } else {
            String::new()
        };
        return format!(
            "{}{}{}e{}{:02}",
            sign,
            &significant[..1],
            fraction,
            if order >= 0 { "+" } else { "-" },
            order.abs()
        );
    }
    let count = order + 1;
    let fixed = if count <= 0 {
        format!("0.{}{}", "0".repeat((-count) as usize), significant)
    } else if count as usize >= significant.len() {
        format!(
            "{}{}.0",
            significant,
            "0".repeat(count as usize - significant.len())
        )
    } else {
        format!(
            "{}.{}",
            &significant[..count as usize],
            &significant[count as usize..]
        )
    };
    format!("{sign}{fixed}")
}

/// Python json.dumps(sort_keys=True), including its ASCII and separator choices.
pub fn canonical_json(value: &Value, ascii: bool, compact: bool) -> String {
    let comma = if compact { "," } else { ", " };
    let colon = if compact { ":" } else { ": " };
    match value {
        Value::Null => "null".into(),
        Value::Bool(value) => value.to_string(),
        Value::Number(value) => {
            if value.is_i64() || value.is_u64() {
                value.to_string()
            } else {
                float_literal(value)
            }
        }
        Value::String(value) => quote(value, ascii),
        Value::Array(values) => format!(
            "[{}]",
            values
                .iter()
                .map(|value| canonical_json(value, ascii, compact))
                .collect::<Vec<_>>()
                .join(comma)
        ),
        Value::Object(values) => {
            let mut keys = values.keys().collect::<Vec<_>>();
            keys.sort();
            format!(
                "{{{}}}",
                keys.into_iter()
                    .map(|key| {
                        format!(
                            "{}{}{}",
                            quote(key, ascii),
                            colon,
                            canonical_json(&values[key], ascii, compact)
                        )
                    })
                    .collect::<Vec<_>>()
                    .join(comma)
            )
        }
    }
}

pub fn hash_json(value: &Value, ascii: bool, compact: bool) -> String {
    hex::encode(Sha256::digest(
        canonical_json(value, ascii, compact).as_bytes(),
    ))
}

pub fn connection_hash(proxy: &Value) -> String {
    let map = proxy
        .as_object()
        .map(|proxy| {
            proxy
                .iter()
                .filter(|(key, _)| key.as_str() != "name" && key.as_str() != "sub-tag")
                .map(|(key, value)| (key.clone(), value.clone()))
                .collect::<Map<_, _>>()
        })
        .unwrap_or_default();
    hash_json(&Value::Object(map), false, true)
}

pub fn endpoint_hash(proxy: &Value) -> String {
    let mut map = Map::new();
    for key in [
        "type",
        "server",
        "port",
        "network",
        "sni",
        "servername",
        "username",
        "cipher",
        "flow",
    ] {
        if let Some(value) = proxy.get(key) {
            map.insert(key.into(), value.clone());
        }
    }
    hash_json(&Value::Object(map), false, true)
}

pub fn safe_display(value: &str) -> String {
    static URL: OnceLock<Regex> = OnceLock::new();
    static EMAIL: OnceLock<Regex> = OnceLock::new();
    static SPACE: OnceLock<Regex> = OnceLock::new();
    let value = URL
        .get_or_init(|| Regex::new(r"https?://\S+").unwrap())
        .replace_all(value, "[官网]");
    let value = EMAIL
        .get_or_init(|| Regex::new(r"\b[\w.+-]+@[\w.-]+\.[a-zA-Z]{2,}\b").unwrap())
        .replace_all(&value, "[账户]");
    let value = SPACE
        .get_or_init(|| Regex::new(r"[\r\n\t]+").unwrap())
        .replace_all(&value, " ");
    value
        .trim()
        .replace(" | 链JP", "")
        .replace(" | 链US", "")
        .replace(" | 链SG", "")
}

pub fn protocol(typ: &str) -> Option<&'static str> {
    Some(match typ.to_lowercase().as_str() {
        "ss" | "shadowsocks" => "Shadowsocks",
        "ssr" => "ShadowsocksR",
        "vmess" => "VMess",
        "vless" => "VLESS",
        "trojan" => "Trojan",
        "hysteria" => "Hysteria",
        "hysteria2" | "hy2" => "Hysteria2",
        "socks5" => "SOCKS5",
        "http" => "HTTP",
        "anytls" => "AnyTLS",
        "tuic" => "TUIC",
        "wireguard" => "WireGuard",
        "ssh" => "SSH",
        "snell" => "Snell",
        "mieru" => "Mieru",
        _ => return None,
    })
}

pub fn validate_proxy(proxy: &Value) -> Option<&'static str> {
    if !proxy.is_object() || protocol(text(proxy, "type")).is_none() {
        return Some("unsupported_or_non_proxy_type");
    }
    if text(proxy, "server").trim().is_empty() {
        return Some("missing_server");
    }
    let port = proxy["port"]
        .as_i64()
        .or_else(|| proxy["port"].as_str().and_then(|value| value.parse().ok()));
    if !port.is_some_and(|port| (1..=65535).contains(&port)) {
        return Some("invalid_port");
    }
    let typ = text(proxy, "type").to_lowercase();
    let credential = match typ.as_str() {
        "vmess" | "vless" => Some("uuid"),
        "trojan" | "ss" | "shadowsocks" | "ssr" | "hysteria2" | "hy2" | "anytls" => {
            Some("password")
        }
        _ => None,
    };
    if credential.is_some_and(|key| !truth(&proxy[key])) {
        return Some("missing_protocol_credential");
    }
    if ["ss", "shadowsocks", "ssr"].contains(&typ.as_str()) && !truth(&proxy["cipher"]) {
        return Some("missing_cipher");
    }
    None
}

pub fn regions() -> &'static Vec<(&'static str, Regex)> {
    static REGIONS: OnceLock<Vec<(&str, Regex)>> = OnceLock::new();
    REGIONS.get_or_init(|| [
        ("JP", r"🇯🇵|日本|东京|東京|大阪|埼玉|名古屋|横滨|橫濱|横濱|福冈|福岡|京都|仙台|札幌|神户|神戶|川崎|千叶|千葉|(?i:\b(jp|japan|tokyo|osaka|saitama|nagoya|yokohama|fukuoka|kyoto|sendai|sapporo|kobe|kawasaki|chiba)\b)"),
        ("US", r"🇺🇸|美国|美國|洛杉矶|洛杉磯|纽约|紐約|圣何塞|聖何塞|西雅图|西雅圖|达拉斯|達拉斯|芝加哥|迈阿密|邁阿密|亚特兰大|亞特蘭大|旧金山|舊金山|凤凰城|鳳凰城|休斯顿|休斯頓|华盛顿|華盛頓|波士顿|波士頓|(?i:\b(us|usa|united\s*states|los\s*angeles|new\s*york|seattle|san\s*jose|san\s*francisco|dallas|chicago|miami|atlanta|ashburn|phoenix|houston|washington|boston|las\s*vegas)\b)"),
        ("SG", r"🇸🇬|新加坡|狮城|獅城|(?i:\b(sg|singapore)\b)"),
        ("HK", r"🇭🇰|香港|(?i:\b(hk|hong\s*kong|hongkong)\b)"),
        ("TW", r"🇹🇼|台湾|台灣|台北|台中|台南|高雄|新竹|(?i:\b(tw|taiwan|taipei|taichung|tainan|kaohsiung|hsinchu)\b)"),
        ("KR", r"🇰🇷|韩国|韓國|首尔|首爾|釜山|仁川|(?i:\b(kr|korea|seoul|busan|incheon)\b)"),
        ("EU", r"🇩🇪|🇬🇧|🇫🇷|🇳🇱|🇮🇹|🇪🇸|🇨🇭|🇸🇪|🇫🇮|🇳🇴|🇵🇱|🇦🇹|🇧🇪|🇮🇪|🇵🇹|🇨🇿|🇩🇰|🇱🇺|🇷🇴|🇮🇸|德国|德國|英国|英國|法国|法國|荷兰|荷蘭|意大利|西班牙|瑞士|瑞典|芬兰|芬蘭|挪威|波兰|波蘭|奥地利|比利时|爱尔兰|葡萄牙|捷克|丹麦|欧洲|歐洲|(?i:\b(de|uk|gb|fr|nl|it|es|ch|se|fi|no|pl|at|be|ie|pt|cz|dk|eu|germany|frankfurt|london|paris|amsterdam|europe)\b)"),
        ("OTHER", r"🇨🇦|🇦🇺|🇳🇿|🇲🇾|🇹🇭|🇻🇳|🇮🇩|🇵🇭|🇮🇳|🇧🇷|🇿🇦|🇹🇷|🇦🇪|🇷🇺|🇲🇽|🇦🇷|加拿大|澳大利亚|澳洲|新西兰|马来|馬來|泰国|泰國|越南|印尼|印度|菲律宾|巴西|南非|土耳其|俄罗斯|阿联酋|迪拜|墨西哥|(?i:\b(ca|canada|au|australia|nz|malaysia|thailand|vietnam|indonesia|india|brazil|russia)\b)"),
    ].into_iter().map(|(key, pattern)| (key, Regex::new(pattern).unwrap())).collect())
}

fn normalize_label_width(name: &str) -> String {
    name.chars()
        .map(|ch| match ch {
            '\u{3000}' => ' ',
            '\u{ff01}'..='\u{ff5e}' => char::from_u32(ch as u32 - 0xfee0).unwrap(),
            _ => ch,
        })
        .collect()
}

fn region_search_text(name: &str) -> String {
    let mut result = String::new();
    let mut previous: Option<char> = None;
    for ch in normalize_label_width(name).chars() {
        let ch = if ch == '_' { ' ' } else { ch };
        if previous.is_some_and(|prior| {
            (prior.is_ascii_alphabetic() && ch.is_ascii_digit())
                || (prior.is_ascii_digit() && ch.is_ascii_alphabetic())
                || (prior.is_ascii_alphabetic() && ch.is_alphabetic() && !ch.is_ascii())
                || (!prior.is_ascii() && prior.is_alphabetic() && ch.is_ascii_alphabetic())
        }) {
            result.push(' ');
        }
        result.push(ch);
        previous = Some(ch);
    }
    result
}

pub fn classify_region(name: &str) -> (String, Vec<String>) {
    let searchable = region_search_text(name);
    let hits: Vec<String> = regions()
        .iter()
        .filter(|(_, regex)| regex.is_match(&searchable))
        .map(|(key, _)| key.to_string())
        .collect();
    (
        if hits.len() == 1 {
            hits[0].clone()
        } else {
            "UNKNOWN".into()
        },
        hits,
    )
}

pub fn notice(name: &str) -> bool {
    static NOTICE: OnceLock<Regex> = OnceLock::new();
    static HEADER: OnceLock<Regex> = OnceLock::new();
    let normalized = normalize_label_width(name);
    let heading = normalized
        .trim()
        .trim_start_matches(|ch: char| !ch.is_alphanumeric());
    NOTICE.get_or_init(|| Regex::new(r"剩余流量|剩餘流量|套餐到期|到期时间|到期時間|重置剩余|重置剩餘|订阅到期|訂閱到期|建议[:：]|建議[:：]|放丢失|购买套餐|購買套餐|(?i:you need update app|please use flclash|please login web|traffic remaining|remaining traffic)|(?i:\bauto\s+\d+(?:\.\d+)?\s*[gmk]b\b)").unwrap()).is_match(&normalized)
        || HEADER.get_or_init(||Regex::new(r"(?i)^(?:(?:官网|官網|公告|通知|网站|網站|群组|群組|流量|到期|重置|有效期|更新订阅|更新訂閱)(?:$|\s*[:|\-—–)\]】]|\s+(?:https?://|www\.|请|請|欢迎|歡迎|维护|維護|更新))|expired(?:$|[\s:|\-])|(?:subscription|plan|account)\s+(?:has\s+)?expired(?:$|[\s:|\-]))").unwrap()).is_match(heading)
}

fn attributes(name: &str, source: &str) -> Vec<Value> {
    static ATTRIBUTES: OnceLock<Vec<(&str, Regex)>> = OnceLock::new();
    let mut result = Vec::new();
    for (property, regex) in ATTRIBUTES.get_or_init(|| {
        [
            ("residential", r"住宅|家宽|家寬|(?i:residential|\bisp\b)"),
            ("static_ip", r"静态|靜態|(?i:static)"),
            ("native_ip", r"原生|(?i:native)"),
            ("direct_route", r"直连|直連"),
            ("transit_route", r"中转|中轉"),
            ("dedicated_route", r"专线|專線|(?i:iepl|iplc|cn2)"),
            (
                "traffic_multiplier",
                r"(?i)(?:x|×)\s*(\d+(?:\.\d+)?)|(\d+(?:\.\d+)?)\s*倍",
            ),
        ]
        .into_iter()
        .map(|(key, regex)| (key, Regex::new(regex).unwrap()))
        .collect()
    }) {
        if let Some(found) = regex.find(name) {
            result.push(json!({"property":property,"value":found.as_str(),"evidence":"subscription_name","source":source,"verified":false}));
        }
    }
    result
}

pub fn normalize_source(
    source: &Value,
    payload: &Value,
    previous: &[Value],
    overrides: &Value,
) -> Result<Vec<Value>, String> {
    let proxies = payload
        .as_array()
        .or_else(|| payload["proxies"].as_array())
        .ok_or("invalid_proxy_list")?;
    let sid = text(source, "id");
    if sid.is_empty() {
        return Err("source_id_required".into());
    }
    let previous: Vec<_> = previous
        .iter()
        .filter(|record| text(record, "source_id") == sid)
        .collect();
    let mut by_connection = HashMap::new();
    let mut by_endpoint: HashMap<&str, Vec<&Value>> = HashMap::new();
    for record in previous {
        by_connection.insert(text(record, "connection_hash"), record);
        by_endpoint
            .entry(text(record, "endpoint_hash"))
            .or_default()
            .push(record);
    }
    let mut incoming = HashSet::new();
    let mut source_labels: HashMap<String, Vec<Value>> = HashMap::new();
    for proxy in proxies.iter().filter(|proxy| proxy.is_object()) {
        let connection = connection_hash(proxy);
        incoming.insert(connection.clone());
        let raw_name = proxy
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or("unnamed");
        if validate_proxy(proxy).is_some() || notice(raw_name) {
            continue;
        }
        let (_, matches) = classify_region(raw_name);
        let label = json!({"name":raw_name,"matches":matches,"verified":false});
        let labels = source_labels.entry(connection).or_default();
        if !labels.contains(&label) {
            labels.push(label);
        }
    }
    let mut reused = HashSet::new();
    let mut seen: HashMap<String, usize> = HashMap::new();
    let mut seen_names = HashSet::new();
    let mut records: Vec<Value> = Vec::new();
    for (proxy_index, proxy) in proxies.iter().enumerate() {
        if !proxy.is_object() || validate_proxy(proxy).is_some() {
            continue;
        }
        let raw_name = proxy
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or("unnamed");
        let connection = connection_hash(proxy);
        let endpoint = endpoint_hash(proxy);
        let mut prior = by_connection.get(connection.as_str()).copied();
        if prior.is_none() {
            if let Some(candidates) = by_endpoint.get(endpoint.as_str()) {
                if candidates.len() == 1
                    && !incoming.contains(text(candidates[0], "connection_hash"))
                    && !reused.contains(text(candidates[0], "id"))
                {
                    prior = Some(candidates[0]);
                }
            }
        }
        let id = prior
            .map(|record| text(record, "id").to_owned())
            .unwrap_or_else(|| format!("{}-{}", sid, &connection[..16]));
        let correction = &overrides[&id];
        if truth(&correction["exclude"]) || notice(raw_name) {
            continue;
        }
        if let Some(index) = seen.get(&connection) {
            let aliases = records[*index]
                .as_object_mut()
                .unwrap()
                .entry("aliases")
                .or_insert_with(|| json!([]))
                .as_array_mut()
                .unwrap();
            if !aliases.contains(&json!(raw_name)) {
                aliases.push(json!(raw_name));
            }
            continue;
        }
        let labels = source_labels.get(&connection).cloned().unwrap_or_default();
        let all_matches: HashSet<&str> = labels
            .iter()
            .flat_map(|label| {
                label["matches"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(Value::as_str)
            })
            .collect();
        let matches: Vec<String> = regions()
            .iter()
            .filter(|(key, _)| all_matches.contains(*key))
            .map(|(key, _)| key.to_string())
            .collect();
        let mut region = if matches.len() == 1 {
            matches[0].clone()
        } else {
            "UNKNOWN".into()
        };
        if !text(correction, "region").is_empty() {
            region = text(correction, "region").into();
        }
        let protocol = protocol(text(proxy, "type")).unwrap();
        let mut attrs = Vec::new();
        for label in &labels {
            for attribute in attributes(text(label, "name"), text(source, "name")) {
                if !attrs.contains(&attribute) {
                    attrs.push(attribute);
                }
            }
        }
        if let Some(extra) = correction["attributes"].as_array() {
            attrs.extend(extra.iter().cloned());
        }
        let suffix = id.rsplit('-').next().unwrap_or(&id);
        let display = safe_display(raw_name);
        let short = if display.chars().count() > 48 {
            format!("{}…", display.chars().take(45).collect::<String>())
        } else {
            display.clone()
        };
        let mut name = format!(
            "{} | {} | {} | {} | {}",
            safe_display(text(source, "name")),
            region,
            short,
            protocol,
            suffix.chars().take(6).collect::<String>()
        );
        if let Some(record) = prior {
            if text(record, "region") == region
                && text(record, "protocol") == protocol
                && !text(record, "name").is_empty()
            {
                name = text(record, "name").into();
            }
        }
        if !text(correction, "name").is_empty() {
            name = format!(
                "{} | {}",
                safe_display(text(correction, "name")),
                suffix.chars().take(7).collect::<String>()
            );
        }
        if seen_names.contains(&name) {
            name = format!("{name} | {id}");
        }
        seen_names.insert(name.clone());
        let inherited = truth(&proxy["dialer-proxy"]);
        let verification = prior
            .filter(|record| text(record, "connection_hash") == connection)
            .map(|record| record["verification"].clone())
            .filter(Value::is_object)
            .unwrap_or_else(|| json!({}));
        let verified_region = verification["exit_region"].clone();
        let mut adjusted = proxy.clone();
        adjusted["name"] = json!(name);
        let mut record = json!({"id":id,"source_id":sid,"source_name":text(source,"name"),"original_name":raw_name,
            "name":name,"region":region,"protocol":protocol,"proxy":adjusted,"single":!inherited,
            "front":!inherited && correction["front"].as_bool()!=Some(false),"chain":!inherited && region!="UNKNOWN" && correction["chain"].as_bool()!=Some(false),
            "attributes":attrs,"verification":verification,"connection_hash":connection,"endpoint_hash":endpoint,
            "region_evidence":{"kind":if !text(correction,"region").is_empty(){"manual_override"}else{"subscription_name"},"claimed_region":region,"matches":matches,"labels":labels,"verified":false},
            "entry_region":{"value":"UNKNOWN","verified":false},"exit_region":{"value":if truth(&verified_region){verified_region}else{json!("UNKNOWN")},"verified":truth(&verification["exit_region"])},
            "inherited_dialer":inherited,"chain_requires_dialer_override":inherited,"naming_version":"compact-v1"});
        if source["connection_recomposed"] == true {
            record["recomposed"] = json!(true);
            let provenance = source["provenance"].as_array().and_then(|entries| {
                entries
                    .iter()
                    .find(|entry| text(entry, "copy_connection_hash") == connection)
                    .or_else(|| {
                        prior
                            .and_then(|prior| prior.get("source_provenance"))
                            .filter(|value| value.is_object())
                    })
                    .or_else(|| {
                        if entries
                            .iter()
                            .all(|entry| text(entry, "copy_connection_hash").is_empty())
                        {
                            entries.get(proxy_index)
                        } else {
                            None
                        }
                    })
            });
            if let Some(provenance) = provenance {
                record["source_provenance"] = provenance.clone();
            }
            if prior.is_some_and(|prior| {
                prior["recomposed"] != true
                    || prior["source_provenance"] != record["source_provenance"]
            }) {
                record["verification"] = json!({});
                record["exit_region"] = json!({"value":"UNKNOWN","verified":false});
            }
        }
        if correction["enabled"].as_bool() == Some(false) {
            record["enabled"] = json!(false);
        }
        if let Some(prior) = prior {
            reused.insert(id.clone());
            if text(prior, "name") != name {
                let mut names = prior["previous_normalized_names"]
                    .as_array()
                    .cloned()
                    .unwrap_or_default();
                if !names.contains(&prior["name"]) {
                    names.push(prior["name"].clone());
                }
                record["previous_normalized_names"] = json!(names);
            } else if prior["previous_normalized_names"].is_array() {
                record["previous_normalized_names"] = prior["previous_normalized_names"].clone();
            }
            if text(prior, "original_name") != raw_name {
                let mut aliases = prior["aliases"].as_array().cloned().unwrap_or_default();
                if !aliases.contains(&prior["original_name"]) {
                    aliases.push(prior["original_name"].clone());
                }
                record["aliases"] = json!(aliases);
                record["renamed"] = json!(true);
            } else if prior["aliases"].is_array() {
                record["aliases"] = prior["aliases"].clone();
            }
            if text(prior, "connection_hash") != connection {
                record["connection_changed"] = json!(true);
            }
        }
        seen.insert(connection, records.len());
        records.push(record);
    }
    Ok(records)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn python_canonical_choices_and_unicode() {
        let value = json!({"z":"日本🇯🇵","a":[1,1.0,0.000001,10000000000000000.0,-0.0]});
        assert_eq!(
            canonical_json(&value, false, true),
            r#"{"a":[1,1.0,1e-06,1e+16,-0.0],"z":"日本🇯🇵"}"#
        );
        assert_eq!(
            canonical_json(&json!(["日😀"]), true, false),
            r#"["\u65e5\ud83d\ude00"]"#
        );
        assert_eq!(canonical_json(&json!([0.0,-0.0,1.0,1e-7,1e-4,1e15,1e16,1.234e20,123.45,-123.00000000000001,1.234e-5]),false,true),"[0.0,-0.0,1.0,1e-07,0.0001,1000000000000000.0,1e+16,1.234e+20,123.45,-123.00000000000001,1.234e-05]");
    }
    #[test]
    fn existing_python_id_and_chain_signature_golden() {
        let source = json!({"id":"fictional-a","name":"模拟甲"});
        let proxy =
            json!({"name":"日本🇯🇵","type":"socks5","server":"192.0.2.1","port":10001,"udp":true});
        let records =
            normalize_source(&source, &json!({"proxies":[proxy]}), &[], &json!({})).unwrap();
        assert_eq!(
            connection_hash(&proxy),
            "1b6e23663887000c1e8ed57938499ed239f96045e0625f2f3aa8ae96524201a1"
        );
        assert_eq!(
            endpoint_hash(&proxy),
            "1f441283ffa52966cb6d35b31a2e83151c89b2886dc82b63980003193c347405"
        );
        assert_eq!(records[0]["id"], "fictional-a-1b6e23663887000c");
        assert_eq!(
            crate::compiler::node_signature(&records[0]),
            "c697d2f8c059f5c50e17f0f41d27fb0f6efe9d6d60ef7c80d452574d7a899216"
        );
    }
    #[test]
    fn rename_credentials_and_source_isolation() {
        let source = json!({"id":"fictional-a","name":"模拟甲"});
        let mut payload = json!({"proxies":[{"name":"日本一","type":"socks5","server":"192.0.2.1","port":10001}]});
        let mut first = normalize_source(&source, &payload, &[], &json!({})).unwrap();
        first[0]["verification"] = json!({"single":true});
        payload["proxies"][0]["name"] = json!("东京更名");
        let renamed = normalize_source(&source, &payload, &first, &json!({})).unwrap();
        assert_eq!(renamed[0]["id"], first[0]["id"]);
        assert_eq!(renamed[0]["verification"]["single"], true);
        payload["proxies"][0]["password"] = json!("fictional-change");
        let changed = normalize_source(&source, &payload, &first, &json!({})).unwrap();
        assert_eq!(changed[0]["id"], first[0]["id"]);
        assert_eq!(changed[0]["verification"], json!({}));
        let other = normalize_source(
            &json!({"id":"fictional-b","name":"模拟乙"}),
            &payload,
            &first,
            &json!({}),
        )
        .unwrap();
        assert_ne!(other[0]["id"], first[0]["id"]);
    }
    #[test]
    fn notices_and_manual_classification_are_not_verified() {
        let payload = json!({"proxies":[{"name":"剩余流量 100GB","type":"socks5","server":"192.0.2.1","port":10001},
            {"name":"日本住宅专线","type":"socks5","server":"192.0.2.2","port":10002}]});
        let records =
            normalize_source(&json!({"id":"a","name":"模拟"}), &payload, &[], &json!({})).unwrap();
        assert_eq!(records.len(), 1);
        assert_eq!(records[0]["region"], "JP");
        assert_eq!(records[0]["attributes"][0]["verified"], false);
    }
    #[test]
    fn independent_copy_provenance_survives_update_without_inheriting_native_proof() {
        let original_source = json!({"id":"native","name":"原生机场"});
        let original_payload = json!({"proxies":[{"name":"日本落地","type":"socks5","server":"192.0.2.1","port":10001,"dialer-proxy":"原生前置"}]});
        let mut original =
            normalize_source(&original_source, &original_payload, &[], &json!({})).unwrap();
        original[0]["verification"] = json!({"native":true,"chain_compatible":true});
        let mut copied = original_payload["proxies"][0].clone();
        copied.as_object_mut().unwrap().remove("dialer-proxy");
        copied["name"] = json!("日本落地 · 独立副本");
        let provenance = json!({"source_id":"native","node_id":original[0]["id"],"original_dialer":"原生前置","copy_connection_hash":connection_hash(&copied)});
        let source = json!({"id":"copy","name":"独立副本","connection_recomposed":true,"provenance":[provenance]});
        let mut payload = json!({"proxies":[copied]});
        let mut records = normalize_source(&source, &payload, &original, &json!({})).unwrap();
        assert_eq!(records[0]["recomposed"], true);
        assert_eq!(records[0]["source_provenance"], provenance);
        assert_eq!(records[0]["verification"], json!({}));
        assert_eq!(records[0]["inherited_dialer"], false);
        assert_eq!(original_payload["proxies"][0]["dialer-proxy"], "原生前置");
        assert_eq!(original[0]["verification"]["native"], true);
        records[0]["verification"] = json!({"chain_paths":{"fictional-front":{"passed":true}}});
        let updated = normalize_source(&source, &payload, &records, &json!({})).unwrap();
        assert_eq!(updated[0]["verification"], records[0]["verification"]);
        assert_eq!(updated[0]["source_provenance"], provenance);
        payload["proxies"][0]["password"] = json!("fictional-change");
        let changed = normalize_source(&source, &payload, &records, &json!({})).unwrap();
        assert_eq!(changed[0]["id"], records[0]["id"]);
        assert_eq!(changed[0]["verification"], json!({}));
    }
    #[test]
    fn recomposed_provenance_is_not_reassigned_by_reordering() {
        let first = json!({"name":"日本甲副本","type":"socks5","server":"192.0.2.1","port":10001});
        let second = json!({"name":"日本乙副本","type":"socks5","server":"192.0.2.2","port":10002});
        let origins = json!([{"node_id":"original-a","source_id":"airport-a","copy_connection_hash":connection_hash(&first)},{"node_id":"original-b","source_id":"airport-b","copy_connection_hash":connection_hash(&second)}]);
        let source = json!({"id":"copy","name":"独立副本","connection_recomposed":true,"provenance":origins});
        let prior =
            normalize_source(&source, &json!({"proxies":[first,second]}), &[], &json!({})).unwrap();
        let mut changed = first.clone();
        changed["password"] = json!("fictional-change");
        let reordered = normalize_source(
            &source,
            &json!({"proxies":[second,changed]}),
            &prior,
            &json!({}),
        )
        .unwrap();
        assert_eq!(reordered[0]["source_provenance"]["node_id"], "original-b");
        assert_eq!(reordered[1]["source_provenance"]["node_id"], "original-a");
        assert_eq!(reordered[1]["id"], prior[0]["id"]);
        let unknown =
            json!({"name":"日本新副本","type":"socks5","server":"192.0.2.3","port":10003});
        let fresh =
            normalize_source(&source, &json!({"proxies":[unknown]}), &[], &json!({})).unwrap();
        assert!(fresh[0].get("source_provenance").is_none());
    }
    #[test]
    fn numbered_fullwidth_and_city_labels_remain_source_claims() {
        for name in [
            "JP01",
            "Japan01",
            "Japan_01",
            "Tokyo01",
            "ＪＰ",
            "Ｊａｐａｎ",
            "Ｊａｐａｎ＿０１",
            "入口JP01",
            "ＪＰ入口",
            "Nagoya01",
            "福岡02",
        ] {
            assert_eq!(classify_region(name).0, "JP", "{name}");
        }
        for (name, expected) in [
            ("NewYork01", "US"),
            ("SanFrancisco_02", "US"),
            ("Chicago01", "US"),
            ("Singapore01", "SG"),
            ("HongKong02", "HK"),
            ("Kaohsiung01", "TW"),
            ("Busan02", "KR"),
        ] {
            assert_eq!(classify_region(name).0, expected, "{name}");
        }
        assert_eq!(classify_region("Japan01-US02").0, "UNKNOWN");
        assert_eq!(classify_region("NotJapan01").0, "UNKNOWN");
        let source = json!({"id":"fictional-label","name":"模拟机场"});
        let records=normalize_source(&source,&json!({"proxies":[{"name":"Ｊａｐａｎ０１","type":"socks5","server":"192.0.2.1","port":10001}]}),&[],&json!({})).unwrap();
        assert_eq!(records[0]["original_name"], "Ｊａｐａｎ０１");
        assert_eq!(records[0]["region"], "JP");
        assert_eq!(records[0]["region_evidence"]["verified"], false);
        assert_eq!(records[0]["exit_region"]["verified"], false);
    }
    #[test]
    fn duplicate_connection_merges_current_alias_region_and_attribute_evidence() {
        let source = json!({"id":"fictional-alias","name":"模拟机场"});
        let mut proxy =
            json!({"name":"未标注节点","type":"socks5","server":"192.0.2.1","port":10001});
        let original_proxy = proxy.clone();
        proxy["name"] = json!("Japan01 住宅专线");
        let payload = json!({"proxies":[original_proxy,proxy]});
        let records = normalize_source(&source, &payload, &[], &json!({})).unwrap();
        assert_eq!(records.len(), 1);
        assert_eq!(records[0]["original_name"], "未标注节点");
        assert_eq!(records[0]["region"], "JP");
        assert_eq!(records[0]["region_evidence"]["matches"], json!(["JP"]));
        assert_eq!(
            records[0]["region_evidence"]["labels"]
                .as_array()
                .unwrap()
                .len(),
            2
        );
        assert_eq!(records[0]["aliases"], json!(["Japan01 住宅专线"]));
        assert!(records[0]["attributes"]
            .as_array()
            .unwrap()
            .iter()
            .any(|attribute| attribute["property"] == "residential"
                && attribute["verified"] == false));
        assert!(text(&records[0], "name").contains(" | JP | "));
        let only_unlabelled = normalize_source(
            &source,
            &json!({"proxies":[payload["proxies"][0]]}),
            &records,
            &json!({}),
        )
        .unwrap();
        assert_eq!(only_unlabelled[0]["id"], records[0]["id"]);
        assert_eq!(only_unlabelled[0]["region"], "UNKNOWN");
        assert_eq!(only_unlabelled[0]["region_evidence"]["matches"], json!([]));
    }
    #[test]
    fn alias_conflict_stays_unknown_until_manual_classification() {
        let source = json!({"id":"fictional-conflict","name":"模拟机场"});
        let first = json!({"name":"Japan01","type":"socks5","server":"192.0.2.1","port":10001});
        let mut second = first.clone();
        second["name"] = json!("US01");
        let payload = json!({"proxies":[first,second]});
        let records = normalize_source(&source, &payload, &[], &json!({})).unwrap();
        assert_eq!(records.len(), 1);
        assert_eq!(records[0]["region"], "UNKNOWN");
        assert_eq!(
            records[0]["region_evidence"]["matches"],
            json!(["JP", "US"])
        );
        assert_eq!(records[0]["chain"], false);
        let id = text(&records[0], "id");
        let mut overrides = json!({});
        overrides[id] = json!({"region":"JP"});
        let corrected = normalize_source(&source, &payload, &records, &overrides).unwrap();
        assert_eq!(corrected[0]["id"], records[0]["id"]);
        assert_eq!(corrected[0]["region"], "JP");
        assert_eq!(corrected[0]["region_evidence"]["kind"], "manual_override");
        assert_eq!(
            corrected[0]["region_evidence"]["matches"],
            json!(["JP", "US"])
        );
        assert_eq!(corrected[0]["region_evidence"]["verified"], false);
    }
    #[test]
    fn notice_headers_do_not_remove_nodes_with_incidental_keywords() {
        for name in [
            "日本官网优化01",
            "Tokyo 公告优化线路",
            "Japan Unexpired01",
            "官网优化-日本01",
            "Japan-Expired-Renewed",
        ] {
            assert!(!notice(name), "{name}");
        }
        for name in [
            "官网：https://invalid.example",
            "【公告】机场维护",
            "Expired",
            "Subscription expired",
            "剩余流量 100GB",
            "🔔套餐到期 2026-12-31",
        ] {
            assert!(notice(name), "{name}");
        }
        let source = json!({"id":"fictional-notice","name":"模拟机场"});
        let proxies:Vec<Value>=["日本官网优化01","Tokyo 公告优化线路","Japan Unexpired01","官网：https://invalid.example","Expired"].iter().enumerate().map(|(index,name)|json!({"name":name,"type":"socks5","server":"192.0.2.1","port":10001+index})).collect();
        let records =
            normalize_source(&source, &json!({"proxies":proxies}), &[], &json!({})).unwrap();
        assert_eq!(records.len(), 3);
    }
}
