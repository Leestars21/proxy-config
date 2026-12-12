//! Source-owned dialer graphs are resolved without replacing their front route.
use crate::identity::{hash_json, safe_display, text, truth};
use regex::Regex;
use serde_json::{json, Map, Value};
use std::collections::{HashMap, HashSet};

fn strings(value: &Value) -> Vec<String> {
    value
        .as_array()
        .map(|items| {
            items
                .iter()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default()
}

pub fn exact_filter(names: &[String]) -> String {
    if names.is_empty() {
        "^$".into()
    } else {
        format!(
            "^(?:{})$",
            names
                .iter()
                .map(|name| regex::escape(name))
                .collect::<Vec<_>>()
                .join("|")
        )
    }
}

fn unique(values: Vec<String>) -> Vec<String> {
    let mut seen = HashSet::new();
    values
        .into_iter()
        .filter(|value| seen.insert(value.clone()))
        .collect()
}

/// Resolve cached provider membership locally. No URL is ever fetched here.
pub fn materialize(source: &Value) -> Result<Value, String> {
    let mut payload = source.get("payload").cloned().unwrap_or_else(|| json!({}));
    if !payload.is_object() {
        return Err("native_payload_invalid".into());
    }
    if payload["source-providers-resolved"] == true {
        return Ok(payload);
    }
    let definitions = payload["proxy-providers"]
        .as_object()
        .cloned()
        .unwrap_or_default();
    let mut proxies = payload["proxies"].as_array().cloned().unwrap_or_default();
    let mut provider_nodes: HashMap<String, Vec<Value>> = HashMap::new();
    for (name, definition) in &definitions {
        let cached = source["provider_payloads"]
            .get(name)
            .or_else(|| definition.get("payload"));
        let nodes =
            cached.and_then(|cached| cached.as_array().or_else(|| cached["proxies"].as_array()));
        if let Some(nodes) = nodes {
            let mut adjusted = Vec::new();
            for node in nodes.iter().filter(|node| node.is_object()) {
                let mut node = node.clone();
                if let Some(overrides) = definition["override"].as_object() {
                    let original = text(&node, "name").to_owned();
                    for (key, value) in overrides {
                        if !["additional-prefix", "additional-suffix"].contains(&key.as_str()) {
                            node[key] = value.clone();
                        }
                    }
                    node["name"] = json!(format!(
                        "{}{}{}",
                        text(&definition["override"], "additional-prefix"),
                        original,
                        text(&definition["override"], "additional-suffix")
                    ));
                }
                adjusted.push(node);
            }
            proxies.extend(adjusted.iter().cloned());
            provider_nodes.insert(name.clone(), adjusted);
        }
    }
    let mut seen = HashSet::new();
    proxies.retain(|node| seen.insert(hash_json(node, false, false)));
    let all_names: Vec<_> = proxies
        .iter()
        .map(|node| text(node, "name").to_owned())
        .collect();
    let original_groups = payload["proxy-groups"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    let mut groups = Vec::new();
    for mut group in original_groups {
        if !group.is_object() {
            continue;
        }
        let mut uses = strings(&group["use"]);
        if truth(&group["include-all"]) || truth(&group["include-all-providers"]) {
            uses = definitions.keys().cloned().collect();
        }
        if uses.iter().any(|name| !provider_nodes.contains_key(name)) {
            groups.push(group);
            continue;
        }
        let mut candidates: Vec<Value> = uses
            .iter()
            .flat_map(|name| provider_nodes[name].iter().cloned())
            .collect();
        if truth(&group["include-all"]) || truth(&group["include-all-proxies"]) {
            candidates.extend(proxies.iter().cloned());
        }
        let includes = text(&group, "filter")
            .split('`')
            .filter(|part| !part.is_empty())
            .map(Regex::new)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| "native_filter_invalid")?;
        let excludes = text(&group, "exclude-filter")
            .split('`')
            .filter(|part| !part.is_empty())
            .map(Regex::new)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| "native_filter_invalid")?;
        let exclude_types: HashSet<_> = text(&group, "exclude-type")
            .split('|')
            .map(str::to_lowercase)
            .collect();
        let mut selected = strings(&group["proxies"]);
        for node in candidates {
            let name = text(&node, "name");
            if !includes.is_empty() && !includes.iter().any(|regex| regex.is_match(name)) {
                continue;
            }
            if excludes.iter().any(|regex| regex.is_match(name))
                || exclude_types.contains(&text(&node, "type").to_lowercase())
            {
                continue;
            }
            selected.push(name.to_owned());
        }
        // A filter also applies to include-all-proxies but not explicit group references.
        let _ = &all_names;
        group["proxies"] = json!(unique(selected));
        for key in [
            "use",
            "filter",
            "exclude-filter",
            "exclude-type",
            "include-all",
            "include-all-providers",
            "include-all-proxies",
        ] {
            group.as_object_mut().unwrap().remove(key);
        }
        groups.push(group);
    }
    payload["proxies"] = json!(proxies);
    payload["proxy-groups"] = json!(groups);
    payload["source-providers-resolved"] = json!(true);
    Ok(payload)
}

struct Resolver<'a> {
    records: &'a [Value],
    original_names: HashSet<String>,
    by_name: HashMap<String, Vec<usize>>,
    groups: HashMap<String, Value>,
    mapped_groups: HashMap<String, String>,
    direct_groups: HashSet<String>,
    visiting: HashSet<(bool, String)>,
    finished: HashMap<(bool, String), String>,
    proxies_out: Map<String, Value>,
    groups_out: Map<String, Value>,
}

impl Resolver<'_> {
    fn resolve(&mut self, name: &str) -> Result<String, String> {
        if ["DIRECT", "REJECT"].contains(&name) {
            return Ok(name.into());
        }
        if self.by_name.contains_key(name) && self.groups.contains_key(name) {
            return Err("native_ambiguous_reference".into());
        }
        let is_group = self.groups.contains_key(name);
        let key = (is_group, name.to_owned());
        if self.visiting.contains(&key) {
            return Err("native_reference_cycle".into());
        }
        if let Some(mapped) = self.finished.get(&key) {
            return Ok(mapped.clone());
        }
        if self.visiting.len() >= 256 {
            return Err("native_reference_depth_limit".into());
        }
        self.visiting.insert(key.clone());
        let result = (|| {
            if is_group {
                let mut group = self.groups[name].clone();
                if !["select", "url-test", "fallback", "load-balance"]
                    .contains(&text(&group, "type"))
                {
                    return Err("native_group_type_unsupported".into());
                }
                if [
                    "use",
                    "include-all",
                    "include-all-providers",
                    "include-all-proxies",
                ]
                .iter()
                .any(|key| truth(&group[*key]))
                {
                    return Err("native_dynamic_group_unresolved".into());
                }
                if truth(&group["filter"]) || truth(&group["exclude-filter"]) {
                    return Err("native_group_filter_unsupported".into());
                }
                let options = group["proxies"]
                    .as_array()
                    .ok_or("native_group_options_missing")?
                    .clone();
                let mut resolved = Vec::new();
                let mut option_mapping = HashMap::new();
                for option in options {
                    let option = option.as_str().ok_or("native_group_option_invalid")?;
                    if self.original_names.contains(option) && !self.by_name.contains_key(option) {
                        continue;
                    }
                    let mapped = self.resolve(option)?;
                    option_mapping.insert(option.to_owned(), mapped.clone());
                    resolved.push(mapped);
                }
                if resolved.is_empty() {
                    return Err("native_group_empty".into());
                }
                let mapped = self.mapped_groups[name].clone();
                if let Some(default) = group.get("default-selected") {
                    let default = default.as_str().ok_or("native_group_default_invalid")?;
                    if let Some(mapped) = option_mapping.get(default) {
                        group["default-selected"] = json!(mapped);
                    } else {
                        group.as_object_mut().unwrap().remove("default-selected");
                    }
                }
                group["name"] = json!(mapped);
                group["proxies"] = json!(unique(resolved));
                group["hidden"] =
                    json!(!(self.direct_groups.contains(name) && self.direct_groups.len() <= 3));
                group["empty-fallback"] = json!("REJECT");
                self.groups_out.insert(name.into(), group);
                Ok(mapped)
            } else {
                let matches = self
                    .by_name
                    .get(name)
                    .ok_or("native_reference_unresolved")?;
                let mut unique_records = HashMap::new();
                for index in matches {
                    unique_records.insert(text(&self.records[*index], "id"), *index);
                }
                if unique_records.len() != 1 {
                    return Err("native_duplicate_proxy_name".into());
                }
                let index = *unique_records.values().next().unwrap();
                let record = &self.records[index];
                let id = text(record, "id").to_owned();
                let record_name = text(record, "name").to_owned();
                let mut proxy = record["proxy"].clone();
                let inherited = truth(&proxy["dialer-proxy"]);
                let dialer = text(&proxy, "dialer-proxy").to_owned();
                let mapped = format!(
                    "{}{}",
                    record_name,
                    if inherited {
                        " | 机场原生链路"
                    } else {
                        " | 原生前置"
                    }
                );
                proxy["name"] = json!(mapped);
                if inherited {
                    proxy["dialer-proxy"] = json!(self.resolve(&dialer)?);
                }
                self.proxies_out.insert(id, proxy);
                Ok(mapped)
            }
        })();
        self.visiting.remove(&key);
        if let Ok(mapped) = &result {
            self.finished.insert(key, mapped.clone());
        }
        result
    }
}

pub fn native_topology(
    source: &Value,
    payload: &Value,
    records: &mut [Value],
    previous: Option<&Value>,
) -> Result<Value, String> {
    let sid = text(source, "id");
    let roots: Vec<usize> = records
        .iter()
        .enumerate()
        .filter(|(_, record)| truth(&record["proxy"]["dialer-proxy"]))
        .map(|(index, _)| index)
        .collect();
    if roots.is_empty() {
        return Ok(
            json!({"source_id":sid,"groups":[],"proxies":[],"nodes":{},"supported":0,"rejected":0,"errors":{},"hash":hash_json(&json!([]),false,false)}),
        );
    }
    let original_names: HashSet<String> = payload["proxies"]
        .as_array()
        .map(|proxies| {
            proxies
                .iter()
                .filter(|proxy| proxy.is_object())
                .map(|proxy| text(proxy, "name").to_owned())
                .collect()
        })
        .unwrap_or_default();
    let mut by_name: HashMap<String, Vec<usize>> = HashMap::new();
    for (index, record) in records.iter().enumerate() {
        let mut names = vec![text(record, "original_name").to_owned()];
        names.extend(strings(&record["aliases"]));
        for name in names {
            if original_names.contains(&name) {
                by_name.entry(name).or_default().push(index);
            }
        }
    }
    let mut groups = HashMap::new();
    let mut group_order = Vec::new();
    for group in payload["proxy-groups"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|group| group.is_object() && group["name"].is_string())
    {
        let name = text(group, "name").to_owned();
        if groups.insert(name.clone(), group.clone()).is_some() {
            return Err("native_duplicate_group_name".into());
        }
        group_order.push(name);
    }
    let label = safe_display(source.get("name").and_then(Value::as_str).unwrap_or(sid));
    let mapped_groups = group_order
        .iter()
        .map(|name| {
            (
                name.clone(),
                format!(
                    "机场原生前置 · {} · {} | {}",
                    label,
                    safe_display(name),
                    &hash_json(&json!([sid, name]), false, false)[..8]
                ),
            )
        })
        .collect();
    let direct_groups = roots
        .iter()
        .map(|index| text(&records[*index]["proxy"], "dialer-proxy").to_owned())
        .filter(|name| groups.contains_key(name))
        .collect();
    let mut resolver = Resolver {
        records,
        original_names,
        by_name,
        groups,
        mapped_groups,
        direct_groups,
        visiting: HashSet::new(),
        finished: HashMap::new(),
        proxies_out: Map::new(),
        groups_out: Map::new(),
    };
    let mut nodes = Map::new();
    let mut errors: Map<String, Value> = Map::new();
    for index in &roots {
        let name = text(&resolver.records[*index], "original_name").to_owned();
        let id = text(&resolver.records[*index], "id").to_owned();
        let value = match resolver.resolve(&name) {
            Ok(name) => json!({"name":name,"supported":true}),
            Err(code) => {
                let count = errors.get(&code).and_then(Value::as_u64).unwrap_or(0) + 1;
                errors.insert(code.clone(), json!(count));
                json!({"supported":false,"error":code})
            }
        };
        nodes.insert(id, value);
    }
    let groups: Vec<Value> = resolver.groups_out.values().cloned().collect();
    let proxies: Vec<Value> = resolver.proxies_out.values().cloned().collect();
    drop(resolver);
    let hash = hash_json(
        &json!({"groups":groups,"proxies":proxies,"nodes":nodes}),
        false,
        false,
    );
    let changed = previous.map(|previous| text(previous, "hash")) != Some(hash.as_str());
    for index in roots {
        let record = &mut records[index];
        let id = text(record, "id").to_owned();
        let supported = nodes[&id]["supported"] == true;
        record["chain"] = json!(false);
        record["single"] = json!(false);
        record["front"] = json!(false);
        record["native_chain"] = json!(supported);
        if supported {
            record.as_object_mut().unwrap().remove("native_chain_error");
        } else {
            record["native_chain_error"] = nodes[&id]["error"].clone();
        }
        if changed {
            record["verification"] = json!({});
            record["exit_region"] = json!({"value":"UNKNOWN","verified":false});
            record["native_topology_changed"] = json!(true);
        } else {
            record
                .as_object_mut()
                .unwrap()
                .remove("native_topology_changed");
        }
        record["native_topology_hash"] = json!(hash);
    }
    let supported = nodes
        .values()
        .filter(|node| node["supported"] == true)
        .count();
    Ok(
        json!({"source_id":sid,"groups":groups,"proxies":proxies,"nodes":nodes,"supported":supported,"rejected":nodes.len()-supported,"errors":errors,"hash":hash}),
    )
}

pub fn provider_groups(topology: &Value, provider_key: &str) -> Vec<Value> {
    let concrete_order: Vec<String> = topology["proxies"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|proxy| text(proxy, "name").to_owned())
        .collect();
    let concrete: HashSet<&str> = concrete_order.iter().map(String::as_str).collect();
    let mut result = Vec::new();
    let mut helpers = Map::new();
    for original in topology["groups"].as_array().into_iter().flatten() {
        let mut group = original.clone();
        let choices = strings(&group["proxies"]);
        group.as_object_mut().unwrap().remove("proxies");
        let names: Vec<String> = choices
            .iter()
            .filter(|name| concrete.contains(name.as_str()))
            .cloned()
            .collect();
        let static_names: Vec<String> = choices
            .iter()
            .filter(|name| !concrete.contains(name.as_str()))
            .cloned()
            .collect();
        let mut order = static_names.clone();
        order.extend(
            concrete_order
                .iter()
                .filter(|name| names.contains(name))
                .cloned(),
        );
        if !names.is_empty() && order != choices {
            let mut option_mapping = HashMap::new();
            let ordered:Vec<String>=choices.into_iter().map(|choice| {
                if !concrete.contains(choice.as_str()) {return choice;}
                let name=format!("原生前置选项 · {}",&hash_json(&json!([topology["source_id"],choice]),false,false)[..16]);
                option_mapping.insert(choice.clone(),name.clone());
                helpers.insert(name.clone(),json!({"name":name,"type":"select","hidden":true,"empty-fallback":"REJECT","use":[provider_key],"filter":exact_filter(&[choice])}));
                name
            }).collect();
            if let Some(mapped) = option_mapping.get(text(&group, "default-selected")) {
                group["default-selected"] = json!(mapped);
            }
            group["proxies"] = json!(ordered);
            result.push(group);
            continue;
        }
        if !names.is_empty() {
            group["use"] = json!([provider_key]);
            group["filter"] = json!(exact_filter(&names));
        }
        if !static_names.is_empty() {
            group["proxies"] = json!(static_names);
        }
        if names.is_empty() && static_names.is_empty() {
            group["proxies"] = json!(["REJECT"]);
        }
        result.push(group);
    }
    result.extend(helpers.values().cloned());
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::normalize_source;
    #[test]
    fn native_dialer_preserved_and_cycles_rejected() {
        let source = json!({"id":"a","name":"模拟机场"});
        let payload = json!({"proxies":[{"name":"原生入口","type":"socks5","server":"192.0.2.1","port":10001},{"name":"日本落地","type":"socks5","server":"192.0.2.2","port":10002,"dialer-proxy":"源前置"}],"proxy-groups":[{"name":"源前置","type":"select","proxies":["原生入口","DIRECT"]}]});
        let mut records = normalize_source(&source, &payload, &[], &json!({})).unwrap();
        let topology = native_topology(&source, &payload, &mut records, None).unwrap();
        assert_eq!(topology["supported"], 1);
        assert_eq!(
            topology["hash"],
            "c34fe80441f4fb4aa19bdcb862706c159d7260ac584474157970d622a743789d"
        );
        assert!(text(&topology["proxies"][1], "dialer-proxy").contains("源前置"));
        assert_eq!(payload["proxies"][1]["dialer-proxy"], "源前置");
        let mut cycle = payload.clone();
        cycle["proxy-groups"][0]["proxies"] = json!(["日本落地"]);
        let mut nodes = normalize_source(&source, &cycle, &[], &json!({})).unwrap();
        let result = native_topology(&source, &cycle, &mut nodes, None).unwrap();
        assert_eq!(result["errors"]["native_reference_cycle"], 1);
    }
    #[test]
    fn cached_provider_override_and_membership() {
        let source = json!({"payload":{"proxies":[],"proxy-providers":{"p":{"type":"file","override":{"additional-prefix":"A "}}},"proxy-groups":[{"name":"front","type":"select","use":["p"],"filter":"日本"}]},"provider_payloads":{"p":{"proxies":[{"name":"日本节点","type":"socks5","server":"192.0.2.1","port":10001}]}}});
        let payload = materialize(&source).unwrap();
        assert_eq!(payload["proxies"][0]["name"], "A 日本节点");
        assert_eq!(payload["proxy-groups"][0]["proxies"], json!(["A 日本节点"]));
        assert!(payload["proxy-groups"][0].get("use").is_none());
    }
    #[test]
    fn native_default_selection_follows_mapped_and_provider_option_names() {
        let source = json!({"id":"a","name":"模拟机场"});
        let payload = json!({"proxies":[{"name":"日本入口","type":"socks5","server":"192.0.2.1","port":10001},{"name":"美国落地","type":"socks5","server":"192.0.2.2","port":10002,"dialer-proxy":"源前置"}],"proxy-groups":[{"name":"源前置","type":"select","proxies":["日本入口","DIRECT"],"default-selected":"日本入口"}]});
        let mut records = normalize_source(&source, &payload, &[], &json!({})).unwrap();
        let topology = native_topology(&source, &payload, &mut records, None).unwrap();
        assert!(text(&topology["groups"][0], "default-selected").ends_with("原生前置"));
        let groups = provider_groups(&topology, "native-provider");
        let group = &groups[0];
        assert!(strings(&group["proxies"]).contains(&text(group, "default-selected").to_owned()));
        assert!(text(group, "default-selected").starts_with("原生前置选项 · "));
        assert_eq!(payload["proxy-groups"][0]["default-selected"], "日本入口");
    }
    #[test]
    fn same_provider_and_group_names_stay_owned_by_each_airport() {
        let mut topologies = Vec::new();
        for sid in ["a", "b"] {
            let source = json!({"id":sid,"name":format!("模拟机场 {sid}"),"payload":{"proxies":[{"name":"美国落地","type":"socks5","server":"192.0.2.2","port":10002,"dialer-proxy":"源前置"}],"proxy-providers":{"p":{"type":"file","override":{"additional-prefix":"入口 "}}},"proxy-groups":[{"name":"源前置","type":"select","use":["p"],"default-selected":"入口 日本节点"}]},"provider_payloads":{"p":{"proxies":[{"name":"日本节点","type":"socks5","server":"192.0.2.1","port":10001}]}}});
            let payload = materialize(&source).unwrap();
            let mut records = normalize_source(&source, &payload, &[], &json!({})).unwrap();
            let topology = native_topology(&source, &payload, &mut records, None).unwrap();
            assert_eq!(topology["supported"], 1);
            assert_eq!(
                topology["groups"][0]["default-selected"],
                topology["groups"][0]["proxies"][0]
            );
            topologies.push(topology);
        }
        assert_ne!(
            topologies[0]["groups"][0]["name"],
            topologies[1]["groups"][0]["name"]
        );
        let left: HashSet<_> = topologies[0]["proxies"]
            .as_array()
            .unwrap()
            .iter()
            .map(|proxy| text(proxy, "name"))
            .collect();
        assert!(topologies[1]["proxies"]
            .as_array()
            .unwrap()
            .iter()
            .all(|proxy| !left.contains(text(proxy, "name"))));
    }
}
