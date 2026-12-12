//! Indexed, deterministic local compiler. Reports never contain connection data.
use crate::identity::{hash_json, safe_display, text, truth, validate_proxy};
use crate::model::TEST_URL;
use crate::native::{exact_filter, materialize, native_topology, provider_groups};
use regex::Regex;
use serde_json::{json, Map, Value};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::net::IpAddr;
use std::path::Path;

const BUILTINS: &[&str] = &["DIRECT", "REJECT", "REJECT-DROP", "PASS", "COMPATIBLE"];
const GROUP_TYPES: &[&str] = &["select", "url-test", "fallback", "load-balance"];
const RULE_TYPES: &[&str] = &[
    "DOMAIN",
    "DOMAIN-SUFFIX",
    "DOMAIN-KEYWORD",
    "DOMAIN-REGEX",
    "GEOSITE",
    "GEOIP",
    "IP-CIDR",
    "IP-CIDR6",
    "IP-SUFFIX",
    "IP-ASN",
    "SRC-IP-CIDR",
    "SRC-IP-SUFFIX",
    "SRC-IP-ASN",
    "SRC-GEOIP",
    "DST-PORT",
    "SRC-PORT",
    "IN-PORT",
    "IN-TYPE",
    "IN-USER",
    "IN-NAME",
    "PROCESS-NAME",
    "PROCESS-PATH",
    "PROCESS-NAME-REGEX",
    "PROCESS-PATH-REGEX",
    "NETWORK",
    "UID",
    "AND",
    "OR",
    "NOT",
    "MATCH",
];

fn array(value: &Value) -> &[Value] {
    value.as_array().map(Vec::as_slice).unwrap_or(&[])
}
fn strings(value: &Value) -> Vec<String> {
    array(value)
        .iter()
        .filter_map(Value::as_str)
        .map(str::to_owned)
        .collect()
}
fn field<'a>(value: &'a Value, key: &str, default: &'a str) -> &'a str {
    value.get(key).and_then(Value::as_str).unwrap_or(default)
}
fn number(value: &Value, key: &str, default: i64) -> i64 {
    value.get(key).and_then(Value::as_i64).unwrap_or(default)
}
fn unique<T: Eq + std::hash::Hash + Clone>(values: Vec<T>) -> Vec<T> {
    let mut seen = HashSet::new();
    values
        .into_iter()
        .filter(|value| seen.insert(value.clone()))
        .collect()
}
fn folded(value: &str) -> String {
    value.to_lowercase().replace('ß', "ss").replace('ς', "σ")
}
fn issue(code: &str, message: &str, group: Option<&str>, severity: &str) -> Value {
    let mut value = json!({"code":code,"message":message,"severity":severity});
    if let Some(group) = group {
        value["group"] = json!(safe_display(group));
    }
    value
}
fn error(code: &str, message: &str, group: Option<&str>) -> Value {
    issue(code, message, group, "error")
}
fn warning(code: &str, message: &str, group: Option<&str>) -> Value {
    issue(code, message, group, "warning")
}

pub fn node_signature(record: &Value) -> String {
    hash_json(
        &json!([
            record["id"],
            record["connection_hash"],
            record["endpoint_hash"],
            record["proxy"]
        ]),
        true,
        false,
    )
}

pub fn revision(workspace: &Value) -> String {
    hash_json(workspace, false, false)
}

fn optional_strings(value: &Value) -> bool {
    value.is_null()
        || value
            .as_array()
            .is_some_and(|items| items.iter().all(Value::is_string))
}
fn optional_type(value: &Value, valid: fn(&Value) -> bool) -> bool {
    value.is_null() || valid(value)
}

/// Refuse malformed persisted state before building lossy lookup tables.
fn structure_issues(workspace: &Value) -> Vec<Value> {
    if !workspace.is_object() {
        return vec![error("workspace_invalid", "工作区须为对象。", None)];
    }
    let mut issues = Vec::new();
    for (key, code) in [
        ("sources", "sources_invalid"),
        ("records", "records_invalid"),
        ("groups", "groups_invalid"),
        ("businesses", "businesses_invalid"),
    ] {
        if workspace.get(key).is_some_and(|value| !value.is_array())
            || (key == "groups" && !workspace[key].is_array())
        {
            issues.push(error(code, "工作区列表字段格式错误。", None));
        }
    }
    if !optional_type(&workspace["overrides"], Value::is_object)
        || !optional_type(&workspace["network"], Value::is_object)
    {
        issues.push(error(
            "workspace_options_invalid",
            "人工修正或网络设置须为对象。",
            None,
        ));
    }
    let mut source_ids = HashSet::new();
    for source in array(&workspace["sources"]) {
        if !source.is_object()
            || text(source, "id").trim().is_empty()
            || !optional_type(&source["enabled"], Value::is_boolean)
        {
            issues.push(error(
                "source_structure_invalid",
                "来源对象、标识或启用状态格式错误。",
                None,
            ));
            continue;
        }
        if !source_ids.insert(text(source, "id")) {
            issues.push(error(
                "source_id_duplicate",
                "来源标识重复，无法可靠区分机场。",
                None,
            ));
        }
    }
    let mut record_ids = HashSet::new();
    for record in array(&workspace["records"]) {
        if !record.is_object()
            || text(record, "id").trim().is_empty()
            || !record["proxy"].is_object()
        {
            issues.push(error(
                "record_structure_invalid",
                "节点对象、标识或连接参数格式错误。",
                None,
            ));
            continue;
        }
        if !record_ids.insert(text(record, "id")) {
            issues.push(error(
                "record_id_duplicate",
                "节点标识重复，固定选择存在歧义。",
                None,
            ));
        }
        if !source_ids.contains(text(record, "source_id")) {
            issues.push(error(
                "record_source_invalid",
                "节点引用了不存在的来源。",
                None,
            ));
        }
        if !optional_type(&record["verification"], Value::is_object)
            || !optional_type(&record["attributes"], Value::is_array)
            || !optional_strings(&record["aliases"])
        {
            issues.push(error(
                "record_structure_invalid",
                "节点证据、属性或别名格式错误。",
                None,
            ));
        }
    }
    let mut group_ids = HashSet::new();
    for group in array(&workspace["groups"]) {
        let name = text(group, "name");
        if !group.is_object() {
            issues.push(error("group_structure_invalid", "策略组须为对象。", None));
            continue;
        }
        if !group["id"].is_null()
            && (!group["id"].is_string()
                || text(group, "id").is_empty()
                || !group_ids.insert(text(group, "id")))
        {
            issues.push(error(
                "group_id_invalid",
                "策略组标识无效或重复。",
                Some(name),
            ));
        }
        if [
            "name",
            "type",
            "mode",
            "connection",
            "front",
            "default",
            "empty",
            "test_url",
            "icon",
            "strategy",
        ]
        .iter()
        .any(|key| !optional_type(&group[*key], Value::is_string))
            || ["references", "node_ids", "candidate_order"]
                .iter()
                .any(|key| !optional_strings(&group[*key]))
            || !optional_type(&group["hidden"], Value::is_boolean)
        {
            issues.push(error(
                "group_structure_invalid",
                "策略组名称、引用或选择字段格式错误。",
                Some(name),
            ));
        }
        let filter = &group["filter"];
        if !optional_type(filter, Value::is_object)
            || ["sources", "regions", "exclude_regions", "protocols"]
                .iter()
                .any(|key| !optional_strings(&filter[*key]))
            || ["search", "regex", "line", "availability"]
                .iter()
                .any(|key| !optional_type(&filter[*key], Value::is_string))
        {
            issues.push(error(
                "node_filter_structure_invalid",
                "节点筛选字段格式错误。",
                Some(name),
            ));
        }
    }
    for business in array(&workspace["businesses"]) {
        let name = text(business, "name");
        if !business.is_object()
            || ["name", "policy"]
                .iter()
                .any(|key| !optional_type(&business[*key], Value::is_string))
            || !optional_type(&business["enabled"], Value::is_boolean)
            || !optional_strings(&business["rules"])
        {
            issues.push(error(
                "business_structure_invalid",
                "业务组、规则或策略字段格式错误。",
                Some(name),
            ));
        }
    }
    if let Some(overrides) = workspace["overrides"].as_object() {
        for correction in overrides.values() {
            if !correction.is_object()
                || ["name", "region", "line"]
                    .iter()
                    .any(|key| !optional_type(&correction[*key], Value::is_string))
                || ["exclude", "enabled", "front", "chain"]
                    .iter()
                    .any(|key| !optional_type(&correction[*key], Value::is_boolean))
            {
                issues.push(error(
                    "node_override_invalid",
                    "人工节点修正格式错误。",
                    None,
                ));
            }
        }
    }
    issues
}

fn prepare_records(workspace: &Value) -> Vec<Value> {
    let enabled: HashSet<&str> = array(&workspace["sources"])
        .iter()
        .filter(|source| source["enabled"].as_bool() != Some(false))
        .map(|source| text(source, "id"))
        .collect();
    let mut names = HashSet::new();
    let mut result = Vec::new();
    for original in array(&workspace["records"]) {
        if !original.is_object() {
            continue;
        }
        if !enabled.contains(text(original, "source_id")) {
            continue;
        }
        let correction = &workspace["overrides"][text(original, "id")];
        if truth(&original["excluded"])
            || truth(&correction["exclude"])
            || correction["enabled"].as_bool() == Some(false)
            || original["enabled"].as_bool() == Some(false)
        {
            continue;
        }
        let mut record = original.clone();
        if !text(correction, "region").is_empty() {
            record["region"] = correction["region"].clone();
        }
        for key in ["front", "chain"] {
            if correction[key].is_boolean() {
                record[key] = correction[key].clone();
            }
        }
        let mut name = text(&record, "name").to_owned();
        if !text(correction, "name").is_empty() {
            let suffix = text(&record, "id").rsplit('-').next().unwrap_or("");
            name = format!(
                "{} | {}",
                safe_display(text(correction, "name")),
                suffix.chars().take(7).collect::<String>()
            );
        }
        if name.is_empty() {
            name = safe_display(field(&record, "original_name", "节点"));
        }
        if names.contains(&name) || BUILTINS.contains(&name.as_str()) {
            name = format!(
                "{} | {}",
                name,
                &hash_json(&json!([record["source_id"], record["id"]]), false, false)[..9]
            );
        }
        names.insert(name.clone());
        record["name"] = json!(name);
        if record["proxy"].is_object() {
            record["proxy"]["name"] = json!(name);
        }
        result.push(record);
    }
    result
}

fn probe_outcome(value: &Value) -> Option<bool> {
    let value = if value.is_object() {
        value.get("passed").unwrap_or(&value["status"])
    } else {
        value
    };
    match value {
        Value::Bool(passed) => Some(*passed),
        Value::String(status) if status == "passed" => Some(true),
        Value::String(status) if status == "failed" => Some(false),
        _ => None,
    }
}

fn explicit_unmeasured(value: &Value) -> bool {
    value == "unmeasured"
        || value["status"] == "unmeasured"
        || value["probe_status"] == "unmeasured"
}

fn exit_matches_region(exit: &Value, region: &Value) -> bool {
    let Some(exit) = exit.as_str() else {
        return false;
    };
    exit.len() == 2
        && exit.bytes().all(|byte| byte.is_ascii_uppercase())
        && !["XX", "ZZ"].contains(&exit)
        && region.as_str() == Some(exit)
}

fn proof_field<'a>(
    verification: &'a Value,
    proof: &'a Value,
    key: &str,
    nested: &str,
) -> &'a Value {
    proof.get(nested).unwrap_or(&verification[key])
}

/// UI callers use this when rebuilding their indexed rows, not once per frame.
pub fn availability(record: &Value, connection: &str) -> &'static str {
    availability_signed(record, connection, &node_signature(record))
}

fn availability_signed(record: &Value, connection: &str, signature: &str) -> &'static str {
    let verification = &record["verification"];
    let (primary, fallback, status, alternate) = match connection {
        "chain" => (
            "chain_compatible",
            "chain",
            "chain_probe_status",
            "chain_status",
        ),
        "native" => (
            "native",
            "native_chain",
            "native_probe_status",
            "native_status",
        ),
        _ => (
            "single",
            "available",
            "single_probe_status",
            "single_status",
        ),
    };
    if [primary, fallback, status, alternate]
        .iter()
        .any(|key| explicit_unmeasured(&verification[*key]))
    {
        return "unmeasured";
    }
    let proof = verification.get(primary).unwrap_or(&verification[fallback]);
    let explicit_outcome =
        probe_outcome(&verification[status]).or_else(|| probe_outcome(&verification[alternate]));
    let outcome = explicit_outcome.or_else(|| probe_outcome(proof));
    if connection != "chain" {
        let (signature_key, checked_key, route_key, exit_key) = if connection == "native" {
            (
                "native_signature",
                "native_checked_at",
                "native_route_evidence",
                "native_exit_region",
            )
        } else {
            (
                "single_signature",
                "single_checked_at",
                "single_route_evidence",
                "exit_region",
            )
        };
        if proof_field(verification, proof, signature_key, "signature").as_str() != Some(signature)
            || proof_field(verification, proof, checked_key, "checked_at")
                .as_u64()
                .is_none()
        {
            return "unmeasured";
        }
        return match probe_outcome(proof) {
            Some(false) => "failed",
            Some(true)
                if proof_field(verification, proof, route_key, "route_evidence")
                    == "isolated_complete_path"
                    && proof_field(verification, proof, exit_key, "exit_region").is_string() =>
            {
                if outcome == Some(false) {
                    "unmeasured"
                } else if exit_matches_region(
                    proof_field(verification, proof, exit_key, "exit_region"),
                    &record["region"],
                ) {
                    "passed"
                } else {
                    "failed"
                }
            }
            _ => "unmeasured",
        };
    }

    let mut passed = false;
    let mut failed = false;
    if let Some(paths) = verification["chain_paths"].as_object() {
        for path in paths.values() {
            // Group certification checks the current effective front pool separately.
            if path["landing_signature"].as_str() != Some(signature)
                || text(path, "front_signature").is_empty()
                || path["checked_at"].as_u64().is_none()
            {
                continue;
            }
            match path["passed"].as_bool() {
                Some(false) => failed = true,
                Some(true)
                    if path["route_evidence"] == "isolated_complete_path"
                        && path["exit_region"].is_string() =>
                {
                    if exit_matches_region(&path["exit_region"], &record["region"]) {
                        passed = true;
                    } else {
                        failed = true;
                    }
                }
                _ => {}
            }
        }
    }
    // The explicit summary describes the most recently measured front pool;
    // other pools' paths remain in the record for their own groups to use.
    if explicit_outcome == Some(true) {
        if passed && exit_matches_region(&verification["chain_exit_region"], &record["region"]) {
            return "passed";
        }
        if failed
            && verification["chain_exit_region"].is_string()
            && !exit_matches_region(&verification["chain_exit_region"], &record["region"])
        {
            return "failed";
        }
        return "unmeasured";
    }
    if failed {
        return "failed";
    }
    if passed && outcome != Some(false) {
        return "passed";
    }
    if text(verification, "chain_landing_signature") != signature
        || text(verification, "chain_front_signature").is_empty()
        || text(verification, "chain_front_id").is_empty()
        || verification["chain_checked_at"].as_u64().is_none()
    {
        return "unmeasured";
    }
    match outcome {
        Some(false) if verification["chain_error"].is_string() => "failed",
        Some(true)
            if verification["chain_route_evidence"] == "isolated_complete_path"
                && verification["chain_exit_region"].is_string() =>
        {
            if exit_matches_region(&verification["chain_exit_region"], &record["region"]) {
                "passed"
            } else {
                "failed"
            }
        }
        _ => "unmeasured",
    }
}

struct Filter {
    sources: HashSet<String>,
    regions: HashSet<String>,
    exclude_regions: HashSet<String>,
    protocols: HashSet<String>,
    search: String,
    line: String,
    regex: Option<Regex>,
    invalid: bool,
    availability: String,
}
impl Filter {
    fn new(group: &Value) -> Self {
        let filter = &group["filter"];
        let expression = text(filter, "regex");
        let compiled = if expression.is_empty() {
            None
        } else {
            Regex::new(expression).ok()
        };
        Self {
            sources: strings(&filter["sources"]).into_iter().collect(),
            regions: strings(&filter["regions"]).into_iter().collect(),
            exclude_regions: strings(&filter["exclude_regions"]).into_iter().collect(),
            protocols: strings(&filter["protocols"]).into_iter().collect(),
            search: folded(text(filter, "search").trim()),
            line: folded(text(filter, "line").trim()),
            invalid: !expression.is_empty() && compiled.is_none(),
            regex: compiled,
            availability: field(filter, "availability", "all").into(),
        }
    }
    fn matches(
        &self,
        record: &Value,
        connection: &str,
        search: &str,
        line: &str,
        signature: &str,
    ) -> bool {
        if self.invalid {
            return false;
        }
        for (values, key) in [
            (&self.sources, "source_id"),
            (&self.regions, "region"),
            (&self.protocols, "protocol"),
        ] {
            if !values.is_empty() && !values.contains(text(record, key)) {
                return false;
            }
        }
        if self.exclude_regions.contains(text(record, "region")) {
            return false;
        }
        if !self.search.is_empty() && !search.contains(&self.search) {
            return false;
        }
        if !self.line.is_empty() && !line.contains(&self.line) {
            return false;
        }
        if self
            .regex
            .as_ref()
            .is_some_and(|regex| !regex.is_match(text(record, "original_name")))
        {
            return false;
        }
        connection == "chain"
            || self.availability.is_empty()
            || self.availability == "all"
            || availability_signed(record, connection, signature) == self.availability
    }
}

struct Context<'a> {
    workspace: &'a Value,
    records: Vec<Value>,
    by_id: HashMap<String, usize>,
    by_name: HashMap<String, usize>,
    group_index: HashMap<String, usize>,
    search: Vec<String>,
    line: Vec<String>,
    signatures: Vec<String>,
    matches: Vec<Vec<usize>>,
    eligible: Vec<Vec<usize>>,
    fronts: HashMap<String, Vec<usize>>,
    native: HashMap<String, Value>,
    native_ids: HashSet<String>,
    native_issues: Vec<Value>,
}
impl<'a> Context<'a> {
    fn new(workspace: &'a Value) -> Self {
        let records = prepare_records(workspace);
        let by_id = records
            .iter()
            .enumerate()
            .map(|(index, record)| (text(record, "id").to_owned(), index))
            .collect();
        let by_name = records
            .iter()
            .enumerate()
            .map(|(index, record)| (text(record, "name").to_owned(), index))
            .collect();
        let search = records
            .iter()
            .map(|record| {
                folded(&format!(
                    "{} {}",
                    text(record, "name"),
                    text(record, "original_name")
                ))
            })
            .collect();
        let line = records
            .iter()
            .map(|record| {
                folded(&format!(
                    "{} {}",
                    array(&record["attributes"])
                        .iter()
                        .map(|attribute| text(attribute, "value"))
                        .collect::<Vec<_>>()
                        .join(" "),
                    text(record, "original_name")
                ))
            })
            .collect();
        let signatures = records.iter().map(node_signature).collect();
        let group_index = array(&workspace["groups"])
            .iter()
            .enumerate()
            .map(|(index, group)| (text(group, "name").to_owned(), index))
            .collect();
        let mut context = Self {
            workspace,
            records,
            by_id,
            by_name,
            group_index,
            search,
            line,
            signatures,
            matches: Vec::new(),
            eligible: Vec::new(),
            fronts: HashMap::new(),
            native: HashMap::new(),
            native_ids: HashSet::new(),
            native_issues: Vec::new(),
        };
        context.matches = array(&workspace["groups"])
            .iter()
            .map(|group| context.match_group(group))
            .collect();
        for source in array(&workspace["sources"])
            .iter()
            .filter(|source| source["enabled"].as_bool() != Some(false))
        {
            let sid = text(source, "id");
            let mut records: Vec<Value> = context
                .records
                .iter()
                .filter(|record| text(record, "source_id") == sid)
                .cloned()
                .collect();
            if !records
                .iter()
                .any(|record| truth(&record["proxy"]["dialer-proxy"]))
            {
                continue;
            }
            let previous = source
                .get("native_topology")
                .or_else(|| source.get("topology"));
            let topology = materialize(source)
                .and_then(|payload| native_topology(source, &payload, &mut records, previous));
            match topology {
                Ok(topology) => {
                    if let Some(nodes) = topology["nodes"].as_object() {
                        context.native_ids.extend(
                            nodes
                                .iter()
                                .filter(|(_, node)| node["supported"] == true)
                                .map(|(id, _)| id.clone()),
                        );
                    }
                    if let Some(errors) = topology["errors"].as_object() {
                        for code in errors.keys() {
                            context.native_issues.push(warning(
                                code,
                                "部分原生链式依赖无法解析，原有拨号路径未被覆盖。",
                                None,
                            ));
                        }
                    }
                    context.native.insert(sid.into(), topology);
                }
                Err(code) => context.native_issues.push(warning(
                    &code,
                    "机场原生链式依赖无法闭合，已排除其候选。",
                    None,
                )),
            }
        }
        let front_names = unique(
            array(&workspace["groups"])
                .iter()
                .filter(|group| text(group, "connection") == "chain")
                .map(|group| field(group, "front", "前置节点").to_owned())
                .collect(),
        );
        for front in front_names {
            let indices = context.front_indices(&front, &mut HashSet::new());
            context.fronts.insert(front, indices);
        }
        let mut availability_cache = HashMap::new();
        context.matches = array(&workspace["groups"])
            .iter()
            .enumerate()
            .map(|(index, group)| {
                context.filter_chain_availability(
                    group,
                    context.matches[index].clone(),
                    &mut availability_cache,
                )
            })
            .collect();
        let mut chain_cache: HashMap<(String, usize), bool> = HashMap::new();
        context.eligible = array(&workspace["groups"])
            .iter()
            .enumerate()
            .map(|(index, group)| {
                let connection = field(group, "connection", "single");
                context.matches[index]
                    .iter()
                    .copied()
                    .filter(|node| match connection {
                        "native" => context
                            .native_ids
                            .contains(text(&context.records[*node], "id")),
                        "chain" => {
                            let front = field(group, "front", "前置节点");
                            *chain_cache.entry((front.into(), *node)).or_insert_with(|| {
                                context.chain_candidate_allowed(*node, front)
                            })
                        }
                        _ => true,
                    })
                    .collect()
            })
            .collect();
        context
    }
    fn match_group(&self, group: &Value) -> Vec<usize> {
        let connection = field(group, "connection", "single");
        let route = |record: &Value| {
            if connection == "native" {
                truth(&record["proxy"]["dialer-proxy"])
            } else {
                !truth(&record["proxy"]["dialer-proxy"]) && !truth(&record["inherited_dialer"])
            }
        };
        if text(group, "mode") == "fixed" {
            return unique(strings(&group["node_ids"]))
                .iter()
                .filter_map(|id| self.by_id.get(id).copied())
                .filter(|index| route(&self.records[*index]))
                .collect();
        }
        let filter = Filter::new(group);
        self.records
            .iter()
            .enumerate()
            .filter(|(index, record)| {
                route(record)
                    && filter.matches(
                        record,
                        connection,
                        &self.search[*index],
                        &self.line[*index],
                        &self.signatures[*index],
                    )
            })
            .map(|(index, _)| index)
            .collect()
    }
    fn filter_chain_availability(
        &self,
        group: &Value,
        matches: Vec<usize>,
        cache: &mut HashMap<(String, usize), &'static str>,
    ) -> Vec<usize> {
        let required = field(&group["filter"], "availability", "all");
        if field(group, "connection", "single") != "chain"
            || text(group, "mode") == "fixed"
            || required.is_empty()
            || required == "all"
        {
            return matches;
        }
        let front = field(group, "front", "前置节点");
        matches
            .into_iter()
            .filter(|landing| {
                *cache.entry((front.into(), *landing)).or_insert_with(|| {
                    self.chain_availability(*landing, front)
                }) == required
            })
            .collect()
    }
    fn chain_availability(&self, landing: usize, front: &str) -> &'static str {
        let record = &self.records[landing];
        if truth(&record["proxy"]["dialer-proxy"]) {
            return "unmeasured";
        }
        let fallback;
        let fronts = if let Some(fronts) = self.fronts.get(front) {
            fronts
        } else {
            fallback = self.front_indices(front, &mut HashSet::new());
            &fallback
        };
        let automatic = front_uses_automatic_selection(self.workspace, front);
        let mut has_front = false;
        let mut failed = false;
        for front in fronts {
            if *front == landing
                || (!text(record, "endpoint_hash").is_empty()
                    && record["endpoint_hash"] == self.records[*front]["endpoint_hash"])
            {
                if automatic {
                    continue;
                }
                return "unmeasured";
            }
            has_front = true;
            let proof = &record["verification"]["chain_paths"][text(&self.records[*front], "id")];
            if proof["landing_signature"].as_str() != Some(self.signatures[landing].as_str())
                || proof["front_signature"].as_str() != Some(self.signatures[*front].as_str())
                || proof["checked_at"].as_u64().is_none()
            {
                return "unmeasured";
            }
            match proof["passed"].as_bool() {
                Some(false) => failed = true,
                Some(true)
                    if proof["route_evidence"] == "isolated_complete_path"
                        && proof["exit_region"].is_string() =>
                {
                    failed |= !exit_matches_region(&proof["exit_region"], &record["region"]);
                }
                _ => return "unmeasured",
            }
        }
        if !has_front {
            "unmeasured"
        } else if failed {
            "failed"
        } else {
            "passed"
        }
    }
    fn front_indices(&self, front: &str, visiting: &mut HashSet<String>) -> Vec<usize> {
        self.front_indices_unfiltered(front, visiting)
            .into_iter()
            .filter(|index| {
                self.records[*index]["front"].as_bool() != Some(false)
                    && !truth(&self.records[*index]["inherited_dialer"])
            })
            .collect()
    }
    fn front_indices_unfiltered(&self, front: &str, visiting: &mut HashSet<String>) -> Vec<usize> {
        let mut pending = vec![front.to_owned()];
        let mut result = Vec::new();
        while let Some(front) = pending.pop() {
            if let Some(index) = self.by_id.get(&front).or_else(|| self.by_name.get(&front)) {
                if !truth(&self.records[*index]["proxy"]["dialer-proxy"]) {
                    result.push(*index);
                }
                continue;
            }
            let Some(index) = self.group_index.get(&front) else {
                continue;
            };
            let group = &array(&self.workspace["groups"])[*index];
            if field(group, "connection", "single") != "single" || !visiting.insert(front) {
                continue;
            }
            result.extend(self.matches[*index].iter().copied());
            pending.extend(strings(&group["references"]).into_iter().rev());
        }
        unique(result)
    }
    fn effective_front(&self, front: &str, landing: usize) -> Vec<usize> {
        let fronts = self
            .fronts
            .get(front)
            .cloned()
            .unwrap_or_else(|| self.front_indices(front, &mut HashSet::new()));
        let automatic = front_uses_automatic_selection(self.workspace, front);
        if !automatic {
            return fronts;
        }
        fronts
            .into_iter()
            .filter(|index| {
                *index != landing
                    && (text(&self.records[landing], "endpoint_hash").is_empty()
                        || self.records[landing]["endpoint_hash"]
                            != self.records[*index]["endpoint_hash"])
            })
            .collect()
    }
    fn chain_candidate_allowed(&self, landing: usize, front: &str) -> bool {
        let record = &self.records[landing];
        let region = text(record, "region");
        if record["chain"].as_bool() == Some(false)
            || truth(&record["proxy"]["dialer-proxy"])
            || truth(&record["inherited_dialer"])
            || region.is_empty()
            || ["UNKNOWN", "XX", "ZZ"].contains(&region)
            || !self.safe_front(front, &mut HashSet::new())
        {
            return false;
        }
        let fallback;
        let fronts = if let Some(fronts) = self.fronts.get(front) {
            fronts
        } else {
            fallback = self.front_indices(front, &mut HashSet::new());
            &fallback
        };
        let allowed = |front: &usize| {
            *front != landing
                && self.records[*front]["front"].as_bool() != Some(false)
                && !truth(&self.records[*front]["proxy"]["dialer-proxy"])
                && !truth(&self.records[*front]["inherited_dialer"])
                && (text(record, "endpoint_hash").is_empty()
                    || record["endpoint_hash"] != self.records[*front]["endpoint_hash"])
        };
        if front_uses_automatic_selection(self.workspace, front) {
            fronts.iter().any(allowed)
        } else {
            let unfiltered = self.front_indices_unfiltered(front, &mut HashSet::new());
            !unfiltered.is_empty() && unfiltered.iter().all(allowed)
        }
    }
    fn safe_front(&self, front: &str, visited: &mut HashSet<String>) -> bool {
        let mut pending = vec![front.to_owned()];
        let mut graph = HashMap::new();
        while let Some(front) = pending.pop() {
            if BUILTINS.contains(&front.as_str()) {
                if front != "REJECT" {
                    return false;
                }
                continue;
            }
            if let Some(index) = self.by_id.get(&front).or_else(|| self.by_name.get(&front)) {
                if truth(&self.records[*index]["proxy"]["dialer-proxy"])
                    || truth(&self.records[*index]["inherited_dialer"])
                    || self.records[*index]["front"].as_bool() == Some(false)
                {
                    return false;
                }
                continue;
            }
            let Some(index) = self.group_index.get(&front) else {
                return false;
            };
            let group = &array(&self.workspace["groups"])[*index];
            if field(group, "connection", "single") != "single" || text(group, "empty") == "DIRECT"
            {
                return false;
            }
            if visited.insert(front.clone()) {
                let references = strings(&group["references"]);
                graph.insert(front, references.clone());
                pending.extend(references);
            }
        }
        !has_cycle(&graph)
    }
}

/// A selector whose saved default is an automatic group keeps automatic route planning.
pub fn front_uses_automatic_selection(workspace: &Value, name: &str) -> bool {
    automatic_front_group(workspace, name).is_some()
}

fn automatic_front_group<'a>(workspace: &'a Value, name: &str) -> Option<&'a Value> {
    let mut current = name;
    let mut visited = HashSet::new();
    while visited.insert(current) {
        let Some(group) = array(&workspace["groups"])
            .iter()
            .find(|group| text(group, "name") == current)
        else {
            return None;
        };
        if ["url-test", "fallback", "load-balance"].contains(&text(group, "type")) {
            return Some(group);
        }
        if text(group, "type") != "select" {
            return None;
        }
        let next = text(group, "default");
        if next.is_empty()
            || !array(&group["references"])
                .iter()
                .any(|reference| reference == next)
        {
            return None;
        }
        current = next;
    }
    None
}

pub fn matching_nodes(workspace: &Value, group: &Value) -> Vec<Value> {
    if !structure_issues(workspace).is_empty() {
        return Vec::new();
    }
    let context = Context::new(workspace);
    context
        .filter_chain_availability(group, context.match_group(group), &mut HashMap::new())
        .into_iter()
        .filter(|index| match field(group, "connection", "single") {
            "native" => context.native_ids.contains(text(&context.records[*index], "id")),
            "chain" => context.chain_candidate_allowed(*index, field(group, "front", "前置节点")),
            _ => true,
        })
        .map(|index| context.records[index].clone())
        .collect()
}

pub fn dependency_edges(workspace: &Value) -> Vec<(String, String)> {
    let names: HashSet<&str> = array(&workspace["groups"])
        .iter()
        .map(|group| text(group, "name"))
        .collect();
    let mut edges = Vec::new();
    for group in array(&workspace["groups"]) {
        let mut refs = strings(&group["references"]);
        if text(group, "connection") == "chain" {
            refs.push(field(group, "front", "前置节点").into());
        }
        for reference in refs {
            if names.contains(reference.as_str()) {
                edges.push((text(group, "name").into(), reference));
            }
        }
    }
    unique(edges)
}

/// Evaluate an unsaved group with the same eligibility logic as generation.
/// Never return provider payloads or endpoints to the dialog.
pub(crate) fn draft_candidates(workspace: &Value, id: &str) -> (usize, Vec<String>, Vec<String>) {
    let problems = structure_issues(workspace);
    if !problems.is_empty() {
        return (
            0,
            vec![],
            problems
                .iter()
                .map(|e| text(e, "message").to_owned())
                .collect(),
        );
    }
    let Some(index) = array(&workspace["groups"])
        .iter()
        .position(|g| text(g, "id") == id)
    else {
        return (0, vec![], vec!["未找到当前组，请重新打开编辑器。".into()]);
    };
    let ctx = Context::new(workspace);
    let eligible = &ctx.eligible[index];
    let name = safe_display(text(&workspace["groups"][index], "name"));
    let warnings = validate_context(&ctx)
        .iter()
        .filter(|e| text(e, "group") == name || text(e, "code") == "group_reference_cycle")
        .map(|e| match text(e, "code") {
            "group_reference_cycle" => "存在循环，请移除相互引用或更换前置。".into(),
            _ => text(e, "message").to_owned(),
        })
        .collect();
    (
        eligible.len(),
        eligible
            .iter()
            .take(4)
            .map(|i| safe_display(text(&ctx.records[*i], "name")))
            .collect(),
        warnings,
    )
}
pub fn preview_groups(workspace: &Value) -> Value {
    let malformed = structure_issues(workspace);
    if !malformed.is_empty() {
        return json!(array(&workspace["groups"]).iter().map(|group|json!({"id":group["id"],"name":text(group,"name"),"count":0,"matched_count":0,"connection":field(group,"connection","single"),"references":[],"dependencies":[],"warnings":malformed})).collect::<Vec<_>>());
    }
    let context = Context::new(workspace);
    let issues = validate_context(&context);
    let edges = dependency_edges(workspace);
    json!(array(&workspace["groups"]).iter().enumerate().map(|(index,group)|{
        let name=text(group,"name");
        json!({"id":group["id"],"name":name,"count":context.eligible[index].len()+array(&group["references"]).len(),"matched_count":context.matches[index].len(),
            "connection":field(group,"connection","single"),"references":group.get("references").cloned().unwrap_or_else(||json!([])),
            "dependencies":edges.iter().filter(|(left,_)|left==name).map(|(_,right)|right.clone()).collect::<Vec<_>>(),
            "warnings":issues.iter().filter(|issue|text(issue,"group")==safe_display(name)).cloned().collect::<Vec<_>>()})
    }).collect::<Vec<_>>())
}

fn split_rule(rule: &str) -> Result<Vec<String>, String> {
    let regex_header = |value: &str| {
        value.trim_start().split_once(',').is_some_and(|(kind, _)| {
            ["DOMAIN-REGEX", "PROCESS-NAME-REGEX", "PROCESS-PATH-REGEX"]
                .contains(&kind.trim().to_uppercase().as_str())
        })
    };
    let mut result = Vec::new();
    let mut depth = 0i32;
    let mut start = 0;
    let mut regex_scope = if regex_header(rule) { Some(0) } else { None };
    let mut escaped = false;
    let mut character_class = false;
    for (index, ch) in rule.char_indices() {
        if regex_scope.is_some() {
            if escaped {
                escaped = false;
                continue;
            }
            if ch == '\\' {
                escaped = true;
                continue;
            }
            if character_class {
                if ch == ']' {
                    character_class = false;
                }
                continue;
            }
            if ch == '[' {
                character_class = true;
                continue;
            }
        }
        match ch {
            '(' => {
                depth += 1;
                if regex_scope.is_none() && regex_header(&rule[index + 1..]) {
                    regex_scope = Some(depth);
                }
            }
            ')' => {
                if regex_scope == Some(depth) {
                    regex_scope = None;
                }
                depth -= 1;
                if depth < 0 {
                    return Err("rule_parenthesis_invalid".into());
                }
            }
            ',' if depth == 0 => {
                result.push(rule[start..index].trim().into());
                start = index + 1;
            }
            _ => (),
        }
    }
    if depth != 0 {
        return Err("rule_parenthesis_invalid".into());
    }
    result.push(rule[start..].trim().into());
    Ok(result)
}

#[derive(Debug)]
enum RuleExpr {
    Atom(Vec<String>),
    Logical {
        kind: String,
        children: Vec<RuleExpr>,
        suffix: Option<String>,
    },
}

impl RuleExpr {
    fn parts(&self, canonical: bool) -> Vec<String> {
        match self {
            Self::Atom(parts) => {
                let mut parts = parts.clone();
                if canonical
                    && parts.len() > 1
                    && [
                        "DOMAIN",
                        "DOMAIN-SUFFIX",
                        "DOMAIN-KEYWORD",
                        "GEOSITE",
                        "GEOIP",
                        "SRC-GEOIP",
                        "NETWORK",
                        "IN-TYPE",
                    ]
                    .contains(&parts[0].as_str())
                {
                    parts[1] = folded(&parts[1]);
                }
                parts
            }
            Self::Logical {
                kind,
                children,
                suffix,
            } => {
                let body = children
                    .iter()
                    .map(|child| format!("({})", child.parts(canonical).join(",")))
                    .collect::<Vec<_>>()
                    .join(",");
                let mut parts = vec![kind.clone(), format!("({body})")];
                if let Some(suffix) = suffix {
                    parts.push(suffix.clone());
                }
                parts
            }
        }
    }
}

fn parenthesized(value: &str) -> Result<&str, String> {
    if !value.starts_with('(') || !value.ends_with(')') {
        return Err("rule_logical_invalid".into());
    }
    if split_rule(value)?.len() != 1 {
        return Err("rule_logical_invalid".into());
    }
    Ok(&value[1..value.len() - 1])
}

fn parse_rule(rule: &str, depth: usize) -> Result<RuleExpr, String> {
    if depth >= 64 {
        return Err("rule_depth_limit".into());
    }
    if rule.contains(['\r', '\n']) {
        return Err("rule_format_invalid".into());
    }
    let mut parts = split_rule(rule.trim())?;
    parts[0] = parts[0].to_uppercase();
    if !RULE_TYPES.contains(&parts[0].as_str()) {
        return Err("rule_type_unsupported".into());
    }
    if parts[0] == "MATCH" {
        if parts.len() != 1 {
            return Err("rule_has_existing_target".into());
        }
        if depth > 0 {
            return Err("rule_logical_invalid".into());
        }
    } else if !(2..=3).contains(&parts.len())
        || parts[1].is_empty()
        || (parts.len() == 3 && parts[2].to_lowercase() != "no-resolve")
    {
        return Err("rule_format_invalid".into());
    }
    if parts.len() == 3 {
        parts[2] = "no-resolve".into();
    }
    if ["AND", "OR", "NOT"].contains(&parts[0].as_str()) {
        let body = parenthesized(&parts[1])?;
        let children = split_rule(body)?
            .iter()
            .map(|child| parse_rule(parenthesized(child)?, depth + 1))
            .collect::<Result<Vec<_>, _>>()?;
        if children.is_empty() || (parts[0] == "NOT" && children.len() != 1) {
            return Err("rule_logical_invalid".into());
        }
        return Ok(RuleExpr::Logical {
            kind: parts[0].clone(),
            children,
            suffix: parts.get(2).cloned(),
        });
    }
    if ["IP-CIDR", "IP-CIDR6", "SRC-IP-CIDR"].contains(&parts[0].as_str()) {
        let (address, prefix) = parts[1].split_once('/').ok_or("rule_cidr_invalid")?;
        let address = address.parse::<IpAddr>().map_err(|_| "rule_cidr_invalid")?;
        let prefix = prefix.parse::<u8>().map_err(|_| "rule_cidr_invalid")?;
        if prefix > if address.is_ipv4() { 32 } else { 128 } {
            return Err("rule_cidr_invalid".into());
        }
    }
    if ["DOMAIN-REGEX", "PROCESS-NAME-REGEX", "PROCESS-PATH-REGEX"].contains(&parts[0].as_str())
        && Regex::new(&parts[1]).is_err()
    {
        return Err("rule_regex_invalid".into());
    }
    Ok(RuleExpr::Atom(parts))
}

fn rule_parts(rule: &Value) -> Result<Vec<String>, String> {
    Ok(parse_rule(rule.as_str().ok_or("rule_format_invalid")?, 0)?.parts(false))
}
fn rule_key(parts: &[String]) -> Result<String, String> {
    Ok(parse_rule(&parts.join(","), 0)?.parts(true).join(","))
}

fn has_cycle(graph: &HashMap<String, Vec<String>>) -> bool {
    let mut incoming: HashMap<&str, usize> = graph.keys().map(|name| (name.as_str(), 0)).collect();
    for children in graph.values() {
        for child in children {
            *incoming.entry(child.as_str()).or_default() += 1;
        }
    }
    let mut ready: Vec<&str> = incoming
        .iter()
        .filter(|(_, count)| **count == 0)
        .map(|(name, _)| *name)
        .collect();
    let mut visited = 0;
    while let Some(name) = ready.pop() {
        visited += 1;
        if let Some(children) = graph.get(name) {
            for child in children {
                let count = incoming.get_mut(child.as_str()).unwrap();
                *count -= 1;
                if *count == 0 {
                    ready.push(child);
                }
            }
        }
    }
    visited != incoming.len()
}

fn validate_context(context: &Context) -> Vec<Value> {
    let workspace = context.workspace;
    let groups = array(&workspace["groups"]);
    let mut issues = context.native_issues.clone();
    if !workspace["groups"].is_array() {
        return vec![error("groups_invalid", "策略组数据格式错误。", None)];
    }
    let names: Vec<&str> = groups.iter().map(|group| text(group, "name")).collect();
    let mut name_counts = HashMap::new();
    for name in &names {
        *name_counts.entry(*name).or_insert(0usize) += 1;
    }
    let mut known: HashSet<&str> = names.iter().copied().collect();
    known.extend(context.by_id.keys().map(String::as_str));
    known.extend(context.by_name.keys().map(String::as_str));
    known.extend(BUILTINS.iter().copied());
    for (index, group) in groups.iter().enumerate() {
        let name = text(group, "name");
        let connection = field(group, "connection", "single");
        let refs = strings(&group["references"]);
        if name.trim().is_empty() || BUILTINS.contains(&name) || context.by_name.contains_key(name)
        {
            issues.push(error(
                "group_name_invalid",
                "策略组名称为空、保留名或与节点冲突。",
                Some(name),
            ));
        }
        if name_counts.get(name).copied().unwrap_or(0) > 1 {
            issues.push(error(
                "group_name_duplicate",
                "存在同名策略组。",
                Some(name),
            ));
        }
        if !GROUP_TYPES.contains(&field(group, "type", "select")) {
            issues.push(error(
                "group_type_invalid",
                "不支持的策略组类型。",
                Some(name),
            ));
        }
        if !["fixed", "dynamic"].contains(&field(group, "mode", "dynamic")) {
            issues.push(error(
                "selection_mode_invalid",
                "节点导入方式须为固定或动态筛选。",
                Some(name),
            ));
        }
        if !["single", "native", "chain"].contains(&connection) {
            issues.push(error(
                "connection_mode_invalid",
                "不支持的连接方式。",
                Some(name),
            ));
        }
        for (key, default, minimum) in [
            ("interval", 300, 0),
            ("timeout", 5000, 1),
            ("tolerance", 50, 0),
        ] {
            if group
                .get(key)
                .is_some_and(|value| value.as_i64().is_none_or(|number| number < minimum))
                || number(group, key, default) < minimum
            {
                issues.push(error(
                    "group_timing_invalid",
                    "测速周期、超时或容差无效。",
                    Some(name),
                ));
            }
        }
        if !["REJECT", "DIRECT", "error"].contains(&field(group, "empty", "REJECT")) {
            issues.push(error(
                "empty_policy_invalid",
                "空组处理策略无效。",
                Some(name),
            ));
        }
        if Filter::new(group).invalid {
            issues.push(error(
                "node_filter_invalid",
                "节点筛选正则表达式无效。",
                Some(name),
            ));
        }
        for reference in &refs {
            if !known.contains(reference.as_str()) {
                issues.push(error(
                    "group_reference_invalid",
                    "存在无法解析的策略组或节点引用。",
                    Some(name),
                ));
            }
        }
        if text(group, "mode") == "fixed"
            && strings(&group["node_ids"]).iter().any(|id| {
                !context.matches[index]
                    .iter()
                    .any(|node| text(&context.records[*node], "id") == id)
            })
        {
            issues.push(warning(
                "fixed_nodes_missing",
                "部分固定节点已删除、禁用或连接方式不匹配；固定选择仍被保留。",
                Some(name),
            ));
        }
        if connection == "chain" {
            let front = field(group, "front", "前置节点");
            if !known.contains(front) {
                issues.push(error(
                    "chain_front_invalid",
                    "链式前置引用无效。",
                    Some(name),
                ));
            } else if !context.safe_front(front, &mut HashSet::new()) {
                issues.push(error(
                    "chain_front_mode_invalid",
                    "链式前置只能引用单跳节点或安全的单跳策略组。",
                    Some(name),
                ));
            }
            if context.fronts.get(front).is_none_or(Vec::is_empty) {
                issues.push(warning(
                    "chain_front_empty",
                    "前置池没有可用的单跳节点。",
                    Some(name),
                ));
            }
            if context.eligible[index].len() < context.matches[index].len() {
                issues.push(warning(
                    "chain_candidates_rejected",
                    "已排除链式禁用、原生拨号、无安全前置或同端点的落地候选。",
                    Some(name),
                ));
            }
            if text(group, "empty") == "DIRECT" {
                issues.push(error(
                    "chain_direct_fallback_invalid",
                    "链式空池须拒绝或阻止生成，不能隐式直连。",
                    Some(name),
                ));
            }
            for reference in &refs {
                if reference == "REJECT" {
                    continue;
                }
                let referenced = context
                    .group_index
                    .get(reference)
                    .map(|index| &groups[*index]);
                if referenced.is_none_or(|group| {
                    text(group, "connection") != "chain"
                        || field(group, "front", "前置节点") != front
                }) {
                    issues.push(error(
                        "chain_reference_mode_invalid",
                        "链式引用须指向使用相同前置的链式组。",
                        Some(name),
                    ));
                }
            }
        }
        let matches = &context.eligible[index];
        if matches.is_empty() && refs.is_empty() {
            issues.push(issue(
                "group_candidates_empty",
                "候选池为空，将按空组处理策略执行。",
                Some(name),
                if text(group, "empty") == "error" {
                    "error"
                } else {
                    "warning"
                },
            ));
        }
        let default = text(group, "default");
        if !default.is_empty()
            && !refs.iter().any(|reference| reference == default)
            && !matches.iter().any(|node| {
                text(&context.records[*node], "name") == default
                    || text(&context.records[*node], "id") == default
            })
        {
            issues.push(error(
                "group_default_invalid",
                "默认选择不在当前候选集合中。",
                Some(name),
            ));
        }
        if strings(&group["candidate_order"]).iter().any(|candidate| {
            !refs.contains(candidate)
                && !matches.iter().any(|node| {
                    text(&context.records[*node], "name") == candidate
                        || text(&context.records[*node], "id") == candidate
                })
        }) {
            issues.push(warning(
                "candidate_order_missing",
                "部分指定顺序的候选已失效，已保留顺序记录并忽略失效项。",
                Some(name),
            ));
        }
    }
    let mut graph: HashMap<String, Vec<String>> = names
        .iter()
        .map(|name| (name.to_string(), Vec::new()))
        .collect();
    for (left, right) in dependency_edges(workspace) {
        graph.entry(left).or_default().push(right);
    }
    if has_cycle(&graph) {
        issues.push(error(
            "group_reference_cycle",
            "策略组依赖包含循环引用。",
            None,
        ));
    }
    let mut business_names = HashSet::new();
    let mut seen = HashMap::new();
    let mut match_seen = false;
    for business in array(&workspace["businesses"])
        .iter()
        .filter(|business| business["enabled"].as_bool() != Some(false))
    {
        let name = text(business, "name");
        let policy = field(business, "policy", "REJECT");
        if name.trim().is_empty()
            || name != name.trim()
            || name.contains(',')
            || name.chars().any(|character| {
                character.is_control() || matches!(character, '\u{2028}' | '\u{2029}')
            })
            || BUILTINS.contains(&name)
            || context.by_id.contains_key(name)
            || context.by_name.contains_key(name)
            || array(&workspace["records"])
                .iter()
                .any(|record| text(record, "id") == name || text(record, "name") == name)
        {
            issues.push(error(
                "business_name_invalid",
                "业务名称为空、含分隔符、保留名或与节点冲突。",
                Some(name),
            ));
        }
        if !business_names.insert(name) {
            issues.push(error(
                "business_name_duplicate",
                "存在同名业务组。",
                Some(name),
            ));
        }
        if context.group_index.contains_key(name) && policy != name {
            issues.push(error(
                "business_group_name_collision",
                "业务名称与已有策略组冲突；仅允许业务直接引用该同名组。",
                Some(name),
            ));
        }
        if !known.contains(policy) {
            issues.push(error(
                "business_policy_invalid",
                "业务组关联策略无效。",
                Some(name),
            ));
        }
        for rule in array(&business["rules"]) {
            let parts = match rule_parts(rule) {
                Ok(parts) => parts,
                Err(code) => {
                    issues.push(error(
                        &code,
                        "业务规则格式无效；规则中无需填写策略目标。",
                        Some(name),
                    ));
                    continue;
                }
            };
            let key = rule_key(&parts).unwrap();
            if let Some(prior) = seen.insert(key, policy) {
                issues.push(issue(
                    if prior == policy {
                        "rule_duplicate"
                    } else {
                        "rule_policy_conflict"
                    },
                    "存在重复规则或相同匹配条件的策略冲突。",
                    Some(name),
                    if prior == policy { "warning" } else { "error" },
                ));
            }
            if parts[0] == "MATCH" {
                if match_seen {
                    issues.push(error(
                        "rule_multiple_match",
                        "仅允许一个最终 MATCH 规则。",
                        Some(name),
                    ));
                }
                match_seen = true;
            } else if match_seen {
                issues.push(error(
                    "rule_after_match",
                    "MATCH 后的规则无法命中，请调整业务组顺序。",
                    Some(name),
                ));
            }
        }
    }
    let mut seen = HashSet::new();
    issues
        .into_iter()
        .filter(|issue| seen.insert(hash_json(issue, false, false)))
        .collect()
}

pub fn validate_workspace(workspace: &Value) -> Value {
    let issues = structure_issues(workspace);
    if !issues.is_empty() {
        json!(issues)
    } else {
        json!(validate_context(&Context::new(workspace)))
    }
}

fn selector_label(record: &Value) -> String {
    let label = safe_display(field(
        record,
        "name",
        field(record, "original_name", "节点"),
    ));
    let source = safe_display(field(
        record,
        "source_name",
        field(record, "source_id", "来源"),
    ));
    if label.starts_with(&format!("{} |", source)) {
        label
    } else {
        format!("{} · {}", source, label)
    }
}

struct Bundle {
    providers: Map<String, Value>,
    payloads: Map<String, Value>,
    provider_for_node: HashMap<String, String>,
    names: HashMap<String, String>,
    helpers: Map<String, Value>,
}
impl Bundle {
    fn new() -> Self {
        Self {
            providers: Map::new(),
            payloads: Map::new(),
            provider_for_node: HashMap::new(),
            names: HashMap::new(),
            helpers: Map::new(),
        }
    }
    fn provider(&mut self, key: &str, proxies: Vec<Value>) {
        let path = format!("providers/{key}.yaml");
        self.providers.insert(
            key.into(),
            json!({"type":"file","path":format!("./{path}"),"health-check":{"enable":false}}),
        );
        self.payloads.insert(path, json!({"proxies":proxies}));
    }
    fn target(&mut self, context: &Context, value: &str) -> Result<String, String> {
        if context.group_index.contains_key(value) || BUILTINS.contains(&value) {
            return Ok(value.into());
        }
        let Some(index) = context
            .by_id
            .get(value)
            .or_else(|| context.by_name.get(value))
        else {
            return Ok(value.into());
        };
        let record = &context.records[*index];
        let id = text(record, "id");
        let node_name = self
            .names
            .get(id)
            .ok_or("node_reference_unavailable")?
            .clone();
        let name = format!(
            "固定节点 · {} | {}",
            selector_label(record),
            &hash_json(&json!(id), false, false)[..12]
        );
        self.helpers.insert(name.clone(),json!({"name":name,"type":"select","hidden":true,"use":[self.provider_for_node[id]],"filter":exact_filter(&[node_name]),"empty-fallback":"REJECT"}));
        Ok(name)
    }
}

fn generated_dependencies(
    groups: &[Value],
    bundle: &Bundle,
) -> Result<HashMap<String, Vec<String>>, String> {
    let mut graph: HashMap<String, Vec<String>> = groups
        .iter()
        .map(|group| (text(group, "name").to_owned(), strings(&group["proxies"])))
        .collect();
    for payload in bundle.payloads.values() {
        for proxy in array(&payload["proxies"]) {
            let name = text(proxy, "name");
            if graph.contains_key(name) {
                return Err("generated_group_name_collision".into());
            }
            let dependencies = graph.entry(name.to_owned()).or_default();
            let dialer = text(proxy, "dialer-proxy");
            if !dialer.is_empty() {
                dependencies.push(dialer.to_owned());
            }
        }
    }
    for group in groups {
        let expression = text(group, "filter");
        let filter = if expression.is_empty() {
            None
        } else {
            Some(Regex::new(expression).map_err(|_| "generated_group_filter_invalid")?)
        };
        for key in strings(&group["use"]) {
            let provider = bundle
                .providers
                .get(&key)
                .ok_or("generated_provider_missing")?;
            let path = text(provider, "path");
            let payload = bundle
                .payloads
                .get(path.strip_prefix("./").unwrap_or(path))
                .ok_or("generated_provider_missing")?;
            let dependencies = graph.get_mut(text(group, "name")).unwrap();
            dependencies.extend(
                array(&payload["proxies"])
                    .iter()
                    .filter(|proxy| {
                        filter
                            .as_ref()
                            .is_none_or(|filter| filter.is_match(text(proxy, "name")))
                    })
                    .map(|proxy| text(proxy, "name").to_owned()),
            );
        }
    }
    Ok(graph)
}

pub fn compile_workspace(
    workspace: &Value,
    destination: &Path,
    target: &str,
) -> Result<Value, String> {
    if !["mihomo", "flclash", "verge"].contains(&target) {
        return Err("target_invalid".into());
    }
    if let Some(error) = structure_issues(workspace).first() {
        return Err(text(error, "code").into());
    }
    let context = Context::new(workspace);
    let mut issues = validate_context(&context);
    if let Some(error) = issues
        .iter()
        .find(|issue| text(issue, "severity") == "error")
    {
        return Err(text(error, "code").into());
    }
    if context
        .records
        .iter()
        .any(|record| validate_proxy(&record["proxy"]).is_some())
    {
        return Err("node_connection_invalid".into());
    }
    let sources: Vec<&Value> = array(&workspace["sources"])
        .iter()
        .filter(|source| source["enabled"].as_bool() != Some(false))
        .collect();
    let mut bundle = Bundle::new();
    let mut native_groups = Vec::new();
    let mut native_count = 0;
    let mut native_rejected = 0;
    for source in &sources {
        let sid = text(source, "id");
        let selected: Vec<&Value> = context
            .records
            .iter()
            .filter(|record| text(record, "source_id") == sid)
            .collect();
        let single: Vec<&Value> = selected
            .iter()
            .copied()
            .filter(|record| !truth(&record["proxy"]["dialer-proxy"]))
            .collect();
        if !single.is_empty() {
            let key = format!("single-{}", &hash_json(&json!(sid), false, false)[..14]);
            bundle.provider(
                &key,
                single
                    .iter()
                    .map(|record| record["proxy"].clone())
                    .collect(),
            );
            for record in single {
                bundle
                    .provider_for_node
                    .insert(text(record, "id").into(), key.clone());
                bundle
                    .names
                    .insert(text(record, "id").into(), text(record, "name").into());
            }
        }
        if let Some(topology) = context.native.get(sid) {
            native_count += topology["supported"].as_u64().unwrap_or(0);
            native_rejected += topology["rejected"].as_u64().unwrap_or(0);
            let proxies = array(&topology["proxies"]);
            if !proxies.is_empty() {
                let key = format!("native-{}", &hash_json(&json!(sid), false, false)[..14]);
                bundle.provider(&key, proxies.to_vec());
                native_groups.extend(provider_groups(topology, &key).into_iter().map(
                    |mut group| {
                        group["hidden"] = json!(true);
                        group
                    },
                ));
                if let Some(nodes) = topology["nodes"].as_object() {
                    for (id, node) in nodes.iter().filter(|(_, node)| node["supported"] == true) {
                        bundle.names.insert(id.clone(), text(node, "name").into());
                        bundle.provider_for_node.insert(id.clone(), key.clone());
                    }
                }
            }
        } else {
            native_rejected += selected
                .iter()
                .filter(|record| truth(&record["proxy"]["dialer-proxy"]))
                .count() as u64;
        }
    }
    let mut groups = Vec::new();
    let mut candidate_counts = Map::new();
    let mut chain_count = 0;
    for (index, model) in array(&workspace["groups"]).iter().enumerate() {
        let name = text(model, "name");
        let connection = field(model, "connection", "single");
        let candidates: Vec<usize> = context.eligible[index]
            .iter()
            .copied()
            .filter(|index| {
                connection == "chain"
                    || bundle
                        .names
                        .contains_key(text(&context.records[*index], "id"))
            })
            .collect();
        let mut local_names = HashMap::new();
        let mut local_keys = HashMap::new();
        if connection == "chain" && !candidates.is_empty() {
            let front = field(model, "front", "前置节点");
            let key = format!(
                "chain-{}",
                &hash_json(
                    &json!([model.get("id").unwrap_or(&model["name"]), front]),
                    false,
                    false
                )[..14]
            );
            let all_fronts = context.front_indices_unfiltered(front, &mut HashSet::new());
            let mut copies = Vec::new();
            for landing in &candidates {
                let record = &context.records[*landing];
                let id = text(record, "id");
                let mut proxy = record["proxy"].clone();
                let proxy_name = format!(
                    "{} | 链式 {}",
                    text(record, "name"),
                    &hash_json(&json!([name, front]), false, false)[..7]
                );
                proxy["name"] = json!(proxy_name);
                let effective = context.effective_front(front, *landing);
                if effective.len() != all_fronts.len() {
                    let original = automatic_front_group(workspace, front)
                        .ok_or("chain_front_mode_invalid")?;
                    let front_name = format!(
                        "链式前置 · {}",
                        &hash_json(&json!([front, id]), false, false)[..14]
                    );
                    let keys = unique(
                        effective
                            .iter()
                            .map(|index| {
                                bundle.provider_for_node[text(&context.records[*index], "id")]
                                    .clone()
                            })
                            .collect(),
                    );
                    let names = effective
                        .iter()
                        .map(|index| bundle.names[text(&context.records[*index], "id")].clone())
                        .collect::<Vec<_>>();
                    let url = field(original, "test_url", TEST_URL);
                    let url = if url.is_empty() { TEST_URL } else { url };
                    let mut group = json!({"name":front_name,"type":original["type"],"hidden":true,"use":keys,"filter":exact_filter(&names),"empty-fallback":"REJECT","url":url,"interval":number(original,"interval",300),"timeout":number(original,"timeout",5000),"lazy":true});
                    if text(original, "type") == "url-test" {
                        group["tolerance"] = json!(number(original, "tolerance", 50));
                    }
                    if text(original, "type") == "load-balance" {
                        group["strategy"] =
                            json!(field(original, "strategy", "consistent-hashing"));
                    }
                    bundle.helpers.insert(front_name.clone(), group);
                    proxy["dialer-proxy"] = json!(front_name);
                } else {
                    proxy["dialer-proxy"] = json!(bundle.target(&context, front)?);
                }
                copies.push(proxy);
                local_names.insert(*landing, proxy_name);
                local_keys.insert(*landing, key.clone());
            }
            chain_count += copies.len();
            bundle.provider(&key, copies);
        } else {
            for node in &candidates {
                let id = text(&context.records[*node], "id");
                local_names.insert(*node, bundle.names[id].clone());
                local_keys.insert(*node, bundle.provider_for_node[id].clone());
            }
        }
        let raw_refs = strings(&model["references"]);
        let refs = raw_refs
            .iter()
            .map(|reference| bundle.target(&context, reference))
            .collect::<Result<Vec<_>, _>>()?;
        let choices = candidates
            .iter()
            .map(|node| local_names[node].clone())
            .collect::<Vec<_>>();
        let uses = unique(
            candidates
                .iter()
                .map(|node| local_keys[node].clone())
                .collect(),
        );
        let empty = if connection == "chain" || text(model, "empty") == "error" {
            "REJECT"
        } else {
            field(model, "empty", "REJECT")
        };
        let mut group = json!({"name":name,"type":field(model,"type","select"),"hidden":truth(&model["hidden"]),"empty-fallback":empty});
        if truth(&model["icon"]) {
            group["icon"] = model["icon"].clone();
        }
        let ordered = (text(model, "mode") == "fixed"
            && ["select", "fallback"].contains(&text(&group, "type")))
            || !array(&model["candidate_order"]).is_empty();
        let mut order_mapping: HashMap<String, String> =
            raw_refs.iter().cloned().zip(refs.iter().cloned()).collect();
        if ordered && !choices.is_empty() {
            let mut ordered_choices = Vec::new();
            for node in &candidates {
                let record = &context.records[*node];
                let helper = format!(
                    "节点选择 · {} | {}",
                    selector_label(record),
                    &hash_json(&json!([name, local_names[node]]), false, false)[..10]
                );
                bundle.helpers.insert(helper.clone(),json!({"name":helper,"type":"select","hidden":true,"use":[local_keys[node]],"filter":exact_filter(&[local_names[node].clone()]),"empty-fallback":"REJECT"}));
                ordered_choices.push(helper.clone());
                order_mapping.insert(text(record, "id").into(), helper.clone());
                order_mapping.insert(text(record, "name").into(), helper);
            }
            let mut ordered_refs = strings(&model["candidate_order"])
                .iter()
                .filter_map(|name| order_mapping.get(name).cloned())
                .collect::<Vec<_>>();
            ordered_refs.extend(refs.iter().cloned());
            ordered_refs.extend(ordered_choices);
            group["proxies"] = json!(unique(ordered_refs));
        } else {
            if !uses.is_empty() {
                group["use"] = json!(uses);
                group["filter"] = json!(exact_filter(&choices));
            }
            if !refs.is_empty() {
                let mut ordered_refs = strings(&model["candidate_order"])
                    .iter()
                    .filter_map(|name| order_mapping.get(name).cloned())
                    .collect::<Vec<_>>();
                ordered_refs.extend(refs.iter().cloned());
                group["proxies"] = json!(unique(ordered_refs));
            }
        }
        if choices.is_empty() && refs.is_empty() {
            if text(model, "empty") == "error" {
                return Err("group_candidates_empty".into());
            }
            group["proxies"] = json!([empty]);
        }
        if ["url-test", "fallback", "load-balance"].contains(&text(&group, "type")) {
            let url = field(model, "test_url", TEST_URL);
            group["url"] = json!(if url.is_empty() { TEST_URL } else { url });
            group["interval"] = json!(number(model, "interval", 300));
            group["timeout"] = json!(number(model, "timeout", 5000));
            group["lazy"] = json!(true);
            if text(&group, "type") == "url-test" {
                group["tolerance"] = json!(number(model, "tolerance", 50));
            }
            if text(&group, "type") == "load-balance" {
                group["strategy"] = json!(field(model, "strategy", "consistent-hashing"));
            }
            for key in &uses {
                bundle.providers[key]["health-check"] = json!({"enable":true,"url":group["url"],"interval":number(model,"interval",300),"timeout":number(model,"timeout",5000),"lazy":true});
            }
        }
        let default = text(model, "default");
        if !default.is_empty() {
            let mut resolved = if let Some(node) = context
                .by_id
                .get(default)
                .or_else(|| context.by_name.get(default))
            {
                local_names
                    .get(node)
                    .cloned()
                    .unwrap_or(bundle.target(&context, default)?)
            } else {
                bundle.target(&context, default)?
            };
            if ordered {
                if let Some(mapped) = order_mapping.get(default) {
                    resolved = mapped.clone();
                }
            }
            group["default-selected"] = json!(resolved);
        }
        candidate_counts.insert(name.into(), json!(candidates.len() + refs.len()));
        groups.push(group);
    }
    let mut rules = Vec::new();
    let mut seen = HashSet::new();
    let businesses: Vec<&Value> = array(&workspace["businesses"])
        .iter()
        .filter(|business| business["enabled"].as_bool() != Some(false))
        .collect();
    let business_names: HashSet<&str> = businesses
        .iter()
        .map(|business| text(business, "name"))
        .collect();
    let visible_policies: Vec<String> = array(&workspace["groups"])
        .iter()
        .filter(|group| !truth(&group["hidden"]) && !business_names.contains(text(group, "name")))
        .map(|group| text(group, "name").to_owned())
        .collect();
    let business_count = businesses.len();
    for business in businesses {
        let name = text(business, "name");
        let policy = bundle.target(&context, field(business, "policy", "REJECT"))?;
        if !context.group_index.contains_key(name) {
            let mut choices = vec![policy.clone()];
            choices.extend(visible_policies.iter().cloned());
            choices.extend(["DIRECT".to_owned(), "REJECT".to_owned()]);
            let mut group = json!({"name":name,"type":"select","hidden":false,
                "proxies":unique(choices),"default-selected":policy,"empty-fallback":"REJECT"});
            if !bundle.providers.is_empty() {
                group["use"] = json!(bundle.providers.keys().collect::<Vec<_>>());
            }
            groups.push(group);
        }
        for rule in array(&business["rules"]) {
            let mut parts = rule_parts(rule)?;
            if !seen.insert(rule_key(&parts)?) {
                continue;
            }
            if parts
                .last()
                .is_some_and(|part| part.to_lowercase() == "no-resolve")
            {
                let suffix = parts.pop().unwrap();
                parts.push(name.to_owned());
                parts.push(suffix);
            } else {
                parts.push(name.to_owned());
            }
            rules.push(parts.join(","));
        }
    }
    if !rules.iter().any(|rule| rule.starts_with("MATCH,")) {
        rules.push("MATCH,REJECT".into());
        issues.push(warning(
            "final_match_added",
            "未设置其他流量规则，已添加最终拒绝规则。",
            None,
        ));
    }
    let auxiliary = native_groups.len() + bundle.helpers.len();
    groups.extend(native_groups);
    groups.extend(bundle.helpers.values().cloned());
    let mut names = HashSet::new();
    if groups
        .iter()
        .any(|group| !names.insert(text(group, "name")))
    {
        return Err("generated_group_name_collision".into());
    }
    if has_cycle(&generated_dependencies(&groups, &bundle)?) {
        return Err("generated_group_reference_cycle".into());
    }
    let visible_groups = groups
        .iter()
        .filter(|group| !truth(&group["hidden"]))
        .count();
    let mut config = Map::new();
    for key in [
        "mixed-port",
        "port",
        "socks-port",
        "redir-port",
        "tproxy-port",
        "allow-lan",
        "bind-address",
        "ipv6",
        "dns",
        "tun",
        "sniffer",
        "profile",
        "external-controller",
        "secret",
    ] {
        if let Some(value) = workspace["network"].get(key) {
            config.insert(key.into(), value.clone());
        }
    }
    config.insert("mode".into(), json!("rule"));
    config.insert("proxy-providers".into(), json!(bundle.providers));
    config.insert("proxy-groups".into(), json!(groups));
    config.insert("rules".into(), json!(rules));
    config.entry("mixed-port").or_insert(json!(7890));
    config.entry("allow-lan").or_insert(json!(false));
    config.entry("tun").or_insert(json!({"enable":false}));
    config.insert("x-proxy-config".into(),json!({"schema":1,"target":target,"provider-update":"local-transactional","source-originals-preserved":true}));
    let config = Value::Object(config);
    let fingerprint = hash_json(
        &json!({"config":config,"providers":bundle.payloads}),
        false,
        false,
    );
    let summary = json!({"sources":sources.len(),"nodes":context.records.len(),"groups":array(&workspace["groups"]).len(),"auxiliary_groups":auxiliary,"businesses":business_count,"business_groups":business_count,"visible_groups":visible_groups,"rules":rules.len(),"providers":bundle.providers.len(),"native_nodes":native_count,"native_rejected":native_rejected,"custom_chain_instances":chain_count,"group_candidates":candidate_counts,"source_update":"local-transactional","runtime_network_verified":false});
    fs::create_dir_all(destination.join("providers")).map_err(|_| "generation_directory_failed")?;
    for (relative, payload) in &bundle.payloads {
        let yaml = serde_yaml::to_string(payload).map_err(|_| "provider_serialization_failed")?;
        fs::write(destination.join(relative), yaml).map_err(|_| "provider_write_failed")?;
    }
    let config_path = destination.join("Proxy Config.yaml");
    let yaml = serde_yaml::to_string(&config).map_err(|_| "config_serialization_failed")?;
    fs::write(&config_path, yaml).map_err(|_| "config_write_failed")?;
    let report = json!({"config_path":config_path.to_string_lossy(),"summary":summary,"warnings":issues.into_iter().filter(|issue|text(issue,"severity")=="warning").collect::<Vec<_>>(),"fingerprint":fingerprint,"target":target,"structural_validation":true,"core_validation":false});
    fs::write(
        destination.join("summary.json"),
        serde_json::to_vec_pretty(&report).map_err(|_| "summary_serialization_failed")?,
    )
    .map_err(|_| "summary_write_failed")?;
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::normalize_source;
    use crate::model::{demo_workspace, new_group};
    fn simple() -> Value {
        let source = json!({"id":"a","name":"模拟甲","enabled":true,"payload":{"proxies":[{"name":"日本一","type":"socks5","server":"192.0.2.1","port":10001},{"name":"美国一","type":"socks5","server":"192.0.2.2","port":10002},{"name":"新加坡一","type":"socks5","server":"192.0.2.3","port":10003}]}});
        let records = normalize_source(&source, &source["payload"], &[], &json!({})).unwrap();
        json!({"version":1,"sources":[source],"records":records,"overrides":{},"groups":[new_group("聚合","select")],"businesses":[{"id":"other","name":"其他流量","policy":"聚合","rules":["MATCH"]}]})
    }
    fn compile_fixture(workspace: &Value) -> (Value, Value) {
        let dir = tempfile::tempdir().unwrap();
        let report = compile_workspace(workspace, dir.path(), "mihomo").unwrap();
        let config = serde_yaml::from_str(
            &fs::read_to_string(dir.path().join("Proxy Config.yaml")).unwrap(),
        )
        .unwrap();
        (report, config)
    }
    #[test]
    fn business_selectors_keep_original_policy_and_independent_visible_choices() {
        let mut workspace = simple();
        let mut hidden = new_group("隐藏自动", "url-test");
        hidden["hidden"] = json!(true);
        workspace["groups"]
            .as_array_mut()
            .unwrap()
            .extend([new_group("日本自定义", "select"), hidden]);
        workspace["businesses"] = json!([
            {"name":"AI 服务","policy":"聚合","rules":["DOMAIN-SUFFIX,example.org"]},
            {"name":"国内流量","policy":"DIRECT","rules":["IP-CIDR,192.0.2.0/24,no-resolve"]},
            {"name":"广告拦截","policy":"REJECT","rules":["DOMAIN,ads.example.org"]},
            {"name":"其他流量","policy":"聚合","rules":["MATCH"]},
            {"name":"禁用业务","enabled":false,"policy":"不存在","rules":["DOMAIN,disabled.example.org"]}]);
        let original = workspace.clone();
        let (report, config) = compile_fixture(&workspace);
        assert_eq!(workspace, original);
        assert_eq!(report["summary"]["businesses"], 4);
        assert_eq!(report["summary"]["business_groups"], 4);
        assert_eq!(report["summary"]["visible_groups"], 6);
        assert_eq!(
            config["rules"],
            json!([
                "DOMAIN-SUFFIX,example.org,AI 服务",
                "IP-CIDR,192.0.2.0/24,国内流量,no-resolve",
                "DOMAIN,ads.example.org,广告拦截",
                "MATCH,其他流量"
            ])
        );
        let groups = array(&config["proxy-groups"]);
        assert_eq!(groups.len(), 7);
        assert_eq!(
            groups
                .iter()
                .map(|group| text(group, "name"))
                .collect::<HashSet<_>>()
                .len(),
            groups.len()
        );
        let provider_keys: Vec<String> = config["proxy-providers"]
            .as_object()
            .unwrap()
            .keys()
            .cloned()
            .collect();
        for (name, policy, expected) in [
            (
                "AI 服务",
                "聚合",
                json!(["聚合", "日本自定义", "DIRECT", "REJECT"]),
            ),
            (
                "国内流量",
                "DIRECT",
                json!(["DIRECT", "聚合", "日本自定义", "REJECT"]),
            ),
            (
                "广告拦截",
                "REJECT",
                json!(["REJECT", "聚合", "日本自定义", "DIRECT"]),
            ),
            (
                "其他流量",
                "聚合",
                json!(["聚合", "日本自定义", "DIRECT", "REJECT"]),
            ),
        ] {
            let group = groups
                .iter()
                .find(|group| text(group, "name") == name)
                .unwrap();
            assert_eq!(group["type"], "select");
            assert_eq!(group["hidden"], false);
            assert_eq!(group["proxies"], expected);
            assert_eq!(group["default-selected"], policy);
            assert_eq!(strings(&group["use"]), provider_keys);
        }
        assert!(!groups.iter().any(|group| text(group, "name") == "禁用业务"));
        assert_eq!(
            groups
                .iter()
                .find(|group| text(group, "name") == "隐藏自动")
                .unwrap()["hidden"],
            true
        );
    }
    #[test]
    fn concrete_business_policy_keeps_fixed_binding_and_hidden_original_default() {
        let mut workspace = simple();
        let id = workspace["records"][0]["id"].clone();
        workspace["groups"][0]["hidden"] = json!(true);
        workspace["businesses"] = json!([
            {"name":"固定业务","policy":id,"rules":["DOMAIN,fixed.example.org"]},
            {"name":"其他流量","policy":"聚合","rules":["MATCH"]}]);
        let original = workspace.clone();
        let (_, config) = compile_fixture(&workspace);
        assert_eq!(workspace, original);
        let groups = array(&config["proxy-groups"]);
        let business = groups
            .iter()
            .find(|group| text(group, "name") == "固定业务")
            .unwrap();
        let selector = groups
            .iter()
            .find(|group| group["name"] == business["proxies"][0])
            .unwrap();
        assert!(text(selector, "name").starts_with("固定节点 · "));
        assert_eq!(selector["hidden"], true);
        assert_eq!(business["default-selected"], selector["name"]);
        assert_eq!(
            selector["filter"],
            exact_filter(&[text(&workspace["records"][0], "name").to_owned()])
        );
        let other = groups
            .iter()
            .find(|group| text(group, "name") == "其他流量")
            .unwrap();
        assert_eq!(other["proxies"], json!(["聚合", "DIRECT", "REJECT"]));
        assert_eq!(other["default-selected"], "聚合");
        assert_eq!(
            config["rules"],
            json!(["DOMAIN,fixed.example.org,固定业务", "MATCH,其他流量"])
        );
    }
    #[test]
    fn existing_same_name_business_group_is_reused_without_modification() {
        let mut workspace = simple();
        workspace["groups"][0]["hidden"] = json!(true);
        workspace["groups"][0]["mode"] = json!("fixed");
        workspace["groups"][0]["node_ids"] = json!([workspace["records"][0]["id"]]);
        workspace["groups"][0]["default"] = workspace["records"][0]["id"].clone();
        workspace["businesses"] = json!([]);
        let (_, baseline) = compile_fixture(&workspace);
        workspace["businesses"] = json!([{"name":"聚合","policy":"聚合","rules":["MATCH"]}]);
        let original = workspace.clone();
        let (report, config) = compile_fixture(&workspace);
        assert_eq!(workspace, original);
        assert_eq!(config["proxy-groups"], baseline["proxy-groups"]);
        assert_eq!(config["rules"], json!(["MATCH,聚合"]));
        assert_eq!(report["summary"]["business_groups"], 1);
        assert_eq!(report["summary"]["visible_groups"], 0);
        workspace["businesses"][0]["policy"] = json!("DIRECT");
        let issues = validate_workspace(&workspace);
        assert!(array(&issues)
            .iter()
            .any(|issue| text(issue, "code") == "business_group_name_collision"));
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(
            compile_workspace(&workspace, dir.path(), "mihomo").unwrap_err(),
            "business_group_name_collision"
        );
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 0);
    }
    #[test]
    fn invalid_business_names_are_rejected_before_export() {
        let workspace = simple();
        let mut invalid = vec![
            "".to_owned(),
            "  ".to_owned(),
            " AI 服务".to_owned(),
            "AI,服务".to_owned(),
            "AI\n服务".to_owned(),
            "AI\r服务".to_owned(),
        ];
        invalid.extend(BUILTINS.iter().map(|name| (*name).to_owned()));
        invalid.extend([
            text(&workspace["records"][0], "id").to_owned(),
            text(&workspace["records"][0], "name").to_owned(),
        ]);
        for name in invalid {
            let mut candidate = workspace.clone();
            candidate["businesses"][0]["name"] = json!(name);
            assert!(array(&validate_workspace(&candidate))
                .iter()
                .any(|issue| text(issue, "code") == "business_name_invalid"));
            let dir = tempfile::tempdir().unwrap();
            assert_eq!(
                compile_workspace(&candidate, dir.path(), "mihomo").unwrap_err(),
                "business_name_invalid"
            );
            assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 0);
        }
        let mut disabled = workspace.clone();
        disabled["businesses"] =
            json!([{"name":"REJECT","enabled":false,"policy":"不存在","rules":["MATCH"]}]);
        let (report, config) = compile_fixture(&disabled);
        assert_eq!(report["summary"]["business_groups"], 0);
        assert_eq!(config["rules"], json!(["MATCH,REJECT"]));
    }
    #[test]
    fn business_candidates_exclude_existing_groups_named_for_other_businesses() {
        let mut workspace = simple();
        workspace["groups"]
            .as_array_mut()
            .unwrap()
            .push(new_group("已有业务", "select"));
        workspace["businesses"] = json!([
            {"name":"AI 服务","policy":"聚合","rules":["DOMAIN,ai.example.org"]},
            {"name":"已有业务","policy":"已有业务","rules":["MATCH"]}]);
        let (_, config) = compile_fixture(&workspace);
        let business = array(&config["proxy-groups"])
            .iter()
            .find(|group| text(group, "name") == "AI 服务")
            .unwrap();
        assert_eq!(business["proxies"], json!(["聚合", "DIRECT", "REJECT"]));
        assert_eq!(
            array(&config["proxy-groups"])
                .iter()
                .filter(|group| text(group, "name") == "已有业务")
                .count(),
            1
        );
    }
    #[test]
    fn generated_dependencies_include_provider_dialers_and_respect_group_filters() {
        let mut bundle = Bundle::new();
        bundle.provider(
            "fictional",
            vec![
                json!({"name":"落地","dialer-proxy":"前置"}),
                json!({"name":"入口"}),
            ],
        );
        let mut groups = vec![
            json!({"name":"前置","use":["fictional"],"filter":exact_filter(&["入口".to_owned()])}),
        ];
        assert!(!has_cycle(
            &generated_dependencies(&groups, &bundle).unwrap()
        ));
        groups[0]["filter"] = json!("");
        assert!(has_cycle(
            &generated_dependencies(&groups, &bundle).unwrap()
        ));
        groups[0]["name"] = json!("入口");
        assert_eq!(
            generated_dependencies(&groups, &bundle).unwrap_err(),
            "generated_group_name_collision"
        );
    }
    #[test]
    fn other_region_exclusion_keeps_all_remaining_and_unknown_nodes() {
        let mut workspace = simple();
        let regions = ["JP", "US", "SG", "CA", "BR", "UNKNOWN", ""];
        let proxies: Vec<Value> = (0..123).map(|index| json!({"name":format!("Fictional node {index}"),"type":"socks5","server":"192.0.2.10","port":11000+index})).collect();
        workspace["sources"][0]["payload"]["proxies"] = json!(proxies);
        let mut records = normalize_source(
            &workspace["sources"][0],
            &workspace["sources"][0]["payload"],
            &[],
            &json!({}),
        )
        .unwrap();
        for (index, record) in records.iter_mut().enumerate() {
            record["region"] = json!(regions[index % regions.len()]);
        }
        workspace["records"] = json!(records);
        workspace["groups"][0]["filter"] = json!({"exclude_regions":["JP","US","SG"]});
        let expected: Vec<&Value> = array(&workspace["records"])
            .iter()
            .filter(|record| !["JP", "US", "SG"].contains(&text(record, "region")))
            .collect();
        let matched = matching_nodes(&workspace, &workspace["groups"][0]);
        assert_eq!(matched.len(), expected.len());
        assert!(matched
            .iter()
            .any(|record| text(record, "region") == "UNKNOWN"));
        assert!(matched
            .iter()
            .any(|record| text(record, "region").is_empty()));
        assert!(matched.iter().any(|record| text(record, "region") == "CA"));
        assert!(matched.iter().any(|record| text(record, "region") == "BR"));
        let (report, config) = compile_fixture(&workspace);
        assert_eq!(report["summary"]["nodes"], 123);
        assert_eq!(
            report["summary"]["group_candidates"]["聚合"],
            json!(expected.len())
        );
        assert_eq!(
            config["proxy-groups"][0]["filter"],
            exact_filter(
                &matched
                    .iter()
                    .map(|record| text(record, "name").to_owned())
                    .collect::<Vec<_>>()
            )
        );
        workspace["groups"][0]["filter"]["regions"] = json!(["JP", "CA"]);
        assert!(matching_nodes(&workspace, &workspace["groups"][0])
            .iter()
            .all(|record| text(record, "region") == "CA"));
        for invalid in [json!("JP"), json!(["JP", 1])] {
            workspace["groups"][0]["filter"]["exclude_regions"] = invalid;
            assert!(array(&validate_workspace(&workspace))
                .iter()
                .any(|issue| text(issue, "code") == "node_filter_structure_invalid"));
        }
    }
    fn availability_node() -> Value {
        json!({"id":"mock-landing","region":"JP","connection_hash":"mock-connection","endpoint_hash":"mock-endpoint","proxy":{"name":"模拟落地","type":"socks5","server":"192.0.2.10","port":10010},"verification":{}})
    }
    fn single_proof(record: &Value, passed: bool) -> Value {
        let mut proof = json!({"single":passed,"single_signature":node_signature(record),"single_checked_at":1});
        if passed {
            proof["exit_region"] = json!("JP");
            proof["single_route_evidence"] = json!("isolated_complete_path");
        }
        proof
    }
    fn chain_proof(record: &Value, front: &Value, passed: bool) -> Value {
        let mut proof = json!({"passed":passed,"front_signature":node_signature(front),"landing_signature":node_signature(record),"checked_at":1});
        if passed {
            proof["exit_region"] = json!("JP");
            proof["route_evidence"] = json!("isolated_complete_path");
        }
        proof
    }
    fn chain_scope_workspace() -> Value {
        let mut workspace = simple();
        let mut front_a = new_group("前置甲", "select");
        front_a["mode"] = json!("fixed");
        front_a["node_ids"] = json!([workspace["records"][1]["id"]]);
        let mut front_b = new_group("前置乙", "select");
        front_b["mode"] = json!("fixed");
        front_b["node_ids"] = json!([workspace["records"][2]["id"]]);
        let mut both = new_group("两个前置", "select");
        both["mode"] = json!("fixed");
        both["node_ids"] = json!([workspace["records"][1]["id"], workspace["records"][2]["id"]]);
        for front in [front_a, front_b, both] {
            workspace["groups"].as_array_mut().unwrap().push(front);
        }
        for front in ["前置甲", "前置乙", "两个前置"] {
            let mut group = new_group(&format!("{front}链式"), "select");
            group["connection"] = json!("chain");
            group["front"] = json!(front);
            group["filter"]["regions"] = json!(["JP"]);
            group["filter"]["availability"] = json!("passed");
            workspace["groups"].as_array_mut().unwrap().push(group);
        }
        let front_a = text(&workspace["records"][1], "id").to_owned();
        let front_b = text(&workspace["records"][2], "id").to_owned();
        workspace["records"][0]["verification"] = json!({"chain":false,"chain_compatible":false,"chain_probe_status":"failed","chain_paths":{}});
        workspace["records"][0]["verification"]["chain_paths"][front_a] =
            chain_proof(&workspace["records"][0], &workspace["records"][1], true);
        workspace["records"][0]["verification"]["chain_paths"][front_b] =
            chain_proof(&workspace["records"][0], &workspace["records"][2], false);
        workspace
    }
    fn unmeasured_chain_workspace() -> Value {
        let mut workspace = simple();
        let mut automatic = new_group("前置自动", "url-test");
        automatic["hidden"] = json!(true);
        let mut front = new_group("前置选择", "select");
        front["mode"] = json!("fixed");
        front["references"] = json!(["前置自动"]);
        front["default"] = json!("前置自动");
        let mut automatic_landing = new_group("日本落地自动", "url-test");
        automatic_landing["connection"] = json!("chain");
        automatic_landing["front"] = json!("前置选择");
        automatic_landing["filter"]["regions"] = json!(["JP"]);
        let mut landing = automatic_landing.clone();
        landing["id"] = json!("manual-landing");
        landing["name"] = json!("日本落地");
        landing["type"] = json!("select");
        landing["references"] = json!(["日本落地自动"]);
        workspace["groups"].as_array_mut().unwrap().extend([
            automatic,
            front,
            automatic_landing,
            landing,
        ]);
        workspace
    }
    #[test]
    fn all_landing_groups_export_unmeasured_candidates_without_changing_evidence() {
        let workspace = unmeasured_chain_workspace();
        let before = workspace.clone();
        let automatic = matching_nodes(&workspace, &workspace["groups"][3]);
        let manual = matching_nodes(&workspace, &workspace["groups"][4]);
        assert_eq!(automatic, manual);
        assert_eq!(manual.len(), 1);
        assert_eq!(availability(&manual[0], "chain"), "unmeasured");
        let (report, config) = compile_fixture(&workspace);
        assert_eq!(report["summary"]["custom_chain_instances"], 2);
        for name in ["日本落地", "日本落地自动"] {
            assert_eq!(report["summary"]["group_candidates"][name], if name == "日本落地" { 2 } else { 1 });
            let group = array(&config["proxy-groups"])
                .iter()
                .find(|group| group["name"] == name)
                .unwrap();
            assert_eq!(array(&group["use"]).len(), 1);
        }
        assert_eq!(workspace, before);
    }
    #[test]
    fn passed_landing_requires_current_complete_evidence_for_every_effective_front() {
        let mut workspace = unmeasured_chain_workspace();
        workspace["groups"][3]["filter"]["availability"] = json!("passed");
        assert!(matching_nodes(&workspace, &workspace["groups"][3]).is_empty());
        let landing = workspace["records"][0].clone();
        for index in [1, 2] {
            let front = workspace["records"][index].clone();
            let id = text(&front, "id").to_owned();
            workspace["records"][0]["verification"]["chain_paths"][id] =
                chain_proof(&landing, &front, true);
        }
        let current = workspace.clone();
        assert_eq!(matching_nodes(&workspace, &workspace["groups"][3]).len(), 1);
        let front_id = text(&workspace["records"][1], "id").to_owned();
        for key in ["front_signature", "landing_signature", "checked_at", "route_evidence", "exit_region"] {
            let mut incomplete = current.clone();
            incomplete["records"][0]["verification"]["chain_paths"][&front_id]
                .as_object_mut().unwrap().remove(key);
            assert!(matching_nodes(&incomplete, &incomplete["groups"][3]).is_empty(), "{key}");
            assert_eq!(matching_nodes(&incomplete, &incomplete["groups"][4]).len(), 1);
        }
        workspace["records"][0]["verification"]["chain_paths"][&front_id]["exit_region"] = json!("US");
        assert!(matching_nodes(&workspace, &workspace["groups"][3]).is_empty());
        workspace = current.clone();
        workspace["records"][1]["proxy"]["port"] = json!(10090);
        assert!(matching_nodes(&workspace, &workspace["groups"][3]).is_empty());
        workspace = current;
        workspace["records"][0]["proxy"]["port"] = json!(10091);
        assert!(matching_nodes(&workspace, &workspace["groups"][3]).is_empty());
        assert_eq!(matching_nodes(&workspace, &workspace["groups"][4]).len(), 1);
    }
    #[test]
    fn all_landing_keeps_disabled_native_unknown_and_unsafe_fronts_out() {
        let workspace = unmeasured_chain_workspace();
        let landing_id = text(&workspace["records"][0], "id").to_owned();
        for change in [json!({"chain":false}), json!({"region":"UNKNOWN"}), json!({"region":"XX"}), json!({"region":"ZZ"})] {
            let mut changed = workspace.clone();
            changed["overrides"][&landing_id] = change;
            changed["groups"][4]["mode"] = json!("fixed");
            changed["groups"][4]["node_ids"] = json!([landing_id]);
            assert!(matching_nodes(&changed, &changed["groups"][4]).is_empty());
        }
        for key in ["inherited_dialer", "chain"] {
            let mut changed = workspace.clone();
            changed["records"][0][key] = json!(key == "inherited_dialer");
            assert!(matching_nodes(&changed, &changed["groups"][4]).is_empty());
        }
        let mut native = workspace.clone();
        native["records"][0]["proxy"]["dialer-proxy"] = json!("原生前置");
        assert!(matching_nodes(&native, &native["groups"][4]).is_empty());
        for front in ["DIRECT", "missing-front"] {
            let mut changed = workspace.clone();
            changed["groups"][4]["front"] = json!(front);
            assert!(matching_nodes(&changed, &changed["groups"][4]).is_empty());
        }
        let mut empty = workspace.clone();
        empty["groups"][1]["mode"] = json!("fixed");
        empty["groups"][1]["node_ids"] = json!([]);
        assert!(matching_nodes(&empty, &empty["groups"][4]).is_empty());
        let mut cycle = workspace.clone();
        cycle["groups"][1]["references"] = json!(["前置选择"]);
        assert!(matching_nodes(&cycle, &cycle["groups"][4]).is_empty());
        let mut manual = workspace.clone();
        manual["groups"][4]["front"] = json!(landing_id);
        assert!(matching_nodes(&manual, &manual["groups"][4]).is_empty());
        let mut same_endpoint = workspace.clone();
        same_endpoint["groups"][4]["front"] = same_endpoint["records"][1]["id"].clone();
        same_endpoint["records"][1]["endpoint_hash"] = same_endpoint["records"][0]["endpoint_hash"].clone();
        assert!(matching_nodes(&same_endpoint, &same_endpoint["groups"][4]).is_empty());
        let mut automatic = workspace.clone();
        automatic["records"][1]["endpoint_hash"] = automatic["records"][0]["endpoint_hash"].clone();
        assert_eq!(matching_nodes(&automatic, &automatic["groups"][4]).len(), 1);
        automatic["records"][2]["endpoint_hash"] = automatic["records"][0]["endpoint_hash"].clone();
        assert!(matching_nodes(&automatic, &automatic["groups"][4]).is_empty());
        let mut disabled_front = workspace;
        let front_id = text(&disabled_front["records"][1], "id").to_owned();
        disabled_front["groups"][4]["front"] = json!(front_id);
        disabled_front["overrides"][front_id] = json!({"front":false});
        assert!(matching_nodes(&disabled_front, &disabled_front["groups"][4]).is_empty());
    }
    #[test]
    fn filtered_front_helper_keeps_default_automatic_strategy_and_excludes_same_endpoint() {
        for typ in ["url-test", "fallback", "load-balance"] {
            let mut workspace = unmeasured_chain_workspace();
            workspace["groups"][1]["type"] = json!(typ);
            workspace["groups"][1]["test_url"] = json!("https://probe.example.invalid/test");
            workspace["groups"][1]["strategy"] = json!("round-robin");
            let root = tempfile::tempdir().unwrap();
            compile_workspace(&workspace, root.path(), "mihomo").unwrap();
            let config: Value = serde_yaml::from_str(
                &fs::read_to_string(root.path().join("Proxy Config.yaml")).unwrap(),
            ).unwrap();
            let helpers: Vec<&Value> = array(&config["proxy-groups"]).iter()
                .filter(|group| text(group,"name").starts_with("链式前置 · ")).collect();
            assert_eq!(helpers.len(), 1);
            let helper = helpers[0];
            assert_eq!(helper["type"], typ);
            assert_eq!(helper["url"], "https://probe.example.invalid/test");
            if typ == "load-balance" { assert_eq!(helper["strategy"], "round-robin"); }
            let pattern = Regex::new(text(helper,"filter")).unwrap();
            assert!(!pattern.is_match(text(&workspace["records"][0], "name")));
            for index in [1,2] { assert!(pattern.is_match(text(&workspace["records"][index], "name"))); }
            for (key, provider) in config["proxy-providers"].as_object().unwrap() {
                if !key.starts_with("chain-") { continue; }
                let payload: Value = serde_yaml::from_str(
                    &fs::read_to_string(root.path().join(text(provider,"path"))).unwrap(),
                ).unwrap();
                assert_eq!(array(&payload["proxies"]).len(), 1);
                assert_eq!(payload["proxies"][0]["dialer-proxy"], helper["name"]);
            }
        }
    }
    #[test]
    fn mixed_automatic_front_pool_never_dials_disabled_nodes() {
        for availability in ["all", "passed", "unmeasured"] {
            let mut workspace = unmeasured_chain_workspace();
            workspace["groups"][1]["filter"]["regions"] = json!(["US", "SG"]);
            workspace["groups"][3]["filter"]["availability"] = json!(availability);
            let disabled_id = text(&workspace["records"][1], "id").to_owned();
            workspace["overrides"][disabled_id] = json!({"front":false});
            if availability == "passed" {
                let landing = workspace["records"][0].clone();
                let front = workspace["records"][2].clone();
                let front_id = text(&front, "id").to_owned();
                workspace["records"][0]["verification"]["chain_paths"][front_id] =
                    chain_proof(&landing, &front, true);
            }
            assert_eq!(matching_nodes(&workspace, &workspace["groups"][3]).len(), 1);
            let root = tempfile::tempdir().unwrap();
            compile_workspace(&workspace, root.path(), "mihomo").unwrap();
            let config: Value = serde_yaml::from_str(
                &fs::read_to_string(root.path().join("Proxy Config.yaml")).unwrap(),
            ).unwrap();
            let helper = array(&config["proxy-groups"]).iter()
                .find(|group| text(group,"name").starts_with("链式前置 · ")).unwrap();
            assert_eq!(helper["type"], "url-test");
            let pattern = Regex::new(text(helper,"filter")).unwrap();
            assert!(!pattern.is_match(text(&workspace["records"][1],"name")));
            assert!(pattern.is_match(text(&workspace["records"][2],"name")));
            for (key, provider) in config["proxy-providers"].as_object().unwrap() {
                if !key.starts_with("chain-") { continue; }
                let payload: Value = serde_yaml::from_str(
                    &fs::read_to_string(root.path().join(text(provider,"path"))).unwrap(),
                ).unwrap();
                assert_eq!(payload["proxies"][0]["dialer-proxy"], helper["name"]);
            }
        }
    }
    #[test]
    fn mixed_manual_front_pool_is_rejected_without_shrinking_its_choices() {
        let mut workspace = unmeasured_chain_workspace();
        workspace["groups"][1]["type"] = json!("select");
        workspace["groups"][1]["filter"]["regions"] = json!(["US", "SG"]);
        let disabled_id = text(&workspace["records"][1], "id").to_owned();
        workspace["overrides"][disabled_id] = json!({"front":false});
        assert!(!front_uses_automatic_selection(&workspace,"前置选择"));
        for index in [3,4] {
            assert!(matching_nodes(&workspace, &workspace["groups"][index]).is_empty());
        }
        let (report, config) = compile_fixture(&workspace);
        assert_eq!(report["summary"]["custom_chain_instances"], 0);
        let original = array(&config["proxy-groups"]).iter()
            .find(|group| group["name"] == "前置自动").unwrap();
        let pattern = Regex::new(text(original,"filter")).unwrap();
        assert!(pattern.is_match(text(&workspace["records"][1],"name")));
        assert!(pattern.is_match(text(&workspace["records"][2],"name")));
        assert!(!array(&config["proxy-groups"]).iter()
            .any(|group| text(group,"name").starts_with("链式前置 · ")));
    }
    #[test]
    fn filtered_front_helper_defaults_an_explicitly_empty_test_url() {
        let mut workspace = unmeasured_chain_workspace();
        workspace["groups"][1]["test_url"] = json!("");
        let (_, config) = compile_fixture(&workspace);
        for name in ["前置自动", "链式前置 · "] {
            let group = array(&config["proxy-groups"]).iter()
                .find(|group| text(group,"name").starts_with(name)).unwrap();
            assert_eq!(group["url"], TEST_URL);
        }
    }
    #[test]
    fn explicit_unmeasured_precedes_boolean_and_path_results() {
        let mut record = availability_node();
        let front =
            json!({"id":"mock-front","proxy":{"type":"socks5","server":"192.0.2.20","port":10020}});
        for passed in [true, false] {
            record["verification"] = json!({"chain":passed,"chain_compatible":passed,"chain_probe_status":"unmeasured","chain_paths":{"mock-front":chain_proof(&record,&front,passed)}});
            assert_eq!(availability(&record, "chain"), "unmeasured");
        }
        record["verification"]["chain_probe_status"] = Value::Null;
        record["verification"]["chain_compatible"] = json!({"passed":false,"status":"unmeasured"});
        assert_eq!(availability(&record, "chain"), "unmeasured");
        record["verification"] = single_proof(&record, true);
        record["verification"]["single_status"] = json!("unmeasured");
        assert_eq!(availability(&record, "single"), "unmeasured");
    }
    #[test]
    fn single_availability_requires_current_complete_evidence() {
        let mut record = availability_node();
        for passed in [true, false] {
            record["verification"] = json!({"single":passed});
            assert_eq!(availability(&record, "single"), "unmeasured");
        }
        record["verification"] = single_proof(&record, false);
        assert_eq!(availability(&record, "single"), "failed");
        assert!(record["verification"].get("exit_region").is_none());
        record["verification"] = single_proof(&record, true);
        assert_eq!(availability(&record, "single"), "passed");
        for key in [
            "single_signature",
            "single_checked_at",
            "single_route_evidence",
            "exit_region",
        ] {
            let mut incomplete = record.clone();
            incomplete["verification"]
                .as_object_mut()
                .unwrap()
                .remove(key);
            assert_eq!(availability(&incomplete, "single"), "unmeasured", "{key}");
        }
        record["proxy"]["port"] = json!(10011);
        assert_eq!(availability(&record, "single"), "unmeasured");
    }
    #[test]
    fn manual_region_changes_preserve_actual_exit_and_reject_old_qualification() {
        let mut record = availability_node();
        record["verification"] = single_proof(&record, true);
        assert_eq!(availability(&record, "single"), "passed");
        record["region"] = json!("US");
        assert_eq!(availability(&record, "single"), "failed");
        assert_eq!(record["verification"]["exit_region"], "JP");
        record["region"] = json!("JP");
        assert_eq!(availability(&record, "single"), "passed");
    }
    #[test]
    fn chain_false_without_current_failure_is_unmeasured() {
        let mut record = availability_node();
        let front = json!({"id":"mock-front"});
        record["verification"] =
            json!({"chain":false,"chain_compatible":false,"chain_probe_status":"failed"});
        assert_eq!(availability(&record, "chain"), "unmeasured");
        record["verification"]["chain_paths"] =
            json!({"mock-front":chain_proof(&record,&front,true)});
        assert_eq!(availability(&record, "chain"), "unmeasured");
        record["verification"]["chain_paths"] =
            json!({"mock-front":chain_proof(&record,&front,false)});
        assert_eq!(availability(&record, "chain"), "failed");
        assert!(record["verification"]["chain_paths"]["mock-front"]
            .get("exit_region")
            .is_none());
        record["proxy"]["port"] = json!(10011);
        assert_eq!(availability(&record, "chain"), "unmeasured");
    }
    #[test]
    fn chain_availability_checks_complete_path_signature_and_actual_exit() {
        let mut record = availability_node();
        let front = json!({"id":"mock-front"});
        record["verification"] = json!({"chain":true,"chain_compatible":true,"chain_probe_status":"passed","chain_exit_region":"JP","chain_paths":{"mock-front":chain_proof(&record,&front,true)}});
        assert_eq!(availability(&record, "chain"), "passed");
        for key in [
            "landing_signature",
            "front_signature",
            "checked_at",
            "route_evidence",
            "exit_region",
        ] {
            let mut incomplete = record.clone();
            incomplete["verification"]["chain_paths"]["mock-front"]
                .as_object_mut()
                .unwrap()
                .remove(key);
            assert_eq!(availability(&incomplete, "chain"), "unmeasured", "{key}");
        }
        record["region"] = json!("US");
        assert_eq!(availability(&record, "chain"), "failed");
        assert_eq!(
            record["verification"]["chain_paths"]["mock-front"]["exit_region"],
            "JP"
        );
        record["region"] = json!("JP");
        record["proxy"]["port"] = json!(10011);
        assert_eq!(availability(&record, "chain"), "unmeasured");
    }
    #[test]
    fn availability_rejects_unknown_and_nonstandard_exit_codes() {
        for region in ["", "UNKNOWN", "XX", "ZZ", "jp", "Japan"] {
            let mut record = availability_node();
            record["region"] = json!(region);
            record["verification"] = single_proof(&record, true);
            record["verification"]["exit_region"] = json!(region);
            assert_ne!(availability(&record, "single"), "passed", "{region}");
            let front = json!({"id":"mock-front"});
            let mut proof = chain_proof(&record, &front, true);
            proof["exit_region"] = json!(region);
            record["verification"] = json!({"chain":true,"chain_paths":{"mock-front":proof}});
            assert_ne!(availability(&record, "chain"), "passed", "{region}");
        }
    }
    #[test]
    fn connection_evidence_never_authenticates_a_different_connection() {
        let mut record = availability_node();
        record["verification"] = single_proof(&record, true);
        record["verification"]["native_chain"] = json!(true);
        record["verification"]["chain"] = json!(true);
        assert_eq!(availability(&record, "single"), "passed");
        assert_eq!(availability(&record, "native"), "unmeasured");
        assert_eq!(availability(&record, "chain"), "unmeasured");
        record["verification"]["native"] = json!({"passed":true,"signature":node_signature(&record),"checked_at":1,"route_evidence":"isolated_complete_path","exit_region":"JP"});
        assert_eq!(availability(&record, "native"), "passed");
        record["verification"]["native_status"] = json!("unmeasured");
        assert_eq!(availability(&record, "native"), "unmeasured");
        assert_eq!(availability(&record, "single"), "passed");
    }
    #[test]
    fn legacy_availability_requires_current_full_path_evidence() {
        let mut record = availability_node();
        record["verification"] = json!({"chain":true,"chain_compatible":true,"chain_front_id":"mock-front","chain_front_signature":"mock-front-signature","chain_landing_signature":node_signature(&record),"chain_exit_region":"JP"});
        assert_eq!(availability(&record, "chain"), "unmeasured");
        record["verification"]["chain_checked_at"] = json!(1);
        record["verification"]["chain_route_evidence"] = json!("isolated_complete_path");
        assert_eq!(availability(&record, "chain"), "passed");
        record["proxy"]["port"] = json!(10011);
        assert_eq!(availability(&record, "chain"), "unmeasured");
    }
    #[test]
    fn cached_filter_uses_effective_region_without_rewriting_exit() {
        let mut workspace = simple();
        workspace["records"][0]["verification"] = single_proof(&workspace["records"][0], true);
        workspace["groups"][0]["filter"]["availability"] = json!("passed");
        assert_eq!(matching_nodes(&workspace, &workspace["groups"][0]).len(), 1);
        let id = text(&workspace["records"][0], "id").to_owned();
        workspace["overrides"][&id] = json!({"region":"US"});
        assert!(matching_nodes(&workspace, &workspace["groups"][0]).is_empty());
        workspace["groups"][0]["filter"]["availability"] = json!("failed");
        assert_eq!(matching_nodes(&workspace, &workspace["groups"][0]).len(), 1);
        assert_eq!(workspace["records"][0]["region"], "JP");
        assert_eq!(workspace["records"][0]["verification"]["exit_region"], "JP");
    }
    #[test]
    fn latest_pool_success_is_not_overridden_by_other_historical_failures() {
        let mut record = availability_node();
        let front_a = json!({"id":"mock-front-a"});
        let front_b = json!({"id":"mock-front-b"});
        record["verification"] = json!({"chain":true,"chain_compatible":true,"chain_probe_status":"passed","chain_exit_region":"JP","chain_paths":{"mock-front-a":chain_proof(&record,&front_a,true),"mock-front-b":chain_proof(&record,&front_b,false)}});
        assert_eq!(availability(&record, "chain"), "passed");
        record["region"] = json!("US");
        record["verification"]["chain_paths"]["mock-front-b"] =
            chain_proof(&record, &front_b, true);
        record["verification"]["chain_paths"]["mock-front-b"]["exit_region"] = json!("US");
        assert_eq!(availability(&record, "chain"), "failed");
        assert_eq!(record["verification"]["chain_exit_region"], "JP");
        record["proxy"]["port"] = json!(10011);
        assert_eq!(availability(&record, "chain"), "unmeasured");
    }
    #[test]
    fn chain_groups_use_their_own_front_evidence_instead_of_last_pool_status() {
        let mut workspace = chain_scope_workspace();
        assert_eq!(availability(&workspace["records"][0], "chain"), "failed");
        let preview = preview_groups(&workspace);
        assert_eq!(preview[4]["matched_count"], 1);
        assert_eq!(preview[4]["count"], 1);
        assert_eq!(preview[5]["matched_count"], 0);
        assert_eq!(preview[6]["matched_count"], 0);
        assert_eq!(matching_nodes(&workspace, &workspace["groups"][4]).len(), 1);
        assert!(matching_nodes(&workspace, &workspace["groups"][5]).is_empty());
        let front_b = text(&workspace["records"][2], "id").to_owned();
        workspace["records"][0]["verification"]["chain_paths"]
            .as_object_mut()
            .unwrap()
            .remove(&front_b);
        workspace["records"][0]["verification"]["chain_probe_status"] = json!("unmeasured");
        assert_eq!(
            availability(&workspace["records"][0], "chain"),
            "unmeasured"
        );
        assert_eq!(preview_groups(&workspace)[4]["count"], 1);
        assert_eq!(matching_nodes(&workspace, &workspace["groups"][4]).len(), 1);
        workspace["records"][1]["proxy"]["port"] = json!(10020);
        assert_eq!(preview_groups(&workspace)[4]["matched_count"], 0);
        assert!(matching_nodes(&workspace, &workspace["groups"][4]).is_empty());
    }
    #[test]
    fn chain_group_missing_path_precedes_failures_and_fixed_ids_are_retained() {
        let mut workspace = chain_scope_workspace();
        workspace["groups"][6]["filter"]["availability"] = json!("failed");
        assert_eq!(preview_groups(&workspace)[6]["matched_count"], 1);
        assert_eq!(preview_groups(&workspace)[6]["count"], 1);
        let front_a = text(&workspace["records"][1], "id").to_owned();
        workspace["records"][0]["verification"]["chain_paths"]
            .as_object_mut()
            .unwrap()
            .remove(&front_a);
        assert_eq!(preview_groups(&workspace)[6]["matched_count"], 0);
        workspace["groups"][6]["filter"]["availability"] = json!("unmeasured");
        assert_eq!(preview_groups(&workspace)[6]["matched_count"], 1);
        assert_eq!(preview_groups(&workspace)[6]["count"], 1);
        assert_eq!(matching_nodes(&workspace, &workspace["groups"][6]).len(), 1);
        let id = workspace["records"][0]["id"].clone();
        workspace["groups"][4]["mode"] = json!("fixed");
        workspace["groups"][4]["node_ids"] = json!([id]);
        assert_eq!(matching_nodes(&workspace, &workspace["groups"][4]).len(), 1);
        assert_eq!(preview_groups(&workspace)[4]["matched_count"], 1);
        assert_eq!(preview_groups(&workspace)[4]["count"], 1);
        assert_eq!(workspace["groups"][4]["node_ids"], json!([id]));
        workspace["records"][0]["proxy"]["port"] = json!(10021);
        assert_eq!(preview_groups(&workspace)[6]["matched_count"], 1);
    }
    #[test]
    fn fixed_dynamic_update_and_disabled_source() {
        let mut workspace = simple();
        let id = workspace["records"][0]["id"].clone();
        let mut fixed = new_group("固定", "select");
        fixed["mode"] = json!("fixed");
        fixed["node_ids"] = json!([id]);
        workspace["sources"][0]["payload"]["proxies"]
            .as_array_mut()
            .unwrap()
            .push(json!({"name":"日本新增","type":"socks5","server":"192.0.2.4","port":10004}));
        workspace["records"] = json!(normalize_source(
            &workspace["sources"][0],
            &workspace["sources"][0]["payload"],
            array(&workspace["records"]),
            &json!({})
        )
        .unwrap());
        assert_eq!(matching_nodes(&workspace, &fixed).len(), 1);
        assert_eq!(matching_nodes(&workspace, &workspace["groups"][0]).len(), 4);
        workspace["sources"][0]["enabled"] = json!(false);
        assert!(matching_nodes(&workspace, &fixed).is_empty());
    }
    #[test]
    fn cycles_and_rule_priority_conflict() {
        let mut workspace = simple();
        workspace["groups"][0]["references"] = json!(["聚合"]);
        assert!(array(&validate_workspace(&workspace))
            .iter()
            .any(|issue| text(issue, "code") == "group_reference_cycle"));
        workspace["groups"][0]["references"] = json!([]);
        workspace["businesses"] = json!([{"name":"A","policy":"聚合","rules":["DOMAIN-SUFFIX,example.org"]},{"name":"B","policy":"DIRECT","rules":["DOMAIN-SUFFIX,example.org"]},{"name":"结束","policy":"REJECT","rules":["MATCH"]},{"name":"迟到","policy":"DIRECT","rules":["DOMAIN,example.net"]}]);
        let issues = validate_workspace(&workspace);
        assert!(array(&issues)
            .iter()
            .any(|issue| text(issue, "code") == "rule_policy_conflict"));
        assert!(array(&issues)
            .iter()
            .any(|issue| text(issue, "code") == "rule_after_match"));
    }
    #[test]
    fn portable_bundle_concrete_targets_and_summary_privacy() {
        let mut workspace = simple();
        let record_name = workspace["records"][0]["name"].clone();
        workspace["groups"][0]["references"] = json!([record_name]);
        workspace["businesses"][0]["policy"] = record_name;
        workspace["sources"][0]["url"] = json!("https://invalid.example/fictional-secret");
        let dir = tempfile::tempdir().unwrap();
        let report = compile_workspace(&workspace, dir.path(), "mihomo").unwrap();
        assert!(!report.to_string().contains("192.0.2."));
        assert!(!report.to_string().contains("fictional-secret"));
        let config: Value = serde_yaml::from_str(
            &fs::read_to_string(dir.path().join("Proxy Config.yaml")).unwrap(),
        )
        .unwrap();
        assert!(config.get("proxies").is_none());
        let fixed_selector = array(&config["proxy-groups"])
            .iter()
            .find(|group| text(group, "name").starts_with("固定节点 · "))
            .unwrap();
        assert_eq!(fixed_selector["hidden"], true);
        let business = array(&config["proxy-groups"])
            .iter()
            .find(|group| text(group, "name") == "其他流量")
            .unwrap();
        assert_eq!(business["hidden"], false);
        assert_eq!(business["proxies"][0], fixed_selector["name"]);
        assert_eq!(config["rules"], json!(["MATCH,其他流量"]));
        assert!(text(
            &config["proxy-providers"]
                .as_object()
                .unwrap()
                .values()
                .next()
                .unwrap(),
            "path"
        )
        .starts_with("./providers/"));
    }
    #[test]
    fn demo_all_regions_keep_candidates_while_passed_rechecks_signatures() {
        let mut workspace = demo_workspace();
        let dir = tempfile::tempdir().unwrap();
        let report = compile_workspace(&workspace, dir.path(), "verge").unwrap();
        assert_eq!(report["summary"]["custom_chain_instances"], 12);
        let config: Value = serde_yaml::from_str(
            &fs::read_to_string(dir.path().join("Proxy Config.yaml")).unwrap(),
        )
        .unwrap();
        let front = array(&config["proxy-groups"])
            .iter()
            .find(|group| text(group, "name") == "前置节点选择")
            .unwrap();
        assert_eq!(front["type"], "select");
        assert_eq!(front["default-selected"], "前置自动选择");
        workspace["records"][0]["proxy"]["port"] = json!(11111);
        for group in array(&preview_groups(&workspace)).iter()
            .filter(|group| text(group,"connection") == "chain") {
            assert_eq!(group["count"], report["summary"]["group_candidates"][text(group,"name")]);
        }
        for group in workspace["groups"].as_array_mut().unwrap()
            .iter_mut().filter(|group| group["connection"] == "chain") {
            group["filter"]["availability"] = json!("passed");
        }
        let preview = preview_groups(&workspace);
        assert!(array(&preview)
            .iter()
            .filter(|group| text(group, "connection") == "chain")
            .all(|group| group["count"].as_u64().unwrap() < 3));
    }
    #[test]
    fn automatic_front_selector_uses_saved_default_and_keeps_manual_distinct() {
        let mut workspace = demo_workspace();
        assert!(front_uses_automatic_selection(&workspace, "前置节点选择"));
        let group = workspace["groups"]
            .as_array_mut()
            .unwrap()
            .iter_mut()
            .find(|group| group["name"] == "前置节点选择")
            .unwrap();
        group["default"] = json!("fixed-front-node");
        assert!(!front_uses_automatic_selection(&workspace, "前置节点选择"));
        let group = workspace["groups"]
            .as_array_mut()
            .unwrap()
            .iter_mut()
            .find(|group| group["name"] == "前置节点选择")
            .unwrap();
        group["default"] = json!("前置节点选择");
        group["references"] = json!(["前置节点选择"]);
        assert!(!front_uses_automatic_selection(&workspace, "前置节点选择"));
    }
    #[test]
    fn ordered_candidates_and_no_resolve_rule() {
        let mut workspace = simple();
        let names = strings(&json!([
            workspace["records"][2]["name"],
            workspace["records"][0]["name"]
        ]));
        workspace["groups"][0]["candidate_order"] = json!(names);
        workspace["businesses"] = json!([{"name":"内网","policy":"DIRECT","rules":["IP-CIDR,192.0.2.0/24,no-resolve"]},{"name":"其他","policy":"聚合","rules":["MATCH"]}]);
        let dir = tempfile::tempdir().unwrap();
        compile_workspace(&workspace, dir.path(), "mihomo").unwrap();
        let config: Value = serde_yaml::from_str(
            &fs::read_to_string(dir.path().join("Proxy Config.yaml")).unwrap(),
        )
        .unwrap();
        assert!(config["proxy-groups"][0]["proxies"][0]
            .as_str()
            .unwrap()
            .contains("新加坡一"));
        assert_eq!(config["rules"][0], "IP-CIDR,192.0.2.0/24,内网,no-resolve");
    }
    #[test]
    fn native_source_front_not_replaced() {
        let mut workspace = simple();
        workspace["sources"][0]["payload"]["proxies"][1]["dialer-proxy"] = json!("源前置");
        workspace["sources"][0]["payload"]["proxy-groups"] =
            json!([{"name":"源前置","type":"select","proxies":["日本一","DIRECT"]}]);
        workspace["records"] = json!(normalize_source(
            &workspace["sources"][0],
            &workspace["sources"][0]["payload"],
            &[],
            &json!({})
        )
        .unwrap());
        let mut native = new_group("原生", "select");
        native["connection"] = json!("native");
        workspace["groups"].as_array_mut().unwrap().push(native);
        let dir = tempfile::tempdir().unwrap();
        let report = compile_workspace(&workspace, dir.path(), "mihomo").unwrap();
        assert_eq!(report["summary"]["native_nodes"], 1);
        assert_eq!(report["summary"]["custom_chain_instances"], 0);
        let config: Value = serde_yaml::from_str(
            &fs::read_to_string(dir.path().join("Proxy Config.yaml")).unwrap(),
        )
        .unwrap();
        let user_names: HashSet<&str> = array(&workspace["groups"])
            .iter()
            .map(|group| text(group, "name"))
            .collect();
        assert!(array(&config["proxy-groups"])
            .iter()
            .filter(|group| !user_names.contains(text(group, "name"))
                && text(group, "name") != "其他流量")
            .all(|group| group["hidden"] == true));
        assert_eq!(report["summary"]["visible_groups"], user_names.len() + 1);
    }
    #[test]
    fn fixed_deleted_ids_retained_and_empty_reject() {
        let mut workspace = simple();
        let id = workspace["records"][0]["id"].clone();
        workspace["groups"][0]["mode"] = json!("fixed");
        workspace["groups"][0]["node_ids"] = json!([id]);
        workspace["records"].as_array_mut().unwrap().remove(0);
        let issues = validate_workspace(&workspace);
        assert!(array(&issues)
            .iter()
            .any(|issue| text(issue, "code") == "fixed_nodes_missing"));
        let dir = tempfile::tempdir().unwrap();
        compile_workspace(&workspace, dir.path(), "mihomo").unwrap();
        let config: Value = serde_yaml::from_str(
            &fs::read_to_string(dir.path().join("Proxy Config.yaml")).unwrap(),
        )
        .unwrap();
        assert_eq!(config["proxy-groups"][0]["proxies"], json!(["REJECT"]));
        assert_eq!(workspace["groups"][0]["node_ids"], json!([id]));
    }
    #[test]
    fn manual_name_same_as_identity_concrete_business() {
        let mut workspace = simple();
        let id = text(&workspace["records"][0], "id").to_owned();
        workspace["overrides"][&id] = json!({"name":"我的日本出口","region":"JP"});
        workspace["records"] = json!(normalize_source(
            &workspace["sources"][0],
            &workspace["sources"][0]["payload"],
            array(&workspace["records"]),
            &workspace["overrides"]
        )
        .unwrap());
        workspace["businesses"][0]["policy"] = workspace["records"][0]["name"].clone();
        let dir = tempfile::tempdir().unwrap();
        let report = compile_workspace(&workspace, dir.path(), "mihomo").unwrap();
        assert_eq!(report["structural_validation"], true);
    }
    #[test]
    fn same_names_across_sources_and_invalid_refs() {
        let mut workspace = simple();
        let mut source = workspace["sources"][0].clone();
        source["id"] = json!("b");
        source["name"] = json!("模拟乙");
        let records = normalize_source(&source, &source["payload"], &[], &json!({})).unwrap();
        workspace["sources"].as_array_mut().unwrap().push(source);
        workspace["records"].as_array_mut().unwrap().extend(records);
        let nodes = matching_nodes(&workspace, &workspace["groups"][0]);
        assert_eq!(nodes.len(), 6);
        assert_eq!(
            nodes
                .iter()
                .map(|node| text(node, "name"))
                .collect::<HashSet<_>>()
                .len(),
            6
        );
        workspace["groups"][0]["references"] = json!(["不存在"]);
        assert!(array(&validate_workspace(&workspace))
            .iter()
            .any(|issue| text(issue, "code") == "group_reference_invalid"));
    }
    #[test]
    fn line_and_protocol_filters_do_not_verify_attributes() {
        let mut workspace = simple();
        workspace["records"][0]["attributes"] = json!([{"value":"住宅专线","verified":false}]);
        workspace["groups"][0]["filter"] =
            json!({"regions":["JP"],"protocols":["SOCKS5"],"line":"住宅"});
        let nodes = matching_nodes(&workspace, &workspace["groups"][0]);
        assert_eq!(nodes.len(), 1);
        assert_eq!(nodes[0]["attributes"][0]["verified"], false);
    }
    #[test]
    fn native_unresolved_never_becomes_single() {
        let mut workspace = simple();
        workspace["sources"][0]["payload"]["proxies"][0]["dialer-proxy"] = json!("不存在");
        workspace["records"] = json!(normalize_source(
            &workspace["sources"][0],
            &workspace["sources"][0]["payload"],
            &[],
            &json!({})
        )
        .unwrap());
        let dir = tempfile::tempdir().unwrap();
        let report = compile_workspace(&workspace, dir.path(), "mihomo").unwrap();
        assert_eq!(report["summary"]["native_rejected"], 1);
        assert_eq!(report["summary"]["group_candidates"]["聚合"], 2);
        assert!(array(&report["warnings"])
            .iter()
            .any(|issue| text(issue, "code") == "native_reference_unresolved"));
    }
    #[test]
    fn chain_front_direct_and_single_reference_rejected() {
        let mut workspace = demo_workspace();
        let index = array(&workspace["groups"])
            .iter()
            .position(|group| text(group, "connection") == "chain")
            .unwrap();
        workspace["groups"][index]["references"] = json!(["日本"]);
        workspace["groups"][index]["front"] = json!("DIRECT");
        let issues = validate_workspace(&workspace);
        assert!(array(&issues)
            .iter()
            .any(|issue| text(issue, "code") == "chain_front_mode_invalid"));
        assert!(array(&issues)
            .iter()
            .any(|issue| text(issue, "code") == "chain_reference_mode_invalid"));
    }
    #[test]
    fn large_preview_retains_all_unmeasured_candidates_and_keeps_passed_strict() {
        let mut workspace = simple();
        let proxies:Vec<Value>=(0..2000).map(|index|json!({"name":format!("日本 {index}"),"type":"socks5","server":format!("192.0.2.{}",index%250+1),"port":10000+index})).collect();
        workspace["sources"][0]["payload"]["proxies"] = json!(proxies);
        workspace["records"] = json!(normalize_source(
            &workspace["sources"][0],
            &workspace["sources"][0]["payload"],
            &[],
            &json!({})
        )
        .unwrap());
        let front = new_group("前置节点", "url-test");
        let mut chain = new_group("日本链式", "url-test");
        chain["connection"] = json!("chain");
        chain["front"] = json!("前置节点");
        chain["filter"]["regions"] = json!(["JP"]);
        workspace["groups"]
            .as_array_mut()
            .unwrap()
            .extend([front, chain]);
        let preview = preview_groups(&workspace);
        assert_eq!(preview[0]["count"], 2000);
        assert_eq!(preview[2]["matched_count"], 2000);
        assert_eq!(preview[2]["count"], 2000);
        workspace["groups"][2]["filter"]["availability"] = json!("passed");
        assert_eq!(preview_groups(&workspace)[2]["count"], 0);
    }
    #[test]
    fn malformed_workspace_rejected_before_files_are_written() {
        for (key, value, code) in [
            ("sources", json!({}), "sources_invalid"),
            ("records", json!([null]), "record_structure_invalid"),
            ("groups", json!([7]), "group_structure_invalid"),
            ("businesses", json!({}), "businesses_invalid"),
        ] {
            let mut workspace = simple();
            workspace[key] = value;
            assert!(array(&validate_workspace(&workspace))
                .iter()
                .any(|issue| text(issue, "code") == code));
            let dir = tempfile::tempdir().unwrap();
            assert!(compile_workspace(&workspace, dir.path(), "mihomo").is_err());
            assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 0);
            assert!(matching_nodes(&workspace, &new_group("候选", "select")).is_empty());
        }
        let mut workspace = simple();
        workspace["groups"][0]["references"] = json!("DIRECT");
        assert_eq!(
            validate_workspace(&workspace)[0]["code"],
            "group_structure_invalid"
        );
        assert_eq!(preview_groups(&workspace)[0]["count"], 0);
        workspace["groups"][0]["references"] = json!([]);
        workspace["groups"][0]["filter"]["regions"] = json!(["JP", 1]);
        assert_eq!(
            validate_workspace(&workspace)[0]["code"],
            "node_filter_structure_invalid"
        );
    }
    #[test]
    fn duplicate_id_and_orphan_sources_do_not_disappear_silently() {
        let mut workspace = simple();
        let duplicate = workspace["records"][0].clone();
        workspace["records"].as_array_mut().unwrap().push(duplicate);
        assert!(array(&validate_workspace(&workspace))
            .iter()
            .any(|issue| text(issue, "code") == "record_id_duplicate"));
        workspace["records"].as_array_mut().unwrap().pop();
        workspace["records"][0]["source_id"] = json!("missing-source");
        assert!(array(&validate_workspace(&workspace))
            .iter()
            .any(|issue| text(issue, "code") == "record_source_invalid"));
        let duplicate = workspace["sources"][0].clone();
        workspace["sources"].as_array_mut().unwrap().push(duplicate);
        assert!(array(&validate_workspace(&workspace))
            .iter()
            .any(|issue| text(issue, "code") == "source_id_duplicate"));
    }
    #[test]
    fn logical_rule_ast_validates_nested_children_and_bounds_depth() {
        let valid="AND,((domain-suffix,Example.org),(OR,((NETWORK,TCP),(NOT,((IP-CIDR,192.0.2.0/24,no-resolve))))))";
        assert_eq!(rule_parts(&json!(valid)).unwrap()[0], "AND");
        for regex in [
            r"DOMAIN-REGEX,^foo\(bar$",
            r"DOMAIN-REGEX,^[(]$",
            r"PROCESS-NAME-REGEX,^foo\)bar$",
        ] {
            assert!(rule_parts(&json!(regex)).is_ok(), "{regex}");
            assert!(
                rule_parts(&json!(format!("AND,(({regex}),(NETWORK,TCP))"))).is_ok(),
                "{regex}"
            );
        }
        for invalid in [
            "AND,(DOMAIN,example.org)",
            "AND,((UNKNOWN,example.org),(NETWORK,TCP))",
            "NOT,((DOMAIN,a),(DOMAIN,b))",
            "OR,((DOMAIN,a,DIRECT),(NETWORK,TCP))",
            "AND,((IP-CIDR,192.0.2.0/99),(NETWORK,TCP))",
            "NOT,((MATCH))",
        ] {
            assert!(rule_parts(&json!(invalid)).is_err(), "{invalid}");
        }
        let mut deep = "DOMAIN,example.org".to_owned();
        for _ in 0..64 {
            deep = format!("NOT,(({deep}))");
        }
        assert_eq!(rule_parts(&json!(deep)).unwrap_err(), "rule_depth_limit");
        assert_eq!(
            rule_parts(&json!("PROCESS-PATH-REGEX,[broken")).unwrap_err(),
            "rule_regex_invalid"
        );
        let mut workspace = simple();
        workspace["businesses"][0]["rules"] = json!([valid, "MATCH"]);
        let dir = tempfile::tempdir().unwrap();
        compile_workspace(&workspace, dir.path(), "mihomo").unwrap();
        let config: Value = serde_yaml::from_str(
            &fs::read_to_string(dir.path().join("Proxy Config.yaml")).unwrap(),
        )
        .unwrap();
        assert!(text(&json!({"rule":config["rules"][0]}), "rule").ends_with(",其他流量"));
    }
    #[test]
    fn duplicate_rules_preserve_case_sensitive_process_paths_and_regexes() {
        let mut workspace = simple();
        workspace["businesses"] = json!([
            {"name":"一","policy":"聚合","rules":[r"PROCESS-PATH,C:\Apps\Proxy.exe","DOMAIN-REGEX,^Case\\.example$","DOMAIN-SUFFIX,Example.org"]},
            {"name":"二","policy":"DIRECT","rules":[r"PROCESS-PATH,C:\apps\proxy.exe","DOMAIN-REGEX,^case\\.example$"]},
            {"name":"三","policy":"聚合","rules":["DOMAIN-SUFFIX,example.org","MATCH"]}]);
        let issues = validate_workspace(&workspace);
        assert!(!array(&issues)
            .iter()
            .any(|issue| text(issue, "code") == "rule_policy_conflict"));
        assert_eq!(
            array(&issues)
                .iter()
                .filter(|issue| text(issue, "code") == "rule_duplicate")
                .count(),
            1
        );
        let dir = tempfile::tempdir().unwrap();
        let report = compile_workspace(&workspace, dir.path(), "mihomo").unwrap();
        assert_eq!(report["summary"]["rules"], 6);
    }
    #[test]
    fn independent_copy_keeps_fixed_candidate_without_inheriting_certification() {
        let mut workspace = simple();
        let original = workspace["records"][0].clone();
        let source = json!({"id":"copy","name":"独立副本","enabled":true,"connection_recomposed":true,"provenance":[{"source_id":"original","node_id":"native-original","original_dialer":"源前置"}],"payload":{"proxies":[{"name":"日本副本","type":"socks5","server":"192.0.2.4","port":10004}]}});
        let records =
            normalize_source(&source, &source["payload"], &[original], &json!({})).unwrap();
        let id = records[0]["id"].clone();
        workspace["sources"].as_array_mut().unwrap().push(source);
        workspace["records"].as_array_mut().unwrap().extend(records);
        let mut front = new_group("前置", "select");
        front["mode"] = json!("fixed");
        front["node_ids"] = json!([workspace["records"][1]["id"]]);
        let mut chain = new_group("副本链式", "select");
        chain["connection"] = json!("chain");
        chain["front"] = json!("前置");
        chain["mode"] = json!("fixed");
        chain["node_ids"] = json!([id]);
        workspace["groups"]
            .as_array_mut()
            .unwrap()
            .extend([front, chain]);
        assert_eq!(preview_groups(&workspace)[2]["matched_count"], 1);
        assert_eq!(preview_groups(&workspace)[2]["count"], 1);
        assert_eq!(availability(&workspace["records"][3], "chain"), "unmeasured");
        let front = &workspace["records"][1];
        let proof = json!({"passed":true,"compatible":true,"exit_region":"JP","front_signature":node_signature(front),"landing_signature":node_signature(&workspace["records"][3]),"route_evidence":"isolated_complete_path"});
        let front_id = text(front, "id").to_owned();
        workspace["records"][3]["verification"]["chain_paths"][front_id] = proof;
        assert_eq!(preview_groups(&workspace)[2]["count"], 1);
        workspace["records"][3]["proxy"]["port"] = json!(10005);
        assert_eq!(preview_groups(&workspace)[2]["count"], 1);
        assert_eq!(availability(&workspace["records"][3], "chain"), "unmeasured");
    }
    #[test]
    fn legacy_proof_does_not_gate_fixed_candidates_or_certify_changed_proxy() {
        let mut workspace = simple();
        let landing = workspace["records"][0].clone();
        let front = workspace["records"][1].clone();
        let mut chain = new_group("旧链式", "select");
        chain["connection"] = json!("chain");
        chain["mode"] = json!("fixed");
        chain["node_ids"] = json!([landing["id"]]);
        chain["front"] = front["id"].clone();
        workspace["groups"].as_array_mut().unwrap().push(chain);
        workspace["records"][0]["verification"] = json!({"chain_compatible":true,"chain":true,"chain_exit_region":"JP","chain_front_id":front["id"],"chain_front_signature":node_signature(&front)});
        assert_eq!(preview_groups(&workspace)[1]["count"], 1);
        assert_eq!(workspace["groups"][1]["node_ids"], json!([landing["id"]]));
        workspace["records"][0]["verification"]["chain_landing_signature"] =
            json!(node_signature(&landing));
        assert_eq!(preview_groups(&workspace)[1]["count"], 1);
        workspace["records"][0]["proxy"]["port"] = json!(10099);
        assert_eq!(preview_groups(&workspace)[1]["count"], 1);
        assert_eq!(availability(&workspace["records"][0], "chain"), "unmeasured");
    }
}
