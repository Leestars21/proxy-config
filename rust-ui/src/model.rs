//! Editable first-run templates and explicitly fictional demonstration data.
use serde_json::{json, Value};
use std::path::{Path, PathBuf};

fn project_directory(directory: &Path) -> Option<&Path> {
    directory.ancestors().take(7).find(|parent| {
        parent.join("templates/rules.json").is_file() && parent.join("rust-ui/Cargo.toml").is_file()
    })
}

fn default_output_at(root: &Path, executable: &Path) -> PathBuf {
    project_directory(root)
        .or_else(|| project_directory(executable.parent().unwrap_or(Path::new("."))))
        .unwrap_or_else(|| executable.parent().unwrap_or(Path::new(".")))
        .join("output")
}

pub fn output_directory(workspace: &Value, root: &Path) -> PathBuf {
    let executable = std::env::current_exe().unwrap_or_else(|_| PathBuf::from("ProxyConfig.exe"));
    let default = default_output_at(root, &executable);
    let configured = workspace["settings"]["output_dir"]
        .as_str()
        .unwrap_or("")
        .trim();
    if configured.is_empty() {
        default
    } else {
        let path = PathBuf::from(configured);
        if path.is_absolute() {
            path
        } else {
            default.parent().unwrap_or(root).join(path)
        }
    }
}

pub const TEST_URL: &str = "https://www.gstatic.com/generate_204";
pub const REGIONS: &[(&str, &str)] = &[
    ("JP", "日本"),
    ("US", "美国"),
    ("SG", "新加坡"),
    ("HK", "香港"),
    ("TW", "台湾"),
    ("KR", "韩国"),
    ("EU", "欧洲"),
    ("OTHER", "其他"),
    ("UNKNOWN", "未知"),
];
pub const BUSINESSES: &[&str] = &[
    "AI 服务",
    "Google 服务",
    "流媒体",
    "Telegram",
    "社交媒体",
    "游戏平台",
    "Apple 服务",
    "Microsoft 服务",
    "广告拦截",
    "国内流量",
    "其他流量",
];

pub fn identifier(prefix: &str) -> String {
    format!(
        "{}-{}",
        prefix,
        &uuid::Uuid::new_v4().simple().to_string()[..12]
    )
}

pub fn new_group(name: &str, typ: &str) -> Value {
    json!({"id":identifier("group"),"name":name,"type":typ,"icon":"","hidden":false,"mode":"dynamic","node_ids":[],
        "filter":{"sources":[],"regions":[],"protocols":[],"search":"","availability":"all","line":""},
        "references":[],"connection":"single","front":"前置节点选择","test_url":TEST_URL,"interval":300,
        "timeout":5000,"tolerance":50,"default":"","empty":"REJECT","strategy":"consistent-hashing","candidate_order":[]})
}

pub fn rename_group_references(workspace: &mut Value, old: &str, new: &str) {
    if old == new || old.is_empty() {
        return;
    }
    if let Some(groups) = workspace["groups"].as_array_mut() {
        for group in groups {
            for key in ["front", "default"] {
                if group[key] == old {
                    group[key] = json!(new);
                }
            }
            for key in ["references", "candidate_order"] {
                if let Some(items) = group[key].as_array_mut() {
                    for item in items {
                        if *item == old {
                            *item = json!(new);
                        }
                    }
                }
            }
        }
    }
    if let Some(businesses) = workspace["businesses"].as_array_mut() {
        for business in businesses {
            if business["policy"] == old {
                business["policy"] = json!(new);
            }
        }
    }
}

pub fn default_workspace() -> Value {
    let mut aggregate = new_group("统一代理", "select");
    aggregate["mode"] = json!("fixed");
    aggregate["references"] = json!([
        "全机场自动选择",
        "全机场手动选择",
        "故障转移",
        "日本",
        "美国",
        "新加坡",
        "其他",
        "日本落地",
        "美国落地",
        "新加坡落地",
        "固定出口模式",
        "DIRECT",
        "REJECT"
    ]);
    let mut automatic = new_group("全机场自动选择", "url-test");
    automatic["hidden"] = json!(true);
    let mut fallback = new_group("故障转移", "fallback");
    fallback["hidden"] = json!(true);
    let mut front = new_group("前置节点选择", "select");
    front["references"] = json!(["前置自动选择"]);
    front["default"] = json!("前置自动选择");
    let mut front_auto = new_group("前置自动选择", "url-test");
    front_auto["hidden"] = json!(true);
    let mut groups = vec![
        aggregate,
        new_group("全机场手动选择", "select"),
        new_group("固定出口模式", "select"),
        automatic,
        fallback,
        front,
        front_auto,
    ];
    for (region, label) in &REGIONS[..3] {
        let mut manual = new_group(label, "select");
        manual["references"] = json!([format!("{}自动", label)]);
        manual["filter"]["regions"] = json!([region]);
        let mut automatic = new_group(&format!("{}自动", label), "url-test");
        automatic["hidden"] = json!(true);
        automatic["filter"]["regions"] = json!([region]);
        let mut chain = new_group(&format!("{}落地", label), "select");
        chain["connection"] = json!("chain");
        chain["references"] = json!([format!("{}落地自动", label)]);
        chain["filter"]["regions"] = json!([region]);
        let mut chain_auto = new_group(&format!("{}落地自动", label), "url-test");
        chain_auto["connection"] = json!("chain");
        chain_auto["hidden"] = json!(true);
        chain_auto["filter"]["regions"] = json!([region]);
        groups.extend([manual, automatic, chain, chain_auto]);
    }
    let mut other = new_group("其他", "select");
    other["filter"]["exclude_regions"] = json!(["JP", "US", "SG"]);
    other["references"] = json!(["其他自动"]);
    let mut other_auto = new_group("其他自动", "url-test");
    other_auto["hidden"] = json!(true);
    other_auto["filter"]["exclude_regions"] = json!(["JP", "US", "SG"]);
    groups.extend([other, other_auto]);
    let mut native = new_group("机场原生链式", "select");
    native["connection"] = json!("native");
    native["hidden"] = json!(true);
    groups.push(native);
    let rules: Value = serde_json::from_str(include_str!("../../templates/rules.json"))
        .unwrap_or_else(|_| json!({}));
    let businesses:Vec<Value>=BUSINESSES.iter().map(|name| {
        let policy=match *name {"广告拦截"=>"REJECT","国内流量"=>"DIRECT",_=>"统一代理"};
        let mut matches:Vec<String>=rules["domain_suffixes"][name].as_array().into_iter().flatten().filter_map(Value::as_str).map(|domain|format!("DOMAIN-SUFFIX,{domain}")).collect();
        if *name=="国内流量" {matches=["DOMAIN-SUFFIX,lan","DOMAIN-SUFFIX,local","IP-CIDR,127.0.0.0/8,no-resolve","IP-CIDR,10.0.0.0/8,no-resolve","IP-CIDR,172.16.0.0/12,no-resolve","IP-CIDR,192.168.0.0/16,no-resolve","DOMAIN-SUFFIX,cn","GEOIP,CN"].iter().map(|value|value.to_string()).collect();}
        if *name=="其他流量" {matches=vec!["MATCH".into()];}
        json!({"id":identifier("business"),"name":name,"enabled":true,"policy":policy,"rules":matches})
    }).collect();
    json!({"version":1,"layout_schema":1,"sources":[],"records":[],"overrides":{},"groups":groups,"businesses":businesses,"settings":{"target":"mihomo","core_path":""}})
}

/// Upgrade known templates once, preserving user nodes, rules and custom groups.
pub fn upgrade_layout(workspace: &mut Value) -> bool {
    if workspace["layout_schema"] == 1 || !workspace["groups"].is_array() {
        return false;
    }
    let mut aliases = vec![
        ("全机场聚合".to_owned(), "统一代理".to_owned()),
        ("自动选择".to_owned(), "全机场自动选择".to_owned()),
        ("前置节点".to_owned(), "前置节点选择".to_owned()),
    ];
    for (_, label) in &REGIONS[..3] {
        for suffix in ["链式", "链式代理", "落地节点选择"] {
            aliases.push((format!("{label}{suffix}"), format!("{label}落地")));
        }
        aliases.push((format!("{label}链式自动"), format!("{label}落地自动")));
    }
    for (old, new) in aliases {
        let groups = workspace["groups"].as_array_mut().unwrap();
        let index = groups.iter().position(|group| group["name"] == old);
        let exists = groups.iter().any(|group| group["name"] == new);
        if let Some(index) = index {
            if exists {
                groups[index]["hidden"] = json!(true);
            } else {
                groups[index]["name"] = json!(new);
                rename_group_references(workspace, &old, &new);
            }
        }
    }
    let groups = workspace["groups"].as_array_mut().unwrap();
    let original_names = groups
        .iter()
        .filter_map(|group| group["name"].as_str().map(str::to_owned))
        .collect::<std::collections::HashSet<_>>();
    for group in groups.iter_mut() {
        let name = group["name"].as_str().unwrap_or("");
        if ["全机场自动选择", "故障转移", "前置自动选择"].contains(&name)
            || REGIONS[..3].iter().any(|(_, label)| {
                name == format!("{label}落地自动") || name == format!("{label}链式自动")
            })
            || name.starts_with("机场 ·")
            || name.starts_with("机场原生")
            || REGIONS[3..]
                .iter()
                .filter(|(region, _)| *region != "OTHER")
                .any(|(_, label)| name == *label || name == format!("{label}自动"))
            || ["其他地区", "其他地区自动", "地区待确认", "地区待确认自动"].contains(&name)
        {
            group["hidden"] = json!(true);
        }
    }
    if let Some(index) = groups
        .iter()
        .position(|group| group["name"] == "前置节点选择")
    {
        if groups[index]["type"] == "url-test" {
            if !groups.iter().any(|group| group["name"] == "前置自动选择") {
                let mut automatic = groups[index].clone();
                automatic["id"] = json!(identifier("group"));
                automatic["name"] = json!("前置自动选择");
                automatic["hidden"] = json!(true);
                groups.push(automatic);
            }
            groups[index]["type"] = json!("select");
            if groups[index]["default"].as_str().unwrap_or("").is_empty() {
                groups[index]["default"] = json!("前置自动选择");
            }
            let refs = groups[index]["references"]
                .as_array()
                .cloned()
                .unwrap_or_default();
            groups[index]["references"] = json!(std::iter::once(json!("前置自动选择"))
                .chain(refs.into_iter().filter(|name| *name != "前置自动选择"))
                .collect::<Vec<_>>());
        }
    }
    for name in ["全机场手动选择", "固定出口模式"] {
        if !groups.iter().any(|group| group["name"] == name) {
            groups.push(new_group(name, "select"));
        }
    }
    if let Some(aggregate) = groups.iter_mut().find(|group| group["name"] == "统一代理") {
        let refs = aggregate["references"].as_array_mut();
        if let Some(refs) = refs {
            for name in ["全机场手动选择", "固定出口模式"] {
                if !original_names.contains(name) && !refs.iter().any(|item| item == name) {
                    refs.push(json!(name));
                }
            }
        }
    }
    for (name, typ) in [("其他", "select"), ("其他自动", "url-test")] {
        let safe_auto_reference = !groups
            .iter()
            .find(|group| group["name"] == "其他自动")
            .is_some_and(|group| {
                group["references"]
                    .as_array()
                    .is_some_and(|refs| !refs.is_empty())
            });
        if !groups.iter().any(|group| group["name"] == name) {
            groups.push(new_group(name, typ));
        }
        let other = groups
            .iter_mut()
            .find(|group| group["name"] == name)
            .unwrap();
        let known_default = other["mode"] == "dynamic"
            && other["filter"].is_object()
            && other["node_ids"].as_array().is_some_and(Vec::is_empty)
            && other["default"].as_str().unwrap_or("").is_empty()
            && other["references"].as_array().is_some_and(|refs| {
                refs.is_empty() || (name == "其他" && refs == &vec![json!("其他自动")])
            })
            && ["sources", "protocols", "exclude_regions"]
                .iter()
                .all(|key| {
                    other["filter"][key].is_null()
                        || other["filter"][key].as_array().is_some_and(Vec::is_empty)
                })
            && ["search", "line", "regex"]
                .iter()
                .all(|key| other["filter"][key].as_str().unwrap_or("").is_empty())
            && other["filter"]["availability"].as_str().unwrap_or("all") == "all"
            && other["filter"]["regions"]
                .as_array()
                .is_some_and(|regions| regions.is_empty() || regions == &vec![json!("OTHER")]);
        if original_names.contains(name) && !known_default {
            continue;
        }
        other["mode"] = json!("dynamic");
        other["filter"]["regions"] = json!([]);
        other["filter"]["exclude_regions"] = json!(["JP", "US", "SG"]);
        other["hidden"] = json!(name == "其他自动");
        if name == "其他" && safe_auto_reference {
            other["references"] = json!(["其他自动"]);
        }
    }
    workspace["layout_schema"] = json!(1);
    true
}

pub fn demo_workspace() -> Value {
    let mut state = default_workspace();
    state["demo"] = json!(true);
    let mut sources = Vec::new();
    let mut records = Vec::new();
    for (i, label) in ["演示机场 A", "演示机场 B"].iter().enumerate() {
        let proxies:Vec<Value>=REGIONS[..3].iter().enumerate().map(|(j,(_,region))|json!({"name":format!("{} · 演示 01",region),"type":"ss","server":format!("192.0.2.{}",10+i*3+j),"port":10000+j,"cipher":"aes-128-gcm","password":"fictional-demo-only"})).collect();
        let source = json!({"id":format!("demo-{i}"),"name":label,"enabled":true,"kind":"node","status":"ok","metadata":{"total":107374182400u64,"download":2147483648u64,"expire":1893456000u64},"payload":{"proxies":proxies}});
        records.extend(
            crate::identity::normalize_source(&source, &source["payload"], &[], &json!({}))
                .unwrap_or_default(),
        );
        sources.push(source);
    }
    let signatures: Vec<String> = records
        .iter()
        .map(crate::compiler::node_signature)
        .collect();
    for index in 0..records.len() {
        let mut paths = serde_json::Map::new();
        for front in 0..records.len() {
            if index == front {
                continue;
            }
            paths.insert(crate::identity::text(&records[front],"id").into(),json!({"passed":true,"chain":true,"chain_compatible":true,
                "front_signature":signatures[front],"chain_front_signature":signatures[front],"landing_signature":signatures[index],
                "exit_region":records[index]["region"],"chain_exit_region":records[index]["region"],"chain_ms":86}));
        }
        records[index]["verification"] = json!({"single":true,"single_ms":42,"exit_region":records[index]["region"],"synthetic":true,
            "chain_compatible":true,"chain":true,"chain_exit_region":records[index]["region"],"chain_paths":paths});
    }
    state["sources"] = json!(sources);
    state["records"] = json!(records);
    state
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rename_group_keeps_chain_and_business_references_and_fixed_nodes() {
        let mut state = json!({"groups":[{"name":"日本链式","front":"原组","references":["原组","DIRECT"],
            "default":"原组","candidate_order":["原组","node-fixed-123"],"node_ids":["node-fixed-123"]}],
            "businesses":[{"policy":"原组"},{"policy":"node-fixed-123"}]});
        rename_group_references(&mut state, "原组", "新组");
        assert_eq!(state["groups"][0]["front"], "新组");
        assert_eq!(state["groups"][0]["default"], "新组");
        assert_eq!(state["groups"][0]["references"], json!(["新组", "DIRECT"]));
        assert_eq!(
            state["groups"][0]["candidate_order"],
            json!(["新组", "node-fixed-123"])
        );
        assert_eq!(state["groups"][0]["node_ids"], json!(["node-fixed-123"]));
        assert_eq!(state["businesses"][0]["policy"], "新组");
        assert_eq!(state["businesses"][1]["policy"], "node-fixed-123");
    }
    #[test]
    fn default_empty_template_is_editable_and_demo_is_fictional() {
        let mut state = default_workspace();
        assert_eq!(state["sources"], json!([]));
        state["groups"][0]["name"] = json!("用户组");
        assert_eq!(state["groups"][0]["name"], "用户组");
        let demo = demo_workspace();
        assert_eq!(demo["records"].as_array().unwrap().len(), 6);
        assert_eq!(demo["demo"], true);
        assert!(demo["records"]
            .as_array()
            .unwrap()
            .iter()
            .all(
                |record| crate::identity::text(&record["proxy"], "server").starts_with("192.0.2.")
            ));
    }

    #[test]
    fn layout_upgrade_preserves_fixed_nodes_rules_and_is_idempotent() {
        let mut state = json!({"sources":[{"id":"fictional-source"}],"records":[{"id":"node-1"}],
            "overrides":{"node-1":{"region":"JP"}},"settings":{"target":"flclash"},
            "groups":[{"id":"fixed-id","name":"日本链式","mode":"fixed","node_ids":["node-1"],
                "front":"前置节点","references":["日本链式自动"],"default":"node-1"},
                new_group("前置节点","url-test"),new_group("日本链式自动","url-test"),
                new_group("全机场聚合","select"),new_group("香港","select"),new_group("机场 · 虚构","select")],
            "businesses":[{"name":"AI 服务","policy":"日本链式","rules":["DOMAIN,example.invalid"]}]});
        let before = state.clone();
        assert!(upgrade_layout(&mut state));
        assert_eq!(state["sources"], before["sources"]);
        assert_eq!(state["records"], before["records"]);
        assert_eq!(state["overrides"], before["overrides"]);
        assert_eq!(state["groups"][0]["id"], "fixed-id");
        assert_eq!(state["groups"][0]["name"], "日本落地");
        assert_eq!(state["groups"][0]["node_ids"], json!(["node-1"]));
        assert_eq!(state["groups"][0]["front"], "前置节点选择");
        assert_eq!(state["businesses"][0]["policy"], "日本落地");
        assert_eq!(
            state["businesses"][0]["rules"],
            before["businesses"][0]["rules"]
        );
        for name in [
            "香港",
            "机场 · 虚构",
            "日本落地自动",
            "前置自动选择",
            "其他自动",
        ] {
            assert!(state["groups"]
                .as_array()
                .unwrap()
                .iter()
                .any(|g| g["name"] == name && g["hidden"] == true));
        }
        let upgraded = state.clone();
        assert!(!upgrade_layout(&mut state));
        assert_eq!(state, upgraded);
    }

    #[test]
    fn layout_upgrade_name_collision_keeps_custom_group_and_old_route() {
        let mut state = json!({"groups":[new_group("日本链式","select"),new_group("日本落地","select")],
            "businesses":[{"policy":"日本链式"}]});
        let custom = state["groups"][1].clone();
        assert!(upgrade_layout(&mut state));
        assert_eq!(state["groups"][1], custom);
        assert_eq!(state["groups"][0]["hidden"], true);
        assert_eq!(state["businesses"][0]["policy"], "日本链式");
    }

    #[test]
    fn layout_upgrade_keeps_custom_other_fixed_selection_and_references() {
        let mut fixed = new_group("其他", "select");
        fixed["mode"] = json!("fixed");
        fixed["node_ids"] = json!(["node-fixed-123"]);
        fixed["references"] = json!(["用户组"]);
        fixed["default"] = json!("node-fixed-123");
        let mut automatic = new_group("其他自动", "select");
        automatic["references"] = json!(["其他"]);
        let custom = new_group("下载落地自动", "select");
        let mut state =
            json!({"groups":[fixed.clone(),automatic.clone(),custom.clone()],"businesses":[]});
        assert!(upgrade_layout(&mut state));
        assert_eq!(state["groups"][0], fixed);
        assert_eq!(state["groups"][1], automatic);
        assert_eq!(state["groups"][2], custom);
    }

    #[test]
    fn output_defaults_to_project_or_standalone_executable() {
        let temp = tempfile::tempdir().unwrap();
        let project = temp.path().join("fictional-project");
        std::fs::create_dir_all(project.join("templates")).unwrap();
        std::fs::create_dir_all(project.join("rust-ui")).unwrap();
        std::fs::write(project.join("templates/rules.json"), "{}").unwrap();
        std::fs::write(project.join("rust-ui/Cargo.toml"), "").unwrap();
        let root = project.join("data/proxy-config-rust");
        assert_eq!(
            default_output_at(&root, &project.join("dist/ProxyConfigRust/ProxyConfig.exe")),
            project.join("output")
        );
        let standalone = temp.path().join("standalone/ProxyConfig.exe");
        assert_eq!(
            default_output_at(&temp.path().join("external-data"), &standalone),
            temp.path().join("standalone/output")
        );
    }
}
