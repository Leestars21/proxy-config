//! Standalone acceptance and scale measurements using only fictional data.
//! Kernel replies, node payloads and credentials are never put in the report.

use crate::{adapters, compiler, identity, model, sources, storage};
use serde_json::{json, Value};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;
use std::time::Instant;

fn config_path(report: &Value) -> Result<PathBuf, String> {
    report
        .get("config_path")
        .and_then(Value::as_str)
        .map(PathBuf::from)
        .ok_or_else(|| "acceptance_config_path_missing".into())
}

fn validation_passed(report: &Value) -> bool {
    report["structural_ok"] == true
        && report["core_ok"] == true
        && report
            .get("errors")
            .and_then(Value::as_array)
            .is_some_and(Vec::is_empty)
}

fn redacted_summary(summary: &Value) -> Value {
    Value::Object(
        summary
            .as_object()
            .into_iter()
            .flatten()
            .filter(|(_, value)| value.is_number() || value.is_boolean())
            .map(|(key, value)| (key.clone(), value.clone()))
            .collect(),
    )
}

/// Real workspace remains on the user's computer. The report contains no names,
/// source addresses, node payloads, paths or raw kernel messages.
pub fn run_local(root: &Path, target: Option<&str>, core: Option<&Path>) -> Result<Value, String> {
    run_local_inner(root, target, core, false)
}

pub fn export_local(
    root: &Path,
    target: Option<&str>,
    core: Option<&Path>,
) -> Result<Value, String> {
    run_local_inner(root, target, core, true)
}

fn run_local_inner(
    root: &Path,
    target: Option<&str>,
    core: Option<&Path>,
    export: bool,
) -> Result<Value, String> {
    let mut workspace = storage::load(root, Value::Null)?;
    if !workspace.is_object() {
        return Err("workspace_not_found".into());
    }
    model::upgrade_layout(&mut workspace);
    let target =
        target.unwrap_or_else(|| workspace["settings"]["target"].as_str().unwrap_or("mihomo"));
    if !["mihomo", "verge", "flclash"].contains(&target) {
        return Err("target_invalid".into());
    }
    let configured_core = workspace["settings"]["core_path"]
        .as_str()
        .filter(|s| !s.is_empty())
        .map(PathBuf::from);
    let core = core.or(configured_core.as_deref());
    let issues = compiler::validate_workspace(&workspace);
    let issue_items = issues.as_array().ok_or("workspace_validation_failed")?;
    let errors = issue_items
        .iter()
        .filter(|i| i["severity"] == "error")
        .count();
    let mut report = json!({"schema":1,"mode":"local_workspace","target":target,"pass":false,
        "fictional_data_only":workspace["demo"]==true,"redacted":true,
        "counts":{"sources":workspace["sources"].as_array().map(Vec::len).unwrap_or(0),
            "nodes":workspace["records"].as_array().map(Vec::len).unwrap_or(0),
            "groups":workspace["groups"].as_array().map(Vec::len).unwrap_or(0),
            "businesses":workspace["businesses"].as_array().map(Vec::len).unwrap_or(0),
            "errors":errors,"warnings":issue_items.len().saturating_sub(errors)},
        "gui_import_tested":false,"real_subscription_network_tested":false,
        "client_selection_changed":false,"system_proxy_changed":false,"history_pointer_changed":false});
    if errors > 0 {
        report["error_category"] = json!("workspace_structure_or_references_invalid");
        return Ok(report);
    }
    let directory = root
        .join("local-verification")
        .join(uuid::Uuid::new_v4().to_string());
    let generation = match compiler::compile_workspace(&workspace, &directory, target) {
        Ok(generation) => generation,
        Err(_) => {
            report["error_category"] = json!("configuration_generation_failed");
            return Ok(report);
        }
    };
    report["summary"] = redacted_summary(&generation["summary"]);
    let cancel = AtomicBool::new(false);
    let validation =
        match adapters::validate_bundle(&config_path(&generation)?, core, target, &cancel) {
            Ok(validation) => validation,
            Err(_) => {
                report["error_category"] = json!("target_core_validation_failed");
                return Ok(report);
            }
        };
    report["validation"] = json!({"structural_ok":validation["structural_ok"],"core_ok":validation["core_ok"],
        "core_version":validation["core_version"],"method":validation["method"],
        "error_count":validation["errors"].as_array().map(Vec::len).unwrap_or(0),
        "warning_count":validation["warnings"].as_array().map(Vec::len).unwrap_or(0)});
    report["generated_private_files"] = json!(true);
    report["pass"] = json!(validation_passed(&validation));
    if report["pass"] == false {
        report["error_category"] = json!("target_core_validation_required");
    }
    if report["pass"] == true && export {
        let exported = adapters::export_bundle(
            &config_path(&generation)?,
            &model::output_directory(&workspace, root),
            core,
            target,
            &cancel,
        )?;
        report["exported"] = exported["exported"].clone();
        report["export_fingerprint"] = exported["fingerprint"].clone();
        report["provider_files_required"] = exported["provider_files_required"].clone();
    }
    Ok(report)
}

pub fn run(root: &Path, target: &str, core: Option<&Path>) -> Result<Value, String> {
    if !["mihomo", "verge", "flclash"].contains(&target) {
        return Err("target_invalid".into());
    }
    fs::create_dir_all(root).map_err(|_| "acceptance_directory_failed")?;
    let run_root = root.join(format!("acceptance-{}", uuid::Uuid::new_v4().simple()));
    fs::create_dir(&run_root).map_err(|_| "acceptance_directory_failed")?;
    let cancel = AtomicBool::new(false);
    let mut workspace = model::demo_workspace();
    let first = compiler::compile_workspace(&workspace, &run_root.join("first"), target)?;
    let first_path = config_path(&first)?;
    let first_config = adapters::read_yaml(&first_path)?;
    let first_validation = adapters::validate_bundle(&first_path, core, target, &cancel)?;
    let mut report = json!({
        "schema":1,"target":target,"pass":false,"fictional_data_only":true,
        "gui_import_tested":false,"real_subscription_network_tested":false,
        "client_selection_changed":false,"system_proxy_changed":false,
        "summary":first["summary"],"validation":{"first":first_validation},
        "history_rollback":{"completed":false},"run_directory":run_root
    });
    if !validation_passed(&first_validation) {
        report["history_rollback"]["error"] = json!("target_core_validation_required");
        return Ok(report);
    }
    let history = run_root.join("history");
    let first_version = adapters::commit_version(&first_path, &history, core, target, &cancel)?;
    let first_id = first_version["version"]
        .as_str()
        .ok_or("acceptance_version_missing")?
        .to_owned();

    let business = workspace
        .get_mut("businesses")
        .and_then(Value::as_array_mut)
        .and_then(|businesses| businesses.first_mut())
        .ok_or("acceptance_business_missing")?;
    business["policy"] = json!("DIRECT");
    let second = compiler::compile_workspace(&workspace, &run_root.join("second"), target)?;
    let second_path = config_path(&second)?;
    let second_validation = adapters::validate_bundle(&second_path, core, target, &cancel)?;
    report["validation"]["second"] = second_validation.clone();
    if !validation_passed(&second_validation) {
        report["history_rollback"]["error"] = json!("second_configuration_validation_failed");
        return Ok(report);
    }
    let second_version = adapters::commit_version(&second_path, &history, core, target, &cancel)?;
    let second_id = second_version["version"]
        .as_str()
        .ok_or("acceptance_version_missing")?
        .to_owned();
    if first_id == second_id {
        return Err("acceptance_versions_not_distinct".into());
    }

    let before_failed =
        fs::read(history.join("current.json")).map_err(|_| "acceptance_current_read_failed")?;
    let mut invalid = adapters::read_yaml(&second_path)?;
    invalid["rules"][0] = json!("DOMAIN,fictional.invalid,acceptance-missing-policy");
    fs::write(&second_path, adapters::yaml_bytes(&invalid)?)
        .map_err(|_| "acceptance_write_failed")?;
    let failed = adapters::commit_version(&second_path, &history, core, target, &cancel);
    let failure_preserved = failed.is_err()
        && fs::read(history.join("current.json")).map_err(|_| "acceptance_current_read_failed")?
            == before_failed;

    let rollback = adapters::rollback_version(&history, &first_id, core, target, &cancel)?;
    let restored_path = config_path(&rollback)?;
    let exported = adapters::export_bundle(
        &restored_path,
        &run_root.join("exports"),
        core,
        target,
        &cancel,
    )?;
    let exported_path = exported
        .get("config_to_import")
        .and_then(Value::as_str)
        .map(PathBuf::from)
        .ok_or("acceptance_export_path_missing")?;
    let exported_config = adapters::read_yaml(&exported_path)?;
    let first_rule_restored =
        exported_config.pointer("/rules/0") == first_config.pointer("/rules/0");
    let all_rules_restored = exported_config["rules"] == first_config["rules"];
    let current: Value = serde_json::from_slice(
        &fs::read(history.join("current.json")).map_err(|_| "acceptance_current_read_failed")?,
    )
    .map_err(|_| "acceptance_current_invalid")?;
    let pointer_restored = current["version"].as_str() == Some(first_id.as_str());
    let passed = first_rule_restored
        && all_rules_restored
        && pointer_restored
        && failure_preserved
        && rollback["restored"] == true
        && exported["exported"] == true;
    report["history_rollback"] = json!({
        "completed":true,"versions_distinct":true,"first_version":first_id,"second_version":second_id,
        "first_rule_restored":first_rule_restored,"all_rules_restored":all_rules_restored,
        "current_pointer_restored":pointer_restored,"failed_generation_preserved_current":failure_preserved,
        "failed_generation_error":failed.err(),"exported_after_rollback":exported["exported"],
        "client_files_changed":false
    });
    report["validation"]["exported"] = exported["validation"].clone();
    report["export"] = json!({"config_to_import":exported_path,"provider_files_required":exported["provider_files_required"],
        "geodata_files_required":exported["geodata_files_required"]});
    report["pass"] = json!(passed);
    Ok(report)
}

fn scale_workspace(count: usize, three_regions: bool) -> Result<Value, String> {
    let regions = [("JP", "日本"), ("US", "美国"), ("SG", "新加坡")];
    let proxies: Vec<Value> = (0..count)
        .map(|index| {
            let (_, name) = regions[if three_regions { index % 3 } else { 0 }];
            json!({"name":format!("{name} 演示 {index:04}"),"type":"socks5",
            "server":format!("192.0.2.{}", index % 250 + 1),"port":12000+index})
        })
        .collect();
    let source = json!({"id":"benchmark-fictional","name":"性能演示机场","kind":"node","enabled":true,
        "payload":{"proxies":proxies},"status":"ok"});
    let records = identity::normalize_source(&source, &source["payload"], &[], &json!({}))?;
    let mut groups = vec![
        model::new_group("全机场聚合", "select"),
        model::new_group("前置节点", "url-test"),
    ];
    for (code, label) in regions {
        let mut region = model::new_group(label, "select");
        region["filter"]["regions"] = json!([code]);
        let mut chain = model::new_group(&format!("{label}链式自动"), "url-test");
        chain["connection"] = json!("chain");
        chain["filter"]["regions"] = json!([code]);
        groups.extend([region, chain]);
    }
    Ok(
        json!({"version":1,"demo":false,"sources":[source],"records":records,"overrides":{},"groups":groups,
        "businesses":[{"id":"benchmark-other","name":"其他流量","enabled":true,"policy":"全机场聚合","rules":["MATCH"]}]}),
    )
}

fn benchmark_result() -> Result<Value, String> {
    let mut previews = Vec::new();
    for count in [700usize, 2000] {
        for three in [false, true] {
            let workspace = scale_workspace(count, three)?;
            let started = Instant::now();
            let preview = compiler::preview_groups(&workspace);
            let elapsed = started.elapsed().as_micros() as u64;
            let groups = preview.as_array().ok_or("benchmark_preview_invalid")?;
            let chain_candidates: u64 = groups
                .iter()
                .filter(|group| group["connection"] == "chain")
                .map(|group| group["count"].as_u64().unwrap_or(0))
                .sum();
            let chain_matched: u64 = groups
                .iter()
                .filter(|group| group["connection"] == "chain")
                .map(|group| group["matched_count"].as_u64().unwrap_or(0))
                .sum();
            previews.push(json!({"nodes":count,"regions":if three {3}else{1},"sources":1,"elapsed_us":elapsed,
                "elapsed_ms":elapsed as f64/1000.0,"groups":groups.len(),"chain_matched_nodes":chain_matched,
                "eligible_chain_candidates":chain_candidates,"unmeasured_chain_excluded":chain_candidates==0}));
        }
    }
    let mut batches = Vec::new();
    for selected in [100usize, 500] {
        let mut workspace = scale_workspace(2000, true)?;
        let ids: Vec<String> = workspace["records"]
            .as_array()
            .ok_or("benchmark_records_invalid")?
            .iter()
            .take(selected)
            .filter_map(|record| record["id"].as_str().map(str::to_owned))
            .collect();
        let started = Instant::now();
        sources::edit_nodes(&mut workspace, &ids, &json!({"exclude":true,"region":"JP"}))?;
        let elapsed = started.elapsed().as_micros() as u64;
        let persisted = ids.iter().all(|id| {
            workspace["overrides"][id]["exclude"] == true
                && workspace["overrides"][id]["region"] == "JP"
        });
        batches.push(json!({"nodes":2000,"sources":1,"selected":selected,"elapsed_us":elapsed,
            "elapsed_ms":elapsed as f64/1000.0,"overrides_persisted":persisted,
            "records_preserved":workspace["records"].as_array().is_some_and(|records| records.len()==2000)}));
    }
    let passed = previews
        .iter()
        .all(|row| row["unmeasured_chain_excluded"] == true)
        && batches
            .iter()
            .all(|row| row["overrides_persisted"] == true && row["records_preserved"] == true);
    Ok(
        json!({"schema":1,"pass":passed,"fictional_data_only":true,"network_tested":false,
        "gui_render_benchmarked":false,"measurement":"single_local_sample","preview_groups":previews,"batch_edit_nodes":batches}),
    )
}

pub fn benchmark() -> Value {
    benchmark_result().unwrap_or_else(
        |code| json!({"schema":1,"pass":false,"error":code,"fictional_data_only":true}),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn local_summary_keeps_counts_without_private_group_names() {
        let summary = json!({"nodes":150,"business_groups":11,"visible_groups":22,
            "group_candidates":{"private-custom-group":150},"source_update":"private-source-name",
            "runtime_network_verified":false});
        let redacted = redacted_summary(&summary);
        assert_eq!(
            redacted,
            json!({"nodes":150,"business_groups":11,"visible_groups":22,"runtime_network_verified":false})
        );
    }

    #[test]
    fn local_workspace_report_contains_only_counts_and_fixed_error_categories() {
        let root = tempfile::tempdir().unwrap();
        let mut workspace = model::default_workspace();
        workspace["sources"] = json!([{"id":"private-source","name":"fictional-private-source-name",
            "url":"https://fictional.invalid/secret-token-only-for-test","kind":"url"}]);
        workspace["groups"][0]["references"] = json!(["fictional-private-group-reference"]);
        storage::save(root.path(), &workspace).unwrap();
        let before = fs::read(root.path().join("workspace.dat")).unwrap();
        let report = run_local(root.path(), Some("mihomo"), None).unwrap();
        assert_eq!(report["pass"], false);
        assert_eq!(report["redacted"], true);
        assert_eq!(
            report["error_category"],
            "workspace_structure_or_references_invalid"
        );
        let rendered = report.to_string();
        for private in [
            "fictional.invalid",
            "secret-token",
            "fictional-private-source-name",
            "fictional-private-group-reference",
        ] {
            assert!(!rendered.contains(private));
        }
        assert_eq!(fs::read(root.path().join("workspace.dat")).unwrap(), before);
    }

    #[test]
    fn missing_core_is_reported_without_claiming_client_acceptance() {
        let root = tempfile::tempdir().unwrap();
        let report = run(
            root.path(),
            "mihomo",
            Some(Path::new("fictional-missing-core.exe")),
        )
        .unwrap();
        assert_eq!(report["pass"], false);
        assert_eq!(report["gui_import_tested"], false);
        assert_eq!(report["real_subscription_network_tested"], false);
        assert_eq!(report["history_rollback"]["completed"], false);
    }

    #[test]
    fn scale_report_contains_statistics_and_unmeasured_chain_is_empty() {
        let report = benchmark();
        assert_eq!(report["pass"], true);
        assert_eq!(report["preview_groups"].as_array().unwrap().len(), 4);
        assert_eq!(report["batch_edit_nodes"].as_array().unwrap().len(), 2);
        let text = report.to_string();
        for private in ["192.0.2.", "payload", "password", "server"] {
            assert!(!text.contains(private));
        }
    }
}
