use crate::{adapters, compiler, discovery, model, probe, sources, storage};
use serde_json::{json, Value};
use std::{
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc::Sender,
        Arc,
    },
    time::Instant,
};

#[derive(Clone)]
pub enum Job {
    Load,
    Save,
    Update(Option<Vec<String>>),
    Generate,
    Commit,
    Export(PathBuf),
    Rollback(String),
    Discover,
    ImportProfiles(Value, Value),
    Probe(String, usize, Vec<String>, bool),
    ImportWorkspace(PathBuf),
    SourceSave(Value, Option<String>),
    SourceRemove(String),
    EditNodes(Vec<String>, Value),
    CloneNodes(Vec<String>),
    Validate,
}

pub struct Outcome {
    pub workspace: Option<Value>,
    pub generation: Option<Value>,
    pub preview: Value,
    pub result: Value,
    pub workspace_fingerprint: String,
}

pub enum Event {
    Progress(u64, String),
    Finished {
        id: u64,
        revision: u64,
        elapsed: f64,
        result: Result<Outcome, String>,
    },
}

fn check(cancel: &AtomicBool) -> Result<(), String> {
    if cancel.load(Ordering::Relaxed) {
        Err("task_cancelled".into())
    } else {
        Ok(())
    }
}

fn core(workspace: &Value) -> Option<PathBuf> {
    workspace["settings"]["core_path"]
        .as_str()
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
}

fn current_config(generation: &Option<Value>, workspace: &Value) -> Result<PathBuf, String> {
    let g = generation.as_ref().ok_or("generate_first")?;
    if g["revision"].as_str() != Some(compiler::revision(workspace).as_str()) {
        return Err("draft_outdated_generate_again".into());
    }
    if g["validation"]["core_ok"] != true {
        return Err("target_core_validation_required".into());
    }
    g["config_path"]
        .as_str()
        .map(PathBuf::from)
        .ok_or("draft_path_missing".into())
}

fn execute(
    job: Job,
    mut workspace: Value,
    generation: Option<Value>,
    root: &Path,
    cancel: &AtomicBool,
    progress: &dyn Fn(String),
    demo: bool,
) -> Result<Outcome, String> {
    check(cancel)?;
    let target = workspace["settings"]["target"]
        .as_str()
        .unwrap_or("mihomo")
        .to_owned();
    let committing = matches!(
        &job,
        Job::Save
            | Job::Update(_)
            | Job::Commit
            | Job::Export(_)
            | Job::Rollback(_)
            | Job::ImportProfiles(_, _)
            | Job::Probe(_, _, _, _)
            | Job::ImportWorkspace(_)
            | Job::SourceSave(_, _)
            | Job::SourceRemove(_)
            | Job::EditNodes(_, _)
            | Job::CloneNodes(_)
    );
    let core_path = core(&workspace);
    let mut outcome = Outcome {
        workspace: None,
        generation: None,
        preview: Value::Null,
        result: json!({}),
        workspace_fingerprint: String::new(),
    };
    match job {
        Job::SourceSave(mut item, id) => {
            progress("在本机解析来源输入".into());
            if item["kind"] == "node" {
                let raw = item["node_input"].as_str().unwrap_or("");
                if !raw.trim().is_empty() {
                    item["payload"] = sources::parse_payload(raw)?;
                }
            }
            item.as_object_mut().unwrap().remove("node_input");
            let sid = if let Some(id) = id {
                sources::edit_source(&mut workspace, &id, item)?;
                id
            } else {
                sources::add_source(&mut workspace, item)?
            };
            if workspace["sources"]
                .as_array()
                .unwrap()
                .iter()
                .find(|s| s["id"] == sid)
                .is_some_and(|s| s["kind"] == "node" || (!demo && s["kind"] == "file"))
            {
                outcome.result =
                    sources::update_sources(&mut workspace, Some(&sid), cancel, progress)?;
            }
            check(cancel)?;
            if !demo {
                storage::save(root, &workspace)?;
            }
            outcome.workspace = Some(workspace.clone());
        }
        Job::SourceRemove(id) => {
            sources::remove_source(&mut workspace, &id)?;
            check(cancel)?;
            if !demo {
                storage::save(root, &workspace)?;
            }
            outcome.workspace = Some(workspace.clone());
        }
        Job::EditNodes(ids, changes) => {
            progress("按来源合并节点修改".into());
            sources::edit_nodes(&mut workspace, &ids, &changes)?;
            check(cancel)?;
            if !demo {
                storage::save(root, &workspace)?;
            }
            outcome.workspace = Some(workspace.clone());
        }
        Job::CloneNodes(ids) => {
            progress("创建独立节点副本，保留原生拨号".into());
            let mut proxies = Vec::new();
            let mut provenance = Vec::new();
            for record in workspace["records"].as_array().unwrap_or(&Vec::new()) {
                if !ids.iter().any(|id| record["id"] == *id) {
                    continue;
                }
                let mut proxy = record["proxy"].clone();
                if let Some(object) = proxy.as_object_mut() {
                    let original_dialer = object.remove("dialer-proxy").unwrap_or(Value::Null);
                    object.insert(
                        "name".into(),
                        json!(format!(
                            "{} · 独立副本",
                            record["original_name"].as_str().unwrap_or("节点")
                        )),
                    );
                    provenance.push(json!({"node_id":record["id"],"source_id":record["source_id"],"original_dialer":original_dialer,
                        "copy_connection_hash":crate::identity::connection_hash(&proxy)}));
                    proxies.push(proxy);
                }
            }
            if proxies.is_empty() {
                return Err("select_nodes_first".into());
            }
            let source = json!({"name":"独立节点副本","kind":"node","enabled":true,"payload":{"proxies":proxies},
                "provenance":provenance,"connection_recomposed":true});
            let id = sources::add_source(&mut workspace, source)?;
            outcome.result = sources::update_sources(&mut workspace, Some(&id), cancel, progress)?;
            check(cancel)?;
            if !demo {
                storage::save(root, &workspace)?;
            }
            outcome.workspace = Some(workspace.clone());
        }
        Job::Load => {
            progress("读取独立工作区".into());
            workspace = if demo {
                model::demo_workspace()
            } else {
                storage::load(root, model::default_workspace())?
            };
            if !workspace["sources"].is_array()
                || !workspace["records"].is_array()
                || !workspace["groups"].is_array()
                || !workspace["businesses"].is_array()
            {
                return Err("workspace_structure_invalid".into());
            }
            let original = workspace.clone();
            if model::upgrade_layout(&mut workspace) && !demo {
                check(cancel)?;
                storage::save(
                    &root
                        .join("workspace-backups")
                        .join(uuid::Uuid::new_v4().to_string()),
                    &original,
                )?;
                storage::save(root, &workspace)?;
                outcome.result["layout_upgraded"] = json!(true);
            }
            outcome.workspace = Some(workspace.clone());
        }
        Job::Save => {
            progress("保存编辑并更新策略预览".into());
            check(cancel)?;
            if !demo {
                storage::save(root, &workspace)?;
            }
            outcome.result = json!({"status":"saved"});
        }
        Job::Update(ids) => {
            progress("更新来源，失败保留最近有效缓存".into());
            outcome.result = if demo {
                json!({"status":"demo","message":"演示数据不访问网络"})
            } else {
                if let Some(ids) = ids {
                    sources::update_sources_selected(&mut workspace, &ids, cancel, progress)?
                } else {
                    sources::update_sources(&mut workspace, None, cancel, progress)?
                }
            };
            check(cancel)?;
            if !demo {
                storage::save(root, &workspace)?;
            }
            outcome.workspace = Some(workspace.clone());
        }
        Job::Generate => {
            progress("解析策略依赖并生成草稿".into());
            let destination = root
                .join("drafts")
                .join(format!("build-{}", uuid::Uuid::new_v4()));
            let mut result = compiler::compile_workspace(&workspace, &destination, &target)?;
            check(cancel)?;
            progress("使用目标客户端内核校验".into());
            result["validation"] = adapters::validate_bundle(
                &PathBuf::from(result["config_path"].as_str().ok_or("draft_path_missing")?),
                core_path.as_deref(),
                &target,
                cancel,
            )?;
            result["revision"] = json!(compiler::revision(&workspace));
            result["changes"] = json!({"previous":generation.as_ref().map(|g|g["summary"].clone()).unwrap_or(Value::Null),
                "current":result["summary"],"content_changed":generation.as_ref().map(|g|g["fingerprint"]!=result["fingerprint"]).unwrap_or(true)});
            outcome.generation = Some(result);
        }
        Job::Commit => {
            progress("校验并保存不可变历史".into());
            outcome.result = adapters::commit_version(
                &current_config(&generation, &workspace)?,
                &root.join("history"),
                core_path.as_deref(),
                &target,
                cancel,
            )?;
        }
        Job::Export(destination) => {
            progress("校验并导出自包含配置".into());
            outcome.result = adapters::export_bundle(
                &current_config(&generation, &workspace)?,
                &destination,
                core_path.as_deref(),
                &target,
                cancel,
            )?;
        }
        Job::Rollback(id) => {
            progress("重新校验所选历史版本".into());
            outcome.result = adapters::rollback_version(
                &root.join("history"),
                &id,
                core_path.as_deref(),
                &target,
                cancel,
            )?;
            outcome.generation = Some(
                json!({"config_path":outcome.result["config_path"],"summary":{"historical_version":id},
                "validation":outcome.result["validation"],"revision":compiler::revision(&workspace),"warnings":[],
                "fingerprint":id,"changes":{"restored_history":true}}),
            );
        }
        Job::Discover => {
            progress("仅读取客户端来源元数据".into());
            outcome.result = discovery::discover_clients(&workspace["settings"]["config_dirs"])?;
        }
        Job::ImportProfiles(selections, clients) => {
            progress("导入勾选来源，保留原客户端".into());
            outcome.result =
                discovery::import_profiles(&mut workspace, &selections, &clients, cancel)?;
            check(cancel)?;
            if !demo {
                storage::save(root, &workspace)?;
            }
            outcome.workspace = Some(workspace.clone());
        }
        Job::Probe(front, limit, selected, retry_failed) => {
            if demo {
                outcome.result = json!({"status":"demo","message":"模拟数据不进行网络检测"});
            } else {
                progress("检测限量完整前置与落地路径".into());
                let core = core_path.ok_or("select_mihomo_core_first")?;
                workspace["_runtime_root"] = json!(root.join("probes").to_string_lossy());
                outcome.result = probe::probe_workspace(
                    &mut workspace,
                    &front,
                    limit,
                    &selected,
                    retry_failed,
                    &core,
                    cancel,
                    progress,
                )?;
                workspace.as_object_mut().unwrap().remove("_runtime_root");
                check(cancel)?;
                storage::save(root, &workspace)?;
                outcome.workspace = Some(workspace.clone());
            }
        }
        Job::ImportWorkspace(directory) => {
            if demo {
                return Err("workspace_import_disabled_in_demo".into());
            }
            if directory == root
                || (std::fs::canonicalize(&directory)
                    .ok()
                    .zip(std::fs::canonicalize(root).ok())
                    .is_some_and(|(left, right)| left == right))
            {
                return Err("workspace_import_same_directory".into());
            }
            progress("在本机读取旧 DPAPI 工作区，保留原文件".into());
            let imported = storage::load(&directory, Value::Null)?;
            if !imported.is_object()
                || !imported["groups"].is_array()
                || !imported["records"].is_array()
                || !imported["sources"].is_array()
                || !imported["businesses"].is_array()
            {
                return Err("workspace_import_invalid".into());
            }
            check(cancel)?;
            storage::save(
                &root
                    .join("workspace-backups")
                    .join(uuid::Uuid::new_v4().to_string()),
                &workspace,
            )?;
            workspace = imported;
            model::upgrade_layout(&mut workspace);
            let migrated_history = adapters::import_history(
                &directory.join("history"),
                &root.join("history"),
                cancel,
            )?;
            check(cancel)?;
            storage::save(root, &workspace)?;
            outcome.result = json!({"status":"imported","original_unchanged":true,
                "sources":workspace["sources"].as_array().map(Vec::len).unwrap_or(0),
                "nodes":workspace["records"].as_array().map(Vec::len).unwrap_or(0),"history_migration":migrated_history});
            outcome.workspace = Some(workspace.clone());
        }
        Job::Validate => {
            outcome.result = json!({"validation_issues":compiler::validate_workspace(&workspace)});
        }
    }
    if !committing {
        check(cancel)?;
    }
    progress("更新候选索引和依赖预览".into());
    outcome.preview = compiler::preview_groups(&workspace);
    outcome.workspace_fingerprint = compiler::revision(&workspace);
    let versions = adapters::history_versions(&root.join("history"))?;
    if !outcome.result.is_object() {
        outcome.result = json!({"items":outcome.result});
    }
    outcome.result["history"] = versions;
    Ok(outcome)
}

pub fn start(
    id: u64,
    revision: u64,
    job: Job,
    workspace: Value,
    generation: Option<Value>,
    root: PathBuf,
    cancel: Arc<AtomicBool>,
    sender: Sender<Event>,
    demo: bool,
    ctx: eframe::egui::Context,
) {
    let failure_sender = sender.clone();
    let failure_ctx = ctx.clone();
    if std::thread::Builder::new()
        .name(format!("proxy-config-job-{id}"))
        .spawn(move || {
            let started = Instant::now();
            let progress = |message: String| {
                let _ = sender.send(Event::Progress(id, message));
                ctx.request_repaint();
            };
            let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                execute(job, workspace, generation, &root, &cancel, &progress, demo)
            }))
            .unwrap_or_else(|_| Err("background_task_panicked".into()));
            let _ = sender.send(Event::Finished {
                id,
                revision,
                elapsed: started.elapsed().as_secs_f64(),
                result,
            });
            ctx.request_repaint();
        })
        .is_err()
    {
        let _ = failure_sender.send(Event::Finished {
            id,
            revision,
            elapsed: 0.0,
            result: Err("worker_thread_start_failed".into()),
        });
        failure_ctx.request_repaint();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn cancelled_job_returns_without_io() {
        let c = AtomicBool::new(true);
        let r = execute(
            Job::Load,
            json!({}),
            None,
            Path::new("unused"),
            &c,
            &|_| {},
            true,
        );
        assert_eq!(r.err().unwrap(), "task_cancelled");
    }
    #[test]
    fn old_draft_cannot_export() {
        let w = json!({"settings":{}});
        let g =
            Some(json!({"revision":"old","validation":{"core_ok":true},"config_path":"fictional"}));
        assert_eq!(
            current_config(&g, &w).unwrap_err(),
            "draft_outdated_generate_again"
        );
    }
    #[test]
    fn load_migrates_once_and_keeps_encrypted_original_backup() {
        let directory = tempfile::tempdir().unwrap();
        let mut old = model::default_workspace();
        old.as_object_mut().unwrap().remove("layout_schema");
        old["groups"][0]["name"] = json!("全机场聚合");
        model::rename_group_references(&mut old, "统一代理", "全机场聚合");
        storage::save(directory.path(), &old).unwrap();
        let cancel = AtomicBool::new(false);
        let first = execute(
            Job::Load,
            json!({}),
            None,
            directory.path(),
            &cancel,
            &|_| {},
            false,
        )
        .unwrap();
        assert_eq!(first.result["layout_upgraded"], true);
        assert_eq!(
            first.workspace.as_ref().unwrap()["groups"][0]["name"],
            "统一代理"
        );
        let backups = std::fs::read_dir(directory.path().join("workspace-backups"))
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .collect::<Vec<_>>();
        assert_eq!(backups.len(), 1);
        assert_eq!(storage::load(&backups[0], Value::Null).unwrap(), old);
        let upgraded = storage::load(directory.path(), Value::Null).unwrap();
        let second = execute(
            Job::Load,
            json!({}),
            None,
            directory.path(),
            &cancel,
            &|_| {},
            false,
        )
        .unwrap();
        assert_eq!(second.workspace.unwrap(), upgraded);
        assert_eq!(
            std::fs::read_dir(directory.path().join("workspace-backups"))
                .unwrap()
                .count(),
            1
        );
    }
    #[test]
    fn invalid_or_same_workspace_import_keeps_current_vault() {
        let directory = tempfile::tempdir().unwrap();
        let original = model::default_workspace();
        storage::save(directory.path(), &original).unwrap();
        let old_directory = tempfile::tempdir().unwrap();
        storage::save(old_directory.path(), &json!({"groups":[],"records":[]})).unwrap();
        let cancel = AtomicBool::new(false);
        let invalid = execute(
            Job::ImportWorkspace(old_directory.path().to_owned()),
            original.clone(),
            None,
            directory.path(),
            &cancel,
            &|_| {},
            false,
        );
        assert_eq!(invalid.err().unwrap(), "workspace_import_invalid");
        assert_eq!(
            storage::load(directory.path(), Value::Null).unwrap(),
            original
        );
        assert!(!directory.path().join("workspace-backups").exists());
        let same = execute(
            Job::ImportWorkspace(directory.path().join(".")),
            original.clone(),
            None,
            directory.path(),
            &cancel,
            &|_| {},
            false,
        );
        assert_eq!(same.err().unwrap(), "workspace_import_same_directory");
        assert_eq!(
            storage::load(directory.path(), Value::Null).unwrap(),
            original
        );
    }
    #[test]
    fn demo_independent_node_is_normalized_without_network_or_saved_vault() {
        let directory = tempfile::tempdir().unwrap();
        let cancel = AtomicBool::new(false);
        let outcome = execute(
            Job::SourceSave(
                json!({"kind":"node","name":"虚构独立来源",
            "node_input":"socks5://127.0.0.1:1080#Japan%20demo"}),
                None,
            ),
            model::default_workspace(),
            None,
            directory.path(),
            &cancel,
            &|_| {},
            true,
        )
        .unwrap();
        assert_eq!(
            outcome.workspace.unwrap()["records"]
                .as_array()
                .unwrap()
                .len(),
            1
        );
        assert!(!directory.path().join("workspace.dat").exists());
    }
    #[test]
    fn selected_source_update_updates_each_selected_source_and_leaves_others() {
        let directory = tempfile::tempdir().unwrap();
        let cancel = AtomicBool::new(false);
        let mut workspace = model::default_workspace();
        let mut ids = Vec::new();
        for index in 0..3 {
            ids.push(sources::add_source(&mut workspace, json!({"kind":"node","name":format!("虚构机场{index}"),
                "payload":{"proxies":[{"name":"Japan demo","type":"socks5","server":"127.0.0.1","port":12000+index}]}})).unwrap());
        }
        let outcome = execute(
            Job::Update(Some(ids[..2].to_vec())),
            workspace,
            None,
            directory.path(),
            &cancel,
            &|_| {},
            false,
        )
        .unwrap();
        assert_eq!(outcome.result["updated"], 2);
        let workspace = outcome.workspace.unwrap();
        assert_eq!(workspace["records"].as_array().unwrap().len(), 2);
        assert!(workspace["records"]
            .as_array()
            .unwrap()
            .iter()
            .all(|r| r["source_id"] != ids[2]));
    }
}
