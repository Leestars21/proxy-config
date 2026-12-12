use crate::{
    compiler,
    jobs::{self, Event, Job},
    model, sources,
};
use eframe::egui::{self, Color32, RichText, TextEdit};
use egui_extras::{Column, TableBuilder};
use serde_json::{json, Value};
use std::{
    collections::{BTreeSet, HashMap},
    path::PathBuf,
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc, Arc,
    },
    time::{Duration, Instant},
};

const PAGES: [&str; 6] = [
    "订阅来源",
    "节点管理",
    "策略组",
    "业务分流",
    "配置管理",
    "设置",
];

#[derive(Clone)]
struct SourceRow {
    id: String,
    name: String,
    kind: String,
    enabled: bool,
    count: usize,
    status: String,
    traffic: String,
    expiry: String,
}
#[derive(Clone)]
struct NodeRow {
    id: String,
    name: String,
    original: String,
    source: String,
    source_id: String,
    region: String,
    protocol: String,
    single: String,
    chain: String,
    single_state: String,
    chain_state: String,
    entry: String,
    exit: String,
    chain_exit: String,
    enabled: bool,
    line: String,
    search: String,
}
struct Task {
    id: u64,
    revision: u64,
    cancel: Arc<AtomicBool>,
    started: Instant,
    progress: String,
}
struct SourceEditor {
    id: Option<String>,
    name: String,
    kind: String,
    url: String,
    path: String,
    interval: u64,
    nodes: String,
}
struct GroupEditor {
    value: Value,
    tab: u8,
    search: String,
}
struct BusinessEditor {
    value: Value,
    rules: String,
}
struct NodeEditor {
    ids: Vec<String>,
    name: String,
    region: String,
}
enum Confirmation {
    Source(String),
    Group(String),
    Business(String),
    Clone(Vec<String>),
}

pub struct ProxyApp {
    root: PathBuf,
    demo: bool,
    workspace: Value,
    generation: Option<Value>,
    preview: Value,
    history: Value,
    clients: Value,
    validation_issues: Value,
    page: usize,
    revision: u64,
    next_job: u64,
    task: Option<Task>,
    sender: mpsc::Sender<Event>,
    receiver: mpsc::Receiver<Event>,
    status: String,
    error: Option<String>,
    dirty: bool,
    workspace_fingerprint: String,
    source_rows: Vec<SourceRow>,
    nodes: Vec<NodeRow>,
    visible: Vec<usize>,
    selected_sources: BTreeSet<String>,
    selected_nodes: BTreeSet<String>,
    selected_group: Option<String>,
    selected_business: Option<String>,
    selected_history: Option<String>,
    source_editor: Option<SourceEditor>,
    group_editor: Option<GroupEditor>,
    business_editor: Option<BusinessEditor>,
    node_editor: Option<NodeEditor>,
    confirmation: Option<Confirmation>,
    client_import: bool,
    profile_selection: BTreeSet<String>,
    search: String,
    filter_source: String,
    filter_region: String,
    filter_protocol: String,
    filter_status: String,
    filter_line: String,
    filter_changed: Option<Instant>,
    sort_column: u8,
    sort_desc: bool,
    probe_open: bool,
    probe_front: String,
    probe_limit: usize,
    probe_retry_failed: bool,
}

fn text(v: &Value, key: &str) -> String {
    v[key].as_str().unwrap_or("").to_owned()
}
fn strings(v: &Value) -> Vec<String> {
    v.as_array()
        .map(|a| {
            a.iter()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default()
}
fn array(v: &Value) -> &[Value] {
    v.as_array().map(Vec::as_slice).unwrap_or(&[])
}
fn generation_ready(generation: &Value, revision: &str) -> bool {
    generation["revision"].as_str() == Some(revision)
        && generation["validation"]["structural_ok"] == true
        && generation["validation"]["core_ok"] == true
        && generation["config_path"]
            .as_str()
            .is_some_and(|path| !path.is_empty())
}
fn generation_status(generation: &Value, revision: &str) -> &'static str {
    if generation["revision"].as_str() != Some(revision) {
        "编辑内容已变化，请重新生成并校验后导出"
    } else if generation["validation"]["structural_ok"] != true {
        "草稿结构校验未通过，尚未导出"
    } else if generation["validation"]["core_ok"] == false {
        "草稿已保留；目标内核校验未通过，尚未导出"
    } else if generation["validation"]["core_ok"] != true {
        "草稿已生成；目标内核校验未执行，请先在设置中选择可用内核"
    } else if generation["export"]["config_to_import"].is_string() {
        "最终配置已导出，请在客户端导入下方文件"
    } else {
        "草稿已生成并校验，本次草稿尚未导出；请点击“2. 导出配置”"
    }
}
fn label(ui: &mut egui::Ui, text: impl Into<String>) {
    ui.add(egui::Label::new(text.into()).truncate());
}
fn field(ui: &mut egui::Ui, value: &mut Value, key: &str, title: &str) {
    ui.horizontal(|ui| {
        ui.label(title);
        let mut input = text(value, key);
        if ui
            .add(TextEdit::singleline(&mut input).desired_width(320.0))
            .changed()
        {
            value[key] = json!(input);
        }
    });
}
fn number(ui: &mut egui::Ui, value: &mut Value, key: &str, title: &str, min: u64, max: u64) {
    ui.horizontal(|ui| {
        ui.label(title);
        let mut input = value[key].as_u64().unwrap_or(min);
        if ui
            .add(egui::DragValue::new(&mut input).range(min..=max))
            .changed()
        {
            value[key] = json!(input);
        }
    });
}
fn choice(ui: &mut egui::Ui, value: &mut Value, key: &str, title: &str, options: &[(&str, &str)]) {
    let mut selected = text(value, key);
    ui.horizontal(|ui| {
        ui.label(title);
        egui::ComboBox::from_id_salt((title, key))
            .selected_text(
                options
                    .iter()
                    .find(|o| o.0 == selected)
                    .map(|o| o.1)
                    .unwrap_or(&selected),
            )
            .show_ui(ui, |ui| {
                for (id, name) in options {
                    ui.selectable_value(&mut selected, id.to_string(), *name);
                }
            });
    });
    value[key] = json!(selected);
}
fn member(ui: &mut egui::Ui, value: &mut Value, key: &str, id: &str, title: &str) {
    let mut members = strings(&value[key]);
    let mut included = members.iter().any(|n| n == id);
    if ui.checkbox(&mut included, title).changed() {
        if included {
            members.push(id.to_owned());
        } else {
            members.retain(|n| n != id);
        }
        value[key] = json!(members);
    }
}
fn known_error(code: &str) -> String {
    let code = if !code.is_empty()
        && code.len() <= 80
        && code
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
    {
        code
    } else {
        "details_redacted"
    };
    let name = match code {
        "task_cancelled" | "cancelled" | "operation_cancelled" => {
            "任务已取消，未提交本次工作区快照"
        }
        "generate_first" => "请先生成并校验配置",
        "draft_outdated_generate_again" => "编辑内容已变化，请重新生成",
        "target_core_validation_required" => "目标内核校验通过后才能导出或保存历史",
        "target_core_not_found" => "未找到目标内核，请在设置中选择本机已安装的兼容内核",
        "export_version_conflict" => "已有同版本文件被修改，请选择其他导出目录；原文件已保留",
        "export_directory_create_failed" | "export_directory_invalid" => {
            "导出目录不可用，请在设置中选择可写目录后重试导出"
        }
        "select_mihomo_core_first" => "请在设置中选择已安装的 Mihomo / Verge 内核",
        "background_task_panicked" => "后台任务出现内部错误，界面仍可继续操作",
        "workspace_structure_invalid" | "workspace_import_invalid" => {
            "工作区结构无效，原文件保持原样"
        }
        "dpapi_decrypt_failed" => "当前 Windows 用户无法解密此工作区",
        "core_validation_failed" => "目标内核拒绝了配置，请核对策略引用和设置",
        "source_name_required" => "请输入来源名称",
        "request_timeout" | "request_failed" | "subscription_read_failed" => {
            "订阅下载失败，请在本机核对来源或稍后重试"
        }
        "operation_deadline_exceeded" => "任务达到总时限，请缩小本批范围后重试",
        "offline_geodata_assets_required" => "缺少所需 GeoDB，请补齐本地资源后重新生成",
        "workspace_validation_failed" | "group_reference_invalid" | "business_policy_invalid" => {
            "策略或规则引用无效，请先执行依赖检查"
        }
        "details_redacted" => "本机处理失败，异常详情已脱敏",
        _ if code.strip_prefix("http_").is_some_and(|status| {
            status.len() == 3
                && status
                    .parse::<u16>()
                    .is_ok_and(|n| (100..=599).contains(&n))
        }) =>
        {
            "订阅服务器返回 HTTP 错误"
        }
        _ => return "本机处理失败（details_redacted）".into(),
    };
    format!("{name}（{code}）")
}

fn row_matches_availability(node: &NodeRow, filter: &str) -> bool {
    match filter {
        "excluded" => !node.enabled,
        "single" => node.single_state == "passed",
        "chain" => node.chain_state == "passed",
        "unmeasured" => node.single_state == "unmeasured" || node.chain_state == "unmeasured",
        _ => true,
    }
}

impl ProxyApp {
    pub fn new(cc: &eframe::CreationContext<'_>, root: PathBuf, demo: bool) -> Self {
        let mut style = (*cc.egui_ctx.style()).clone();
        style.spacing.item_spacing = egui::vec2(9.0, 8.0);
        style.spacing.button_padding = egui::vec2(13.0, 7.0);
        style
            .text_styles
            .insert(egui::TextStyle::Body, egui::FontId::proportional(15.0));
        style
            .text_styles
            .insert(egui::TextStyle::Button, egui::FontId::proportional(15.0));
        style
            .text_styles
            .insert(egui::TextStyle::Heading, egui::FontId::proportional(26.0));
        style.visuals = egui::Visuals::light();
        style.visuals.panel_fill = Color32::from_rgb(245, 247, 250);
        style.visuals.selection.bg_fill = Color32::from_rgb(210, 236, 230);
        style.visuals.selection.stroke.color = Color32::from_rgb(20, 52, 46);
        cc.egui_ctx.set_style(style);
        let mut fonts = egui::FontDefinitions::default();
        for path in [
            r"C:\Windows\Fonts\msyh.ttc",
            r"C:\Windows\Fonts\simhei.ttf",
            r"C:\Windows\Fonts\Deng.ttf",
        ] {
            if let Ok(bytes) = std::fs::read(path) {
                fonts.font_data.insert(
                    "windows-chinese".into(),
                    egui::FontData::from_owned(bytes).into(),
                );
                fonts
                    .families
                    .get_mut(&egui::FontFamily::Proportional)
                    .unwrap()
                    .insert(0, "windows-chinese".into());
                fonts
                    .families
                    .get_mut(&egui::FontFamily::Monospace)
                    .unwrap()
                    .push("windows-chinese".into());
                break;
            }
        }
        cc.egui_ctx.set_fonts(fonts);
        let (sender, receiver) = mpsc::channel();
        let mut app = Self {
            root,
            demo,
            workspace: model::default_workspace(),
            generation: None,
            preview: json!([]),
            history: json!([]),
            clients: json!([]),
            validation_issues: json!([]),
            page: 0,
            revision: 0,
            next_job: 0,
            task: None,
            sender,
            receiver,
            status: "正在读取独立工作区".into(),
            error: None,
            dirty: false,
            workspace_fingerprint: String::new(),
            source_rows: Vec::new(),
            nodes: Vec::new(),
            visible: Vec::new(),
            selected_sources: BTreeSet::new(),
            selected_nodes: BTreeSet::new(),
            selected_group: None,
            selected_business: None,
            selected_history: None,
            source_editor: None,
            group_editor: None,
            business_editor: None,
            node_editor: None,
            confirmation: None,
            client_import: false,
            profile_selection: BTreeSet::new(),
            search: String::new(),
            filter_source: String::new(),
            filter_region: String::new(),
            filter_protocol: String::new(),
            filter_status: "all".into(),
            filter_line: String::new(),
            filter_changed: None,
            sort_column: 0,
            sort_desc: false,
            probe_open: false,
            probe_front: "前置节点选择".into(),
            probe_limit: 12,
            probe_retry_failed: false,
        };
        app.start(Job::Load, &cc.egui_ctx);
        app
    }
    fn start(&mut self, job: Job, ctx: &egui::Context) {
        if self.task.is_some() {
            self.status = "请等待当前任务或取消后再操作".into();
            return;
        }
        self.next_job += 1;
        let id = self.next_job;
        let cancel = Arc::new(AtomicBool::new(false));
        self.task = Some(Task {
            id,
            revision: self.revision,
            cancel: cancel.clone(),
            started: Instant::now(),
            progress: "正在本机处理".into(),
        });
        let mut snapshot = self.workspace.clone();
        if !snapshot["settings"].is_object() {
            snapshot["settings"] = json!({});
        }
        jobs::start(
            id,
            self.revision,
            job,
            snapshot,
            self.generation.clone(),
            self.root.clone(),
            cancel,
            self.sender.clone(),
            self.demo,
            ctx.clone(),
        );
    }
    fn changed(&mut self, ctx: &egui::Context) {
        self.revision += 1;
        self.dirty = true;
        self.workspace_fingerprint.clear();
        self.rebuild_views();
        self.start(Job::Save, ctx);
    }
    fn poll(&mut self) {
        let events: Vec<Event> = self.receiver.try_iter().collect();
        for event in events {
            match event {
                Event::Progress(id, message) => {
                    if let Some(t) = &mut self.task {
                        if t.id == id {
                            t.progress = if message.starts_with("source_update:") {
                                format!("更新来源 {}", message.trim_start_matches("source_update:"))
                            } else {
                                message
                            };
                        }
                    }
                }
                Event::Finished {
                    id,
                    revision,
                    elapsed,
                    result,
                } => {
                    let Some(t) = self.task.as_ref() else {
                        continue;
                    };
                    if t.id != id {
                        continue;
                    }
                    let stale = revision != self.revision || t.revision != revision;
                    self.task = None;
                    if stale {
                        self.status = "旧任务结果已忽略，当前编辑保持原样".into();
                        continue;
                    }
                    match result {
                        Ok(outcome) => {
                            self.workspace_fingerprint = outcome.workspace_fingerprint;
                            if let Some(workspace) = outcome.workspace {
                                self.workspace = workspace;
                                self.revision += 1;
                                self.rebuild_views();
                            }
                            if let Some(generation) = outcome.generation {
                                self.generation = Some(generation);
                                self.page = 4;
                                self.status = generation_status(
                                    self.generation.as_ref().unwrap(),
                                    &self.workspace_fingerprint,
                                )
                                .into();
                            } else {
                                self.status = format!("本机处理完成 · {elapsed:.2} 秒");
                            }
                            self.preview = outcome.preview;
                            self.history = outcome.result["history"].clone();
                            if outcome.result["validation_issues"].is_array() {
                                self.validation_issues =
                                    outcome.result["validation_issues"].clone();
                            }
                            if outcome.result["items"].is_array() {
                                self.clients = outcome.result["items"].clone();
                                if self.client_import {
                                    self.profile_selection.clear();
                                }
                            }
                            self.dirty = false;
                            if outcome.result["exported"] == true
                                && outcome.result["config_to_import"].is_string()
                            {
                                if let Some(generation) = &mut self.generation {
                                    generation["export"] = outcome.result.clone();
                                }
                                self.page = 4;
                                self.status = format!(
                                    "最终配置已导出 · {}",
                                    text(&outcome.result, "config_to_import")
                                );
                            }
                            if outcome.result["restored"] == true {
                                self.status =
                                    "历史版本已恢复，请点击“2. 导出配置”后再导入客户端".into();
                            } else if outcome.result["config_path"].is_string() {
                                self.status =
                                    format!("操作完成 · {}", text(&outcome.result, "config_path"));
                            }
                            if outcome.result["history_migration"]["errors"]
                                .as_u64()
                                .unwrap_or(0)
                                > 0
                            {
                                self.status =
                                    "工作区已导入；部分旧历史未迁移，原文件和备份仍保留".into();
                            }
                            if outcome.result["failed"].as_u64().unwrap_or(0) > 0 {
                                self.status =
                                    "部分来源更新失败，最近有效缓存已保留；请查看来源状态".into();
                            }
                            if outcome.result["attempted"].is_number() {
                                self.status=format!("路径检测：本批 {} 条，通过 {}，失败 {}，待测/待重试 {}；单跳通过 {}，链式通过 {}",
                                    outcome.result["attempted"],outcome.result["passed"],outcome.result["failed"],
                                    outcome.result["remaining"],outcome.result["single_passed"],outcome.result["chain_passed"]);
                            }
                        }
                        Err(code) => {
                            self.error = Some(known_error(&code));
                            self.status = known_error(&code);
                        }
                    }
                }
            }
        }
    }
    fn rebuild_views(&mut self) {
        let mut counts = HashMap::new();
        for r in array(&self.workspace["records"]) {
            *counts.entry(text(r, "source_id")).or_insert(0usize) += 1;
        }
        self.source_rows = array(&self.workspace["sources"])
            .iter()
            .map(|s| {
                let metadata = &s["metadata"];
                let used = metadata["upload"]
                    .as_u64()
                    .unwrap_or(0)
                    .saturating_add(metadata["download"].as_u64().unwrap_or(0));
                let status = match s["status"].as_str().unwrap_or("") {
                    "ok" => "有效",
                    "stale" => "失败 · 保留缓存",
                    "unavailable" => "无有效缓存",
                    _ => "待更新",
                };
                let error = text(s, "error_category");
                let error = if error.is_empty() {
                    text(s, "error")
                } else {
                    error
                };
                SourceRow {
                    id: text(s, "id"),
                    name: sources::public_name(&text(s, "name")),
                    kind: text(s, "kind"),
                    enabled: s["enabled"] != false,
                    count: *counts.get(&text(s, "id")).unwrap_or(&0),
                    status: format!(
                        "{status}{}",
                        if error.is_empty() {
                            String::new()
                        } else {
                            format!(" · {}", known_error(&error))
                        }
                    ),
                    traffic: metadata["total"]
                        .as_u64()
                        .map(|total| {
                            format!(
                                "{:.1} / {:.1} GB",
                                used as f64 / 1073741824.0,
                                total as f64 / 1073741824.0
                            )
                        })
                        .unwrap_or("未知".into()),
                    expiry: sources::expiry_display(&metadata["expire"]),
                }
            })
            .collect();
        let enabled: HashMap<String, bool> = self
            .source_rows
            .iter()
            .map(|s| (s.id.clone(), s.enabled))
            .collect();
        self.nodes = array(&self.workspace["records"])
            .iter()
            .map(|r| {
                let id = text(r, "id");
                let correction = &self.workspace["overrides"][&id];
                let v = &r["verification"];
                let name = correction["name"]
                    .as_str()
                    .filter(|n| !n.is_empty())
                    .unwrap_or(r["name"].as_str().unwrap_or("节点"));
                let name = sources::public_name(name);
                let original = sources::public_name(&text(r, "original_name"));
                let source = sources::public_name(&text(r, "source_name"));
                let region = correction["region"]
                    .as_str()
                    .filter(|n| !n.is_empty())
                    .unwrap_or(r["region"].as_str().unwrap_or("UNKNOWN"))
                    .to_owned();
                let corrected = if r["region"].as_str() != Some(region.as_str()) {
                    let mut record = r.clone();
                    record["region"] = json!(region);
                    Some(record)
                } else {
                    None
                };
                let effective = corrected.as_ref().unwrap_or(r);
                let single_state = compiler::availability(effective, "single").to_owned();
                let chain_state = compiler::availability(effective, "chain").to_owned();
                let display = |state: &str, ms: &Value| {
                    let raw = if state == "passed" {
                        ms.as_f64()
                            .map(|n| format!("{n:.0} ms"))
                            .unwrap_or("通过".into())
                    } else if state == "failed" {
                        "失败".into()
                    } else {
                        "未检测".into()
                    };
                    if v["synthetic"] == true {
                        format!("模拟 {raw}")
                    } else {
                        raw
                    }
                };
                NodeRow {
                    id,
                    search: format!("{name} {original} {source}").to_lowercase(),
                    name,
                    original,
                    source,
                    source_id: text(r, "source_id"),
                    region,
                    protocol: text(r, "protocol"),
                    single: display(&single_state, &v["single_ms"]),
                    chain: display(&chain_state, &v["chain_ms"]),
                    single_state,
                    chain_state,
                    entry: r["entry_region"]["value"]
                        .as_str()
                        .unwrap_or("UNKNOWN")
                        .into(),
                    exit: v["exit_region"].as_str().unwrap_or("UNKNOWN").into(),
                    chain_exit: v["chain_exit_region"].as_str().unwrap_or("UNKNOWN").into(),
                    enabled: *enabled.get(&text(r, "source_id")).unwrap_or(&false)
                        && correction["exclude"] != true
                        && correction["enabled"] != false
                        && r["excluded"] != true,
                    line: array(&r["attributes"])
                        .iter()
                        .map(|a| text(a, "property"))
                        .collect::<Vec<_>>()
                        .join(" "),
                }
            })
            .collect();
        self.filter_nodes();
    }
    fn filter_nodes(&mut self) {
        let search = self.search.to_lowercase();
        self.visible = self
            .nodes
            .iter()
            .enumerate()
            .filter(|(_, n)| {
                (self.filter_source.is_empty() || n.source_id == self.filter_source)
                    && (self.filter_region.is_empty() || n.region == self.filter_region)
                    && (self.filter_protocol.is_empty() || n.protocol == self.filter_protocol)
                    && n.search.contains(&search)
                    && (self.filter_line.is_empty() || n.line.contains(&self.filter_line))
                    && row_matches_availability(n, &self.filter_status)
            })
            .map(|(i, _)| i)
            .collect();
        let nodes = &self.nodes;
        let column = self.sort_column;
        self.visible.sort_by(|a, b| {
            let a = &nodes[*a];
            let b = &nodes[*b];
            match column {
                1 => a.source.cmp(&b.source),
                2 => a.region.cmp(&b.region),
                3 => a.protocol.cmp(&b.protocol),
                _ => a.name.cmp(&b.name),
            }
        });
        if self.sort_desc {
            self.visible.reverse();
        }
        self.filter_changed = None;
    }
    fn sidebar(&mut self, ctx: &egui::Context) {
        egui::SidePanel::left("navigation")
            .exact_width(182.0)
            .resizable(false)
            .frame(
                egui::Frame::new()
                    .fill(Color32::from_rgb(24, 37, 56))
                    .inner_margin(16.0),
            )
            .show(ctx, |ui| {
                ui.visuals_mut().override_text_color = Some(Color32::from_rgb(218, 228, 238));
                ui.add_space(16.0);
                ui.label(RichText::new("Proxy Config").size(22.0).strong());
                ui.label("本地代理配置管理");
                ui.add_space(25.0);
                for (index, page) in PAGES.iter().enumerate() {
                    let button = egui::Button::new(RichText::new(*page).size(16.0)).fill(
                        if index == self.page {
                            Color32::from_rgb(43, 65, 86)
                        } else {
                            Color32::TRANSPARENT
                        },
                    );
                    if ui.add_sized([150.0, 43.0], button).clicked() {
                        self.page = index;
                    }
                    ui.add_space(4.0);
                }
                ui.with_layout(egui::Layout::bottom_up(egui::Align::LEFT), |ui| {
                    ui.label(if self.demo {
                        "虚构演示 · 无网络"
                    } else {
                        "独立运行 · 本机 DPAPI"
                    });
                    ui.label("2.0 · Rust");
                });
            });
    }
    fn source_page(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        ui.label("来源独立于原客户端；更新失败保留最近有效缓存。");
        ui.add_space(12.0);
        let busy = self.task.is_some();
        ui.add_enabled_ui(!busy, |ui| {
            ui.horizontal_wrapped(|ui| {
                if ui.button("添加来源").clicked() {
                    self.source_editor = Some(SourceEditor {
                        id: None,
                        name: String::new(),
                        kind: "url".into(),
                        url: String::new(),
                        path: String::new(),
                        interval: 3600,
                        nodes: String::new(),
                    });
                }
                if ui.button("读取客户端").clicked() {
                    self.client_import = true;
                    self.start(Job::Discover, ctx);
                }
                if ui.button("更新全部").clicked() {
                    self.start(Job::Update(None), ctx);
                }
                let selected = self.selected_sources.iter().next().cloned();
                if ui
                    .add_enabled(selected.is_some(), egui::Button::new("更新所选"))
                    .clicked()
                {
                    self.start(
                        Job::Update(Some(self.selected_sources.iter().cloned().collect())),
                        ctx,
                    );
                }
                if ui
                    .add_enabled(selected.is_some(), egui::Button::new("编辑"))
                    .clicked()
                {
                    if let Some(s) = array(&self.workspace["sources"])
                        .iter()
                        .find(|s| Some(text(s, "id")) == selected)
                    {
                        self.source_editor = Some(SourceEditor {
                            id: selected.clone(),
                            name: text(s, "name"),
                            kind: text(s, "kind"),
                            url: String::new(),
                            path: text(s, "path"),
                            interval: s["interval"].as_u64().unwrap_or(3600),
                            nodes: String::new(),
                        });
                    }
                }
                if ui
                    .add_enabled(selected.is_some(), egui::Button::new("启用 / 禁用"))
                    .clicked()
                {
                    if let Some(id) = &selected {
                        if let Some(s) = self.workspace["sources"]
                            .as_array_mut()
                            .unwrap()
                            .iter_mut()
                            .find(|s| s["id"] == *id)
                        {
                            s["enabled"] = json!(s["enabled"] == false);
                            self.changed(ctx);
                        }
                    }
                }
                if ui
                    .add_enabled(selected.is_some(), egui::Button::new("删除"))
                    .clicked()
                {
                    self.confirmation = selected.map(Confirmation::Source);
                }
            });
        });
        ui.add_space(12.0);
        TableBuilder::new(ui)
            .striped(true)
            .resizable(true)
            .cell_layout(egui::Layout::left_to_right(egui::Align::Center))
            .columns(Column::auto(), 2)
            .column(Column::remainder().at_least(130.0))
            .columns(Column::auto(), 5)
            .header(32.0, |mut header| {
                for title in [
                    "选择",
                    "启用",
                    "机场 / 来源",
                    "方式",
                    "节点",
                    "更新状态",
                    "用量 / 总量",
                    "有效期",
                ] {
                    header.col(|ui| {
                        ui.strong(title);
                    });
                }
            })
            .body(|body| {
                body.rows(34.0, self.source_rows.len(), |mut row| {
                    let s = &self.source_rows[row.index()];
                    row.col(|ui| {
                        let mut selected = self.selected_sources.contains(&s.id);
                        if ui.checkbox(&mut selected, "").changed() {
                            if selected {
                                self.selected_sources.insert(s.id.clone());
                            } else {
                                self.selected_sources.remove(&s.id);
                            }
                        }
                    });
                    row.col(|ui| {
                        label(ui, if s.enabled { "是" } else { "否" });
                    });
                    row.col(|ui| {
                        label(ui, &s.name);
                    });
                    row.col(|ui| {
                        label(
                            ui,
                            match s.kind.as_str() {
                                "file" => "本地 YAML",
                                "node" => "独立节点",
                                _ => "订阅 URL",
                            },
                        );
                    });
                    row.col(|ui| {
                        label(ui, s.count.to_string());
                    });
                    row.col(|ui| {
                        label(ui, &s.status);
                    });
                    row.col(|ui| {
                        label(ui, &s.traffic);
                    });
                    row.col(|ui| {
                        label(ui, &s.expiry);
                    });
                });
            });
    }
    fn node_page(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        ui.label("标注地区、入口地区和实际出口分别展示；线路属性仅表示机场标注。");
        let busy = self.task.is_some();
        ui.horizontal_wrapped(|ui| {
            if ui.button("全选当前筛选").clicked() {
                for i in &self.visible {
                    self.selected_nodes.insert(self.nodes[*i].id.clone());
                }
            }
            if ui.button("清除选择").clicked() {
                self.selected_nodes.clear();
            }
            ui.add_enabled_ui(!busy && !self.selected_nodes.is_empty(), |ui| {
                let ids: Vec<String> = self.selected_nodes.iter().cloned().collect();
                if ui.button("批量排除").clicked() {
                    self.start(Job::EditNodes(ids.clone(), json!({"exclude":true})), ctx);
                }
                if ui.button("恢复启用").clicked() {
                    self.start(
                        Job::EditNodes(ids.clone(), json!({"exclude":false,"enabled":true})),
                        ctx,
                    );
                }
                if ui.button("名称 / 地区").clicked() {
                    let node = self.nodes.iter().find(|n| Some(&n.id) == ids.first());
                    self.node_editor = Some(NodeEditor {
                        ids: ids.clone(),
                        name: if ids.len() == 1 {
                            node.map(|n| n.name.clone()).unwrap_or_default()
                        } else {
                            String::new()
                        },
                        region: node.map(|n| n.region.clone()).unwrap_or("UNKNOWN".into()),
                    });
                }
                if ui.button("加入固定组").clicked() {
                    let mut value = model::new_group("我的固定节点", "select");
                    value["mode"] = json!("fixed");
                    value["node_ids"] = json!(ids);
                    self.group_editor = Some(GroupEditor {
                        value,
                        tab: 1,
                        search: String::new(),
                    });
                }
                if ui.button("独立副本").clicked() {
                    self.confirmation = Some(Confirmation::Clone(ids));
                }
            });
            if ui
                .add_enabled(!busy, egui::Button::new("检测完整路径"))
                .clicked()
            {
                self.probe_open = true;
            }
        });
        ui.add_space(8.0);
        let mut changed = false;
        ui.horizontal_wrapped(|ui| {
            egui::ComboBox::from_id_salt("source_filter")
                .selected_text(
                    self.source_rows
                        .iter()
                        .find(|s| s.id == self.filter_source)
                        .map(|s| s.name.as_str())
                        .unwrap_or("全部机场"),
                )
                .show_ui(ui, |ui| {
                    changed |= ui
                        .selectable_value(&mut self.filter_source, String::new(), "全部机场")
                        .changed();
                    for s in &self.source_rows {
                        changed |= ui
                            .selectable_value(&mut self.filter_source, s.id.clone(), &s.name)
                            .changed();
                    }
                });
            egui::ComboBox::from_id_salt("region_filter")
                .selected_text(
                    model::REGIONS
                        .iter()
                        .find(|r| r.0 == self.filter_region)
                        .map(|r| r.1)
                        .unwrap_or(if self.filter_region.is_empty() {
                            "全部地区"
                        } else {
                            self.filter_region.as_str()
                        }),
                )
                .show_ui(ui, |ui| {
                    changed |= ui
                        .selectable_value(&mut self.filter_region, String::new(), "全部地区")
                        .changed();
                    for (id, name) in model::REGIONS {
                        changed |= ui
                            .selectable_value(&mut self.filter_region, id.to_string(), *name)
                            .changed();
                    }
                    let extra: BTreeSet<&str> = self
                        .nodes
                        .iter()
                        .map(|n| n.region.as_str())
                        .filter(|id| !model::REGIONS.iter().any(|(known, _)| known == id))
                        .collect();
                    for id in extra {
                        changed |= ui
                            .selectable_value(&mut self.filter_region, id.to_owned(), id)
                            .changed();
                    }
                });
            egui::ComboBox::from_id_salt("protocol_filter")
                .selected_text(if self.filter_protocol.is_empty() {
                    "全部协议"
                } else {
                    &self.filter_protocol
                })
                .show_ui(ui, |ui| {
                    changed |= ui
                        .selectable_value(&mut self.filter_protocol, String::new(), "全部协议")
                        .changed();
                    let protocols: BTreeSet<&str> =
                        self.nodes.iter().map(|n| n.protocol.as_str()).collect();
                    for p in protocols {
                        changed |= ui
                            .selectable_value(&mut self.filter_protocol, p.to_owned(), p)
                            .changed();
                    }
                });
            egui::ComboBox::from_id_salt("availability_filter")
                .selected_text(match self.filter_status.as_str() {
                    "single" => "已验证单跳",
                    "chain" => "已验证链式",
                    "excluded" => "已排除",
                    "unmeasured" => "未检测",
                    _ => "全部状态",
                })
                .show_ui(ui, |ui| {
                    for (id, title) in [
                        ("all", "全部状态"),
                        ("unmeasured", "未检测"),
                        ("single", "已验证单跳"),
                        ("chain", "已验证链式"),
                        ("excluded", "已排除"),
                    ] {
                        changed |= ui
                            .selectable_value(&mut self.filter_status, id.to_string(), title)
                            .changed();
                    }
                });
            egui::ComboBox::from_id_salt("line_filter")
                .selected_text(if self.filter_line.is_empty() {
                    "全部线路标注"
                } else {
                    &self.filter_line
                })
                .show_ui(ui, |ui| {
                    changed |= ui
                        .selectable_value(&mut self.filter_line, String::new(), "全部线路标注")
                        .changed();
                    for (id, title) in [
                        ("residential", "住宅标注"),
                        ("native_ip", "原生标注"),
                        ("transit_route", "中转标注"),
                        ("dedicated_route", "专线标注"),
                    ] {
                        changed |= ui
                            .selectable_value(&mut self.filter_line, id.to_string(), title)
                            .changed();
                    }
                });
            if ui
                .add(
                    TextEdit::singleline(&mut self.search)
                        .hint_text("搜索名称或机场")
                        .desired_width(180.0),
                )
                .changed()
            {
                self.filter_changed = Some(Instant::now());
                ctx.request_repaint_after(Duration::from_millis(120));
            }
        });
        if changed {
            self.filter_nodes();
        }
        if self
            .filter_changed
            .is_some_and(|time| time.elapsed() > Duration::from_millis(100))
        {
            self.filter_nodes();
        }
        ui.label(format!(
            "显示 {} / {} 个节点 · 已选 {} 个",
            self.visible.len(),
            self.nodes.len(),
            self.selected_nodes.len()
        ));
        let mut sort = None;
        egui::ScrollArea::horizontal().show(ui, |ui| {
            TableBuilder::new(ui)
                .striped(true)
                .resizable(true)
                .cell_layout(egui::Layout::left_to_right(egui::Align::Center))
                .column(Column::exact(30.0))
                .column(Column::initial(195.0))
                .column(Column::initial(125.0))
                .column(Column::initial(180.0))
                .columns(Column::initial(82.0), 8)
                .header(30.0, |mut header| {
                    for (i, title) in [
                        "选",
                        "显示名称",
                        "机场",
                        "原始名称",
                        "标注地区",
                        "协议",
                        "单跳",
                        "链式",
                        "入口地区",
                        "单跳出口",
                        "链式出口",
                        "启用",
                    ]
                    .iter()
                    .enumerate()
                    {
                        header.col(|ui| {
                            if [1, 2, 4, 5].contains(&i) {
                                if ui.button(*title).clicked() {
                                    sort = Some(match i {
                                        2 => 1,
                                        4 => 2,
                                        5 => 3,
                                        _ => 0,
                                    });
                                }
                            } else {
                                ui.strong(*title);
                            }
                        });
                    }
                })
                .body(|body| {
                    body.rows(32.0, self.visible.len(), |mut row| {
                        let n = &self.nodes[self.visible[row.index()]];
                        row.col(|ui| {
                            let mut selected = self.selected_nodes.contains(&n.id);
                            if ui.checkbox(&mut selected, "").changed() {
                                if selected {
                                    self.selected_nodes.insert(n.id.clone());
                                } else {
                                    self.selected_nodes.remove(&n.id);
                                }
                            }
                        });
                        row.col(|ui| {
                            label(ui, &n.name);
                        });
                        row.col(|ui| {
                            label(ui, &n.source);
                        });
                        row.col(|ui| {
                            label(ui, &n.original);
                        });
                        row.col(|ui| {
                            label(ui, &n.region);
                        });
                        row.col(|ui| {
                            label(ui, &n.protocol);
                        });
                        row.col(|ui| {
                            label(ui, &n.single);
                        });
                        row.col(|ui| {
                            label(ui, &n.chain);
                        });
                        row.col(|ui| {
                            label(ui, &n.entry);
                        });
                        row.col(|ui| {
                            label(ui, &n.exit);
                        });
                        row.col(|ui| {
                            label(ui, &n.chain_exit);
                        });
                        row.col(|ui| {
                            label(ui, if n.enabled { "是" } else { "否" });
                        });
                    });
                });
        });
        if let Some(column) = sort {
            self.sort_desc = self.sort_column == column && !self.sort_desc;
            self.sort_column = column;
            self.filter_nodes();
        }
    }
    fn group_page(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        ui.label("固定勾选与动态筛选分别保存；落地“全部”纳入合法未测候选，“已验证”要求当前前置池的完整路径认证。");
        let busy = self.task.is_some();
        let mut action = None;
        ui.add_enabled_ui(!busy, |ui| {
            ui.horizontal_wrapped(|ui| {
                if ui.button("新建组").clicked() {
                    self.group_editor = Some(GroupEditor {
                        value: model::new_group("新策略组", "select"),
                        tab: 0,
                        search: String::new(),
                    });
                }
                let selected = self.selected_group.is_some();
                for (title, id) in [
                    ("编辑", 0),
                    ("复制", 1),
                    ("上移", 2),
                    ("下移", 3),
                    ("删除", 4),
                ] {
                    if ui.add_enabled(selected, egui::Button::new(title)).clicked() {
                        action = Some(id);
                    }
                }
                if ui.button("检查依赖与规则").clicked() {
                    self.start(Job::Validate, ctx);
                }
            });
        });
        if let Some(action) = action {
            self.group_action(action, ctx);
        }
        ui.add_space(10.0);
        egui::ScrollArea::vertical()
            .max_height(130.0)
            .id_salt("group_validation")
            .show(ui, |ui| {
                for issue in array(&self.validation_issues).iter().take(20) {
                    ui.colored_label(
                        if issue["severity"] == "error" {
                            Color32::from_rgb(180, 45, 45)
                        } else {
                            Color32::from_rgb(170, 93, 20)
                        },
                        format!(
                            "{}：{}",
                            sources::public_name(&text(issue, "group")),
                            text(issue, "message")
                        ),
                    );
                }
            });
        let groups = array(&self.workspace["groups"]);
        let preview: HashMap<String, &Value> = array(&self.preview)
            .iter()
            .map(|p| (text(p, "id"), p))
            .collect();
        TableBuilder::new(ui)
            .striped(true)
            .resizable(true)
            .column(Column::initial(195.0))
            .columns(Column::auto(), 4)
            .column(Column::remainder().at_least(130.0))
            .column(Column::auto())
            .header(30.0, |mut header| {
                for title in [
                    "策略组",
                    "类型",
                    "连接方式",
                    "成员规则",
                    "候选",
                    "依赖",
                    "隐藏",
                ] {
                    header.col(|ui| {
                        ui.strong(title);
                    });
                }
            })
            .body(|body| {
                body.rows(34.0, groups.len(), |mut row| {
                    let g = &groups[row.index()];
                    let id = text(g, "id");
                    row.col(|ui| {
                        if ui
                            .selectable_label(
                                self.selected_group.as_ref() == Some(&id),
                                sources::public_name(&text(g, "name")),
                            )
                            .clicked()
                        {
                            self.selected_group = Some(id.clone());
                        }
                    });
                    row.col(|ui| {
                        label(ui, text(g, "type"));
                    });
                    row.col(|ui| {
                        label(
                            ui,
                            match g["connection"].as_str().unwrap_or("single") {
                                "chain" => "自定义链式",
                                "native" => "原生链式",
                                _ => "单跳",
                            },
                        );
                    });
                    row.col(|ui| {
                        label(
                            ui,
                            if g["mode"] == "fixed" {
                                "固定勾选"
                            } else {
                                "动态筛选"
                            },
                        );
                    });
                    row.col(|ui| {
                        label(
                            ui,
                            preview
                                .get(&id)
                                .map(|p| p["count"].to_string())
                                .unwrap_or("计算中".into()),
                        );
                    });
                    row.col(|ui| {
                        let dependencies = preview
                            .get(&id)
                            .map(|p| strings(&p["dependencies"]))
                            .unwrap_or_else(|| strings(&g["references"]));
                        label(ui, dependencies.join(" → "));
                    });
                    row.col(|ui| {
                        label(ui, if g["hidden"] == true { "是" } else { "否" });
                    });
                });
            });
    }
    fn group_action(&mut self, action: u8, ctx: &egui::Context) {
        let Some(id) = self.selected_group.clone() else {
            return;
        };
        let groups = self.workspace["groups"].as_array_mut().unwrap();
        let Some(index) = groups.iter().position(|g| g["id"] == id) else {
            return;
        };
        match action {
            0 => {
                self.group_editor = Some(GroupEditor {
                    value: groups[index].clone(),
                    tab: 0,
                    search: String::new(),
                })
            }
            1 => {
                let mut value = groups[index].clone();
                value["id"] = json!(model::identifier("group"));
                value["name"] = json!(format!("{} · 副本", text(&value, "name")));
                self.group_editor = Some(GroupEditor {
                    value,
                    tab: 0,
                    search: String::new(),
                });
            }
            2 if index > 0 => {
                groups.swap(index, index - 1);
                self.changed(ctx);
            }
            3 if index + 1 < groups.len() => {
                groups.swap(index, index + 1);
                self.changed(ctx);
            }
            4 => self.confirmation = Some(Confirmation::Group(id)),
            _ => {}
        }
    }
    fn business_page(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        ui.label("按顺序匹配；共享策略变化会影响所有引用它的业务，具体节点可作为独立出口。");
        let busy = self.task.is_some();
        let mut action = None;
        ui.add_enabled_ui(!busy,|ui|{ui.horizontal(|ui|{
            if ui.button("新增业务").clicked(){self.business_editor=Some(BusinessEditor{value:json!({"id":model::identifier("business"),"name":"新业务","enabled":true,"policy":"DIRECT","rules":[]}),rules:String::new()});}
            for (title,id) in [("编辑",0),("上移",1),("下移",2),("启用 / 禁用",3),("删除",4)]{if ui.add_enabled(self.selected_business.is_some(),egui::Button::new(title)).clicked(){action=Some(id);}}
        });});
        if let Some(action) = action {
            let id = self.selected_business.clone().unwrap();
            let businesses = self.workspace["businesses"].as_array_mut().unwrap();
            if let Some(index) = businesses.iter().position(|b| b["id"] == id) {
                match action {
                    0 => {
                        self.business_editor = Some(BusinessEditor {
                            value: businesses[index].clone(),
                            rules: strings(&businesses[index]["rules"]).join("\n"),
                        })
                    }
                    1 if index > 0 => {
                        businesses.swap(index, index - 1);
                        self.changed(ctx);
                    }
                    2 if index + 1 < businesses.len() => {
                        businesses.swap(index, index + 1);
                        self.changed(ctx);
                    }
                    3 => {
                        businesses[index]["enabled"] = json!(businesses[index]["enabled"] == false);
                        self.changed(ctx);
                    }
                    4 => self.confirmation = Some(Confirmation::Business(id)),
                    _ => {}
                }
            }
        }
        ui.add_space(10.0);
        let businesses = array(&self.workspace["businesses"]);
        TableBuilder::new(ui)
            .striped(true)
            .resizable(true)
            .column(Column::auto())
            .column(Column::initial(175.0))
            .column(Column::initial(195.0))
            .column(Column::auto())
            .column(Column::remainder())
            .column(Column::auto())
            .header(30.0, |mut header| {
                for title in ["顺序", "业务", "关联策略", "规则数", "共享影响", "启用"]
                {
                    header.col(|ui| {
                        ui.strong(title);
                    });
                }
            })
            .body(|body| {
                body.rows(35.0, businesses.len(), |mut row| {
                    let b = &businesses[row.index()];
                    let id = text(b, "id");
                    let policy = text(b, "policy");
                    let ordinal = row.index() + 1;
                    row.col(|ui| {
                        label(ui, ordinal.to_string());
                    });
                    row.col(|ui| {
                        if ui
                            .selectable_label(
                                self.selected_business.as_ref() == Some(&id),
                                sources::public_name(&text(b, "name")),
                            )
                            .clicked()
                        {
                            self.selected_business = Some(id);
                        }
                    });
                    row.col(|ui| {
                        label(ui, sources::public_name(&policy));
                    });
                    row.col(|ui| {
                        label(ui, array(&b["rules"]).len().to_string());
                    });
                    row.col(|ui| {
                        label(
                            ui,
                            businesses
                                .iter()
                                .filter(|other| {
                                    other["id"] != b["id"]
                                        && other["policy"] == policy
                                        && other["enabled"] != false
                                })
                                .map(|other| sources::public_name(&text(other, "name")))
                                .collect::<Vec<_>>()
                                .join("、"),
                        );
                    });
                    row.col(|ui| {
                        label(ui, if b["enabled"] == false { "否" } else { "是" });
                    });
                });
            });
    }
    fn configuration_page(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        ui.label("先生成并校验草稿，核对摘要后导出最终配置，再由你在客户端导入和使用。");
        let ready = self
            .generation
            .as_ref()
            .is_some_and(|g| generation_ready(g, &self.workspace_fingerprint));
        ui.add_enabled_ui(self.task.is_none(), |ui| {
            ui.horizontal_wrapped(|ui| {
                if ui.button("1. 生成并校验").clicked() {
                    self.start(Job::Generate, ctx);
                }
                if ui
                    .add_enabled(ready, egui::Button::new("2. 导出配置"))
                    .clicked()
                {
                    self.start(
                        Job::Export(model::output_directory(&self.workspace, &self.root)),
                        ctx,
                    );
                }
                if ui
                    .add_enabled(ready, egui::Button::new("保存历史版本"))
                    .clicked()
                {
                    self.start(Job::Commit, ctx);
                }
                if ui
                    .add_enabled(
                        self.selected_history.is_some(),
                        egui::Button::new("回滚所选"),
                    )
                    .clicked()
                {
                    self.start(Job::Rollback(self.selected_history.clone().unwrap()), ctx);
                }
            });
        });
        ui.label(format!(
            "导出目录：{}（配置直接放在此目录，文件名区分 Rust、目标和版本）",
            model::output_directory(&self.workspace, &self.root).display()
        ));
        if let Some(generation) = &self.generation {
            ui.strong(generation_status(generation, &self.workspace_fingerprint));
            if let Some(path) = generation["export"]["config_to_import"].as_str() {
                ui.label(if ready {
                    "客户端应导入的最终文件："
                } else {
                    "此前成功导出的文件（当前编辑需要重新生成并导出）："
                });
                ui.add(egui::Label::new(path).wrap().selectable(true));
                if ui.button("复制最终文件路径").clicked() {
                    ctx.copy_text(path.to_owned());
                }
            }
        }
        ui.add_space(12.0);
        egui::ScrollArea::vertical()
            .id_salt("configuration_summary")
            .max_height(280.0)
            .show(ui, |ui| {
                if let Some(g) = &self.generation {
                    let s = &g["summary"];
                    let v = &g["validation"];
                    if s["historical_version"].is_string() {
                        ui.strong(format!("当前历史版本：{}", text(s, "historical_version")));
                    } else {
                        ui.strong(format!(
                            "来源 {} · 节点 {} · 策略组 {} · 业务 {} · 规则 {}",
                            s["sources"], s["nodes"], s["groups"], s["businesses"], s["rules"]
                        ));
                        ui.label(format!(
                            "原生链式节点 {} · 自定义链式副本 {}",
                            s["native_nodes"], s["custom_chain_instances"]
                        ));
                    }
                    ui.label(format!(
                        "结构校验：{} · 内核校验：{}",
                        if v["structural_ok"] == true {
                            "通过"
                        } else {
                            "未通过"
                        },
                        if v["core_ok"] == true {
                            "通过"
                        } else if v["core_ok"] == false {
                            "未通过"
                        } else {
                            "未执行"
                        }
                    ));
                    if v["core_version"].is_string() {
                        ui.label(format!("内核：{}", text(v, "core_version")));
                    }
                    if let Some(revision) = g["revision"].as_str() {
                        if revision != self.workspace_fingerprint {
                            ui.colored_label(
                                Color32::from_rgb(170, 93, 20),
                                "编辑内容已变化，必须重新生成",
                            );
                        }
                    }
                    let previous = &g["changes"]["previous"];
                    let current = &g["summary"];
                    if previous.is_object() {
                        ui.label(format!(
                            "与上次草稿：节点 {} → {}，规则 {} → {}",
                            previous["nodes"],
                            current["nodes"],
                            previous["rules"],
                            current["rules"]
                        ));
                    }
                    for warning in array(&g["warnings"]).iter().take(15) {
                        ui.label(format!(
                            "{}：{}",
                            sources::public_name(&text(warning, "group")),
                            text(warning, "message")
                        ));
                    }
                    for error in array(&v["errors"]) {
                        ui.colored_label(
                            Color32::from_rgb(180, 45, 45),
                            error.as_str().unwrap_or("validation_error"),
                        );
                    }
                    ui.collapsing("本机草稿详情", |ui| {
                        ui.label("草稿依赖旁边的 providers 文件，仅用于本机校验。客户端请导入上方最终文件。");
                        ui.add(
                            egui::Label::new(format!("草稿：{}", text(g, "config_path")))
                                .wrap()
                                .selectable(true),
                        );
                    });
                    if self.workspace["settings"]["target"] == "flclash" {
                        ui.label("FlClash 静态接口不证明实际候选加载；请在客户端核对。");
                    }
                } else {
                    ui.label(
                        "尚未生成。请在设置中选择目标客户端和已安装内核，再点击“1. 生成并校验”；核对后点击“2. 导出配置”才会写入 output。",
                    );
                }
            });
        ui.separator();
        ui.strong("历史版本");
        TableBuilder::new(ui)
            .striped(true)
            .column(Column::initial(230.0))
            .columns(Column::auto(), 4)
            .header(30.0, |mut header| {
                for title in ["版本", "目标", "策略组", "规则", "保存时间"] {
                    header.col(|ui| {
                        ui.strong(title);
                    });
                }
            })
            .body(|body| {
                body.rows(33.0, array(&self.history).len(), |mut row| {
                    let h = &array(&self.history)[row.index()];
                    let id = text(h, "version");
                    row.col(|ui| {
                        if ui
                            .selectable_label(self.selected_history.as_ref() == Some(&id), &id)
                            .clicked()
                        {
                            self.selected_history = Some(id);
                        }
                    });
                    row.col(|ui| {
                        label(ui, text(h, "target"));
                    });
                    row.col(|ui| {
                        label(ui, h["groups"].to_string());
                    });
                    row.col(|ui| {
                        label(ui, h["rules"].to_string());
                    });
                    row.col(|ui| {
                        label(ui, text(h, "created"));
                    });
                });
            });
    }
    fn settings_page(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        ui.label("客户端未运行时仍可编辑和导出；仅使用已安装内核进行限时独立校验。");
        let mut save = false;
        let mut discover = false;
        let before = self.workspace["settings"].clone();
        ui.add_enabled_ui(self.task.is_none(), |ui| {
            choice(
                ui,
                &mut self.workspace["settings"],
                "target",
                "目标客户端",
                &[
                    ("mihomo", "通用 Mihomo"),
                    ("flclash", "FlClash"),
                    ("verge", "Clash Verge Rev"),
                ],
            );
            field(
                ui,
                &mut self.workspace["settings"],
                "core_path",
                "校验内核路径",
            );
            if ui.button("选择内核 EXE").clicked() {
                if let Some(path) = rfd::FileDialog::new()
                    .add_filter("内核", &["exe"])
                    .pick_file()
                {
                    self.workspace["settings"]["core_path"] = json!(path.to_string_lossy());
                    self.dirty = true;
                }
            }
            field(
                ui,
                &mut self.workspace["settings"],
                "output_dir",
                "导出目录（留空使用 output）",
            );
            if ui.button("选择导出目录").clicked() {
                if let Some(path) = rfd::FileDialog::new()
                    .set_directory(model::output_directory(&self.workspace, &self.root))
                    .pick_folder()
                {
                    self.workspace["settings"]["output_dir"] = json!(path.to_string_lossy());
                }
            }
            if !self.workspace["settings"]["config_dirs"].is_object() {
                self.workspace["settings"]["config_dirs"] = json!({});
            }
            field(
                ui,
                &mut self.workspace["settings"]["config_dirs"],
                "flclash",
                "FlClash 配置目录",
            );
            field(
                ui,
                &mut self.workspace["settings"]["config_dirs"],
                "verge",
                "Verge 配置目录",
            );
            ui.add_space(14.0);
            ui.horizontal(|ui| {
                if ui.button("保存设置").clicked() {
                    save = true;
                }
                if ui.button("自动发现客户端").clicked() {
                    discover = true;
                }
            });
            ui.separator();
            ui.strong("工作区迁移");
            ui.label(
                "选择旧版 workspace.dat 所在目录，只在本机读取；旧文件保留，当前工作区先备份。",
            );
            if ui.button("导入旧版工作区").clicked() {
                if let Some(path) = rfd::FileDialog::new()
                    .set_title("选择旧版 DPAPI 工作区目录")
                    .pick_folder()
                {
                    self.start(Job::ImportWorkspace(path), ctx);
                }
            }
        });
        if before != self.workspace["settings"] {
            self.revision += 1;
            self.dirty = true;
            self.workspace_fingerprint.clear();
        }
        if save {
            self.changed(ctx);
        }
        if discover {
            self.client_import = false;
            self.start(Job::Discover, ctx);
        }
        ui.add_space(18.0);
        ui.label(format!("当前独立工作区：{}", self.root.display()));
        ui.label("订阅、节点和凭据整体使用 Windows 用户 DPAPI 保存。导出 YAML 包含连接凭据，作为私人文件保管。");
        let mut detected_core = None;
        for c in array(&self.clients) {
            ui.horizontal(|ui| {
                ui.label(format!(
                    "{}：{} · 可读取来源 {} 个 · {}",
                    text(c, "name"),
                    if c["installed"] == true {
                        "已识别"
                    } else {
                        "未识别"
                    },
                    array(&c["profiles"]).len(),
                    if text(c, "core_path").is_empty() {
                        "未发现内核"
                    } else {
                        "内核已识别"
                    }
                ));
                if !text(c, "core_path").is_empty()
                    && ui
                        .add_enabled(self.task.is_none(), egui::Button::new("使用此内核"))
                        .clicked()
                {
                    detected_core = Some((text(c, "id"), text(c, "core_path")));
                }
            });
        }
        if let Some((target, core)) = detected_core {
            self.workspace["settings"]["target"] = json!(target);
            self.workspace["settings"]["core_path"] = json!(core);
            self.changed(ctx);
        }
    }
    fn source_dialog(&mut self, ctx: &egui::Context) {
        let Some(mut editor) = self.source_editor.take() else {
            return;
        };
        let mut open = true;
        let mut submit = false;
        egui::Window::new(if editor.id.is_some() {
            "编辑来源"
        } else {
            "添加来源"
        })
        .id(egui::Id::new("source_editor"))
        .open(&mut open)
        .collapsible(false)
        .default_width(610.0)
        .show(ctx, |ui| {
            ui.horizontal(|ui| {
                ui.label("机场名称");
                ui.add(TextEdit::singleline(&mut editor.name).desired_width(420.0));
            });
            egui::ComboBox::from_id_salt("source_kind")
                .selected_text(match editor.kind.as_str() {
                    "file" => "本地 YAML",
                    "node" => "独立节点",
                    _ => "订阅 URL",
                })
                .show_ui(ui, |ui| {
                    for (id, title) in [
                        ("url", "订阅 URL"),
                        ("file", "本地 YAML"),
                        ("node", "独立节点"),
                    ] {
                        ui.selectable_value(&mut editor.kind, id.to_string(), title);
                    }
                });
            match editor.kind.as_str() {
                "url" => {
                    ui.label("订阅 URL（隐藏输入，已有 URL 留空表示保留）");
                    ui.add(
                        TextEdit::singleline(&mut editor.url)
                            .password(true)
                            .desired_width(f32::INFINITY),
                    );
                }
                "file" => {
                    ui.label("本地 YAML 路径");
                    ui.add(TextEdit::singleline(&mut editor.path).desired_width(f32::INFINITY));
                    if ui.button("选择 YAML 文件").clicked() {
                        if let Some(path) = rfd::FileDialog::new()
                            .add_filter("YAML", &["yaml", "yml"])
                            .pick_file()
                        {
                            editor.path = path.to_string_lossy().into();
                        }
                    }
                }
                _ => {
                    ui.label("独立节点 YAML，已有节点留空表示保留（仅在本机解析）");
                    ui.add(
                        TextEdit::multiline(&mut editor.nodes)
                            .desired_rows(10)
                            .desired_width(f32::INFINITY),
                    );
                }
            }
            ui.horizontal(|ui| {
                ui.label("更新周期（秒）");
                ui.add(egui::DragValue::new(&mut editor.interval).range(60..=86400));
            });
            ui.add_space(10.0);
            if ui
                .add_enabled(self.task.is_none(), egui::Button::new("保存来源"))
                .clicked()
            {
                submit = true;
            }
        });
        if submit {
            let mut item = json!({"name":editor.name.trim(),"kind":editor.kind,"path":editor.path.trim(),"interval":editor.interval});
            if !editor.url.trim().is_empty() {
                item["url"] = json!(editor.url.trim());
            }
            if editor.kind == "node" {
                item["node_input"] = json!(editor.nodes);
            }
            self.start(Job::SourceSave(item, editor.id), ctx);
        } else if open {
            self.source_editor = Some(editor);
        }
    }
    fn group_dialog(&mut self, ctx: &egui::Context) {
        let Some(mut editor) = self.group_editor.take() else {
            return;
        };
        let mut open = true;
        let mut submit = false;
        egui::Window::new("策略组编辑").id(egui::Id::new("group_editor")).open(&mut open).collapsible(false).default_width(780.0).show(ctx,|ui|{
            ui.horizontal(|ui|{for (i,title) in ["基本与筛选","成员与依赖","链式与高级"].iter().enumerate(){ui.selectable_value(&mut editor.tab,i as u8,*title);}});
            ui.separator();
            egui::ScrollArea::vertical().max_height(535.0).show(ui,|ui|{
                match editor.tab {
                    0=>{
                        field(ui,&mut editor.value,"name","策略组名称");field(ui,&mut editor.value,"icon","图标 URL");
                        choice(ui,&mut editor.value,"type","策略类型",&[("select","手动选择"),("url-test","自动测速"),("fallback","故障转移"),("load-balance","负载均衡")]);
                        choice(ui,&mut editor.value,"connection","连接方式",&[("single","普通单跳"),("native","机场原生链式"),("chain","自定义链式")]);
                        choice(ui,&mut editor.value,"mode","节点导入",&[("dynamic","动态筛选"),("fixed","固定勾选")]);
                        let mut hidden=editor.value["hidden"]==true;if ui.checkbox(&mut hidden,"在客户端隐藏此辅助组").changed(){editor.value["hidden"]=json!(hidden);}
                        if !editor.value["filter"].is_object(){editor.value["filter"]=json!({});}
                        ui.separator();ui.strong("动态筛选条件");
                        ui.horizontal_wrapped(|ui|{for (id,name) in model::REGIONS{member(ui,&mut editor.value["filter"],"regions",id,name);}});
                        let mut extra_regions=strings(&editor.value["filter"]["regions"]).into_iter()
                            .filter(|id|!model::REGIONS.iter().any(|(known,_)|*known==id)).collect::<Vec<_>>().join(",");
                        ui.horizontal(|ui|{ui.label("其他地区代码（逗号分隔）");if ui.text_edit_singleline(&mut extra_regions).changed(){
                            let mut regions=strings(&editor.value["filter"]["regions"]).into_iter().filter(|id|model::REGIONS.iter().any(|(known,_)|*known==id)).collect::<Vec<_>>();
                            regions.extend(extra_regions.split(',').map(str::trim).filter(|id|!id.is_empty()).map(str::to_uppercase));
                            regions.sort();regions.dedup();editor.value["filter"]["regions"]=json!(regions);
                        }});
                        ui.label("机场来源");for s in &self.source_rows{member(ui,&mut editor.value["filter"],"sources",&s.id,&s.name);}
                        let mut protocols=strings(&editor.value["filter"]["protocols"]).join(",");ui.horizontal(|ui|{ui.label("协议（逗号分隔）");if ui.text_edit_singleline(&mut protocols).changed(){editor.value["filter"]["protocols"]=json!(protocols.split(',').map(str::trim).filter(|p|!p.is_empty()).collect::<Vec<_>>());}});
                        field(ui,&mut editor.value["filter"],"search","名称包含");field(ui,&mut editor.value["filter"],"regex","名称正则");
                        choice(ui,&mut editor.value["filter"],"availability","可用性",&[("all","全部"),("passed","对应连接已验证"),("failed","对应连接失败"),("unmeasured","未检测")]);
                        field(ui,&mut editor.value["filter"],"line","机场线路标注关键词");
                    }
                    1=>{
                        ui.strong("固定节点（新节点不会自动覆盖固定选择）");
                        ui.add(TextEdit::singleline(&mut editor.search).hint_text("搜索成员").desired_width(400.0));
                        let query=editor.search.to_lowercase();let rows:Vec<&NodeRow>=self.nodes.iter().filter(|n|n.search.contains(&query)).collect();
                        egui::ScrollArea::vertical().id_salt("fixed_members").max_height(205.0).show_rows(ui,29.0,rows.len(),|ui,range|{
                            for i in range{let n=rows[i];member(ui,&mut editor.value,"node_ids",&n.id,&format!("{} · {} · {}",n.name,n.source,n.region));}
                        });
                        let present:BTreeSet<&str>=self.nodes.iter().map(|n|n.id.as_str()).collect();
                        let missing=strings(&editor.value["node_ids"]).iter().filter(|id|!present.contains(id.as_str())).count();
                        if missing>0{ui.colored_label(Color32::from_rgb(175,95,20),format!("有 {missing} 个固定 ID 当前缺失，仍保留原选择")); }
                        ui.separator();ui.strong("引用其他组或 DIRECT / REJECT");
                        member(ui,&mut editor.value,"references","DIRECT","DIRECT");member(ui,&mut editor.value,"references","REJECT","REJECT");
                        for g in array(&self.workspace["groups"]){if g["id"]!=editor.value["id"]{let name=text(g,"name");member(ui,&mut editor.value,"references",&name,&sources::public_name(&name));}}
                        ui.separator();ui.label(format!("当前依赖：{} → {}",sources::public_name(&text(&editor.value,"name")),strings(&editor.value["references"]).join(" → ")));
                    }
                    _=>{
                        ui.strong("自定义链式前置");
                        let mut front=text(&editor.value,"front");
                        egui::ComboBox::from_id_salt("chain_front").selected_text(self.nodes.iter().find(|n|n.id==front).map(|n|n.name.clone()).unwrap_or_else(||sources::public_name(&front))).show_ui(ui,|ui|{
                            for g in array(&self.workspace["groups"]){if g["connection"].as_str().unwrap_or("single")=="single"&&g["id"]!=editor.value["id"]{let name=text(g,"name");ui.selectable_value(&mut front,name.clone(),sources::public_name(&name));}}
                            for n in &self.nodes{ui.selectable_value(&mut front,n.id.clone(),format!("{} · {}",n.name,n.source));}
                        });editor.value["front"]=json!(front);
                        ui.label("落地地区由筛选条件指定。“全部”包含合法未测候选；“对应连接已验证”要求当前前置池的完整路径认证。导出使用独立链式副本。");
                        field(ui,&mut editor.value,"test_url","测速地址");
                        number(ui,&mut editor.value,"interval","周期（秒）",0,86400);
                        number(ui,&mut editor.value,"timeout","超时（毫秒）",1,120000);
                        number(ui,&mut editor.value,"tolerance","切换容差（毫秒）",0,10000);
                        choice(ui,&mut editor.value,"empty","不可用时",&[("REJECT","REJECT"),("DIRECT","DIRECT"),("error","阻止生成")]);
                        choice(ui,&mut editor.value,"strategy","负载均衡",&[("consistent-hashing","一致性哈希"),("round-robin","轮询"),("sticky-sessions","粘性会话")]);
                        let choice_label=|id:&str|self.nodes.iter().find(|n|n.id==id)
                            .map(|n|format!("{} · {}",n.name,n.source)).unwrap_or_else(||sources::public_name(id));
                        let mut default=text(&editor.value,"default");
                        ui.label("默认候选（须属于本组）");
                        egui::ComboBox::from_id_salt("group_default").selected_text(if default.is_empty(){"按候选顺序".into()}else{choice_label(&default)}).show_ui(ui,|ui|{
                            ui.selectable_value(&mut default,String::new(),"按候选顺序");
                            for reference in strings(&editor.value["references"]){ui.selectable_value(&mut default,reference.clone(),choice_label(&reference));}
                            egui::ScrollArea::vertical().max_height(210.0).show_rows(ui,28.0,self.nodes.len(),|ui,range|{
                                for i in range {let n=&self.nodes[i];ui.selectable_value(&mut default,n.id.clone(),format!("{} · {}",n.name,n.source));}
                            });
                        });editor.value["default"]=json!(default);
                        ui.label("候选顺序（节点按固定 ID 保存；筛选以外的成员不纳入）");
                        let mut order=strings(&editor.value["candidate_order"]);
                        let mut add=None;
                        egui::ComboBox::from_id_salt("group_order_add").selected_text("添加候选").show_ui(ui,|ui|{
                            for reference in strings(&editor.value["references"]){if ui.selectable_label(false,choice_label(&reference)).clicked(){add=Some(reference);}}
                            egui::ScrollArea::vertical().max_height(210.0).show_rows(ui,28.0,self.nodes.len(),|ui,range|{
                                for i in range {let n=&self.nodes[i];if ui.selectable_label(false,format!("{} · {}",n.name,n.source)).clicked(){add=Some(n.id.clone());}}
                            });
                        });if let Some(id)=add{if !order.contains(&id){order.push(id);}}
                        let mut action=None;
                        egui::ScrollArea::vertical().id_salt("group_order_list").max_height(140.0).show_rows(ui,29.0,order.len(),|ui,range|{
                            for i in range {ui.horizontal(|ui|{
                                ui.label(choice_label(&order[i]));
                                if ui.add_enabled(i>0,egui::Button::new("上移")).clicked(){action=Some((i,0));}
                                if ui.add_enabled(i+1<order.len(),egui::Button::new("下移")).clicked(){action=Some((i,1));}
                                if ui.button("移出").clicked(){action=Some((i,2));}
                            });}
                        });if let Some((i,kind))=action{match kind{0=>order.swap(i,i-1),1=>order.swap(i,i+1),_=>{order.remove(i);}}}
                        editor.value["candidate_order"]=json!(order);
                    }
                }
            });
            ui.separator();if ui.add_enabled(self.task.is_none(),egui::Button::new("保存策略组")).clicked(){submit=true;}
        });
        if submit {
            let id = editor.value["id"].clone();
            let old_name = array(&self.workspace["groups"])
                .iter()
                .find(|g| g["id"] == id)
                .map(|g| text(g, "name"));
            let new_name = text(&editor.value, "name");
            let groups = self.workspace["groups"].as_array_mut().unwrap();
            if let Some(index) = groups.iter().position(|g| g["id"] == id) {
                groups[index] = editor.value;
            } else {
                groups.push(editor.value);
            }
            if let Some(old) = old_name {
                model::rename_group_references(&mut self.workspace, &old, &new_name);
            }
            self.changed(ctx);
        } else if open {
            self.group_editor = Some(editor);
        }
    }
    fn business_dialog(&mut self, ctx: &egui::Context) {
        let Some(mut editor) = self.business_editor.take() else {
            return;
        };
        let mut open = true;
        let mut submit = false;
        egui::Window::new("业务分流编辑")
            .id(egui::Id::new("business_editor"))
            .open(&mut open)
            .default_width(720.0)
            .collapsible(false)
            .show(ctx, |ui| {
                field(ui, &mut editor.value, "name", "业务名称");
                let mut policy = text(&editor.value, "policy");
                egui::ComboBox::from_id_salt("business_policy")
                    .selected_text(
                        self.nodes
                            .iter()
                            .find(|n| n.id == policy)
                            .map(|n| format!("固定节点：{}", n.name))
                            .unwrap_or_else(|| sources::public_name(&policy)),
                    )
                    .show_ui(ui, |ui| {
                        for p in ["DIRECT", "REJECT"] {
                            ui.selectable_value(&mut policy, p.to_string(), p);
                        }
                        for g in array(&self.workspace["groups"]) {
                            let name = text(g, "name");
                            ui.selectable_value(
                                &mut policy,
                                name.clone(),
                                sources::public_name(&name),
                            );
                        }
                        for n in &self.nodes {
                            ui.selectable_value(
                                &mut policy,
                                n.id.clone(),
                                format!("固定节点：{} · {}", n.name, n.source),
                            );
                        }
                    });
                editor.value["policy"] = json!(policy.clone());
                let shared = array(&self.workspace["businesses"])
                    .iter()
                    .filter(|b| b["id"] != editor.value["id"] && b["policy"] == policy)
                    .map(|b| sources::public_name(&text(b, "name")))
                    .collect::<Vec<_>>();
                ui.label(format!(
                    "共享策略影响：{}",
                    if shared.is_empty() {
                        "无其他业务".into()
                    } else {
                        shared.join("、")
                    }
                ));
                ui.label("每行一条匹配规则，不附目标策略；最终 MATCH 放在最后。");
                ui.add(
                    TextEdit::multiline(&mut editor.rules)
                        .desired_rows(15)
                        .desired_width(f32::INFINITY),
                );
                if ui
                    .add_enabled(self.task.is_none(), egui::Button::new("保存业务"))
                    .clicked()
                {
                    submit = true;
                }
            });
        if submit {
            editor.value["rules"] = json!(editor
                .rules
                .lines()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .collect::<Vec<_>>());
            let businesses = self.workspace["businesses"].as_array_mut().unwrap();
            let id = editor.value["id"].clone();
            if let Some(index) = businesses.iter().position(|b| b["id"] == id) {
                businesses[index] = editor.value;
            } else {
                businesses.push(editor.value);
            }
            self.changed(ctx);
        } else if open {
            self.business_editor = Some(editor);
        }
    }
    fn node_dialog(&mut self, ctx: &egui::Context) {
        let Some(mut editor) = self.node_editor.take() else {
            return;
        };
        let mut open = true;
        let mut submit = false;
        egui::Window::new("节点名称与人工分类")
            .open(&mut open)
            .collapsible(false)
            .default_width(570.0)
            .show(ctx, |ui| {
                ui.label(format!(
                    "已选 {} 个节点；连接参数和原始名称保持",
                    editor.ids.len()
                ));
                if editor.ids.len() == 1 {
                    ui.horizontal(|ui| {
                        ui.label("显示名称");
                        ui.text_edit_singleline(&mut editor.name);
                    });
                }
                egui::ComboBox::from_id_salt("manual_region")
                    .selected_text(&editor.region)
                    .show_ui(ui, |ui| {
                        for (id, title) in model::REGIONS {
                            ui.selectable_value(&mut editor.region, id.to_string(), *title);
                        }
                    });
                ui.horizontal(|ui| {
                    ui.label("地区代码（可自定义，如 AU）");
                    ui.text_edit_singleline(&mut editor.region);
                });
                ui.label("人工分类只修正机场地区标注，不改变真实出口检测结果。");
                if ui
                    .add_enabled(self.task.is_none(), egui::Button::new("保存分类"))
                    .clicked()
                {
                    submit = true;
                }
            });
        if submit {
            let mut changes = json!({"region":editor.region});
            if editor.ids.len() == 1 {
                changes["name"] = json!(editor.name);
            }
            self.start(Job::EditNodes(editor.ids, changes), ctx);
        } else if open {
            self.node_editor = Some(editor);
        }
    }
    fn client_dialog(&mut self, ctx: &egui::Context) {
        if !self.client_import || self.task.is_some() {
            return;
        }
        let mut open = true;
        let mut submit = false;
        egui::Window::new("选择客户端来源")
            .open(&mut open)
            .default_width(730.0)
            .show(ctx, |ui| {
                ui.label("仅读取并导入勾选项；原客户端来源保持原样。");
                egui::ScrollArea::vertical()
                    .max_height(410.0)
                    .show(ui, |ui| {
                        for c in array(&self.clients) {
                            ui.strong(text(c, "name"));
                            for p in array(&c["profiles"]) {
                                let key = format!("{}|{}", text(c, "id"), text(p, "id"));
                                let mut included = self.profile_selection.contains(&key);
                                if ui
                                    .checkbox(
                                        &mut included,
                                        format!(
                                            "{} · {}",
                                            sources::public_name(&text(p, "name")),
                                            text(p, "kind")
                                        ),
                                    )
                                    .changed()
                                {
                                    if included {
                                        self.profile_selection.insert(key);
                                    } else {
                                        self.profile_selection.remove(&key);
                                    }
                                }
                            }
                        }
                    });
                if ui
                    .add_enabled(
                        !self.profile_selection.is_empty(),
                        egui::Button::new("导入所选来源"),
                    )
                    .clicked()
                {
                    submit = true;
                }
            });
        if submit {
            let selections = self
                .profile_selection
                .iter()
                .filter_map(|s| s.split_once('|'))
                .map(|(client, profile)| json!({"client_id":client,"profile_id":profile}))
                .collect::<Vec<_>>();
            self.client_import = false;
            self.start(
                Job::ImportProfiles(json!(selections), self.clients.clone()),
                ctx,
            );
        } else {
            self.client_import = open;
        }
    }
    fn probe_dialog(&mut self, ctx: &egui::Context) {
        if !self.probe_open {
            return;
        }
        let mut open = true;
        let mut submit = false;
        egui::Window::new("本机完整路径检测").open(&mut open).default_width(650.0).show(ctx,|ui|{
            egui::ComboBox::from_id_salt("probe_front").selected_text(self.nodes.iter().find(|n|n.id==self.probe_front).map(|n|format!("{} · {}",n.name,n.source)).unwrap_or_else(||sources::public_name(&self.probe_front))).show_ui(ui,|ui|{
                for g in array(&self.workspace["groups"]){if g["connection"].as_str().unwrap_or("single")=="single"{let name=text(g,"name");ui.selectable_value(&mut self.probe_front,name.clone(),sources::public_name(&name));}}
                egui::ScrollArea::vertical().max_height(210.0).show_rows(ui,28.0,self.nodes.len(),|ui,range|{for i in range{let n=&self.nodes[i];ui.selectable_value(&mut self.probe_front,n.id.clone(),format!("{} · {}",n.name,n.source));}});
            });
            ui.horizontal(|ui|{ui.label("本批路径上限");ui.add(egui::DragValue::new(&mut self.probe_limit).range(1..=48));});
            ui.label(if self.selected_nodes.is_empty(){"落地范围：自定义链式组的地区筛选".to_owned()}else{format!("落地范围：已勾选 {} 个节点",self.selected_nodes.len())});
            ui.checkbox(&mut self.probe_retry_failed,"重试失败路径");
            ui.label("使用已安装 Mihomo / Verge 的限时独立回环实例。单跳与完整链式分别记录，不修改系统代理、TUN 或客户端选择。");
            ui.label("建议先建立少量节点的固定前置组；未覆盖的前置组合保持不可用。");
            if ui.add_enabled(self.task.is_none(),egui::Button::new("开始检测")).clicked(){submit=true;}
        });
        if submit {
            self.probe_open = false;
            self.start(
                Job::Probe(
                    self.probe_front.clone(),
                    self.probe_limit,
                    self.selected_nodes.iter().cloned().collect(),
                    self.probe_retry_failed,
                ),
                ctx,
            );
        } else {
            self.probe_open = open;
        }
    }
    fn confirmation(&mut self, ctx: &egui::Context) {
        let Some(value) = self.confirmation.take() else {
            return;
        };
        let mut open = true;
        let mut confirm = false;
        egui::Window::new("确认操作").open(&mut open).collapsible(false).default_width(580.0).show(ctx,|ui|{
            ui.label(match &value{
                Confirmation::Source(_)=>"删除本应用中的来源和缓存。固定 ID 保留为缺失选择；原客户端不受影响。",
                Confirmation::Group(_)=>"删除所选策略组。引用它的组和业务会在校验时提示无效引用。",
                Confirmation::Business(_)=>"删除所选业务和它的匹配规则。",
                Confirmation::Clone(_)=>"创建独立副本，仅在副本中移除原生 dialer-proxy，以便重新组合前置与落地。原节点和原生依赖保留；副本没有继承验证证据，须重新检测。",
            });
            if ui.add_enabled(self.task.is_none(),egui::Button::new("确认")).clicked(){confirm=true;}
        });
        if confirm {
            match value {
                Confirmation::Source(id) => self.start(Job::SourceRemove(id), ctx),
                Confirmation::Group(id) => {
                    self.workspace["groups"]
                        .as_array_mut()
                        .unwrap()
                        .retain(|g| g["id"] != id);
                    self.selected_group = None;
                    self.changed(ctx);
                }
                Confirmation::Business(id) => {
                    self.workspace["businesses"]
                        .as_array_mut()
                        .unwrap()
                        .retain(|b| b["id"] != id);
                    self.selected_business = None;
                    self.changed(ctx);
                }
                Confirmation::Clone(ids) => self.start(Job::CloneNodes(ids), ctx),
            }
        } else if open {
            self.confirmation = Some(value);
        }
    }
}

impl eframe::App for ProxyApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.poll();
        self.sidebar(ctx);
        egui::TopBottomPanel::bottom("task_status")
            .min_height(38.0)
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    if let Some(t) = &self.task {
                        ui.spinner();
                        ui.label(format!(
                            "{} · {:.1} 秒",
                            t.progress,
                            t.started.elapsed().as_secs_f64()
                        ));
                        if ui.button("取消任务").clicked() {
                            t.cancel.store(true, Ordering::Relaxed);
                        }
                        ctx.request_repaint_after(Duration::from_millis(100));
                    } else {
                        label(ui, &self.status);
                        if self.dirty && ui.button("重试保存").clicked() {
                            self.start(Job::Save, ctx);
                        }
                    }
                });
            });
        egui::CentralPanel::default()
            .frame(
                egui::Frame::new()
                    .inner_margin(24.0)
                    .fill(Color32::from_rgb(245, 247, 250)),
            )
            .show(ctx, |ui| {
                ui.heading(PAGES[self.page]);
                ui.add_space(8.0);
                match self.page {
                    0 => self.source_page(ui, ctx),
                    1 => self.node_page(ui, ctx),
                    2 => self.group_page(ui, ctx),
                    3 => self.business_page(ui, ctx),
                    4 => self.configuration_page(ui, ctx),
                    _ => self.settings_page(ui, ctx),
                }
            });
        self.source_dialog(ctx);
        self.group_dialog(ctx);
        self.business_dialog(ctx);
        self.node_dialog(ctx);
        self.client_dialog(ctx);
        self.probe_dialog(ctx);
        self.confirmation(ctx);
        if let Some(error) = self.error.clone() {
            let mut open = true;
            let mut close = false;
            egui::Window::new("处理结果")
                .open(&mut open)
                .collapsible(false)
                .show(ctx, |ui| {
                    ui.label(error);
                    if ui.button("关闭").clicked() {
                        close = true;
                    }
                });
            if !open || close {
                self.error = None;
            }
        }
    }
}
impl Drop for ProxyApp {
    fn drop(&mut self) {
        if let Some(t) = &self.task {
            t.cancel.store(true, Ordering::Relaxed);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn app_fixture() -> ProxyApp {
        let (sender, receiver) = mpsc::channel();
        let workspace = model::demo_workspace();
        let workspace_fingerprint = compiler::revision(&workspace);
        let generation = json!({
            "revision":workspace_fingerprint.clone(),
            "config_path":"fictional/drafts/Proxy Config.yaml",
            "validation":{"structural_ok":true,"core_ok":true}
        });
        ProxyApp {
            root: PathBuf::from("fictional"),
            demo: true,
            workspace,
            generation: Some(generation),
            preview: json!([]),
            history: json!([]),
            clients: json!([]),
            validation_issues: json!([]),
            page: 0,
            revision: 7,
            next_job: 0,
            task: None,
            sender,
            receiver,
            status: String::new(),
            error: None,
            dirty: false,
            workspace_fingerprint,
            source_rows: Vec::new(),
            nodes: Vec::new(),
            visible: Vec::new(),
            selected_sources: BTreeSet::new(),
            selected_nodes: BTreeSet::new(),
            selected_group: None,
            selected_business: None,
            selected_history: None,
            source_editor: None,
            group_editor: None,
            business_editor: None,
            node_editor: None,
            confirmation: None,
            client_import: false,
            profile_selection: BTreeSet::new(),
            search: String::new(),
            filter_source: String::new(),
            filter_region: String::new(),
            filter_protocol: String::new(),
            filter_status: "all".into(),
            filter_line: String::new(),
            filter_changed: None,
            sort_column: 0,
            sort_desc: false,
            probe_open: false,
            probe_front: "前置节点选择".into(),
            probe_limit: 12,
            probe_retry_failed: false,
        }
    }

    fn outcome_fixture(app: &ProxyApp, result: Value) -> jobs::Outcome {
        jobs::Outcome {
            workspace: None,
            generation: None,
            preview: json!([]),
            result,
            workspace_fingerprint: app.workspace_fingerprint.clone(),
        }
    }

    fn finish_job(app: &mut ProxyApp, result: Result<jobs::Outcome, String>, revision: u64) {
        app.next_job += 1;
        app.task = Some(Task {
            id: app.next_job,
            revision,
            cancel: Arc::new(AtomicBool::new(false)),
            started: Instant::now(),
            progress: String::new(),
        });
        app.sender
            .send(Event::Finished {
                id: app.next_job,
                revision,
                elapsed: 0.1,
                result,
            })
            .unwrap();
        app.poll();
    }

    #[test]
    fn poll_captures_export_path_and_preserves_it_when_saving_history() {
        let mut app = app_fixture();
        let path = "fictional/output/Proxy Config-rust-flclash-final.yaml";
        let outcome = outcome_fixture(
            &app,
            json!({"exported":true,"config_to_import":path,"history":[]}),
        );
        let revision = app.revision;
        finish_job(&mut app, Ok(outcome), revision);
        assert_eq!(
            app.generation.as_ref().unwrap()["export"]["config_to_import"],
            path
        );
        assert_eq!(app.page, 4);
        assert!(app.status.contains("最终配置已导出"));
        assert!(app.status.contains(path));
        assert!(app.task.is_none());

        let history = json!([{"version":"fictional-version"}]);
        let outcome = outcome_fixture(
            &app,
            json!({"version":"fictional-version","config_path":"fictional/history/config.yaml",
                "validation":{"structural_ok":true,"core_ok":true},
                "client_files_changed":false,"history":history}),
        );
        finish_job(&mut app, Ok(outcome), revision);
        assert_eq!(
            app.generation.as_ref().unwrap()["export"]["config_to_import"],
            path
        );
        assert_eq!(app.history, history);
        assert!(generation_ready(
            app.generation.as_ref().unwrap(),
            &app.workspace_fingerprint
        ));
    }

    #[test]
    fn poll_ignores_export_from_an_outdated_revision() {
        let mut app = app_fixture();
        app.generation.as_mut().unwrap()["export"] =
            json!({"config_to_import":"fictional/output/current.yaml"});
        let generation = app.generation.clone();
        let fingerprint = app.workspace_fingerprint.clone();
        let outcome = outcome_fixture(
            &app,
            json!({"exported":true,"config_to_import":"fictional/output/outdated.yaml"}),
        );
        let outdated_revision = app.revision - 1;
        finish_job(&mut app, Ok(outcome), outdated_revision);
        assert_eq!(app.generation, generation);
        assert_eq!(app.workspace_fingerprint, fingerprint);
        assert_eq!(app.page, 0);
        assert!(app.status.contains("旧任务结果已忽略"));
    }

    #[test]
    fn poll_failed_export_creates_no_success_path_and_keeps_previous_success() {
        let mut app = app_fixture();
        let revision = app.revision;
        finish_job(&mut app, Err("export_version_conflict".into()), revision);
        assert!(app.generation.as_ref().unwrap()["export"].is_null());
        assert!(app.error.is_some());
        assert!(!app.status.contains("最终配置已导出"));

        let path = "fictional/output/previous.yaml";
        let outcome = outcome_fixture(
            &app,
            json!({"exported":true,"config_to_import":path,"history":[]}),
        );
        finish_job(&mut app, Ok(outcome), revision);
        finish_job(&mut app, Err("export_version_conflict".into()), revision);
        assert_eq!(
            app.generation.as_ref().unwrap()["export"]["config_to_import"],
            path
        );
        assert!(!app.status.contains("最终配置已导出"));
    }

    #[test]
    fn poll_restored_history_requires_export_instead_of_showing_an_import_path() {
        let mut app = app_fixture();
        let mut outcome = outcome_fixture(
            &app,
            json!({"restored":true,"config_path":"fictional/history/config.yaml","history":[]}),
        );
        outcome.generation = Some(json!({
            "config_path":"fictional/history/config.yaml",
            "summary":{"historical_version":"fictional-version"},
            "validation":{"structural_ok":true,"core_ok":true},
            "revision":app.workspace_fingerprint.clone(),"warnings":[],
            "fingerprint":"fictional-version","changes":{"restored_history":true}
        }));
        let revision = app.revision;
        finish_job(&mut app, Ok(outcome), revision);
        assert!(app.status.contains("历史版本已恢复"));
        assert!(app.status.contains("2. 导出配置"));
        assert!(!app.status.contains("fictional/history/config.yaml"));
    }

    #[test]
    fn generation_feedback_distinguishes_draft_export_and_invalid_states() {
        let mut generation = json!({
            "revision":"current",
            "config_path":"fictional/drafts/Proxy Config.yaml",
            "validation":{"structural_ok":true,"core_ok":true}
        });
        assert!(generation_ready(&generation, "current"));
        assert!(generation_status(&generation, "current").contains("本次草稿尚未导出"));
        generation["export"] = json!({"config_to_import":"fictional/output/final.yaml"});
        assert!(generation_status(&generation, "current").contains("最终配置已导出"));
        assert!(!generation_ready(&generation, "edited"));
        assert!(generation_status(&generation, "edited").contains("重新生成"));
        generation["validation"]["core_ok"] = Value::Null;
        assert!(!generation_ready(&generation, "current"));
        assert!(generation_status(&generation, "current").contains("校验未执行"));
        generation["validation"]["core_ok"] = json!(false);
        assert!(!generation_ready(&generation, "current"));
        assert!(generation_status(&generation, "current").contains("校验未通过"));
        generation["validation"]["core_ok"] = json!(true);
        generation["validation"]["structural_ok"] = json!(false);
        assert!(!generation_ready(&generation, "current"));
    }
    #[test]
    fn metadata_errors_do_not_include_secrets() {
        let e = known_error("task_cancelled");
        assert!(e.contains("取消"));
        assert!(!e.contains("password"));
        assert!(
            !known_error("https://fictional.invalid/password-token").contains("fictional.invalid")
        );
        assert!(!known_error("fictionalsecretlowercase").contains("fictionalsecretlowercase"));
    }
    #[test]
    fn filter_sort_only_uses_lightweight_rows() {
        let row = NodeRow {
            id: "fictional".into(),
            name: "日本".into(),
            original: "日本".into(),
            source: "演示".into(),
            source_id: "s".into(),
            region: "JP".into(),
            protocol: "Shadowsocks".into(),
            single: "未检测".into(),
            chain: "未检测".into(),
            single_state: "unmeasured".into(),
            chain_state: "unmeasured".into(),
            entry: "UNKNOWN".into(),
            exit: "UNKNOWN".into(),
            chain_exit: "UNKNOWN".into(),
            enabled: true,
            line: String::new(),
            search: "日本 演示".into(),
        };
        assert!(row.search.contains("演示"));
        assert!(row.single.contains("未检测"));
        let mut partial = row;
        partial.single_state = "passed".into();
        partial.single = "42 ms".into();
        assert!(row_matches_availability(&partial, "unmeasured"));
        assert!(row_matches_availability(&partial, "single"));
        assert!(!row_matches_availability(&partial, "chain"));
        partial.chain_state = "failed".into();
        assert!(!row_matches_availability(&partial, "unmeasured"));
    }
}
