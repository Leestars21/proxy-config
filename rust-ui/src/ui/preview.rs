use super::*;

#[derive(Default)]
pub(super) struct DraftPreview {
    key: Option<(u64, Value)>,
    count: usize,
    samples: Vec<String>,
    warnings: Vec<String>,
}
impl DraftPreview {
    pub(super) fn refresh(&mut self, version: u64, workspace: &Value, group: &Value) {
        if self
            .key
            .as_ref()
            .is_some_and(|(v, g)| *v == version && g == group)
        {
            return;
        }
        self.key = Some((version, group.clone()));
        let mut draft = workspace.clone();
        let Some(groups) = draft["groups"].as_array_mut() else {
            self.warnings = vec!["无法读取策略列表".into()];
            self.count = 0;
            self.samples.clear();
            return;
        };
        if let Some(g) = groups.iter_mut().find(|g| g["id"] == group["id"]) {
            let old = text(g, "name");
            *g = group.clone();
            model::rename_group_references(&mut draft, &old, &text(group, "name"));
        } else {
            groups.push(group.clone());
        }
        let (count, samples, warnings) = compiler::draft_candidates(&draft, &text(group, "id"));
        self.count = count;
        self.samples = samples;
        self.warnings = warnings;
    }
    pub(super) fn show(&self, ui: &mut egui::Ui, g: &Value, nodes: &[NodeRow]) {
        let refs = strings(&g["references"]);
        let sample = self
            .samples
            .iter()
            .cloned()
            .chain(refs.iter().map(|r| sources::public_name(r)))
            .take(4)
            .collect::<Vec<_>>()
            .join("、");
        let front = text(g, "front");
        let route = match g["connection"].as_str() {
            Some("chain") => format!(
                "前置 {} → 落地",
                nodes
                    .iter()
                    .find(|n| n.id == front)
                    .map(|n| n.name.clone())
                    .unwrap_or_else(|| sources::public_name(&front))
            ),
            Some("native") => "沿用来源拨号依赖".into(),
            _ if !refs.is_empty() => "单跳或引用项".into(),
            _ => "单跳".into(),
        };
        ui.strong(format!(
            "预计路径：{route}  ·  {} 个节点，{} 个引用（非实测）",
            self.count,
            refs.len()
        ));
        if !sample.is_empty() {
            design::muted(ui, &format!("候选示例：{sample}"));
        }
        if self.count == 0 && refs.is_empty() {
            ui.colored_label(
                ui.visuals().warn_fg_color,
                "无候选，请调整成员、筛选或前置，核对空组处理方式。",
            );
        }
        for warning in self.warnings.iter().take(2) {
            ui.colored_label(ui.visuals().error_fg_color, warning);
        }
    }
}
