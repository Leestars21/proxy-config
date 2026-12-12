use super::*;

fn result(ui: &mut egui::Ui, state: &str, value: &str) {
    let dark = ui.visuals().dark_mode;
    let color = match (state, dark) {
        ("passed", false) => Color32::from_rgb(7, 103, 87),
        ("passed", true) => Color32::from_rgb(123, 226, 206),
        ("failed", _) => ui.visuals().error_fg_color,
        _ => ui.visuals().text_color(),
    };
    ui.add(egui::Label::new(RichText::new(value).color(color)).truncate())
        .on_hover_text(value);
}
impl ProxyApp {
    pub(super) fn node_page(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        let busy = self.task.is_some();
        let mut changed = false;
        ui.horizontal_wrapped(|ui| {
            ui.selectable_value(&mut self.routes, false, "节点概览");
            ui.selectable_value(&mut self.routes, true, "入口与出口");
            ui.separator();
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

            if ui.button("重置筛选").clicked() {
                self.filter_line.clear();
                self.filter_status = "all".into();
                self.filter_source.clear();
                self.filter_region.clear();
                self.filter_protocol.clear();
                self.search.clear();
                changed = true;
            }
            if ui
                .add_enabled(!busy, egui::Button::new("检测完整路径"))
                .clicked()
            {
                self.probe_open = true;
            }
        });

        ui.horizontal_wrapped(|ui| {
            egui::ComboBox::from_id_salt("source_filter")
                .width(106.)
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
                .width(106.)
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
                .width(106.)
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
                .width(106.)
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
                .width(106.)
                .selected_text(if self.filter_line.is_empty() {
                    "全部线路"
                } else {
                    match self.filter_line.as_str() {
                        "residential" => "住宅标注",
                        "native_ip" => "原生标注",
                        "transit_route" => "中转标注",
                        _ => "专线标注",
                    }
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

        ui.horizontal_wrapped(|ui| {
            if ui.button("全选可见").clicked() {
                for i in &self.visible {
                    self.selected_nodes.insert(self.nodes[*i].id.clone());
                }
            }
            ui.label(format!(
                "显示 {} / {} · 已选 {}",
                self.visible.len(),
                self.nodes.len(),
                self.selected_nodes.len()
            ));
            if !self.selected_nodes.is_empty() {
                let current = &self.visible_ids;
                let hidden = self
                    .selected_nodes
                    .iter()
                    .filter(|id| !current.contains(id.as_str()))
                    .count();
                if hidden > 0 {
                    ui.colored_label(ui.visuals().warn_fg_color, format!("含隐藏 {hidden} 项"));
                    if ui.button("仅保留可见").clicked() {
                        self.selected_nodes
                            .retain(|id| current.contains(id.as_str()));
                    }
                }
            }
        });
        if !self.selected_nodes.is_empty() {
            ui.horizontal_wrapped(|ui| {
                if ui.button("清除选择").clicked() {
                    self.selected_nodes.clear();
                }
                ui.add_enabled_ui(!busy && !self.selected_nodes.is_empty(), |ui| {
                    if ui.button("批量排除").clicked() {
                        self.start(
                            Job::EditNodes(
                                self.selected_nodes.iter().cloned().collect::<Vec<_>>(),
                                json!({"exclude":true}),
                            ),
                            ctx,
                        );
                    }
                    if ui.button("恢复启用").clicked() {
                        self.start(
                            Job::EditNodes(
                                self.selected_nodes.iter().cloned().collect::<Vec<_>>(),
                                json!({"exclude":false,"enabled":true}),
                            ),
                            ctx,
                        );
                    }
                    if ui.button("名称 / 地区").clicked() {
                        let ids = self.selected_nodes.iter().cloned().collect::<Vec<_>>();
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
                        value["node_ids"] =
                            json!(self.selected_nodes.iter().cloned().collect::<Vec<_>>());
                        self.group_editor = Some(GroupEditor {
                            value,
                            tab: 1,
                            search: String::new(),
                        });
                    }
                    if ui.button("独立副本").clicked() {
                        self.confirmation = Some(Confirmation::Clone(
                            self.selected_nodes.iter().cloned().collect::<Vec<_>>(),
                        ));
                    }
                });
            });
        }
        if self.visible.is_empty() {
            ui.add_space(18.);
            ui.label(if busy {
                "正在整理节点…"
            } else if self.nodes.is_empty() {
                "还没有节点，请先添加订阅来源。"
            } else {
                "没有匹配的节点，试试重置筛选。"
            });
            return;
        }
        let mut sort = None;
        let mut table = TableBuilder::new(ui)
            .id_salt(("nodes", self.routes))
            .striped(true)
            .cell_layout(egui::Layout::left_to_right(egui::Align::Center))
            .column(Column::exact(24.))
            .column(Column::remainder().clip(true));
        let titles = if self.routes {
            ["", "节点", "标注地区", "入口地区", "单跳出口", "链式出口"]
        } else {
            ["", "节点", "来源", "协议", "单跳", "链式"]
        };
        for width in if self.routes {
            [72., 80., 105., 105.]
        } else {
            [110., 112., 102., 102.]
        } {
            table = table.column(Column::exact(width));
        }
        table
            .header(36., |mut header| {
                for (i, title) in titles.iter().enumerate() {
                    header.col(|ui| {
                        let key = match (i, self.routes) {
                            (1, _) => Some(0),
                            (2, false) => Some(1),
                            (2, true) => Some(2),
                            (3, false) => Some(3),
                            _ => None,
                        };
                        if let Some(k) = key {
                            let arrow = if self.sort_column != k {
                                ""
                            } else if self.sort_desc {
                                " ↓"
                            } else {
                                " ↑"
                            };
                            if ui
                                .add(
                                    egui::Label::new(
                                        RichText::new(format!("{title}{arrow}")).strong(),
                                    )
                                    .sense(egui::Sense::click()),
                                )
                                .on_hover_text("点击排序")
                                .clicked()
                            {
                                sort = Some(k);
                            }
                        } else {
                            ui.strong(*title);
                        }
                    });
                }
            })
            .body(|body| {
                body.rows(52., self.visible.len(), |mut row| {
                    let n = &self.nodes[self.visible[row.index()]];
                    let mut checked = self.selected_nodes.contains(&n.id);
                    row.set_selected(checked);
                    row.col(|ui| {
                        if ui.checkbox(&mut checked, "").changed() {
                            if checked {
                                self.selected_nodes.insert(n.id.clone());
                            } else {
                                self.selected_nodes.remove(&n.id);
                            }
                        }
                    });
                    row.col(|ui| {
                        let generated = n.name.contains(" | ")
                            && n.name.contains(&n.original)
                            && !n.original.is_empty();
                        let display = if generated { &n.original } else { &n.name };
                        let short = if n.enabled {
                            display.clone()
                        } else {
                            format!("已排除 · {display}")
                        };
                        ui.vertical(|ui| {
                            ui.spacing_mut().item_spacing.y = 2.;
                            ui.add(egui::Label::new(&short).truncate())
                                .on_hover_text(&n.name);
                            let detail = if self.routes {
                                n.source.clone()
                            } else if generated {
                                format!("标注地区 · {}", n.region)
                            } else {
                                format!("{} · {}", n.region, n.original)
                            };
                            design::muted(ui, &detail);
                        });
                    });
                    let place = |s: &str| {
                        if s == "UNKNOWN" || s.is_empty() {
                            "未知".to_owned()
                        } else {
                            s.to_owned()
                        }
                    };
                    if self.routes {
                        for loc in [&n.region, &n.entry] {
                            row.col(|ui| label(ui, place(loc)));
                        }
                        for (loc, state, val) in [
                            (&n.exit, &n.single_state, &n.single),
                            (&n.chain_exit, &n.chain_state, &n.chain),
                        ] {
                            row.col(|ui| {
                                ui.vertical(|ui| {
                                    ui.spacing_mut().item_spacing.y = 2.;
                                    label(
                                        ui,
                                        if state == "passed" {
                                            place(loc)
                                        } else {
                                            "未确认".into()
                                        },
                                    );
                                    result(ui, state, val);
                                });
                            });
                        }
                    } else {
                        row.col(|ui| label(ui, &n.source));
                        row.col(|ui| label(ui, &n.protocol));
                        row.col(|ui| result(ui, &n.single_state, &n.single));
                        row.col(|ui| result(ui, &n.chain_state, &n.chain));
                    }
                })
            });
        if let Some(column) = sort {
            self.sort_desc = self.sort_column == column && !self.sort_desc;
            self.sort_column = column;
            self.filter_nodes();
        }
    }
}
