use super::*;

pub(super) fn setup(ctx: &egui::Context, dark: bool) {
    let mut s = (*ctx.style()).clone();
    s.spacing.item_spacing = egui::vec2(8., 8.);
    s.spacing.button_padding = egui::vec2(10., 5.);
    s.spacing.interact_size.y = 30.;
    s.spacing.combo_width = 100.;
    s.visuals = if dark {
        egui::Visuals::dark()
    } else {
        egui::Visuals::light()
    };
    let v = &mut s.visuals;
    let rgb = Color32::from_rgb;
    let (bg, ink, soft, active, highlight) = if dark {
        (
            rgb(26, 31, 39),
            rgb(225, 232, 239),
            rgb(44, 53, 64),
            rgb(17, 94, 90),
            rgb(49, 75, 83),
        )
    } else {
        (
            rgb(255, 255, 255),
            rgb(34, 46, 62),
            rgb(239, 243, 247),
            rgb(14, 96, 90),
            rgb(212, 236, 234),
        )
    };
    v.panel_fill = bg;
    v.window_fill = bg;
    v.override_text_color = Some(ink);
    v.widgets.inactive.weak_bg_fill = soft;
    v.widgets.inactive.bg_stroke = egui::Stroke::new(
        1.0_f32,
        if dark {
            rgb(102, 123, 142)
        } else {
            rgb(183, 198, 208)
        },
    );
    v.widgets.inactive.fg_stroke.color = ink;
    v.widgets.hovered.fg_stroke.color = ink;
    v.widgets.active.fg_stroke.color = ink;
    v.extreme_bg_color = if dark {
        rgb(17, 22, 30)
    } else {
        rgb(251, 252, 253)
    };
    v.widgets.hovered.weak_bg_fill = highlight;
    v.widgets.active.weak_bg_fill = highlight;
    v.selection.bg_fill = highlight;
    v.selection.stroke = egui::Stroke::new(1.5_f32, if dark { Color32::WHITE } else { active });
    v.striped = true;
    v.faint_bg_color = if dark {
        rgb(32, 39, 49)
    } else {
        rgb(246, 248, 250)
    };
    v.window_corner_radius = egui::CornerRadius::same(10);
    for w in [
        &mut v.widgets.active,
        &mut v.widgets.inactive,
        &mut v.widgets.hovered,
        &mut v.widgets.open,
    ] {
        w.corner_radius = egui::CornerRadius::same(5);
    }
    for (k, n) in [
        (egui::TextStyle::Body, 15.),
        (egui::TextStyle::Button, 15.),
        (egui::TextStyle::Heading, 23.),
        (egui::TextStyle::Small, 14.),
    ] {
        s.text_styles.insert(k, egui::FontId::proportional(n));
    }
    let theme = if dark {
        egui::Theme::Dark
    } else {
        egui::Theme::Light
    };
    ctx.set_style_of(theme, s);
    ctx.set_theme(theme);
}
pub(super) fn primary(ui: &mut egui::Ui, title: &str) -> egui::Response {
    let color = if ui.is_enabled() {
        Color32::from_rgb(14, 99, 94)
    } else {
        Color32::from_rgb(74, 85, 98)
    };
    ui.add(egui::Button::new(RichText::new(title).color(Color32::WHITE)).fill(color))
}
pub(super) fn muted(ui: &mut egui::Ui, title: &str) {
    let c = if ui.visuals().dark_mode {
        Color32::from_rgb(179, 194, 209)
    } else {
        Color32::from_rgb(79, 96, 115)
    };
    ui.add(egui::Label::new(RichText::new(title).size(14.).color(c)).truncate())
        .on_hover_text(title);
}
pub(super) fn stacked(ui: &mut egui::Ui, main: &str, secondary: &str) {
    ui.vertical(|ui| {
        ui.spacing_mut().item_spacing.y = 2.;
        label(ui, main);
        muted(ui, secondary);
    });
}
impl ProxyApp {
    pub(super) fn sidebar(&mut self, ctx: &egui::Context) {
        let dark = ctx.style().visuals.dark_mode;
        let rgb = Color32::from_rgb;
        let accent = if dark {
            rgb(147, 226, 211)
        } else {
            rgb(8, 94, 85)
        };
        let rail = if dark {
            rgb(20, 25, 32)
        } else {
            rgb(243, 246, 249)
        };
        egui::SidePanel::left("navigation")
            .exact_width(164.)
            .resizable(false)
            .frame(egui::Frame::new().fill(rail).inner_margin(12.))
            .show(ctx, |ui| {
                ui.add_space(10.);
                ui.horizontal(|ui| {
                    ui.add_space(4.);
                    ui.label(
                        RichText::new("Proxy Config")
                            .size(20.)
                            .strong()
                            .color(ui.visuals().text_color()),
                    );
                });
                ui.add_space(18.);
                for (index, title) in PAGES.iter().enumerate() {
                    if index == 3 || index == 5 {
                        ui.add_space(6.);
                        ui.separator();
                        ui.add_space(6.);
                    }
                    let selected = self.page == index;
                    let ink = if selected {
                        accent
                    } else {
                        ui.visuals().text_color()
                    };
                    let b =
                        egui::Button::new(RichText::new(format!("  {title}")).size(16.).color(ink))
                            .min_size(egui::vec2(ui.available_width(), 40.))
                            .frame(selected)
                            .stroke(egui::Stroke::NONE)
                            .fill(if selected {
                                ui.visuals().selection.bg_fill
                            } else {
                                Color32::TRANSPARENT
                            });
                    let r = ui.add(b);
                    if selected || r.hovered() {
                        let rect = r.rect;
                        ui.painter().rect_filled(
                            egui::Rect::from_center_size(
                                egui::pos2(rect.right() - 6., rect.center().y),
                                egui::vec2(3., 20.),
                            ),
                            2.,
                            accent,
                        );
                    }
                    if r.clicked() {
                        self.page = index;
                    }
                }
                ui.with_layout(egui::Layout::bottom_up(egui::Align::LEFT), |ui| {
                    muted(ui, concat!("v", env!("CARGO_PKG_VERSION")));
                    if self.demo {
                        muted(ui, "虚构演示 · 离线");
                    }
                    if ui
                        .button(if dark { "切换浅色" } else { "切换深色" })
                        .clicked()
                    {
                        setup(ctx, !dark);
                    }
                });
            });
    }
}
