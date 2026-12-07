use eframe::egui::{self, Color32, RichText, Stroke};

pub const BG: Color32 = Color32::from_rgb(12, 21, 33);
const PANEL: Color32 = Color32::from_rgb(21, 35, 51);
const BORDER: Color32 = Color32::from_rgb(46, 65, 85);
const HOVER: Color32 = Color32::from_rgb(40, 61, 81);
const TEXT: Color32 = Color32::from_rgb(233, 241, 249);
pub const MUTED: Color32 = Color32::from_rgb(160, 181, 202);
pub const ACCENT: Color32 = Color32::from_rgb(101, 225, 195);
pub const GREEN: Color32 = ACCENT;
pub const AMBER: Color32 = Color32::from_rgb(255, 205, 115);
pub const ORANGE: Color32 = Color32::from_rgb(255, 165, 104);
pub const BLUE: Color32 = Color32::from_rgb(139, 192, 249);
pub const RED: Color32 = Color32::from_rgb(255, 137, 147);

pub fn apply(ctx: &egui::Context) {
    ctx.set_theme(egui::Theme::Dark);
    ctx.style_mut_of(egui::Theme::Dark, |style| {
        style.spacing.item_spacing = egui::vec2(12.0, 10.0);
        style.spacing.button_padding = egui::vec2(12.0, 6.0);
        style
            .text_styles
            .insert(egui::TextStyle::Body, egui::FontId::proportional(15.0));
        style
            .text_styles
            .insert(egui::TextStyle::Button, egui::FontId::proportional(14.0));
        style
            .text_styles
            .insert(egui::TextStyle::Heading, egui::FontId::proportional(23.0));
        let visuals = &mut style.visuals;
        visuals.panel_fill = BG;
        visuals.window_fill = PANEL;
        visuals.extreme_bg_color = BG;
        visuals.faint_bg_color = PANEL;
        visuals.override_text_color = Some(TEXT);
        visuals.selection.bg_fill = HOVER;
        visuals.selection.stroke = Stroke::new(1.0, ACCENT);
        visuals.widgets.inactive.bg_fill = PANEL;
        visuals.widgets.inactive.weak_bg_fill = PANEL;
        visuals.widgets.inactive.bg_stroke = Stroke::new(1.0, BORDER);
        visuals.widgets.hovered.bg_fill = HOVER;
        visuals.widgets.hovered.weak_bg_fill = HOVER;
        visuals.widgets.hovered.bg_stroke = Stroke::new(1.0, BLUE);
        visuals.widgets.active.bg_fill = HOVER;
        visuals.widgets.active.weak_bg_fill = HOVER;
        visuals.widgets.active.bg_stroke = Stroke::new(1.0, ACCENT);
    });
}

pub fn card() -> egui::Frame {
    egui::Frame::new()
        .fill(PANEL)
        .stroke(Stroke::new(1.0, BORDER))
        .corner_radius(10)
        .inner_margin(16)
}

pub fn primary(label: &str) -> egui::Button<'_> {
    egui::Button::new(RichText::new(label).strong().color(BG))
        .fill(ACCENT)
        .min_size(egui::vec2(0.0, 34.0))
}

pub fn status(ui: &mut egui::Ui, label: &str, color: Color32) {
    egui::Frame::new()
        .fill(BG)
        .stroke(Stroke::new(1.0, BORDER))
        .inner_margin(egui::Margin::symmetric(9, 4))
        .corner_radius(6)
        .show(ui, |ui| {
            ui.label(RichText::new(label).strong().color(color));
        });
}
