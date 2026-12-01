//! Plain desktop styling. Licensed under the Volatility Software License 1.0.

use eframe::egui::{self, Color32, FontFamily, FontId, Stroke, TextStyle};

pub const BG: Color32 = Color32::from_rgb(30, 30, 30);
pub const CARD: Color32 = Color32::from_rgb(22, 22, 22);
pub const LINE: Color32 = Color32::from_rgb(65, 65, 65);
pub const TEXT: Color32 = Color32::from_rgb(232, 232, 232);
pub const MUTED: Color32 = Color32::from_rgb(170, 170, 170);
pub const ACCENT: Color32 = Color32::from_rgb(105, 166, 224);
pub const ERROR: Color32 = Color32::from_rgb(255, 130, 130);
pub const WARN: Color32 = Color32::from_rgb(232, 190, 115);

pub fn apply(ctx: &egui::Context) {
    let mut style = (*ctx.style()).clone();
    style.visuals = egui::Visuals::dark();
    style.visuals.override_text_color = Some(TEXT);
    style.visuals.panel_fill = BG;
    style.visuals.window_fill = BG;
    style.visuals.extreme_bg_color = CARD;
    style.visuals.faint_bg_color = Color32::from_rgb(37, 37, 37);
    style.visuals.selection.bg_fill = Color32::from_rgb(45, 76, 106);
    style.visuals.selection.stroke = Stroke::new(1.0_f32, TEXT);
    style.visuals.widgets.noninteractive.bg_stroke = Stroke::new(1.0_f32, LINE);
    style.visuals.widgets.noninteractive.fg_stroke = Stroke::new(1.0_f32, TEXT);
    style.visuals.widgets.inactive.bg_fill = Color32::from_rgb(42, 42, 42);
    style.visuals.widgets.inactive.weak_bg_fill = Color32::from_rgb(42, 42, 42);
    style.visuals.widgets.inactive.bg_stroke =
        Stroke::new(1.0_f32, LINE);
    style.visuals.widgets.hovered.bg_fill = Color32::from_rgb(53, 53, 53);
    style.visuals.widgets.hovered.weak_bg_fill = Color32::from_rgb(53, 53, 53);
    style.visuals.widgets.hovered.bg_stroke = Stroke::new(1.0_f32, ACCENT);
    style.visuals.widgets.active.bg_fill = Color32::from_rgb(47, 76, 102);
    style.visuals.widgets.active.weak_bg_fill = Color32::from_rgb(47, 76, 102);
    style.visuals.widgets.open.bg_fill = Color32::from_rgb(42, 42, 42);
    style.visuals.widgets.open.weak_bg_fill = Color32::from_rgb(42, 42, 42);
    style.visuals.widgets.open.bg_stroke = Stroke::new(1.0_f32, LINE);
    for widget in [
        &mut style.visuals.widgets.noninteractive,
        &mut style.visuals.widgets.inactive,
        &mut style.visuals.widgets.hovered,
        &mut style.visuals.widgets.active,
        &mut style.visuals.widgets.open,
    ] {
        widget.corner_radius = egui::CornerRadius::same(2);
        widget.fg_stroke.color = TEXT;
    }
    style.spacing.item_spacing = egui::vec2(9.0, 7.0);
    style.spacing.button_padding = egui::vec2(12.0, 5.0);
    style.spacing.interact_size.y = 27.0;
    style.spacing.window_margin = egui::Margin::same(14);
    for (kind, size) in [
        (TextStyle::Heading, 15.0),
        (TextStyle::Body, 13.5),
        (TextStyle::Button, 13.0),
        (TextStyle::Small, 11.5),
    ] {
        style
            .text_styles
            .insert(kind, FontId::new(size, FontFamily::Proportional));
    }
    style.text_styles.insert(
        TextStyle::Monospace,
        FontId::new(13.5, FontFamily::Monospace),
    );
    ctx.set_style(style);
}

pub fn eyebrow(ui: &mut egui::Ui, text: &str) {
    ui.label(egui::RichText::new(text).small().color(MUTED));
}
