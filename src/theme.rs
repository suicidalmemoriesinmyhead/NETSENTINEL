use egui::{Color32, CornerRadius, FontData, FontFamily, Margin, Shadow, Stroke, Visuals};

pub const BG_VOID: Color32 = Color32::from_rgb(8, 8, 9);
pub const BG_SIDEBAR: Color32 = Color32::from_rgb(12, 12, 13);
pub const BG_SURFACE: Color32 = Color32::from_rgb(16, 16, 17);
pub const BG_CARD: Color32 = Color32::from_rgb(23, 23, 24);
pub const BG_CARD_ALT: Color32 = Color32::from_rgb(30, 30, 31);
pub const BORDER_SUBTLE: Color32 = Color32::from_rgb(54, 55, 57);

pub const NEON_CYAN: Color32 = Color32::from_rgb(245, 245, 245);
pub const NEON_BLUE: Color32 = Color32::from_rgb(176, 178, 181);
pub const SAFE_GREEN: Color32 = Color32::from_rgb(210, 212, 214);
pub const WARN_AMBER: Color32 = Color32::from_rgb(155, 157, 160);
pub const HIGH_ORANGE: Color32 = Color32::from_rgb(224, 225, 227);
pub const CRIT_RED: Color32 = Color32::from_rgb(255, 255, 255);

pub const TEXT_PRIMARY: Color32 = Color32::from_rgb(242, 242, 242);
pub const TEXT_SECONDARY: Color32 = Color32::from_rgb(188, 189, 191);
pub const TEXT_MUTED: Color32 = Color32::from_rgb(132, 134, 137);

pub fn apply_theme(ctx: &egui::Context) {
    apply_font(ctx);
    ctx.set_theme(egui::Theme::Dark);
    let mut style = (*ctx.style_of(egui::Theme::Dark)).clone();
    let mut visuals = Visuals::dark();

    visuals.dark_mode = true;
    visuals.override_text_color = Some(TEXT_PRIMARY);
    visuals.panel_fill = BG_VOID;
    visuals.window_fill = BG_SURFACE;
    visuals.extreme_bg_color = BG_VOID;
    visuals.faint_bg_color = BG_CARD;

    visuals.widgets.noninteractive.bg_fill = BG_CARD;
    visuals.widgets.noninteractive.weak_bg_fill = BG_SURFACE;
    visuals.widgets.noninteractive.bg_stroke = Stroke::new(1.0, BORDER_SUBTLE);
    visuals.widgets.noninteractive.corner_radius = CornerRadius::same(8);

    visuals.widgets.inactive.bg_fill = BG_CARD_ALT;
    visuals.widgets.inactive.weak_bg_fill = BG_CARD;
    visuals.widgets.inactive.bg_stroke = Stroke::new(1.0, BORDER_SUBTLE);
    visuals.widgets.inactive.corner_radius = CornerRadius::same(8);

    visuals.widgets.hovered.bg_fill = Color32::from_rgb(38, 38, 39);
    visuals.widgets.hovered.weak_bg_fill = Color32::from_rgb(32, 32, 33);
    visuals.widgets.hovered.bg_stroke = Stroke::new(1.0, NEON_CYAN);
    visuals.widgets.hovered.corner_radius = CornerRadius::same(8);

    visuals.widgets.active.bg_fill = Color32::from_rgb(48, 48, 50);
    visuals.widgets.active.bg_stroke = Stroke::new(1.2, NEON_CYAN);
    visuals.widgets.active.corner_radius = CornerRadius::same(8);

    visuals.selection.bg_fill = Color32::from_rgba_unmultiplied(235, 235, 235, 34);
    visuals.selection.stroke = Stroke::new(1.0, NEON_CYAN);
    visuals.window_stroke = Stroke::new(1.0, BORDER_SUBTLE);
    visuals.window_corner_radius = CornerRadius::same(10);
    visuals.window_shadow = Shadow {
        offset: [0, 6],
        blur: 18,
        spread: 0,
        color: Color32::from_black_alpha(120),
    };

    style.visuals = visuals;
    style.spacing.item_spacing = egui::vec2(12.0, 9.0);
    style.spacing.button_padding = egui::vec2(13.0, 9.0);
    style.spacing.window_margin = Margin::same(16);
    style.interaction.interact_radius = 5.0;

    ctx.set_style_of(egui::Theme::Dark, style);
}

fn apply_font(ctx: &egui::Context) {
    let candidates: &[&str] = if cfg!(target_os = "linux") {
        &[
            "/usr/share/fonts/truetype/noto/NotoSans-Regular.ttf",
            "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
            "/usr/share/fonts/truetype/liberation2/LiberationSans-Regular.ttf",
        ]
    } else {
        &[r"C:\Windows\Fonts\segoeui.ttf"]
    };
    let Some(bytes) = candidates.iter().find_map(|path| std::fs::read(path).ok()) else {
        return;
    };

    let mut fonts = egui::FontDefinitions::default();
    fonts.font_data.insert(
        "netsentinel_ui_font".to_owned(),
        FontData::from_owned(bytes).into(),
    );
    fonts
        .families
        .entry(FontFamily::Proportional)
        .or_default()
        .insert(0, "netsentinel_ui_font".to_owned());
    ctx.set_fonts(fonts);
}

pub fn card_frame() -> egui::Frame {
    egui::Frame::NONE
        .fill(BG_CARD)
        .stroke(Stroke::new(1.0, BORDER_SUBTLE))
        .corner_radius(CornerRadius::same(10))
        .inner_margin(Margin::same(14))
}

pub fn surface_frame() -> egui::Frame {
    egui::Frame::NONE
        .fill(BG_SURFACE)
        .stroke(Stroke::new(1.0, BORDER_SUBTLE))
        .corner_radius(CornerRadius::same(10))
        .inner_margin(Margin::same(12))
}

pub fn severity_color(severity: crate::core::Severity) -> Color32 {
    match severity {
        crate::core::Severity::Critical => CRIT_RED,
        crate::core::Severity::High => HIGH_ORANGE,
        crate::core::Severity::Medium => WARN_AMBER,
        crate::core::Severity::Low => NEON_BLUE,
        crate::core::Severity::Info => NEON_CYAN,
    }
}

pub fn score_color(score: u32) -> Color32 {
    if score >= 80 {
        SAFE_GREEN
    } else if score >= 55 {
        WARN_AMBER
    } else if score >= 35 {
        HIGH_ORANGE
    } else {
        CRIT_RED
    }
}
