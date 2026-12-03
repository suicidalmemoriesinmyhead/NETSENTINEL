use crate::core::Severity;
use crate::theme::{
    self, BG_CARD, BORDER_SUBTLE, NEON_CYAN, TEXT_MUTED, TEXT_PRIMARY, TEXT_SECONDARY,
};
use egui::{Align2, Color32, CornerRadius, FontId, Pos2, RichText, Stroke, Ui, Vec2};

pub fn kpi_card(ui: &mut Ui, title: &str, value: &str, subtitle: &str, accent: Color32) {
    theme::card_frame().show(ui, |ui| {
        ui.set_min_height(88.0);
        ui.horizontal(|ui| {
            let (rect, _) = ui.allocate_exact_size(Vec2::new(4.0, 58.0), egui::Sense::hover());
            ui.painter()
                .rect_filled(rect, CornerRadius::same(2), accent);
            ui.add_space(6.0);
            ui.vertical(|ui| {
                ui.label(RichText::new(title).size(11.5).color(TEXT_SECONDARY));
                ui.add_space(3.0);
                ui.label(RichText::new(value).size(26.0).strong().color(TEXT_PRIMARY));
                ui.add_space(2.0);
                ui.label(RichText::new(subtitle).size(11.0).color(TEXT_MUTED));
            });
        });
    });
}

pub fn severity_badge(ui: &mut Ui, severity: Severity) {
    let color = theme::severity_color(severity);
    let bg = Color32::from_rgba_unmultiplied(color.r(), color.g(), color.b(), 34);
    egui::Frame::NONE
        .fill(bg)
        .stroke(Stroke::new(1.0, color))
        .corner_radius(CornerRadius::same(5))
        .inner_margin(egui::Margin::symmetric(7, 2))
        .show(ui, |ui| {
            ui.label(
                RichText::new(severity.label())
                    .size(10.5)
                    .strong()
                    .color(color),
            );
        });
}

pub fn status_pill(ui: &mut Ui, text: &str, color: Color32) {
    let bg = Color32::from_rgba_unmultiplied(color.r(), color.g(), color.b(), 28);
    egui::Frame::NONE
        .fill(bg)
        .stroke(Stroke::new(1.0, color))
        .corner_radius(CornerRadius::same(12))
        .inner_margin(egui::Margin::symmetric(9, 3))
        .show(ui, |ui| {
            ui.label(RichText::new(text).size(11.0).strong().color(color));
        });
}

pub fn security_score_gauge(ui: &mut Ui, animated_score: f32) {
    let desired = Vec2::new(172.0, 154.0);
    let (rect, _) = ui.allocate_exact_size(desired, egui::Sense::hover());
    let painter = ui.painter_at(rect);

    let center = Pos2::new(rect.center().x, rect.center().y + 2.0);
    let radius = 58.0;
    let clamped = animated_score.clamp(0.0, 100.0);
    let color = theme::score_color(clamped.round() as u32);

    let start_angle = std::f32::consts::PI * 0.75;
    let total_sweep = std::f32::consts::PI * 1.5;

    // Background arc
    draw_arc(
        &painter,
        center,
        radius,
        start_angle,
        total_sweep,
        Stroke::new(10.0, BORDER_SUBTLE),
    );

    // Active neon arc
    let active_sweep = total_sweep * (clamped / 100.0);
    if active_sweep > 0.01 {
        let glow = Color32::from_rgba_unmultiplied(color.r(), color.g(), color.b(), 45);
        draw_arc(
            &painter,
            center,
            radius,
            start_angle,
            active_sweep,
            Stroke::new(16.0, glow),
        );
        draw_arc(
            &painter,
            center,
            radius,
            start_angle,
            active_sweep,
            Stroke::new(9.5, color),
        );
    }

    painter.circle_filled(center, radius - 14.0, BG_CARD);

    painter.text(
        Pos2::new(center.x, center.y - 6.0),
        Align2::CENTER_CENTER,
        format!("{}", clamped.round() as u32),
        FontId::proportional(30.0),
        TEXT_PRIMARY,
    );
    painter.text(
        Pos2::new(center.x, center.y + 18.0),
        Align2::CENTER_CENTER,
        "ОБЩАЯ ОЦЕНКА",
        FontId::proportional(10.5),
        TEXT_MUTED,
    );

    let rating = if clamped >= 80.0 {
        "ХОРОШАЯ ЗАЩИТА"
    } else if clamped >= 55.0 {
        "ЕСТЬ РИСКИ"
    } else if clamped >= 35.0 {
        "ТРЕБУЕТ ВНИМАНИЯ"
    } else {
        "КРИТИЧЕСКИЙ РИСК"
    };
    painter.text(
        Pos2::new(center.x, rect.bottom() - 10.0),
        Align2::CENTER_CENTER,
        rating,
        FontId::proportional(11.5),
        color,
    );
}

fn draw_arc(
    painter: &egui::Painter,
    center: Pos2,
    radius: f32,
    start_angle: f32,
    sweep: f32,
    stroke: Stroke,
) {
    let steps = 48;
    let mut points = Vec::with_capacity(steps + 1);
    for i in 0..=steps {
        let t = i as f32 / steps as f32;
        let angle = start_angle + sweep * t;
        points.push(Pos2::new(
            center.x + radius * angle.cos(),
            center.y + radius * angle.sin(),
        ));
    }
    painter.add(egui::Shape::line(points, stroke));
}

pub fn animated_scan_banner(ui: &mut Ui, task_name: &str, progress: f32, detail: &str, time: f64) {
    theme::surface_frame().show(ui, |ui| {
        ui.horizontal(|ui| {
            let pulse = ((time * 4.5).sin() * 0.5 + 0.5) as f32;
            let dot_color = Color32::from_rgba_unmultiplied(
                NEON_CYAN.r(),
                NEON_CYAN.g(),
                NEON_CYAN.b(),
                (110.0 + pulse * 145.0) as u8,
            );
            let (dot_rect, _) = ui.allocate_exact_size(Vec2::splat(12.0), egui::Sense::hover());
            ui.painter()
                .circle_filled(dot_rect.center(), 4.5, dot_color);

            ui.label(RichText::new(task_name).strong().color(NEON_CYAN));
            ui.label(RichText::new(detail).size(12.0).color(TEXT_SECONDARY));

            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                ui.label(
                    RichText::new(format!("{:.0}%", (progress * 100.0).clamp(0.0, 100.0)))
                        .strong()
                        .color(TEXT_PRIMARY),
                );
            });
        });
        ui.add_space(4.0);
        let bar = egui::ProgressBar::new(progress.clamp(0.0, 1.0))
            .desired_height(6.0)
            .fill(NEON_CYAN)
            .animate(true);
        ui.add(bar);
    });
}
