use crate::core::{DeviceType, HostInfo};
use crate::theme::{
    BG_VOID, BORDER_SUBTLE, CRIT_RED, HIGH_ORANGE, NEON_BLUE, NEON_CYAN, SAFE_GREEN, TEXT_MUTED,
    TEXT_PRIMARY, TEXT_SECONDARY,
};
use egui::{Align2, Color32, CornerRadius, FontId, Pos2, Rect, Sense, Stroke, Ui, Vec2};
use std::f32::consts::TAU;

pub struct TopologyViewState {
    pub pan: Vec2,
    pub zoom: f32,
}

impl Default for TopologyViewState {
    fn default() -> Self {
        Self {
            pan: Vec2::ZERO,
            zoom: 1.0,
        }
    }
}

pub fn render_topology_map(
    ui: &mut Ui,
    hosts: &[HostInfo],
    selected_ip: &mut Option<String>,
    view: &mut TopologyViewState,
    scanning: bool,
    height: f32,
) {
    let time = ui.input(|i| i.time);
    // Keep dense /24 scans readable. Every device remains available in the table;
    // the map shows a representative subset and an explicit remainder count.
    let visible_hosts = &hosts[..hosts.len().min(24)];
    let desired = Vec2::new(ui.available_width(), height);
    let (rect, response) = ui.allocate_exact_size(desired, Sense::click_and_drag());

    if response.dragged() {
        view.pan += response.drag_delta();
    }
    if response.hovered() {
        let scroll = ui.input(|i| i.smooth_scroll_delta.y);
        if scroll.abs() > 0.1 {
            view.zoom = (view.zoom * (1.0 + scroll * 0.0012)).clamp(0.55, 2.2);
        }
    }

    let painter = ui.painter_at(rect);
    painter.rect_filled(rect, CornerRadius::same(10), BG_VOID);
    painter.rect_stroke(
        rect,
        CornerRadius::same(10),
        Stroke::new(1.0, BORDER_SUBTLE),
        egui::StrokeKind::Inside,
    );

    // Draw cyber grid
    let grid_step = 32.0 * view.zoom;
    let grid_color = Color32::from_rgba_unmultiplied(105, 105, 108, 38);
    let mut gx = rect.left() + (view.pan.x.rem_euclid(grid_step));
    while gx < rect.right() {
        painter.line_segment(
            [Pos2::new(gx, rect.top()), Pos2::new(gx, rect.bottom())],
            Stroke::new(1.0, grid_color),
        );
        gx += grid_step;
    }
    let mut gy = rect.top() + (view.pan.y.rem_euclid(grid_step));
    while gy < rect.bottom() {
        painter.line_segment(
            [Pos2::new(rect.left(), gy), Pos2::new(rect.right(), gy)],
            Stroke::new(1.0, grid_color),
        );
        gy += grid_step;
    }

    let center = rect.center() + view.pan;

    if visible_hosts.is_empty() {
        painter.text(
            center,
            Align2::CENTER_CENTER,
            "Устройств пока нет. Запустите поиск в локальной сети.",
            FontId::proportional(14.0),
            TEXT_MUTED,
        );
        return;
    }

    // Gateway / hub node sits at center; other devices orbit in concentric rings
    let hub_idx = visible_hosts
        .iter()
        .position(|h| h.is_gateway)
        .or_else(|| visible_hosts.iter().position(|h| h.is_local))
        .unwrap_or(0);

    let mut positions = vec![Pos2::ZERO; visible_hosts.len()];
    positions[hub_idx] = center;

    let mut satellites: Vec<usize> = (0..visible_hosts.len()).filter(|&i| i != hub_idx).collect();
    satellites.sort_by_key(|&i| (!visible_hosts[i].is_local, visible_hosts[i].ip.clone()));

    let n_sat = satellites.len().max(1);
    for (ring_i, &host_idx) in satellites.iter().enumerate() {
        let ring = if ring_i < 10 { 0 } else { 1 };
        let count_in_ring = if ring == 0 {
            n_sat.min(10)
        } else {
            n_sat.saturating_sub(10).max(1)
        };
        let idx_in_ring = if ring == 0 { ring_i } else { ring_i - 10 };
        let base_r = if ring == 0 { 135.0 } else { 225.0 };
        let radius = base_r * view.zoom;
        let angle = (idx_in_ring as f32 / count_in_ring as f32) * TAU - std::f32::consts::FRAC_PI_2;
        positions[host_idx] = Pos2::new(
            center.x + radius * angle.cos(),
            center.y + radius * angle.sin(),
        );
    }

    // Animated radar wave from hub when scanning
    if scanning {
        let wave_t = (time as f32 * 0.65).fract();
        let wave_r = wave_t * 250.0 * view.zoom;
        let alpha = ((1.0 - wave_t) * 120.0) as u8;
        painter.circle_stroke(
            center,
            wave_r,
            Stroke::new(1.5, Color32::from_rgba_unmultiplied(245, 245, 245, alpha)),
        );
    }

    // Draw edges from hub to satellites with animated telemetry dot
    for &sat_idx in &satellites {
        let p0 = positions[hub_idx];
        let p1 = positions[sat_idx];
        let is_sel = selected_ip.as_deref() == Some(visible_hosts[sat_idx].ip.as_str());
        let edge_color = if is_sel {
            NEON_CYAN
        } else if visible_hosts[sat_idx].open_ports.iter().any(|p| p.risky) {
            Color32::from_rgba_unmultiplied(230, 230, 230, 120)
        } else {
            Color32::from_rgba_unmultiplied(155, 155, 158, 110)
        };
        painter.line_segment(
            [p0, p1],
            Stroke::new(if is_sel { 2.0 } else { 1.3 }, edge_color),
        );

        // Subtle moving packet pulse
        let pulse_t = ((time as f32 * 0.45) + sat_idx as f32 * 0.17).fract();
        let pulse_pos = Pos2::new(
            p0.x + (p1.x - p0.x) * pulse_t,
            p0.y + (p1.y - p0.y) * pulse_t,
        );
        painter.circle_filled(pulse_pos, 2.3 * view.zoom, NEON_CYAN);
    }

    // Draw nodes and handle click selection
    let pointer_pos = response.hover_pos();
    for (i, host) in visible_hosts.iter().enumerate() {
        let pos = positions[i];
        let r = if host.is_gateway || host.is_local {
            21.0 * view.zoom
        } else {
            16.0 * view.zoom
        };

        let risky_ports = host.open_ports.iter().filter(|p| p.risky).count();
        let node_color = if host.is_gateway {
            NEON_CYAN
        } else if host.is_local {
            SAFE_GREEN
        } else if risky_ports >= 2 {
            CRIT_RED
        } else if risky_ports == 1 {
            HIGH_ORANGE
        } else {
            NEON_BLUE
        };

        let is_selected = selected_ip.as_deref() == Some(host.ip.as_str());
        let hovered = pointer_pos
            .map(|p| p.distance(pos) <= r + 4.0)
            .unwrap_or(false);

        if is_selected || hovered {
            painter.circle_filled(
                pos,
                r + 7.0,
                Color32::from_rgba_unmultiplied(node_color.r(), node_color.g(), node_color.b(), 45),
            );
        }
        painter.circle_filled(pos, r, Color32::from_rgb(23, 23, 24));
        painter.circle_stroke(
            pos,
            r,
            Stroke::new(if is_selected { 2.6 } else { 1.8 }, node_color),
        );

        let glyph = match host.device_type {
            DeviceType::Router => "ШЛ",
            DeviceType::LocalPc => "ПК",
            DeviceType::Server => "СРВ",
            DeviceType::GameConsole => "ИГР",
            DeviceType::SmartTv => "ТВ",
            DeviceType::Printer => "ПРН",
            DeviceType::MobileOrIot => "IoT",
            DeviceType::Workstation => "РС",
            DeviceType::Unknown => "УСТ",
        };
        painter.text(
            pos,
            Align2::CENTER_CENTER,
            glyph,
            FontId::proportional((10.5 * view.zoom).max(8.5)),
            node_color,
        );

        painter.text(
            Pos2::new(pos.x, pos.y + r + 11.0),
            Align2::CENTER_CENTER,
            &host.ip,
            FontId::monospace((10.5 * view.zoom).max(8.5)),
            TEXT_PRIMARY,
        );
        let host_label = host
            .hostname
            .as_deref()
            .filter(|name| !name.trim().is_empty())
            .filter(|name| *name != "Не определено")
            .or_else(|| (host.vendor != "Не определён").then_some(host.vendor.as_str()));
        if let Some(label) = host_label {
            painter.text(
                Pos2::new(pos.x, pos.y + r + 23.0),
                Align2::CENTER_CENTER,
                label,
                FontId::proportional((9.5 * view.zoom).max(8.0)),
                TEXT_SECONDARY,
            );
        }

        if response.clicked() && hovered {
            *selected_ip = Some(host.ip.clone());
        }
    }

    // Legend overlay
    let legend_rect = Rect::from_min_size(rect.min + Vec2::new(10.0, 10.0), Vec2::new(280.0, 24.0));
    painter.rect_filled(
        legend_rect,
        CornerRadius::same(6),
        Color32::from_rgba_unmultiplied(20, 20, 21, 230),
    );
    painter.text(
        legend_rect.center(),
        Align2::CENTER_CENTER,
        "Перетаскивание — сдвиг · Колесо — масштаб · Щелчок — выбрать",
        FontId::proportional(10.5),
        TEXT_MUTED,
    );
    let hidden = hosts.len().saturating_sub(visible_hosts.len());
    if hidden > 0 {
        let note = format!(
            "На карте показано {} из {} устройств",
            visible_hosts.len(),
            hosts.len()
        );
        painter.text(
            Pos2::new(rect.right() - 12.0, rect.bottom() - 12.0),
            Align2::RIGHT_BOTTOM,
            note,
            FontId::proportional(11.0),
            TEXT_SECONDARY,
        );
    }
}
