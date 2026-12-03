use crate::app::{AppAction, NetSentinelState};
use crate::theme::{
    self, HIGH_ORANGE, NEON_CYAN, SAFE_GREEN, TEXT_MUTED, TEXT_PRIMARY, TEXT_SECONDARY,
};
use crate::ui::components::cards;
use egui::{RichText, Ui};

pub fn render(ui: &mut Ui, state: &mut NetSentinelState) -> Option<AppAction> {
    let mut action = None;

    ui.horizontal(|ui| {
        ui.vertical(|ui| {
            ui.label(
                RichText::new("ОТСЛЕЖИВАНИЕ ИЗМЕНЕНИЙ СЕТИ")
                    .size(11.5)
                    .color(NEON_CYAN),
            );
            ui.label(
                RichText::new("Мониторинг безопасности")
                    .size(20.0)
                    .strong()
                    .color(TEXT_PRIMARY),
            );
        });
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            let label = if state.monitor_active {
                "■  Остановить мониторинг"
            } else {
                "◉  Запустить мониторинг"
            };
            let fill = if state.monitor_active {
                HIGH_ORANGE
            } else {
                SAFE_GREEN
            };
            let btn = egui::Button::new(RichText::new(label).strong().color(egui::Color32::BLACK))
                .fill(fill)
                .min_size(egui::vec2(165.0, 34.0));
            if ui.add(btn).clicked() {
                action = Some(AppAction::ToggleMonitor);
            }
        });
    });

    ui.add_space(10.0);

    ui.columns(4, |cols| {
        cards::kpi_card(
            &mut cols[0],
            "Состояние",
            if state.monitor_active {
                "РАБОТАЕТ"
            } else {
                "ОСТАНОВЛЕН"
            },
            &format!("Интервал: {} с", state.settings.monitor_interval_secs),
            if state.monitor_active {
                SAFE_GREEN
            } else {
                TEXT_MUTED
            },
        );
        cards::kpi_card(
            &mut cols[1],
            "Новые устройства",
            &state.monitor_new_devices.to_string(),
            "С начала наблюдения",
            if state.monitor_new_devices > 0 {
                HIGH_ORANGE
            } else {
                NEON_CYAN
            },
        );
        cards::kpi_card(
            &mut cols[2],
            "Новые порты",
            &state.monitor_new_ports.to_string(),
            "Изменения списка портов",
            if state.monitor_new_ports > 0 {
                HIGH_ORANGE
            } else {
                NEON_CYAN
            },
        );
        cards::kpi_card(
            &mut cols[3],
            "Последняя проверка",
            state.monitor_last_check.as_deref().unwrap_or("-"),
            &format!("Недоступных устройств: {}", state.monitor_offline_devices),
            NEON_CYAN,
        );
    });

    ui.add_space(10.0);

    theme::card_frame().show(ui, |ui| {
        ui.label(RichText::new("ИСТОРИЯ ИЗМЕНЕНИЙ").size(12.0).strong().color(TEXT_PRIMARY));
        ui.add_space(6.0);
        let monitor_events: Vec<_> = state
            .events
            .iter()
            .filter(|e| e.category == "MONITOR")
            .rev()
            .collect();
        if monitor_events.is_empty() {
            ui.label(RichText::new("Запустите мониторинг, чтобы отслеживать новые устройства, изменения доступности и открытые порты.").color(TEXT_SECONDARY));
        } else {
            egui::ScrollArea::vertical().max_height(340.0).show(ui, |ui| {
                for ev in monitor_events {
                    ui.horizontal(|ui| {
                        ui.label(RichText::new(&ev.timestamp).monospace().size(11.0).color(TEXT_MUTED));
                        cards::severity_badge(ui, ev.severity);
                        ui.label(RichText::new(&ev.message).color(TEXT_PRIMARY));
                    });
                    ui.add_space(4.0);
                }
            });
        }
    });

    action
}
