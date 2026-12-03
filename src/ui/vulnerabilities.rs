use crate::app::{AppAction, NetSentinelState};
use crate::core::Severity;
use crate::theme::{
    self, NEON_CYAN, SAFE_GREEN, TEXT_MUTED, TEXT_PRIMARY, TEXT_SECONDARY, WARN_AMBER,
};
use crate::ui::components::cards;
use egui::{RichText, Ui};

pub fn render(ui: &mut Ui, state: &mut NetSentinelState) -> Option<AppAction> {
    let mut action = None;

    ui.horizontal(|ui| {
        ui.vertical(|ui| {
            ui.label(
                RichText::new("СВЕРКА ВЕРСИЙ И НАСТРОЕК")
                    .size(11.5)
                    .color(NEON_CYAN),
            );
            ui.label(
                RichText::new("Потенциальные уязвимости")
                    .size(20.0)
                    .strong()
                    .color(TEXT_PRIMARY),
            );
        });
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            let btn = egui::Button::new(
                RichText::new("⚠  Повторить анализ")
                    .strong()
                    .color(egui::Color32::BLACK),
            )
            .fill(NEON_CYAN)
            .min_size(egui::vec2(180.0, 34.0));
            if ui.add_enabled(!state.scan_status.active, btn).clicked() {
                action = Some(AppAction::RunVulnerabilityAssessment);
            }
        });
    });

    ui.add_space(8.0);
    theme::surface_frame().show(ui, |ui| {
        ui.label(
            RichText::new("Важно: совпадение версии с CVE — это возможная уязвимость, а не подтверждённая. Для подтверждения нужно проверить установленное обновление и конфигурацию.")
                .size(11.5)
                .color(WARN_AMBER),
        );
    });
    ui.add_space(8.0);

    ui.horizontal(|ui| {
        ui.label(RichText::new("Фильтр по уровню риска:").color(TEXT_SECONDARY));
        ui.selectable_value(&mut state.vuln_filter, None, "Все");
        ui.selectable_value(
            &mut state.vuln_filter,
            Some(Severity::Critical),
            "Критический",
        );
        ui.selectable_value(&mut state.vuln_filter, Some(Severity::High), "Высокий");
        ui.selectable_value(&mut state.vuln_filter, Some(Severity::Medium), "Средний");
        ui.selectable_value(&mut state.vuln_filter, Some(Severity::Low), "Низкий");
    });

    ui.add_space(8.0);

    if state.findings.is_empty() {
        theme::card_frame().show(ui, |ui| {
            ui.label(RichText::new("Замечаний пока нет. Запустите полный аудит, проверку компьютера, роутера или портов.").color(TEXT_SECONDARY));
        });
        return action;
    }

    for f in &state.findings {
        if let Some(filter_sev) = state.vuln_filter {
            if f.severity != filter_sev {
                continue;
            }
        }
        theme::card_frame().show(ui, |ui| {
            ui.horizontal(|ui| {
                cards::severity_badge(ui, f.severity);
                ui.label(
                    RichText::new(&f.title)
                        .size(14.0)
                        .strong()
                        .color(TEXT_PRIMARY),
                );
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    ui.label(
                        RichText::new(format!(
                            "{}{}",
                            f.target,
                            f.port.map(|p| format!(":{p}")).unwrap_or_default()
                        ))
                        .monospace()
                        .color(NEON_CYAN),
                    );
                });
            });
            ui.add_space(4.0);
            ui.label(
                RichText::new(format!("Источник: {}  |  Служба: {}", f.source, f.service))
                    .size(11.5)
                    .color(TEXT_MUTED),
            );
            if !f.cve_refs.is_empty() {
                ui.label(
                    RichText::new(format!("Связанные CVE: {}", f.cve_refs.join(", ")))
                        .monospace()
                        .size(11.5)
                        .color(WARN_AMBER),
                );
            }
            ui.add_space(4.0);
            ui.label(RichText::new(&f.explanation).size(12.5).color(TEXT_PRIMARY));
            ui.add_space(3.0);
            ui.label(
                RichText::new(format!("Основание оценки: {}", f.confidence_note))
                    .size(11.5)
                    .color(TEXT_SECONDARY),
            );
            ui.label(
                RichText::new(format!("Что сделать: {}", f.remediation))
                    .size(12.0)
                    .color(SAFE_GREEN),
            );
        });
        ui.add_space(6.0);
    }

    action
}
