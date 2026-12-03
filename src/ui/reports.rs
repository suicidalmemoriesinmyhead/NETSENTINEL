use crate::app::{AppAction, NetSentinelState, ReportFormat};
use crate::theme::{self, NEON_CYAN, SAFE_GREEN, TEXT_MUTED, TEXT_PRIMARY, TEXT_SECONDARY};
use egui::{RichText, Ui};

pub fn render(ui: &mut Ui, state: &mut NetSentinelState) -> Option<AppAction> {
    let mut action = None;

    ui.horizontal(|ui| {
        ui.vertical(|ui| {
            ui.label(
                RichText::new("ИСТОРИЯ ПРОВЕРОК И ЭКСПОРТ")
                    .size(11.5)
                    .color(NEON_CYAN),
            );
            ui.label(
                RichText::new("Отчёты и история")
                    .size(20.0)
                    .strong()
                    .color(TEXT_PRIMARY),
            );
        });
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            if ui.button("Экспорт HTML").clicked() {
                action = Some(AppAction::ExportReport(ReportFormat::Html));
            }
            if ui.button("Экспорт Markdown").clicked() {
                action = Some(AppAction::ExportReport(ReportFormat::Markdown));
            }
            if ui.button("Экспорт JSON").clicked() {
                action = Some(AppAction::ExportReport(ReportFormat::Json));
            }
            if ui.button("Сохранить снимок").clicked() {
                action = Some(AppAction::SaveSnapshotNow);
            }
            if ui.button("↻ Обновить историю").clicked() {
                action = Some(AppAction::LoadHistory);
            }
        });
    });

    if let Some(path) = &state.last_exported_report {
        ui.add_space(8.0);
        theme::surface_frame().show(ui, |ui| {
            ui.label(RichText::new(format!("Отчёт сохранён: {path}")).color(SAFE_GREEN));
        });
    }

    ui.add_space(10.0);

    theme::card_frame().show(ui, |ui| {
        ui.label(
            RichText::new(format!(
                "СОХРАНЁННЫЕ ПРОВЕРКИ ({})",
                state.scan_history.len()
            ))
            .size(12.0)
            .strong()
            .color(TEXT_PRIMARY),
        );
        ui.add_space(8.0);

        if state.scan_history.is_empty() {
            ui.label(
                RichText::new("История пока пуста. Запустите аудит или сохраните текущий снимок.")
                    .color(TEXT_SECONDARY),
            );
        } else {
            egui::Grid::new("reports_history_grid")
                .striped(true)
                .spacing([18.0, 7.0])
                .show(ui, |ui| {
                    ui.label(RichText::new("ID").strong().color(TEXT_MUTED));
                    ui.label(RichText::new("ДАТА И ВРЕМЯ").strong().color(TEXT_MUTED));
                    ui.label(RichText::new("ТИП").strong().color(TEXT_MUTED));
                    ui.label(RichText::new("ПОДСЕТЬ").strong().color(TEXT_MUTED));
                    ui.label(RichText::new("УСТРОЙСТВА").strong().color(TEXT_MUTED));
                    ui.label(RichText::new("ПОРТЫ").strong().color(TEXT_MUTED));
                    ui.label(RichText::new("ЗАМЕЧАНИЯ").strong().color(TEXT_MUTED));
                    ui.label(RichText::new("ОЦЕНКА").strong().color(TEXT_MUTED));
                    ui.label(RichText::new("ДЕЙСТВИЕ").strong().color(TEXT_MUTED));
                    ui.end_row();

                    for rec in &state.scan_history {
                        ui.label(
                            RichText::new(format!("#{}", rec.id))
                                .monospace()
                                .color(TEXT_MUTED),
                        );
                        ui.label(
                            RichText::new(&rec.timestamp)
                                .monospace()
                                .color(TEXT_PRIMARY),
                        );
                        ui.label(RichText::new(&rec.scan_type).color(NEON_CYAN));
                        ui.label(RichText::new(&rec.subnet).monospace().color(TEXT_SECONDARY));
                        ui.label(RichText::new(rec.hosts_count.to_string()).color(TEXT_PRIMARY));
                        ui.label(
                            RichText::new(rec.open_ports_count.to_string()).color(TEXT_PRIMARY),
                        );
                        ui.label(RichText::new(rec.findings_count.to_string()).color(TEXT_PRIMARY));
                        ui.label(
                            RichText::new(format!("{}/100", rec.security_score))
                                .strong()
                                .color(theme::score_color(rec.security_score)),
                        );
                        if ui.small_button("Открыть").clicked() {
                            action = Some(AppAction::RestoreSnapshot(rec.clone()));
                        }
                        ui.end_row();
                    }
                });
        }
    });

    action
}
