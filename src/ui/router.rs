use crate::app::{AppAction, NetSentinelState};
use crate::theme::{
    self, CRIT_RED, HIGH_ORANGE, NEON_CYAN, SAFE_GREEN, TEXT_MUTED, TEXT_PRIMARY, TEXT_SECONDARY,
};
use crate::ui::components::cards;
use egui::{RichText, Ui};

pub fn render(ui: &mut Ui, state: &mut NetSentinelState) -> Option<AppAction> {
    let mut action = None;

    ui.horizontal(|ui| {
        ui.vertical(|ui| {
            ui.label(
                RichText::new("ШЛЮЗ И ПАНЕЛЬ УПРАВЛЕНИЯ")
                    .size(11.5)
                    .color(NEON_CYAN),
            );
            ui.label(
                RichText::new("Проверка безопасности роутера")
                    .size(20.0)
                    .strong()
                    .color(TEXT_PRIMARY),
            );
        });
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            let btn = egui::Button::new(
                RichText::new("△  Проверить роутер")
                    .strong()
                    .color(egui::Color32::BLACK),
            )
            .fill(NEON_CYAN)
            .min_size(egui::vec2(185.0, 34.0));
            if ui.add_enabled(!state.scan_status.active, btn).clicked() {
                action = Some(AppAction::RunRouterAudit);
            }
        });
    });

    ui.add_space(10.0);

    let r = &state.router_audit;
    ui.columns(4, |cols| {
        cards::kpi_card(
            &mut cols[0],
            "Основной шлюз",
            r.gateway_ip.as_deref().unwrap_or("Не проверен"),
            &r.gateway_vendor,
            NEON_CYAN,
        );
        cards::kpi_card(
            &mut cols[1],
            "Telnet (23)",
            if r.audited_at.is_none() {
                "—"
            } else if r.telnet_exposed {
                "ДОСТУПЕН"
            } else {
                "Закрыт"
            },
            "Удалённое управление без шифрования",
            if r.telnet_exposed {
                CRIT_RED
            } else {
                SAFE_GREEN
            },
        );
        cards::kpi_card(
            &mut cols[2],
            "Защита панели",
            if r.audited_at.is_none() {
                "—"
            } else if r.http_only_admin {
                "ТОЛЬКО HTTP"
            } else {
                "HTTPS"
            },
            "Шифрование веб-панели",
            if r.http_only_admin {
                HIGH_ORANGE
            } else {
                SAFE_GREEN
            },
        );
        cards::kpi_card(
            &mut cols[3],
            "Служба UPnP",
            if r.audited_at.is_none() {
                "—"
            } else if r.upnp_exposed {
                "ДОСТУПНА"
            } else {
                "Закрыта"
            },
            "Автоматическое открытие портов",
            if r.upnp_exposed {
                HIGH_ORANGE
            } else {
                SAFE_GREEN
            },
        );
    });

    ui.add_space(10.0);

    theme::card_frame().show(ui, |ui| {
        ui.label(
            RichText::new("ПАНЕЛИ УПРАВЛЕНИЯ (БЕЗ ПОДБОРА ПАРОЛЕЙ)")
                .size(12.0)
                .strong()
                .color(TEXT_PRIMARY),
        );
        ui.add_space(6.0);
        if r.admin_endpoints.is_empty() {
            ui.label(
                RichText::new(
                    "Запустите проверку, чтобы проверить веб-панели роутера и порты управления.",
                )
                .color(TEXT_SECONDARY),
            );
        } else {
            egui::Grid::new("router_endpoints_grid")
                .striped(true)
                .spacing([16.0, 7.0])
                .show(ui, |ui| {
                    ui.label(RichText::new("URL").strong().color(TEXT_MUTED));
                    ui.label(RichText::new("СОСТОЯНИЕ").strong().color(TEXT_MUTED));
                    ui.label(RichText::new("ШИФРОВАНИЕ").strong().color(TEXT_MUTED));
                    ui.label(RichText::new("КОД HTTP").strong().color(TEXT_MUTED));
                    ui.label(RichText::new("СЕРВЕР").strong().color(TEXT_MUTED));
                    ui.label(
                        RichText::new("ЗАГОЛОВОК СТРАНИЦЫ")
                            .strong()
                            .color(TEXT_MUTED),
                    );
                    ui.end_row();

                    for ep in &r.admin_endpoints {
                        ui.label(RichText::new(&ep.url).monospace().color(NEON_CYAN));
                        if ep.reachable {
                            cards::status_pill(ui, "ОТВЕЧАЕТ", HIGH_ORANGE);
                        } else {
                            cards::status_pill(ui, "НЕТ ОТВЕТА", SAFE_GREEN);
                        }
                        ui.label(
                            RichText::new(if ep.tls_used {
                                "HTTPS"
                            } else {
                                "Без шифрования"
                            })
                            .color(if ep.tls_used {
                                SAFE_GREEN
                            } else {
                                HIGH_ORANGE
                            }),
                        );
                        ui.label(
                            RichText::new(
                                ep.status_code
                                    .map(|c| c.to_string())
                                    .unwrap_or_else(|| "-".to_string()),
                            )
                            .color(TEXT_PRIMARY),
                        );
                        ui.label(
                            RichText::new(ep.server_header.as_deref().unwrap_or("-"))
                                .color(TEXT_SECONDARY),
                        );
                        ui.label(
                            RichText::new(ep.title.as_deref().unwrap_or("-"))
                                .size(11.5)
                                .color(TEXT_SECONDARY),
                        );
                        ui.end_row();
                    }
                });
        }
    });

    ui.add_space(10.0);

    theme::card_frame().show(ui, |ui| {
        ui.label(
            RichText::new(format!("ЗАМЕЧАНИЯ ПО РОУТЕРУ ({})", r.findings.len()))
                .size(12.0)
                .strong()
                .color(TEXT_PRIMARY),
        );
        ui.add_space(6.0);
        if r.findings.is_empty() {
            ui.label(RichText::new("Замечаний по роутеру пока нет.").color(TEXT_SECONDARY));
        } else {
            for f in &r.findings {
                theme::surface_frame().show(ui, |ui| {
                    ui.horizontal(|ui| {
                        cards::severity_badge(ui, f.severity);
                        ui.label(RichText::new(&f.title).strong().color(TEXT_PRIMARY));
                    });
                    ui.label(
                        RichText::new(&f.explanation)
                            .size(12.0)
                            .color(TEXT_SECONDARY),
                    );
                    ui.label(
                        RichText::new(format!("Рекомендация: {}", f.remediation))
                            .size(11.5)
                            .color(SAFE_GREEN),
                    );
                });
                ui.add_space(6.0);
            }
        }
    });

    action
}
