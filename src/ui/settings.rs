use crate::app::NetSentinelState;
use crate::theme::{
    self, NEON_CYAN, SAFE_GREEN, TEXT_MUTED, TEXT_PRIMARY, TEXT_SECONDARY, WARN_AMBER,
};
use egui::{RichText, Slider, Ui};

pub fn render(ui: &mut Ui, state: &mut NetSentinelState) {
    ui.label(
        RichText::new("НАСТРОЙКИ ПРОВЕРКИ И БЕЗОПАСНОСТИ")
            .size(11.5)
            .color(NEON_CYAN),
    );
    ui.label(
        RichText::new("Пределы и разрешения")
            .size(20.0)
            .strong()
            .color(TEXT_PRIMARY),
    );
    ui.add_space(10.0);

    theme::card_frame().show(ui, |ui| {
        ui.checkbox(
            &mut state.settings.authorized_local_only,
            "Ограничить проверки частной или локальной сетью (RFC 1918 и link-local)",
        );
        ui.label(
            RichText::new("Защита включена: NETSENTINEL не подбирает пароли и не создаёт отказ в обслуживании.")
                .size(11.5)
                .color(if state.settings.authorized_local_only { SAFE_GREEN } else { WARN_AMBER }),
        );
        ui.add_space(12.0);

        ui.label(RichText::new("Тайм-аут TCP-подключения").color(TEXT_SECONDARY));
        ui.add(Slider::new(&mut state.settings.connect_timeout_ms, 150..=2000).suffix(" ms"));

        ui.add_space(8.0);
        ui.label(RichText::new("Одновременные проверки").color(TEXT_SECONDARY));
        ui.add(Slider::new(&mut state.settings.max_concurrent_probes, 8..=128));

        ui.add_space(8.0);
        ui.label(RichText::new("Пауза между проверками").color(TEXT_SECONDARY));
        ui.add(Slider::new(&mut state.settings.inter_probe_delay_ms, 0..=25).suffix(" ms"));

        ui.add_space(8.0);
        ui.label(RichText::new("Максимум устройств в подсети").color(TEXT_SECONDARY));
        ui.add(Slider::new(&mut state.settings.max_subnet_hosts, 16..=1024));

        ui.add_space(8.0);
        ui.label(RichText::new("Интервал мониторинга").color(TEXT_SECONDARY));
        ui.add(Slider::new(&mut state.settings.monitor_interval_secs, 15..=300).suffix(" s"));

        ui.add_space(10.0);
        ui.checkbox(
            &mut state.settings.enable_online_cve_lookup,
            "Искать сведения о CVE в OSV/NVD (совпадения версий, результат сохраняется локально)",
        );

        ui.add_space(10.0);
        ui.label(RichText::new("Список портов для быстрой проверки").color(TEXT_SECONDARY));
        ui.add(
            egui::TextEdit::singleline(&mut state.settings.custom_port_list)
                .desired_width(f32::INFINITY),
        );
        ui.label(RichText::new("Укажите номера TCP-портов через запятую. Они используются при быстрой и полной проверке.").size(11.0).color(TEXT_MUTED));
    });
}
