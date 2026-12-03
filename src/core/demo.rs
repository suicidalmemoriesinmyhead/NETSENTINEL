use crate::core::{
    DeviceType, FirewallProfileStatus, HostInfo, LocalAuditReport, LocalSocketInfo,
    NetworkInterfaceSummary, PortInfo, RouterAuditReport, SecurityEvent, ServiceExposureCheck,
    Severity, VulnerabilityFinding,
};

pub fn demo_interfaces() -> Vec<NetworkInterfaceSummary> {
    vec![NetworkInterfaceSummary {
        name: "demo0".to_string(),
        description: "Демонстрационная сеть".to_string(),
        ip: "192.168.1.42".to_string(),
        cidr: "192.168.1.0/24".to_string(),
        mac: "02:00:5E:10:00:42".to_string(),
        gateway: Some("192.168.1.1".to_string()),
        is_up: true,
    }]
}

pub fn demo_hosts() -> Vec<HostInfo> {
    let timestamp = "16:08:06".to_string();
    vec![
        HostInfo {
            ip: "192.168.1.1".to_string(),
            mac: Some("02:00:5E:10:00:01".to_string()),
            vendor: "TP-Link (пример)".to_string(),
            hostname: Some("router-demo".to_string()),
            device_type: DeviceType::Router,
            is_gateway: true,
            is_local: false,
            online: true,
            rtt_ms: Some(1),
            open_ports: vec![
                port(80, "HTTP · DEMO", true),
                port(443, "HTTPS · DEMO", false),
            ],
            first_seen: timestamp.clone(),
            last_seen: timestamp.clone(),
        },
        HostInfo {
            ip: "192.168.1.42".to_string(),
            mac: Some("02:00:5E:10:00:42".to_string()),
            vendor: "Linux demo".to_string(),
            hostname: Some("workstation-demo".to_string()),
            device_type: DeviceType::LocalPc,
            is_gateway: false,
            is_local: true,
            online: true,
            rtt_ms: Some(0),
            open_ports: vec![port(22, "SSH · DEMO", false), port(3000, "Demo UI", false)],
            first_seen: timestamp.clone(),
            last_seen: timestamp.clone(),
        },
        HostInfo {
            ip: "192.168.1.63".to_string(),
            mac: Some("02:00:5E:10:00:63".to_string()),
            vendor: "Raspberry Pi (пример)".to_string(),
            hostname: Some("media-node-demo".to_string()),
            device_type: DeviceType::Server,
            is_gateway: false,
            is_local: false,
            online: true,
            rtt_ms: Some(4),
            open_ports: vec![
                port(22, "SSH · DEMO", false),
                port(8080, "HTTP · DEMO", true),
            ],
            first_seen: timestamp.clone(),
            last_seen: timestamp.clone(),
        },
        HostInfo {
            ip: "192.168.1.77".to_string(),
            mac: Some("02:00:5E:10:00:77".to_string()),
            vendor: "Printer (пример)".to_string(),
            hostname: Some("printer-demo".to_string()),
            device_type: DeviceType::Printer,
            is_gateway: false,
            is_local: false,
            online: true,
            rtt_ms: Some(7),
            open_ports: vec![port(631, "IPP · DEMO", false)],
            first_seen: timestamp.clone(),
            last_seen: timestamp,
        },
    ]
}

pub fn demo_findings() -> Vec<VulnerabilityFinding> {
    vec![
        finding(
            "DEMO-HTTP-ADMIN",
            "192.168.1.1",
            Some(80),
            "ДЕМО: панель управления доступна по HTTP",
            Severity::Medium,
            "Проверка роутера · демонстрационные данные",
            "Пример замечания для показа раздела аудита. Оно не получено из реальной сети.",
            "Проверьте, доступен ли HTTPS, и ограничьте панель локальной сетью.",
        ),
        finding(
            "DEMO-FIREWALL-RULE",
            "workstation-demo",
            None,
            "ДЕМО: правило входящего трафика требует проверки",
            Severity::Low,
            "Проверка Linux · демонстрационные данные",
            "Это пример карточки для интерфейса; состояние ufw/firewalld не проверялось.",
            "Проверьте конкретное правило ufw или firewalld. Отключать защиту целиком не нужно.",
        ),
        finding(
            "DEMO-OPEN-SERVICE",
            "192.168.1.63",
            Some(8080),
            "ДЕМО: найден пример веб-службы",
            Severity::Info,
            "Сетевой поиск · демонстрационные данные",
            "Условная служба добавлена только для демонстрации списка устройств.",
            "Для реальной проверки подтвердите назначение службы и её владельца.",
        ),
    ]
}

pub fn demo_local_audit() -> LocalAuditReport {
    LocalAuditReport {
        hostname: "workstation-demo".to_string(),
        os_version: "Linux · демонстрационный режим".to_string(),
        elevated: false,
        interfaces: demo_interfaces(),
        sockets: vec![LocalSocketInfo {
            protocol: "TCP".to_string(),
            local_addr: "127.0.0.1".to_string(),
            port: 3000,
            state: "LISTENING · DEMO".to_string(),
            pid: 4242,
            process_name: "netsentinel-demo".to_string(),
            exe_path: None,
            exposed_all_interfaces: false,
            risk_note: None,
        }],
        firewall_profiles: vec![FirewallProfileStatus {
            profile: "ufw / firewalld · DEMO".to_string(),
            enabled: Some(true),
            inbound_policy: "deny · example".to_string(),
            outbound_policy: "allow · example".to_string(),
        }],
        exposure_checks: vec![ServiceExposureCheck {
            service_name: "Демонстрационная веб-служба".to_string(),
            port: 3000,
            listening: true,
            scope: "127.0.0.1 (пример)".to_string(),
            severity: Severity::Info,
            detail: "Условная запись; системные сокеты не читались.".to_string(),
            recommendation: "Используйте это окно только как демонстрацию интерфейса.".to_string(),
        }],
        audited_at: Some("ДЕМО".to_string()),
    }
}

pub fn demo_router_audit() -> RouterAuditReport {
    RouterAuditReport {
        gateway_ip: Some("192.168.1.1".to_string()),
        gateway_mac: Some("02:00:5E:10:00:01".to_string()),
        gateway_vendor: "TP-Link (пример)".to_string(),
        admin_endpoints: Vec::new(),
        open_ports: vec![
            port(80, "HTTP · DEMO", true),
            port(443, "HTTPS · DEMO", false),
        ],
        upnp_exposed: false,
        telnet_exposed: false,
        http_only_admin: true,
        dns_exposed: false,
        findings: vec![demo_findings()[0].clone()],
        audited_at: Some("ДЕМО".to_string()),
    }
}

pub fn startup_event() -> SecurityEvent {
    SecurityEvent {
        timestamp: "16:08:06".to_string(),
        severity: Severity::Info,
        category: "DEMO".to_string(),
        message: "Демонстрационный режим Linux: устройства, проверки и замечания условные."
            .to_string(),
    }
}

fn port(port: u16, service: &str, risky: bool) -> PortInfo {
    PortInfo {
        port,
        protocol: "TCP".to_string(),
        service: service.to_string(),
        banner: None,
        detected_version: None,
        risky,
        risk_reason: risky.then(|| "Условная демонстрационная запись".to_string()),
        latency_ms: 2,
    }
}

fn finding(
    id: &str,
    target: &str,
    port: Option<u16>,
    title: &str,
    severity: Severity,
    source: &str,
    explanation: &str,
    remediation: &str,
) -> VulnerabilityFinding {
    VulnerabilityFinding {
        id: id.to_string(),
        target: target.to_string(),
        port,
        service: "DEMO".to_string(),
        detected_version: None,
        title: title.to_string(),
        severity,
        source: source.to_string(),
        confidence_note: "Демонстрационные данные; проверка системы не выполнялась.".to_string(),
        explanation: explanation.to_string(),
        remediation: remediation.to_string(),
        cve_refs: Vec::new(),
    }
}
