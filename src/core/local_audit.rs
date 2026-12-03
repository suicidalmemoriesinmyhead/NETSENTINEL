use crate::core::discovery;
use crate::core::{
    LocalAuditReport, LocalSocketInfo, SecurityEvent, ServiceExposureCheck, Severity,
    VulnerabilityFinding,
};
use crate::utils::windows;
use chrono::Local;
use std::collections::HashSet;
use sysinfo::{Pid, ProcessesToUpdate, System};

pub fn run_local_audit() -> (
    LocalAuditReport,
    Vec<VulnerabilityFinding>,
    Vec<SecurityEvent>,
) {
    let mut sys = System::new_all().unwrap_or_else(|_| System::new().expect("sysinfo System"));
    sys.refresh_processes(ProcessesToUpdate::All, true);

    let hostname = System::host_name().unwrap_or_else(|_| "Windows-Host".to_string());
    let os_version = System::long_os_version().unwrap_or_else(|_| "Windows 10/11".to_string());
    let elevated = windows::is_elevated();
    let interfaces = discovery::list_interfaces();
    let firewall_profiles = windows::query_firewall_profiles();
    let raw_sockets = windows::query_listening_sockets();

    let mut sockets = Vec::with_capacity(raw_sockets.len());
    for row in raw_sockets {
        let pid_sys = Pid::from_u32(row.pid);
        let (process_name, exe_path) = if row.pid == 0 {
            ("System Idle Process".to_string(), None)
        } else if row.pid == 4 {
            ("System (NT Kernel)".to_string(), None)
        } else if let Some(proc_info) = sys.process(pid_sys) {
            (
                proc_info.name().to_string_lossy().to_string(),
                proc_info.exe().map(|p| p.to_string_lossy().to_string()),
            )
        } else {
            (format!("PID {}", row.pid), None)
        };

        let exposed_all = windows::is_all_interfaces_bind(&row.local_addr);
        let risk_note = classify_socket_risk(&row.protocol, row.port, exposed_all);

        sockets.push(LocalSocketInfo {
            protocol: row.protocol,
            local_addr: row.local_addr,
            port: row.port,
            state: row.state,
            pid: row.pid,
            process_name,
            exe_path,
            exposed_all_interfaces: exposed_all,
            risk_note,
        });
    }

    sockets.sort_by_key(|s| (s.port, s.pid));

    let mut exposure_checks = Vec::new();
    let mut findings = Vec::new();
    let mut events = Vec::new();

    // Check key Windows services
    let watched_services: [(u16, &str, Severity, &str, &str); 6] = [
        (
            3389,
            "Удалённый рабочий стол (RDP)",
            Severity::High,
            "Служба RDP прослушивает порт TCP/3389.",
            "Если удалённый доступ не нужен, отключите RDP. Иначе ограничьте доступ в брандмауэре и включите проверку подлинности на уровне сети.",
        ),
        (
            445,
            "Общий доступ к файлам SMB (445)",
            Severity::Medium,
            "Служба SMB прослушивает порт TCP/445 на сетевых интерфейсах.",
            "Отключите SMBv1, запретите входящие подключения TCP/445 для общедоступных сетей и отключите ненужные административные ресурсы.",
        ),
        (
            139,
            "Служба сеансов NetBIOS (139)",
            Severity::Medium,
            "Активен устаревший NetBIOS через TCP/IP (порт 139).",
            "Отключите NetBIOS через TCP/IP в настройках IPv4 адаптера, если он не нужен для старого общего доступа к файлам.",
        ),
        (
            5985,
            "Удалённое управление Windows по HTTP (5985)",
            Severity::Medium,
            "Служба удалённого управления Windows прослушивает порт HTTP/5985.",
            "Отключите WinRM, если он не нужен. Если нужен — используйте HTTPS/5986 и ограничьте доступ правилами брандмауэра.",
        ),
        (
            23,
            "Служба Telnet (23)",
            Severity::Critical,
            "Служба Telnet без шифрования прослушивает порт 23.",
            "Остановите и отключите Telnet Server. Для удалённого доступа используйте OpenSSH.",
        ),
        (
            135,
            "Диспетчер конечных точек MSRPC (135)",
            Severity::Low,
            "Диспетчер конечных точек RPC доступен через все сетевые интерфейсы.",
            "Убедитесь, что брандмауэр блокирует нежелательные входящие RPC-подключения из недоверенных сетей.",
        ),
    ];

    let mut seen_ports = HashSet::new();
    for s in &sockets {
        if s.protocol == "TCP" {
            seen_ports.insert((s.port, s.exposed_all_interfaces));
        }
    }

    for (port, name, base_sev, desc, rec) in watched_services {
        let matching: Vec<&LocalSocketInfo> = sockets
            .iter()
            .filter(|s| s.protocol == "TCP" && s.port == port)
            .collect();
        let listening = !matching.is_empty();
        let exposed_all = matching.iter().any(|s| s.exposed_all_interfaces);
        let scope = if !listening {
            "Не прослушивается".to_string()
        } else if exposed_all {
            "Все интерфейсы (0.0.0.0 / ::)".to_string()
        } else {
            "Локальный / отдельный адрес".to_string()
        };

        let sev = if !listening {
            Severity::Info
        } else if exposed_all {
            base_sev
        } else {
            Severity::Low
        };

        exposure_checks.push(ServiceExposureCheck {
            service_name: name.to_string(),
            port,
            listening,
            scope: scope.clone(),
            severity: sev,
            detail: if listening {
                format!("{desc} Область: {scope}.")
            } else {
                format!("{name}: служба не активна.")
            },
            recommendation: rec.to_string(),
        });

        if listening && exposed_all && sev >= Severity::Medium {
            let pid_info = matching
                .first()
                .map(|m| format!("{} (PID {})", m.process_name, m.pid))
                .unwrap_or_default();
            findings.push(VulnerabilityFinding {
                id: format!("LOCAL-PORT-{port}"),
                target: "127.0.0.1 (Local PC)".to_string(),
                port: Some(port),
                service: name.to_string(),
                detected_version: None,
                title: format!("{name} доступна через все сетевые интерфейсы"),
                severity: sev,
                source: "Проверка настроек компьютера".to_string(),
                confidence_note: "Подтверждено по локальному списку сетевых подключений."
                    .to_string(),
                explanation: format!("{desc} Процесс: {pid_info}; адрес привязки: {scope}."),
                remediation: rec.to_string(),
                cve_refs: Vec::new(),
            });
        }
    }

    // Check Windows Firewall profiles
    let disabled_profiles: Vec<String> = firewall_profiles
        .iter()
        .filter(|p| p.enabled == Some(false))
        .map(|p| p.profile.clone())
        .collect();

    if !disabled_profiles.is_empty() {
        let sev = if disabled_profiles
            .iter()
            .any(|p| p.contains("Public") || p.contains("Private"))
        {
            Severity::Critical
        } else {
            Severity::High
        };
        let msg = format!(
            "Брандмауэр Защитника Windows отключён для профилей: {}.",
            disabled_profiles.join(", ")
        );
        findings.push(VulnerabilityFinding {
            id: "LOCAL-FW-DISABLED".to_string(),
            target: hostname.clone(),
            port: None,
            service: "Брандмауэр Защитника Windows".to_string(),
            detected_version: None,
            title: "Брандмауэр Windows отключён для профиля".to_string(),
            severity: sev,
            source: "Проверка настроек компьютера".to_string(),
            confidence_note: "Состояние прочитано из настроек брандмауэра Windows.".to_string(),
            explanation: msg.clone(),
            remediation: "Включите брандмауэр для доменной, частной и общедоступной сетей в разделе «Безопасность Windows».".to_string(),
            cve_refs: Vec::new(),
        });
        events.push(SecurityEvent {
            timestamp: now_hms(),
            severity: sev,
            category: "PC-AUDIT".to_string(),
            message: msg,
        });
    }

    // Flag additional risky non-loopback custom listeners (databases, docker, vnc)
    for s in &sockets {
        if s.exposed_all_interfaces && matches!(s.port, 2375 | 3306 | 5432 | 5900 | 6379 | 27017) {
            findings.push(VulnerabilityFinding {
                id: format!("LOCAL-BIND-{}", s.port),
                target: hostname.clone(),
                port: Some(s.port),
                service: format!("{} ({})", s.process_name, s.protocol),
                detected_version: None,
                title: format!("Чувствительная служба доступна через все интерфейсы (порт {})", s.port),
                severity: if s.port == 2375 { Severity::Critical } else { Severity::High },
                source: "Проверка настроек компьютера".to_string(),
                confidence_note: "Подтверждено по таблице подключений Windows и связанному процессу.".to_string(),
                explanation: format!(
                    "Процесс '{}' (PID {}) слушает адрес {}:{} вместо локального адреса 127.0.0.1.",
                    s.process_name, s.pid, s.local_addr, s.port
                ),
                remediation: "Если внешнее подключение не нужно, настройте службу на адрес 127.0.0.1 и ограничьте доступ правилами брандмауэра.".to_string(),
                cve_refs: Vec::new(),
            });
        }
    }

    events.push(SecurityEvent {
        timestamp: now_hms(),
        severity: Severity::Info,
        category: "PC-AUDIT".to_string(),
        message: format!(
            "Проверка компьютера завершена: открытых подключений — {}, сетевых интерфейсов — {}, права администратора — {}.",
            sockets.len(),
            interfaces.len(),
            elevated
        ),
    });

    let report = LocalAuditReport {
        hostname,
        os_version,
        elevated,
        interfaces,
        sockets,
        firewall_profiles,
        exposure_checks,
        audited_at: Some(Local::now().format("%Y-%m-%d %H:%M:%S").to_string()),
    };

    (report, findings, events)
}

fn classify_socket_risk(protocol: &str, port: u16, exposed_all: bool) -> Option<String> {
    if !exposed_all {
        return None;
    }
    match (protocol, port) {
        ("TCP", 23) => Some("Критический: Telnet передаёт данные без шифрования".to_string()),
        ("TCP", 2375) => {
            Some("Критический: порт Docker API открыт без проверки доступа".to_string())
        }
        ("TCP", 3389) => {
            Some("Высокий: удалённый рабочий стол доступен по всем интерфейсам".to_string())
        }
        ("TCP", 445) => Some("Средний: общий доступ SMB открыт по всем интерфейсам".to_string()),
        ("TCP", 139) => Some("Средний: доступна устаревшая служба NetBIOS".to_string()),
        ("TCP", 5900) => Some("Высокий: VNC доступен по всем интерфейсам".to_string()),
        ("TCP", 3306 | 5432 | 6379 | 1433 | 27017) => Some(
            "Высокий: база данных или кэш принимает подключения по всем интерфейсам".to_string(),
        ),
        ("TCP", 5985) => Some("Средний: WinRM доступен по незащищённому HTTP".to_string()),
        _ => None,
    }
}

fn now_hms() -> String {
    Local::now().format("%H:%M:%S").to_string()
}
