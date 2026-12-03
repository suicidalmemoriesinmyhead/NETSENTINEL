use crate::core::port_scanner;
use crate::core::{
    AppSettings, RouterAuditReport, RouterEndpointCheck, SecurityEvent, Severity,
    VulnerabilityFinding, is_authorized_local_ip,
};
use crate::utils::{oui, windows};
use chrono::Local;
use reqwest::Client;
use std::net::IpAddr;
use std::time::Duration;

pub async fn run_router_audit(settings: AppSettings) -> (RouterAuditReport, Vec<SecurityEvent>) {
    let mut events = Vec::new();
    let gw_ip = windows::query_default_gateway().map(|(gw, _)| gw);

    let Some(gateway) = gw_ip else {
        events.push(SecurityEvent {
            timestamp: now_hms(),
            severity: Severity::Medium,
            category: "ROUTER".to_string(),
            message: "Не удалось определить основной шлюз по таблице маршрутизации Windows."
                .to_string(),
        });
        return (RouterAuditReport::default(), events);
    };

    if settings.authorized_local_only && !is_authorized_local_ip(IpAddr::V4(gateway)) {
        events.push(SecurityEvent {
            timestamp: now_hms(),
            severity: Severity::High,
            category: "ROUTER".to_string(),
            message: format!("Шлюз {gateway} находится вне локальной сети. Проверка остановлена."),
        });
        return (RouterAuditReport::default(), events);
    }

    let gw_str = gateway.to_string();
    let arp = windows::query_arp_cache();
    let gw_mac = arp.get(&gw_str).cloned();
    let gw_vendor = gw_mac
        .as_deref()
        .map(oui::lookup_vendor)
        .unwrap_or_else(|| "Производитель не определён".to_string());

    let router_ports = vec![
        21, 22, 23, 53, 80, 139, 443, 445, 1900, 5000, 7547, 8080, 8291, 8443,
    ];
    let (dummy_tx, _dummy_rx) = tokio::sync::mpsc::unbounded_channel();
    let open_ports =
        port_scanner::scan_host_ports(gw_str.clone(), router_ports, settings.clone(), dummy_tx)
            .await;

    let client = Client::builder()
        .timeout(Duration::from_secs(3))
        .danger_accept_invalid_certs(true)
        .redirect(reqwest::redirect::Policy::limited(3))
        .build()
        .ok();

    let mut admin_endpoints = Vec::new();
    let candidate_urls = [
        (format!("http://{gw_str}:80"), 80u16, false),
        (format!("https://{gw_str}:443"), 443u16, true),
        (format!("http://{gw_str}:8080"), 8080u16, false),
        (format!("https://{gw_str}:8443"), 8443u16, true),
    ];

    for (url, port, tls) in candidate_urls {
        let port_open = open_ports.iter().any(|p| p.port == port);
        if !port_open {
            admin_endpoints.push(RouterEndpointCheck {
                url,
                port,
                reachable: false,
                status_code: None,
                server_header: None,
                title: None,
                auth_header: None,
                tls_used: tls,
            });
            continue;
        }

        let check = inspect_admin_http(client.as_ref(), &url, port, tls).await;
        admin_endpoints.push(check);
    }

    let has_port = |p: u16| open_ports.iter().any(|o| o.port == p);
    let telnet_exposed = has_port(23);
    let upnp_exposed = has_port(1900) || has_port(5000);
    let dns_exposed = has_port(53);
    let http_admin_open = admin_endpoints.iter().any(|e| e.reachable && !e.tls_used);
    let https_admin_open = admin_endpoints.iter().any(|e| e.reachable && e.tls_used);
    let http_only_admin = http_admin_open && !https_admin_open;

    let mut findings = Vec::new();

    if telnet_exposed {
        findings.push(VulnerabilityFinding {
            id: "ROUTER-TELNET-23".to_string(),
            target: gw_str.clone(),
            port: Some(23),
            service: "Telnet".to_string(),
            detected_version: None,
            title: "На роутере доступна служба Telnet (порт 23)".to_string(),
            severity: Severity::Critical,
            source: "Проверка роутера".to_string(),
            confidence_note: "Подтверждено подключением к порту 23 шлюза.".to_string(),
            explanation: "Telnet передаёт команды и данные без шифрования. Открытая служба может подвергать роутер риску.".to_string(),
            remediation: "Отключите Telnet в настройках роутера. Для управления используйте HTTPS или SSH.".to_string(),
            cve_refs: Vec::new(),
        });
    }

    if http_only_admin {
        findings.push(VulnerabilityFinding {
            id: "ROUTER-HTTP-ONLY".to_string(),
            target: gw_str.clone(),
            port: Some(80),
            service: "Веб-панель роутера (HTTP)".to_string(),
            detected_version: admin_endpoints
                .iter()
                .find(|e| e.reachable && !e.tls_used)
                .and_then(|e| e.server_header.clone()),
            title: "Панель роутера использует HTTP без HTTPS".to_string(),
            severity: Severity::High,
            source: "Проверка роутера".to_string(),
            confidence_note: "Веб-панель HTTP отвечает, а проверенные порты HTTPS закрыты.".to_string(),
            explanation: "При входе через HTTP данные панели передаются без шифрования внутри локальной сети.".to_string(),
            remediation: "Включите HTTPS для локального управления и отключите HTTP, если роутер это позволяет.".to_string(),
            cve_refs: Vec::new(),
        });
    } else if http_admin_open {
        findings.push(VulnerabilityFinding {
            id: "ROUTER-HTTP-REACHABLE".to_string(),
            target: gw_str.clone(),
            port: Some(80),
            service: "Веб-панель роутера (HTTP)".to_string(),
            detected_version: None,
            title: "Порт панели роутера HTTP (80) отвечает".to_string(),
            severity: Severity::Medium,
            source: "Проверка роутера".to_string(),
            confidence_note: "Порт HTTP отвечает одновременно с HTTPS.".to_string(),
            explanation: "Если роутер не перенаправляет HTTP на HTTPS, вход в панель может проходить без шифрования.".to_string(),
            remediation: "Настройте доступ к панели только через HTTPS и отключите управление со стороны интернета.".to_string(),
            cve_refs: Vec::new(),
        });
    }

    if has_port(7547) {
        findings.push(VulnerabilityFinding {
            id: "ROUTER-TR069-7547".to_string(),
            target: gw_str.clone(),
            port: Some(7547),
            service: "CWMP / TR-069".to_string(),
            detected_version: None,
            title: "На шлюзе доступен порт удалённого управления TR-069 (7547)".to_string(),
            severity: Severity::High,
            source: "Проверка роутера".to_string(),
            confidence_note: "Подтверждено подключением к TCP/7547 шлюза.".to_string(),
            explanation: "Порт 7547 обычно используется провайдером для удалённого управления роутером.".to_string(),
            remediation: "Уточните у провайдера, нужен ли TR-069. Если нет — отключите службу и обновите прошивку.".to_string(),
            cve_refs: Vec::new(),
        });
    }

    if upnp_exposed {
        findings.push(VulnerabilityFinding {
            id: "ROUTER-UPNP".to_string(),
            target: gw_str.clone(),
            port: Some(if has_port(1900) { 1900 } else { 5000 }),
            service: "UPnP".to_string(),
            detected_version: None,
            title: "На шлюзе доступна служба UPnP".to_string(),
            severity: Severity::Medium,
            source: "Проверка роутера".to_string(),
            confidence_note: "На шлюзе отвечает проверенный порт службы UPnP.".to_string(),
            explanation: "UPnP позволяет устройствам в локальной сети автоматически менять правила перенаправления портов.".to_string(),
            remediation: "Отключите UPnP, если он не нужен. При необходимости настраивайте перенаправление портов вручную.".to_string(),
            cve_refs: Vec::new(),
        });
    }

    if has_port(21) || has_port(445) {
        findings.push(VulnerabilityFinding {
            id: "ROUTER-FILESHARE".to_string(),
            target: gw_str.clone(),
            port: Some(if has_port(445) { 445 } else { 21 }),
            service: if has_port(445) { "Общий доступ SMB на роутере (445)" } else { "FTP на роутере (21)" }.to_string(),
            detected_version: None,
            title: "На роутере доступна служба общего доступа к файлам".to_string(),
            severity: Severity::High,
            source: "Проверка роутера".to_string(),
            confidence_note: "На шлюзе отвечает проверенный порт службы.".to_string(),
            explanation: "Встроенные службы FTP/SMB могут открывать доступ к файлам, подключённым к роутеру.".to_string(),
            remediation: "Отключите общий доступ или FTP, если они не нужны. Запретите анонимный доступ и используйте актуальную версию SMB.".to_string(),
            cve_refs: Vec::new(),
        });
    }

    events.push(SecurityEvent {
        timestamp: now_hms(),
        severity: if findings.iter().any(|f| f.severity >= Severity::High) {
            Severity::High
        } else {
            Severity::Info
        },
        category: "ROUTER".to_string(),
        message: format!(
            "Проверка роутера {gw_str} ({gw_vendor}) завершена: открытых портов — {}, замечаний — {}.",
            open_ports.len(),
            findings.len()
        ),
    });

    let report = RouterAuditReport {
        gateway_ip: Some(gw_str),
        gateway_mac: gw_mac,
        gateway_vendor: gw_vendor,
        admin_endpoints,
        open_ports,
        upnp_exposed,
        telnet_exposed,
        http_only_admin,
        dns_exposed,
        findings,
        audited_at: Some(Local::now().format("%Y-%m-%d %H:%M:%S").to_string()),
    };

    (report, events)
}

async fn inspect_admin_http(
    client: Option<&Client>,
    url: &str,
    port: u16,
    tls_used: bool,
) -> RouterEndpointCheck {
    let Some(client) = client else {
        return RouterEndpointCheck {
            url: url.to_string(),
            port,
            reachable: true,
            status_code: None,
            server_header: None,
            title: None,
            auth_header: None,
            tls_used,
        };
    };

    match client.get(url).send().await {
        Ok(resp) => {
            let status_code = Some(resp.status().as_u16());
            let server_header = resp
                .headers()
                .get("server")
                .and_then(|v| v.to_str().ok())
                .map(|s| s.to_string());
            let auth_header = resp
                .headers()
                .get("www-authenticate")
                .and_then(|v| v.to_str().ok())
                .map(|s| s.to_string());
            let body = resp.text().await.unwrap_or_default();
            let title = extract_html_title(&body);

            RouterEndpointCheck {
                url: url.to_string(),
                port,
                reachable: true,
                status_code,
                server_header,
                title,
                auth_header,
                tls_used,
            }
        }
        Err(_) => RouterEndpointCheck {
            url: url.to_string(),
            port,
            reachable: true,
            status_code: None,
            server_header: None,
            title: Some("Порт отвечает, но HTTP/HTTPS-ответ не распознан".to_string()),
            auth_header: None,
            tls_used,
        },
    }
}

fn extract_html_title(html: &str) -> Option<String> {
    let lower = html.to_ascii_lowercase();
    let start = lower.find("<title>")? + 7;
    let end = lower[start..].find("</title>")? + start;
    let title = html[start..end].trim().replace(['\r', '\n'], " ");
    if title.is_empty() {
        None
    } else {
        Some(title.chars().take(80).collect())
    }
}

fn now_hms() -> String {
    Local::now().format("%H:%M:%S").to_string()
}
