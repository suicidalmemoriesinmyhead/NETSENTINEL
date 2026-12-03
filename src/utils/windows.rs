use crate::core::FirewallProfileStatus;
use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::os::windows::process::CommandExt;
use std::process::Command;

const CREATE_NO_WINDOW: u32 = 0x0800_0000;

fn run_hidden(program: &str, args: &[&str]) -> Option<String> {
    let output = Command::new(program)
        .args(args)
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .ok()?;
    let stdout = String::from_utf8_lossy(&output.stdout).to_string();
    if stdout.trim().is_empty() && !output.status.success() {
        return None;
    }
    Some(stdout)
}

pub fn is_elevated() -> bool {
    Command::new("net")
        .args(["session"])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

pub fn query_default_gateway() -> Option<(Ipv4Addr, Option<Ipv4Addr>)> {
    let out = run_hidden("route", &["print", "-4"])?;
    let mut best: Option<(u32, Ipv4Addr, Option<Ipv4Addr>)> = None;

    for line in out.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() >= 5 && cols[0] == "0.0.0.0" && cols[1] == "0.0.0.0" {
            if let Ok(gw) = cols[2].parse::<Ipv4Addr>() {
                let iface = cols[3].parse::<Ipv4Addr>().ok();
                let metric = cols[4].parse::<u32>().unwrap_or(9999);
                if best.as_ref().map(|b| metric < b.0).unwrap_or(true) {
                    best = Some((metric, gw, iface));
                }
            }
        }
    }

    best.map(|(_, gw, iface)| (gw, iface))
}

pub fn query_arp_cache() -> HashMap<String, String> {
    let mut map = HashMap::new();
    let Some(out) = run_hidden("arp", &["-a"]) else {
        return map;
    };
    for line in out.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() >= 2 {
            if let Ok(ip) = cols[0].parse::<Ipv4Addr>() {
                let mac_raw = cols[1];
                if mac_raw.contains('-') || mac_raw.contains(':') {
                    let norm = normalize_mac(mac_raw);
                    if norm != "FF:FF:FF:FF:FF:FF" && norm != "00:00:00:00:00:00" {
                        map.insert(ip.to_string(), norm);
                    }
                }
            }
        }
    }
    map
}

pub fn normalize_mac(raw: &str) -> String {
    raw.trim().replace('-', ":").to_ascii_uppercase()
}

pub fn query_firewall_profiles() -> Vec<FirewallProfileStatus> {
    let profiles = [
        (
            "Domain",
            r"HKLM\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\DomainProfile",
        ),
        (
            "Private (Standard)",
            r"HKLM\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\StandardProfile",
        ),
        (
            "Public",
            r"HKLM\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\PublicProfile",
        ),
    ];

    let mut results = Vec::new();
    for (name, key) in profiles {
        let enabled = read_reg_dword(key, "EnableFirewall").map(|v| v != 0);
        let inbound = match read_reg_dword(key, "DefaultInboundAction") {
            Some(0) => "Allow".to_string(),
            Some(1) | None => "Block (Default)".to_string(),
            Some(other) => format!("Custom ({other})"),
        };
        let outbound = match read_reg_dword(key, "DefaultOutboundAction") {
            Some(1) => "Block".to_string(),
            Some(0) | None => "Allow (Default)".to_string(),
            Some(other) => format!("Custom ({other})"),
        };

        results.push(FirewallProfileStatus {
            profile: name.to_string(),
            enabled,
            inbound_policy: inbound,
            outbound_policy: outbound,
        });
    }
    results
}

fn read_reg_dword(key: &str, value_name: &str) -> Option<u32> {
    let out = run_hidden("reg", &["query", key, "/v", value_name])?;
    for line in out.lines() {
        if line.contains(value_name) {
            if let Some(hex_token) = line.split_whitespace().last() {
                if let Some(stripped) = hex_token.strip_prefix("0x") {
                    return u32::from_str_radix(stripped, 16).ok();
                }
                if let Ok(val) = hex_token.parse::<u32>() {
                    return Some(val);
                }
            }
        }
    }
    None
}

#[derive(Debug, Clone)]
pub struct RawNetstatRow {
    pub protocol: String,
    pub local_addr: String,
    pub port: u16,
    pub state: String,
    pub pid: u32,
}

pub fn query_listening_sockets() -> Vec<RawNetstatRow> {
    let mut rows = Vec::new();
    let Some(out) = run_hidden("netstat", &["-ano"]) else {
        return rows;
    };

    for line in out.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.is_empty() {
            continue;
        }
        let proto = cols[0].to_ascii_uppercase();
        if proto == "TCP" && cols.len() >= 5 {
            let state = cols[3].to_ascii_uppercase();
            if state == "LISTENING" || state.contains("ПРОСЛУШ") {
                if let Some((addr, port)) = split_addr_port(cols[1]) {
                    if let Ok(pid) = cols[4].parse::<u32>() {
                        rows.push(RawNetstatRow {
                            protocol: "TCP".to_string(),
                            local_addr: addr,
                            port,
                            state: "LISTENING".to_string(),
                            pid,
                        });
                    }
                }
            }
        } else if proto == "UDP" && cols.len() >= 4 {
            if let Some((addr, port)) = split_addr_port(cols[1]) {
                if let Ok(pid) = cols[cols.len() - 1].parse::<u32>() {
                    rows.push(RawNetstatRow {
                        protocol: "UDP".to_string(),
                        local_addr: addr,
                        port,
                        state: "BOUND".to_string(),
                        pid,
                    });
                }
            }
        }
    }
    rows
}

fn split_addr_port(endpoint: &str) -> Option<(String, u16)> {
    let idx = endpoint.rfind(':')?;
    let addr = endpoint[..idx]
        .trim_matches(|c| c == '[' || c == ']')
        .to_string();
    let port = endpoint[idx + 1..].parse::<u16>().ok()?;
    Some((addr, port))
}

pub fn is_all_interfaces_bind(addr: &str) -> bool {
    addr == "0.0.0.0" || addr == "::" || addr == "*"
}
