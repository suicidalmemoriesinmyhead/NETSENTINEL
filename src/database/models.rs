use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanRecord {
    pub id: i64,
    pub timestamp: String,
    pub scan_type: String,
    pub subnet: String,
    pub hosts_count: usize,
    pub open_ports_count: usize,
    pub findings_count: usize,
    pub security_score: u32,
    pub payload_json: String,
}
