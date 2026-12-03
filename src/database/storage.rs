use crate::core::{HostInfo, LocalAuditReport, RouterAuditReport, VulnerabilityFinding};
use crate::database::models::ScanRecord;
use chrono::Local;
use rusqlite::{Connection, Result, params};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditSnapshotPayload {
    pub hosts: Vec<HostInfo>,
    pub local_audit: LocalAuditReport,
    pub router_audit: RouterAuditReport,
    pub findings: Vec<VulnerabilityFinding>,
}

pub struct Storage {
    conn: Connection,
}

impl Storage {
    pub fn open_default() -> Result<Self> {
        let db_path = default_db_path();
        if let Some(parent) = db_path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let conn = Connection::open(db_path)?;
        let storage = Self { conn };
        storage.init_schema()?;
        Ok(storage)
    }

    fn init_schema(&self) -> Result<()> {
        self.conn.execute_batch(
            "
            CREATE TABLE IF NOT EXISTS scans (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                scan_type TEXT NOT NULL,
                subnet TEXT NOT NULL,
                hosts_count INTEGER NOT NULL,
                open_ports_count INTEGER NOT NULL,
                findings_count INTEGER NOT NULL,
                security_score INTEGER NOT NULL,
                payload_json TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS cve_cache (
                cache_key TEXT PRIMARY KEY,
                fetched_at TEXT NOT NULL,
                response_json TEXT NOT NULL
            );
            ",
        )?;
        Ok(())
    }

    pub fn save_scan(
        &self,
        scan_type: &str,
        subnet: &str,
        security_score: u32,
        payload: &AuditSnapshotPayload,
    ) -> Result<i64> {
        let timestamp = Local::now().format("%Y-%m-%d %H:%M:%S").to_string();
        let hosts_count = payload.hosts.len() as i64;
        let open_ports_count: i64 = payload
            .hosts
            .iter()
            .map(|h| h.open_ports.len() as i64)
            .sum();
        let findings_count = payload.findings.len() as i64;
        let payload_json = serde_json::to_string(payload).unwrap_or_else(|_| "{}".to_string());

        self.conn.execute(
            "INSERT INTO scans (timestamp, scan_type, subnet, hosts_count, open_ports_count, findings_count, security_score, payload_json)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                timestamp,
                scan_type,
                subnet,
                hosts_count,
                open_ports_count,
                findings_count,
                security_score as i64,
                payload_json
            ],
        )?;
        Ok(self.conn.last_insert_rowid())
    }

    pub fn list_scans(&self, limit: usize) -> Result<Vec<ScanRecord>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, timestamp, scan_type, subnet, hosts_count, open_ports_count, findings_count, security_score, payload_json
             FROM scans ORDER BY id DESC LIMIT ?1",
        )?;
        let rows = stmt.query_map(params![limit as i64], |row| {
            Ok(ScanRecord {
                id: row.get(0)?,
                timestamp: row.get(1)?,
                scan_type: row.get(2)?,
                subnet: row.get(3)?,
                hosts_count: row.get::<_, i64>(4)? as usize,
                open_ports_count: row.get::<_, i64>(5)? as usize,
                findings_count: row.get::<_, i64>(6)? as usize,
                security_score: row.get::<_, i64>(7)? as u32,
                payload_json: row.get(8)?,
            })
        })?;
        let mut records = Vec::new();
        for r in rows {
            if let Ok(rec) = r {
                records.push(rec);
            }
        }
        Ok(records)
    }

    pub fn get_cve_cache(&self, cache_key: &str) -> Option<String> {
        self.conn
            .query_row(
                "SELECT response_json FROM cve_cache WHERE cache_key = ?1",
                params![cache_key],
                |row| row.get(0),
            )
            .ok()
    }

    pub fn put_cve_cache(&self, cache_key: &str, response_json: &str) -> Result<()> {
        let fetched_at = Local::now().format("%Y-%m-%d %H:%M:%S").to_string();
        self.conn.execute(
            "INSERT OR REPLACE INTO cve_cache (cache_key, fetched_at, response_json) VALUES (?1, ?2, ?3)",
            params![cache_key, fetched_at, response_json],
        )?;
        Ok(())
    }
}

pub fn default_db_path() -> PathBuf {
    std::env::current_dir()
        .unwrap_or_else(|_| PathBuf::from("."))
        .join("data")
        .join("netsentinel.db")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sqlite_in_memory_roundtrip() {
        let conn = Connection::open_in_memory().expect("in-memory sqlite");
        let storage = Storage { conn };
        storage.init_schema().expect("schema");
        let payload = AuditSnapshotPayload {
            hosts: Vec::new(),
            local_audit: LocalAuditReport::default(),
            router_audit: RouterAuditReport::default(),
            findings: Vec::new(),
        };
        let id = storage
            .save_scan("Test Audit", "192.168.0.0/24", 95, &payload)
            .expect("save");
        assert!(id > 0);
        let list = storage.list_scans(10).expect("list");
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].security_score, 95);
    }
}
