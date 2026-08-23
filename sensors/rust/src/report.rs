//! Wire contract shared by every NETRA sensor build.
//!
//! This mirrors `netra/core/models.py` exactly. Field names and JSON shape are
//! fixed by the contract; a change on either side is a version bump, and
//! `tests/test_sensor_conformance.py` enforces the match.

use std::collections::BTreeMap;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::json;

/// Must equal `WIRE_CONTRACT_VERSION` in `netra/core/models.py`.
pub const CONTRACT_VERSION: &str = "1.1.0";

/// Identifies this build in every report it sends.
pub const IMPLEMENTATION: &str = "rust";

/// One process-owned socket: the join between a connection on the wire and the
/// program that opened it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProcessBinding {
    pub pid: i64,
    pub process: String,
    pub local_ip: String,
    pub local_port: u16,
    pub remote_ip: String,
    pub remote_port: u16,
    pub protocol: String,
}

impl ProcessBinding {
    /// Identity of a socket across polls, so one that disappears can be
    /// reported as recently closed rather than silently dropped.
    pub fn key(&self) -> String {
        format!(
            "{}|{}|{}|{}|{}",
            self.protocol, self.local_ip, self.local_port, self.remote_ip, self.remote_port
        )
    }

    pub fn to_json(&self) -> String {
        format!(
            "{{\"pid\": {}, \"process\": {}, \"local_ip\": {}, \"local_port\": {}, \
             \"remote_ip\": {}, \"remote_port\": {}, \"protocol\": {}}}",
            self.pid,
            json::quote(&self.process),
            json::quote(&self.local_ip),
            self.local_port,
            json::quote(&self.remote_ip),
            self.remote_port,
            json::quote(&self.protocol),
        )
    }
}

/// Host truth: what this machine says about itself.
#[derive(Clone, Debug)]
pub struct EndpointReport {
    pub contract_version: String,
    pub agent_id: String,
    pub implementation: String,
    pub hostname: String,
    pub mac: String,
    pub ip: String,
    pub reported_at: f64,
    pub bindings: Vec<ProcessBinding>,
    pub recent_bindings: Vec<ProcessBinding>,
    pub arp_table: BTreeMap<String, String>,
    pub user: Option<String>,
}

impl EndpointReport {
    pub fn to_json(&self) -> String {
        let bindings: Vec<String> = self.bindings.iter().map(|b| b.to_json()).collect();
        let recent: Vec<String> = self.recent_bindings.iter().map(|b| b.to_json()).collect();
        format!(
            "{{\"contract_version\": {}, \"agent_id\": {}, \"implementation\": {}, \
             \"hostname\": {}, \"mac\": {}, \"ip\": {}, \"reported_at\": {}, \
             \"bindings\": {}, \"recent_bindings\": {}, \"arp_table\": {}, \
             \"dhcp_lease\": null, \"user\": {}}}",
            json::quote(&self.contract_version),
            json::quote(&self.agent_id),
            json::quote(&self.implementation),
            json::quote(&self.hostname),
            json::quote(&self.mac),
            json::quote(&self.ip),
            json::seconds(self.reported_at),
            json::array(&bindings),
            json::array(&recent),
            json::string_map(self.arp_table.iter()),
            json::optional(&self.user),
        )
    }
}

/// Wall-clock seconds with a fraction.
pub fn now_seconds() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0)
}

/// A short random-ish agent id, stable for the lifetime of the process.
/// Matches the reference build's `agent-<12 hex>` format.
pub fn new_agent_id() -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.subsec_nanos() as u64)
        .unwrap_or(0);
    let pid = std::process::id() as u64;
    // Mixing pid and nanos is enough: this id labels a process, it is not a
    // security token and nothing authenticates against it.
    let mixed = (pid.wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ nanos.wrapping_mul(0xBF58_476D_1CE4_E5B9))
        & 0xFFFF_FFFF_FFFF;
    format!("agent-{:012x}", mixed)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn binding() -> ProcessBinding {
        ProcessBinding {
            pid: 4242,
            process: "cmd.exe".to_string(),
            local_ip: "10.0.4.10".to_string(),
            local_port: 40001,
            remote_ip: "45.83.220.19".to_string(),
            remote_port: 8443,
            protocol: "tcp".to_string(),
        }
    }

    #[test]
    fn binding_json_carries_every_contract_field() {
        let encoded = binding().to_json();
        for field in [
            "\"pid\"", "\"process\"", "\"local_ip\"", "\"local_port\"", "\"remote_ip\"",
            "\"remote_port\"", "\"protocol\"",
        ] {
            assert!(encoded.contains(field), "missing {field} in {encoded}");
        }
        assert!(encoded.contains("\"pid\": 4242"));
    }

    #[test]
    fn socket_key_distinguishes_sockets() {
        let mut other = binding();
        other.local_port = 40002;
        assert_ne!(binding().key(), other.key());
    }

    #[test]
    fn report_json_carries_every_contract_field() {
        let mut arp = BTreeMap::new();
        arp.insert("10.0.4.11".to_string(), "aa:bb:cc:00:00:02".to_string());
        let report = EndpointReport {
            contract_version: CONTRACT_VERSION.to_string(),
            agent_id: new_agent_id(),
            implementation: IMPLEMENTATION.to_string(),
            hostname: "finance-01".to_string(),
            mac: "aa:bb:cc:00:00:01".to_string(),
            ip: "10.0.4.10".to_string(),
            reported_at: now_seconds(),
            bindings: vec![binding()],
            recent_bindings: vec![],
            arp_table: arp,
            user: Some("user01".to_string()),
        };
        let encoded = report.to_json();
        for field in [
            "contract_version", "agent_id", "implementation", "hostname", "mac", "ip",
            "reported_at", "bindings", "recent_bindings", "arp_table", "dhcp_lease", "user",
        ] {
            assert!(encoded.contains(&format!("\"{field}\"")), "missing {field}");
        }
        assert!(encoded.contains("\"implementation\": \"rust\""));
        assert!(encoded.contains("\"recent_bindings\": []"));
    }
}
