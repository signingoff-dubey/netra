//! Host truth collection: identity, sockets, ARP, and the recently-closed
//! socket window.
//!
//! Every platform path is best effort. A report with an empty ARP table or no
//! bindings is still a valid report -- the tap agent sees the wire regardless,
//! and the divergence between the two is what exposes a tampered sensor.

use std::collections::{BTreeMap, HashMap};
use std::process::Command;
use std::time::{Duration, Instant};

use crate::report::{now_seconds, new_agent_id, EndpointReport, ProcessBinding, CONTRACT_VERSION,
                   IMPLEMENTATION};

/// Matches `RECENT_SOCKET_WINDOW_S` in `netra/agents/endpoint.py`. Without it,
/// a connection severed in milliseconds is indistinguishable from one the
/// agent is hiding.
const RECENT_WINDOW: Duration = Duration::from_secs(3);

pub struct Collector {
    agent_id: String,
    previous: HashMap<String, ProcessBinding>,
    closed: HashMap<String, (ProcessBinding, Instant)>,
}

impl Collector {
    pub fn new() -> Self {
        Collector {
            agent_id: new_agent_id(),
            previous: HashMap::new(),
            closed: HashMap::new(),
        }
    }

    pub fn collect(&mut self) -> EndpointReport {
        let (mac, ip) = primary_interface();
        let bindings = socket_bindings();
        let recent = self.track_closed(&bindings);

        EndpointReport {
            contract_version: CONTRACT_VERSION.to_string(),
            agent_id: self.agent_id.clone(),
            implementation: IMPLEMENTATION.to_string(),
            hostname: hostname(),
            mac,
            ip,
            reported_at: now_seconds(),
            bindings,
            recent_bindings: recent,
            arp_table: arp_table(),
            user: current_user(),
        }
    }

    /// Diff this poll against the last one; return sockets that went away
    /// inside the retention window.
    fn track_closed(&mut self, current: &[ProcessBinding]) -> Vec<ProcessBinding> {
        let live: HashMap<String, ProcessBinding> =
            current.iter().map(|b| (b.key(), b.clone())).collect();

        let now = Instant::now();
        // A socket that came back is live again; an old one ages out.
        self.closed
            .retain(|key, (_, at)| !live.contains_key(key) && now.duration_since(*at) <= RECENT_WINDOW);

        for (key, binding) in &self.previous {
            if !live.contains_key(key) {
                self.closed
                    .entry(key.clone())
                    .or_insert_with(|| (binding.clone(), now));
            }
        }
        self.previous = live;

        self.closed.values().map(|(b, _)| b.clone()).collect()
    }
}

fn hostname() -> String {
    if let Ok(name) = std::env::var("COMPUTERNAME") {
        return name;
    }
    if let Ok(name) = std::env::var("HOSTNAME") {
        return name;
    }
    if let Ok(name) = std::fs::read_to_string("/proc/sys/kernel/hostname") {
        return name.trim().to_string();
    }
    run("hostname", &[])
        .map(|out| out.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "unknown".to_string())
}

fn current_user() -> Option<String> {
    std::env::var("USERNAME").or_else(|_| std::env::var("USER")).ok()
}

/// MAC and IPv4 of the primary interface. MAC is the primary identity key, so
/// a report without one is useless to the correlation agent.
fn primary_interface() -> (String, String) {
    if let Some(pair) = primary_interface_platform() {
        return pair;
    }
    ("00:00:00:00:00:00".to_string(), "127.0.0.1".to_string())
}

pub fn normalize_mac(raw: &str) -> Option<String> {
    let normalized = raw.trim().to_lowercase().replace('-', ":");
    let parts: Vec<&str> = normalized.split(':').collect();
    if parts.len() != 6 || !parts.iter().all(|p| p.len() == 2 && p.chars().all(|c| c.is_ascii_hexdigit())) {
        return None;
    }
    Some(normalized)
}

/// Pull `ip -> mac` pairs out of platform `arp` output.
pub fn parse_arp_output(out: &str) -> BTreeMap<String, String> {
    let mut table = BTreeMap::new();
    for line in out.lines() {
        let mut ip: Option<String> = None;
        let mut mac: Option<String> = None;
        for token in line.split(|c: char| c.is_whitespace() || c == '(' || c == ')') {
            if ip.is_none() && is_ipv4(token) {
                ip = Some(token.to_string());
            } else if mac.is_none() {
                if let Some(found) = normalize_mac(token) {
                    if found != "00:00:00:00:00:00" {
                        mac = Some(found);
                    }
                }
            }
        }
        if let (Some(ip), Some(mac)) = (ip, mac) {
            table.insert(ip, mac);
        }
    }
    table
}

pub fn is_ipv4(token: &str) -> bool {
    let parts: Vec<&str> = token.split('.').collect();
    parts.len() == 4 && parts.iter().all(|p| !p.is_empty() && p.parse::<u8>().is_ok())
}

/// Split `10.0.4.10:443` or `[::1]:443` into host and port.
///
/// Used by the Windows and macOS/BSD collection paths; the Linux path reads
/// addresses out of /proc in hex instead, so it goes unused there.
#[cfg_attr(all(target_os = "linux", not(test)), allow(dead_code))]
pub fn split_host_port(addr: &str) -> Option<(String, u16)> {
    let cut = addr.rfind(':')?;
    let host = addr[..cut].trim_matches(|c| c == '[' || c == ']').to_string();
    let port = addr[cut + 1..].parse::<u16>().ok()?;
    Some((host, port))
}

pub fn run(binary: &str, args: &[&str]) -> Option<String> {
    let out = Command::new(binary).args(args).output().ok()?;
    Some(String::from_utf8_lossy(&out.stdout).to_string())
}

// --------------------------------------------------------------------- linux

#[cfg(target_os = "linux")]
fn primary_interface_platform() -> Option<(String, String)> {
    let entries = std::fs::read_dir("/sys/class/net").ok()?;
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        if name == "lo" {
            continue;
        }
        let operstate = std::fs::read_to_string(entry.path().join("operstate")).ok()?;
        if operstate.trim() != "up" {
            continue;
        }
        let mac = std::fs::read_to_string(entry.path().join("address")).ok()?;
        let mac = match normalize_mac(mac.trim()) {
            Some(mac) if mac != "00:00:00:00:00:00" => mac,
            _ => continue,
        };
        if let Some(ip) = ipv4_for_interface(&name) {
            return Some((mac, ip));
        }
    }
    None
}

#[cfg(target_os = "linux")]
fn ipv4_for_interface(name: &str) -> Option<String> {
    let out = run("ip", &["-4", "-o", "addr", "show", "dev", name])?;
    out.split_whitespace()
        .find(|token| token.contains('/') && is_ipv4(token.split('/').next().unwrap_or("")))
        .and_then(|token| token.split('/').next().map(|s| s.to_string()))
}

#[cfg(target_os = "linux")]
fn socket_bindings() -> Vec<ProcessBinding> {
    let owners = inode_owners();
    let mut bindings = Vec::new();
    for (path, protocol) in [
        ("/proc/net/tcp", "tcp"),
        ("/proc/net/tcp6", "tcp"),
        ("/proc/net/udp", "udp"),
        ("/proc/net/udp6", "udp"),
    ] {
        bindings.extend(parse_proc_net(path, protocol, &owners));
    }
    bindings
}

/// Socket inode -> (pid, process name), by walking every readable /proc/<pid>/fd.
/// Processes we cannot read are skipped; their sockets are reported with pid 0
/// rather than dropped.
#[cfg(target_os = "linux")]
fn inode_owners() -> HashMap<String, (i64, String)> {
    let mut owners = HashMap::new();
    let entries = match std::fs::read_dir("/proc") {
        Ok(entries) => entries,
        Err(_) => return owners,
    };
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        let pid = match name.parse::<i64>() {
            Ok(pid) => pid,
            Err(_) => continue,
        };
        let fds = match std::fs::read_dir(entry.path().join("fd")) {
            Ok(fds) => fds,
            Err(_) => continue,
        };
        let process = std::fs::read_to_string(entry.path().join("comm"))
            .map(|s| s.trim().to_string())
            .unwrap_or_else(|_| "unknown".to_string());
        for fd in fds.flatten() {
            if let Ok(link) = std::fs::read_link(fd.path()) {
                let link = link.to_string_lossy().to_string();
                if let Some(inode) = link.strip_prefix("socket:[").and_then(|s| s.strip_suffix(']')) {
                    owners.insert(inode.to_string(), (pid, process.clone()));
                }
            }
        }
    }
    owners
}

#[cfg(target_os = "linux")]
fn parse_proc_net(
    path: &str,
    protocol: &str,
    owners: &HashMap<String, (i64, String)>,
) -> Vec<ProcessBinding> {
    let data = match std::fs::read_to_string(path) {
        Ok(data) => data,
        Err(_) => return Vec::new(),
    };
    let mut bindings = Vec::new();
    for line in data.lines().skip(1) {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 10 {
            continue;
        }
        let (local_ip, local_port) = match parse_hex_addr(fields[1]) {
            Some(pair) => pair,
            None => continue,
        };
        let (remote_ip, remote_port) = match parse_hex_addr(fields[2]) {
            Some(pair) => pair,
            None => continue,
        };
        if remote_port == 0 {
            continue; // a listener, not a conversation
        }
        let (pid, process) = owners
            .get(fields[9])
            .cloned()
            .unwrap_or((0, "unknown".to_string()));
        bindings.push(ProcessBinding {
            pid,
            process,
            local_ip,
            local_port,
            remote_ip,
            remote_port,
            protocol: protocol.to_string(),
        });
    }
    bindings
}

/// Decode the little-endian hex `address:port` pairs /proc/net uses, for IPv4
/// (8 hex chars) and IPv6 (32).
#[cfg(target_os = "linux")]
fn parse_hex_addr(field: &str) -> Option<(String, u16)> {
    let (addr, port) = field.split_once(':')?;
    let port = u16::from_str_radix(port, 16).ok()?;
    let bytes: Vec<u8> = (0..addr.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&addr[i..i + 2], 16))
        .collect::<Result<Vec<u8>, _>>()
        .ok()?;

    match bytes.len() {
        4 => Some((
            format!("{}.{}.{}.{}", bytes[3], bytes[2], bytes[1], bytes[0]),
            port,
        )),
        16 => {
            let mut out = [0u8; 16];
            for group in 0..4 {
                for i in 0..4 {
                    out[group * 4 + i] = bytes[group * 4 + 3 - i];
                }
            }
            let segments: Vec<String> = (0..16)
                .step_by(2)
                .map(|i| format!("{:02x}{:02x}", out[i], out[i + 1]))
                .collect();
            Some((segments.join(":"), port))
        }
        _ => None,
    }
}

#[cfg(target_os = "linux")]
fn arp_table() -> BTreeMap<String, String> {
    if let Ok(data) = std::fs::read_to_string("/proc/net/arp") {
        let mut table = BTreeMap::new();
        for line in data.lines().skip(1) {
            let fields: Vec<&str> = line.split_whitespace().collect();
            if fields.len() < 4 {
                continue;
            }
            if let Some(mac) = normalize_mac(fields[3]) {
                if mac != "00:00:00:00:00:00" {
                    table.insert(fields[0].to_string(), mac);
                }
            }
        }
        return table;
    }
    run("arp", &["-an"]).map(|out| parse_arp_output(&out)).unwrap_or_default()
}

// ------------------------------------------------------------------- windows

#[cfg(target_os = "windows")]
fn primary_interface_platform() -> Option<(String, String)> {
    // `getmac` pairs adapters with connection names; `ipconfig` carries the
    // addresses. Parsing ipconfig alone keeps the two in the same block.
    let out = run("ipconfig", &["/all"])?;
    let mut mac: Option<String> = None;
    for line in out.lines() {
        let lower = line.to_lowercase();
        if lower.contains("physical address") {
            mac = line.rsplit(':').next().and_then(|v| normalize_mac(v.trim()));
        } else if lower.contains("ipv4 address") {
            let candidate = line
                .rsplit(':')
                .next()
                .map(|v| v.trim().trim_end_matches("(Preferred)").trim().to_string());
            if let (Some(mac), Some(ip)) = (mac.clone(), candidate) {
                if is_ipv4(&ip) && !ip.starts_with("127.") {
                    return Some((mac, ip));
                }
            }
        }
    }
    None
}

#[cfg(target_os = "windows")]
fn socket_bindings() -> Vec<ProcessBinding> {
    let out = match run("netstat", &["-ano"]) {
        Some(out) => out,
        None => return Vec::new(),
    };
    let names = process_names();
    let mut bindings = Vec::new();

    for line in out.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 4 {
            continue;
        }
        let protocol = fields[0].to_lowercase();
        if protocol != "tcp" && protocol != "udp" {
            continue;
        }
        let (local_ip, local_port) = match split_host_port(fields[1]) {
            Some(pair) => pair,
            None => continue,
        };
        let (remote_ip, remote_port) = match split_host_port(fields[2]) {
            Some(pair) => pair,
            None => continue,
        };
        if remote_port == 0 {
            continue; // listener, not a conversation
        }
        // TCP rows carry a state column before the PID; UDP rows do not.
        let pid = match fields[fields.len() - 1].parse::<i64>() {
            Ok(pid) => pid,
            Err(_) => continue,
        };
        bindings.push(ProcessBinding {
            pid,
            process: names.get(&pid).cloned().unwrap_or_else(|| "unknown".to_string()),
            local_ip,
            local_port,
            remote_ip,
            remote_port,
            protocol,
        });
    }
    bindings
}

#[cfg(target_os = "windows")]
fn process_names() -> HashMap<i64, String> {
    let mut names = HashMap::new();
    let out = match run("tasklist", &["/fo", "csv", "/nh"]) {
        Some(out) => out,
        None => return names,
    };
    for line in out.lines() {
        let fields: Vec<String> = line
            .split("\",\"")
            .map(|f| f.trim_matches('"').trim().to_string())
            .collect();
        if fields.len() < 2 {
            continue;
        }
        if let Ok(pid) = fields[1].parse::<i64>() {
            names.insert(pid, fields[0].clone());
        }
    }
    names
}

#[cfg(target_os = "windows")]
fn arp_table() -> BTreeMap<String, String> {
    run("arp", &["-a"]).map(|out| parse_arp_output(&out)).unwrap_or_default()
}

// -------------------------------------------------------- macos and the bsds

#[cfg(not(any(target_os = "linux", target_os = "windows")))]
fn primary_interface_platform() -> Option<(String, String)> {
    let out = run("ifconfig", &[])?;
    let mut mac: Option<String> = None;
    for line in out.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if let Some(index) = fields.iter().position(|f| *f == "ether") {
            mac = fields.get(index + 1).and_then(|v| normalize_mac(v));
        } else if let Some(index) = fields.iter().position(|f| *f == "inet") {
            if let Some(ip) = fields.get(index + 1) {
                if is_ipv4(ip) && !ip.starts_with("127.") {
                    if let Some(mac) = mac.clone() {
                        return Some((mac, ip.to_string()));
                    }
                }
            }
        }
    }
    None
}

#[cfg(not(any(target_os = "linux", target_os = "windows")))]
fn socket_bindings() -> Vec<ProcessBinding> {
    let out = match run("lsof", &["-i", "-n", "-P", "-F", "pcnPT"]) {
        Some(out) => out,
        None => return Vec::new(),
    };
    let mut bindings = Vec::new();
    let (mut pid, mut process, mut protocol) = (0i64, "unknown".to_string(), "tcp".to_string());

    for line in out.lines() {
        if line.len() < 2 || !line.is_char_boundary(1) {
            continue;
        }
        let (tag, value) = line.split_at(1);
        match tag {
            "p" => {
                pid = value.parse::<i64>().unwrap_or(0);
                process = "unknown".to_string();
            }
            "c" => process = value.to_string(),
            "P" => protocol = value.to_lowercase(),
            "n" => {
                let (local, remote) = match value.split_once("->") {
                    Some(pair) => pair,
                    None => continue, // listener, not a conversation
                };
                let (local_ip, local_port) = match split_host_port(local) {
                    Some(pair) => pair,
                    None => continue,
                };
                let (remote_ip, remote_port) = match split_host_port(remote) {
                    Some(pair) => pair,
                    None => continue,
                };
                bindings.push(ProcessBinding {
                    pid,
                    process: process.clone(),
                    local_ip,
                    local_port,
                    remote_ip,
                    remote_port,
                    protocol: if protocol == "udp" { "udp".to_string() } else { "tcp".to_string() },
                });
            }
            _ => {}
        }
    }
    bindings
}

#[cfg(not(any(target_os = "linux", target_os = "windows")))]
fn arp_table() -> BTreeMap<String, String> {
    run("arp", &["-an"]).map(|out| parse_arp_output(&out)).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mac_normalisation_accepts_both_separators() {
        assert_eq!(normalize_mac("AA-BB-CC-00-00-01").as_deref(), Some("aa:bb:cc:00:00:01"));
        assert_eq!(normalize_mac("aa:bb:cc:00:00:01").as_deref(), Some("aa:bb:cc:00:00:01"));
    }

    #[test]
    fn mac_normalisation_rejects_rubbish() {
        assert!(normalize_mac("not-a-mac").is_none());
        assert!(normalize_mac("aa:bb:cc:00:00").is_none());
        assert!(normalize_mac("zz:bb:cc:00:00:01").is_none());
    }

    #[test]
    fn arp_output_is_parsed_on_both_formats() {
        let windows = "  10.0.4.11           aa-bb-cc-00-00-02     dynamic";
        let unix = "? (10.0.4.12) at aa:bb:cc:00:00:03 on en0 ifscope [ethernet]";
        assert_eq!(parse_arp_output(windows).get("10.0.4.11").map(String::as_str),
                   Some("aa:bb:cc:00:00:02"));
        assert_eq!(parse_arp_output(unix).get("10.0.4.12").map(String::as_str),
                   Some("aa:bb:cc:00:00:03"));
    }

    #[test]
    fn incomplete_arp_entries_are_skipped() {
        assert!(parse_arp_output("  10.0.4.99   (incomplete)  on en0").is_empty());
    }

    #[test]
    fn host_port_splitting_handles_ipv6() {
        assert_eq!(split_host_port("10.0.4.10:443"), Some(("10.0.4.10".to_string(), 443)));
        assert_eq!(split_host_port("[::1]:8000"), Some(("::1".to_string(), 8000)));
        assert_eq!(split_host_port("garbage"), None);
    }

    #[test]
    fn closed_sockets_move_to_the_recent_window() {
        let mut collector = Collector::new();
        let binding = ProcessBinding {
            pid: 1,
            process: "cmd.exe".to_string(),
            local_ip: "10.0.4.10".to_string(),
            local_port: 40001,
            remote_ip: "45.83.220.19".to_string(),
            remote_port: 8443,
            protocol: "tcp".to_string(),
        };

        assert!(collector.track_closed(&[binding.clone()]).is_empty());
        let recent = collector.track_closed(&[]);
        assert_eq!(recent, vec![binding]);
    }

    #[test]
    fn a_socket_that_returns_leaves_the_recent_window() {
        let mut collector = Collector::new();
        let binding = ProcessBinding {
            pid: 1,
            process: "chrome.exe".to_string(),
            local_ip: "10.0.4.10".to_string(),
            local_port: 40002,
            remote_ip: "203.0.113.20".to_string(),
            remote_port: 443,
            protocol: "tcp".to_string(),
        };
        collector.track_closed(&[binding.clone()]);
        collector.track_closed(&[]);
        assert!(collector.track_closed(&[binding]).is_empty());
    }
}
