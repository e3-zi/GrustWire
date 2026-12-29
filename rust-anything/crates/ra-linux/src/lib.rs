//! Native Linux telemetry via kernel netlink (`NETLINK_ROUTE`, `NETLINK_SOCK_DIAG`,
//! `NETLINK_NETFILTER`/conntrack), procfs task metadata, and safe `nftables`/`iptables` firewall.
//! Zero external dependencies — pure Rust `std` + direct Linux syscall/netlink FFI.

use ra_models::{Direction, FlowRecord, Transport};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::Path;
use std::process::Command;

mod bpf_collector;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SocketEntry {
    pub transport: Transport,
    pub local_ip: String,
    pub local_port: u16,
    pub remote_ip: String,
    pub remote_port: u16,
    pub state: u8,
    pub inode: u64,
    pub cookie: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SocketByteStats {
    pub bytes_received: u64,
    pub bytes_sent: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetDevCounters {
    pub interface: String,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArpEntry {
    pub ip: String,
    pub mac: String,
    pub device: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessMeta {
    pub pid: u64,
    pub comm: String,
    pub exe: String,
    pub cmdline: String,
    pub cgroup_v2: Option<String>,
}

/// Extracts a safe per-app relative `cgroupv2` path from `/proc/<pid>/cgroup`.
/// Returns `None` for root/top-level shared cgroups so blocking never cuts off the whole OS.
pub fn parse_cgroupv2_path(content: &str) -> Option<String> {
    for line in content.lines() {
        if let Some(rest) = line.strip_prefix("0::") {
            let rel = rest.trim().trim_start_matches('/').trim_end_matches('/');
            let depth = rel.split('/').filter(|s| !s.is_empty()).count();
            // Require depth >= 4 (e.g. user.slice/user-1000.slice/user@1000.service/app.slice/<app>)
            if depth >= 4 && !rel.contains("session-") {
                return Some(rel.to_string());
            }
        }
    }
    None
}

/// Builds an `nftables` `socket cgroupv2` drop rule for a relative cgroupv2 path.
pub fn format_nft_cgroup_rule(rel_path: &str) -> Option<String> {
    let rel = rel_path.trim().trim_start_matches('/').trim_end_matches('/');
    let parts: Vec<&str> = rel.split('/').filter(|s| !s.is_empty()).collect();
    let level = parts.len();
    if rel.contains('"') || level < 2 {
        return None;
    }
    // Never drop an entire shared desktop session (e.g. user.slice/user-1000.slice/session-2.scope)
    let last = *parts.last()?;
    if level <= 3 && !last.ends_with(".service") && !last.starts_with("app-") {
        return None;
    }
    Some(format!("    socket cgroupv2 level {level} \"{rel}\" drop\n"))
}

// --- Minimal kernel netlink transport (shared by route + sock_diag) ---
mod nl {
    use std::os::raw::{c_int, c_long, c_void};

    const AF_NETLINK: c_int = 16;
    const SOCK_DGRAM: c_int = 2;
    const SOCK_CLOEXEC: c_int = 0o2000000;
    const NETLINK_ROUTE: c_int = 0;
    const NETLINK_SOCK_DIAG: c_int = 4;
    pub const NLM_F_REQUEST: u16 = 1;
    pub const NLM_F_DUMP: u16 = 0x300;
    const NLMSG_ERROR: u16 = 2;
    const NLMSG_DONE: u16 = 3;
    const SO_RCVTIMEO: c_int = 20;
    const SOL_SOCKET: c_int = 1;
    pub const PROTO_ROUTE: c_int = NETLINK_ROUTE;
    pub const PROTO_SOCK_DIAG: c_int = NETLINK_SOCK_DIAG;

    extern "C" {
        fn socket(domain: c_int, ty: c_int, protocol: c_int) -> c_int;
        fn send(fd: c_int, buf: *const c_void, len: usize, flags: c_int) -> isize;
        fn recv(fd: c_int, buf: *mut c_void, len: usize, flags: c_int) -> isize;
        fn close(fd: c_int) -> c_int;
        fn setsockopt(fd: c_int, level: c_int, optname: c_int, optval: *const c_void, optlen: u32) -> c_int;
    }

    #[repr(C)]
    struct Timeval {
        tv_sec: c_long,
        tv_usec: c_long,
    }

    /// Sends one netlink dump request and returns `(nlmsg_type, payload)` pairs.
    /// Returns `None` when the socket, send, or kernel reply fails.
    pub fn dump(protocol: c_int, request: &[u8]) -> Option<Vec<(u16, Vec<u8>)>> {
        let fd = unsafe { socket(AF_NETLINK, SOCK_DGRAM | SOCK_CLOEXEC, protocol) };
        if fd < 0 {
            return None;
        }
        let tv = Timeval { tv_sec: 0, tv_usec: 200_000 };
        unsafe {
            setsockopt(
                fd,
                SOL_SOCKET,
                SO_RCVTIMEO,
                (&tv as *const Timeval).cast(),
                std::mem::size_of::<Timeval>() as u32,
            );
        }
        let sent = unsafe { send(fd, request.as_ptr().cast(), request.len(), 0) };
        if sent != request.len() as isize {
            unsafe { close(fd) };
            return None;
        }
        let mut out = Vec::new();
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            let n = unsafe { recv(fd, buf.as_mut_ptr().cast(), buf.len(), 0) };
            if n <= 0 {
                break;
            }
            let slice = &buf[..n as usize];
            let mut off = 0usize;
            let mut done = false;
            while off + 16 <= slice.len() {
                let nl_len = u32::from_le_bytes(slice[off..off + 4].try_into().unwrap()) as usize;
                let nl_type = u16::from_le_bytes(slice[off + 4..off + 6].try_into().unwrap());
                if nl_len < 16 || off + nl_len > slice.len() {
                    break;
                }
                if nl_type == NLMSG_DONE {
                    done = true;
                    break;
                }
                if nl_type == NLMSG_ERROR {
                    if nl_len >= 20 {
                        let err = i32::from_le_bytes(slice[off + 16..off + 20].try_into().unwrap());
                        if err != 0 {
                            unsafe { close(fd) };
                            return None;
                        }
                    }
                    done = true;
                    break;
                }
                out.push((nl_type, slice[off + 16..off + nl_len].to_vec()));
                off += (nl_len + 3) & !3;
            }
            if done {
                break;
            }
        }
        unsafe { close(fd) };
        Some(out)
    }

    /// Iterates one rtnetlink/netlink attribute and returns `(kind, value, remaining)`.
    pub fn next_attr(attrs: &[u8]) -> Option<(u16, &[u8], &[u8])> {
        if attrs.len() < 4 {
            return None;
        }
        let len = u16::from_le_bytes([attrs[0], attrs[1]]) as usize;
        let kind = u16::from_le_bytes([attrs[2], attrs[3]]) & 0x3fff;
        if len < 4 || len > attrs.len() {
            return None;
        }
        let aligned = (len + 3) & !3;
        let rest = if aligned <= attrs.len() { &attrs[aligned..] } else { &[] };
        Some((kind, &attrs[4..len], rest))
    }
}

// --- NETLINK_ROUTE: interface counters + neighbor (ARP/NDP) table ---
mod netlink_route {
    use super::{nl, ArpEntry, NetDevCounters};
    use std::collections::HashMap;
    use std::net::{Ipv4Addr, Ipv6Addr};
    
    const RTM_NEWLINK: u16 = 16;
    const RTM_GETLINK: u16 = 18;
    const RTM_NEWNEIGH: u16 = 28;
    const RTM_GETNEIGH: u16 = 30;
    const IFLA_IFNAME: u16 = 3;
    const IFLA_STATS: u16 = 7;
    const IFLA_STATS64: u16 = 23;
    const NDA_DST: u16 = 1;
    const NDA_LLADDR: u16 = 2;
    const AF_INET: u8 = 2;
    const AF_INET6: u8 = 10;

    fn link_request() -> [u8; 32] {
        let mut req = [0u8; 32];
        req[0..4].copy_from_slice(&32u32.to_le_bytes());
        req[4..6].copy_from_slice(&RTM_GETLINK.to_le_bytes());
        req[6..8].copy_from_slice(&(nl::NLM_F_REQUEST | nl::NLM_F_DUMP).to_le_bytes());
        req[8..12].copy_from_slice(&1u32.to_le_bytes());
        req
    }

    fn neigh_request() -> [u8; 28] {
        let mut req = [0u8; 28];
        req[0..4].copy_from_slice(&28u32.to_le_bytes());
        req[4..6].copy_from_slice(&RTM_GETNEIGH.to_le_bytes());
        req[6..8].copy_from_slice(&(nl::NLM_F_REQUEST | nl::NLM_F_DUMP).to_le_bytes());
        req[8..12].copy_from_slice(&1u32.to_le_bytes());
        req
    }

    pub(super) fn parse_link_payload(payload: &[u8]) -> Option<(u32, NetDevCounters)> {
        if payload.len() < 16 {
            return None;
        }
        let ifindex = u32::from_ne_bytes(payload[4..8].try_into().ok()?);
        let mut attrs = &payload[16..];
        let mut name: Option<String> = None;
        let mut stats64: Option<(u64, u64)> = None;
        let mut stats32: Option<(u64, u64)> = None;
        while let Some((kind, val, rest)) = nl::next_attr(attrs) {
            attrs = rest;
            if kind == IFLA_IFNAME {
                name = Some(
                    String::from_utf8_lossy(val)
                        .trim_end_matches('\0')
                        .to_string(),
                );
            } else if kind == IFLA_STATS64 && val.len() >= 32 {
                let rx = u64::from_ne_bytes(val[16..24].try_into().ok()?);
                let tx = u64::from_ne_bytes(val[24..32].try_into().ok()?);
                stats64 = Some((rx, tx));
            } else if kind == IFLA_STATS && val.len() >= 16 {
                let rx = u32::from_ne_bytes(val[8..12].try_into().ok()?) as u64;
                let tx = u32::from_ne_bytes(val[12..16].try_into().ok()?) as u64;
                stats32 = Some((rx, tx));
            }
        }
        let name = name?;
        let (rx_bytes, tx_bytes) = stats64.or(stats32).unwrap_or((0, 0));
        Some((
            ifindex,
            NetDevCounters {
                interface: name,
                rx_bytes,
                tx_bytes,
            },
        ))
    }

    pub(super) fn parse_neighbor_payload(
        payload: &[u8],
        link_names: &HashMap<u32, String>,
    ) -> Option<ArpEntry> {
        if payload.len() < 12 {
            return None;
        }
        let family = payload[0];
        let ifindex = u32::from_ne_bytes(payload[4..8].try_into().ok()?);
        let mut attrs = &payload[12..];
        let mut dst: Option<Vec<u8>> = None;
        let mut lladdr: Option<Vec<u8>> = None;
        while let Some((kind, val, rest)) = nl::next_attr(attrs) {
            attrs = rest;
            if kind == NDA_DST {
                dst = Some(val.to_vec());
            } else if kind == NDA_LLADDR {
                lladdr = Some(val.to_vec());
            }
        }
        let ll = lladdr?;
        if ll.len() < 6 || ll[..6].iter().all(|b| *b == 0) {
            return None;
        }
        let dst = dst?;
        let ip = if family == AF_INET && dst.len() >= 4 {
            Ipv4Addr::new(dst[0], dst[1], dst[2], dst[3]).to_string()
        } else if family == AF_INET6 && dst.len() >= 16 {
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&dst[..16]);
            Ipv6Addr::from(octets).to_string()
        } else {
            return None;
        };
        let mac = ll[..6]
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<Vec<_>>()
            .join(":");
        let device = link_names
            .get(&ifindex)
            .cloned()
            .unwrap_or_else(|| ifindex.to_string());
        Some(ArpEntry { ip, mac, device })
    }

    fn links_with_index() -> Vec<(u32, NetDevCounters)> {
        let msgs = nl::dump(nl::PROTO_ROUTE, &link_request()).unwrap_or_default();
        msgs.into_iter()
            .filter(|(typ, _)| *typ == RTM_NEWLINK)
            .filter_map(|(_, payload)| parse_link_payload(&payload))
            .collect()
    }

    pub fn links() -> Vec<NetDevCounters> {
        links_with_index().into_iter().map(|(_, d)| d).collect()
    }

    pub fn neighbors() -> Vec<ArpEntry> {
        let link_names: HashMap<u32, String> = links_with_index()
            .into_iter()
            .map(|(idx, d)| (idx, d.interface))
            .collect();
        let msgs = nl::dump(nl::PROTO_ROUTE, &neigh_request()).unwrap_or_default();
        msgs.into_iter()
            .filter(|(typ, _)| *typ == RTM_NEWNEIGH)
            .filter_map(|(_, payload)| parse_neighbor_payload(&payload, &link_names))
            .collect()
    }
}

// --- NETLINK_SOCK_DIAG: TCP/UDP socket table + per-socket TCP byte counters ---
mod netlink_diag {
    use super::{nl, SocketByteStats, SocketEntry};
    use ra_models::Transport;
    use std::net::{Ipv4Addr, Ipv6Addr};
    
    const SOCK_DIAG_BY_FAMILY: u16 = 20;
    const INET_DIAG_INFO: u16 = 2;
    const IPPROTO_TCP: u8 = 6;
    const IPPROTO_UDP: u8 = 17;
    const AF_INET: u8 = 2;
    const AF_INET6: u8 = 10;
    const TCPF_ALL: u32 = 0x0fff;

    fn request(family: u8, proto: u8, ext: u8, states: u32) -> [u8; 72] {
        let mut req = [0u8; 72];
        req[0..4].copy_from_slice(&72u32.to_le_bytes());
        req[4..6].copy_from_slice(&SOCK_DIAG_BY_FAMILY.to_le_bytes());
        req[6..8].copy_from_slice(&(nl::NLM_F_REQUEST | nl::NLM_F_DUMP).to_le_bytes());
        req[8..12].copy_from_slice(&1u32.to_le_bytes());
        req[16] = family;
        req[17] = proto;
        req[18] = ext;
        req[20..24].copy_from_slice(&states.to_le_bytes());
        req
    }

    pub(super) fn parse_inet_diag_payload(
        payload: &[u8],
        proto: u8,
    ) -> Option<(SocketEntry, Option<SocketByteStats>)> {
        if payload.len() < 72 {
            return None;
        }
        let family = payload[0];
        let state = payload[1];
        let local_port = u16::from_be_bytes([payload[4], payload[5]]);
        let remote_port = u16::from_be_bytes([payload[6], payload[7]]);
        let (local_ip, remote_ip) = if family == AF_INET {
            let l = Ipv4Addr::new(payload[8], payload[9], payload[10], payload[11]);
            let r = Ipv4Addr::new(payload[24], payload[25], payload[26], payload[27]);
            (l.to_string(), r.to_string())
        } else if family == AF_INET6 {
            let mut l = [0u8; 16];
            let mut r = [0u8; 16];
            l.copy_from_slice(&payload[8..24]);
            r.copy_from_slice(&payload[24..40]);
            (Ipv6Addr::from(l).to_string(), Ipv6Addr::from(r).to_string())
        } else {
            return None;
        };
        let inode = u32::from_le_bytes(payload[68..72].try_into().ok()?) as u64;
        let cookie = u64::from_ne_bytes(payload[44..52].try_into().ok()?);
        let transport = if proto == IPPROTO_TCP { Transport::Tcp } else { Transport::Udp };
        let mut stats: Option<SocketByteStats> = None;
        let mut attrs = &payload[72..];
        while let Some((kind, val, rest)) = nl::next_attr(attrs) {
            attrs = rest;
            if kind == INET_DIAG_INFO && val.len() >= 136 && inode != 0 {
                let sent = u64::from_le_bytes(val[120..128].try_into().ok()?);
                let recv = u64::from_le_bytes(val[128..136].try_into().ok()?);
                stats = Some(SocketByteStats {
                    bytes_received: recv,
                    bytes_sent: sent,
                });
            }
        }
        Some((
            SocketEntry {
                transport,
                local_ip,
                local_port,
                remote_ip,
                remote_port,
                state,
                inode,
                cookie,
            },
            stats,
        ))
    }

    fn dump_proto(proto: u8) -> Vec<(SocketEntry, Option<SocketByteStats>)> {
        let mut rows = Vec::new();
        for family in [AF_INET, AF_INET6] {
            let ext = if proto == IPPROTO_TCP { 1 << (INET_DIAG_INFO - 1) } else { 0 };
            let states = if proto == IPPROTO_TCP { TCPF_ALL } else { u32::MAX };
            let req = request(family, proto, ext, states);
            let Some(msgs) = nl::dump(nl::PROTO_SOCK_DIAG, &req) else { continue };
            for (_, payload) in msgs {
                if let Some(row) = parse_inet_diag_payload(&payload, proto) {
                    rows.push(row);
                }
            }
        }
        rows
    }

    pub fn dump_sockets() -> Vec<(SocketEntry, Option<SocketByteStats>)> {
        let mut rows = dump_proto(IPPROTO_TCP);
        rows.extend(dump_proto(IPPROTO_UDP));
        rows
    }

    pub fn query_tcp_socket_bytes() -> std::collections::HashMap<u64, SocketByteStats> {
        let mut out = std::collections::HashMap::new();
        for (entry, stats) in dump_proto(IPPROTO_TCP) {
            if let Some(stats) = stats {
                out.insert(entry.inode, stats);
            }
        }
        out
    }
}

pub use netlink_diag::query_tcp_socket_bytes;

/// Captures active network flows and interface counters via kernel netlink:
/// sockets/tuples from `NETLINK_SOCK_DIAG` (IPv4+IPv6 TCP/UDP), TCP per-socket byte
/// counters from `INET_DIAG_INFO`, and interface counters from `NETLINK_ROUTE`.
/// Returns `(flows, procs, net_devs, used_netlink_tcp_counters)`.
/// Strict eBPF initialization. No procfs/conntrack fallback is used for live
/// telemetry: if the kernel eBPF collector cannot attach, startup fails.
pub fn bpf_init() -> Result<(), String> {
    bpf_collector::ensure_loaded_strict()
}

/// Replaces the active per-tgid eBPF firewall block map (`0x01` = OUT, `0x02` = IN).
pub fn bpf_set_blocked_tgids(entries: &[(u32, u8)]) -> Result<usize, String> {
    bpf_collector::set_blocked_tgids(entries)
}

/// Captures active network flows and interface counters via kernel netlink and eBPF:
/// sockets/tuples from `NETLINK_SOCK_DIAG` (IPv4+IPv6 TCP/UDP), per-socket bytes from
/// eBPF `sock_stats`, interface counters from `NETLINK_ROUTE`, and process attribution
/// from eBPF socket-cookie/process maps.
pub fn sample_live_flows_with_diag() -> (Vec<FlowRecord>, HashMap<u64, ProcessMeta>, Vec<NetDevCounters>, bool) {
    let bpf_active = bpf_collector::ensure_loaded();
    let sockets = netlink_diag::dump_sockets();
    let devs = netlink_route::links();
    if !bpf_active {
        return (Vec::new(), HashMap::new(), devs, false);
    }

    let mut procs: HashMap<u64, ProcessMeta> = HashMap::new();
    let mut used_netlink = false;
    let mut flows = Vec::new();
    for (s, tcp_stats) in sockets {
        if s.remote_port == 0 || s.cookie == 0 {
            continue;
        }
        let owner = bpf_collector::lookup_owner(s.cookie)
            .or_else(|| bpf_collector::lookup_port_owner(s.local_port as u32));
        let (pid, bpf_stats) = if let Some(owner) = owner {
            let pid = owner.tgid as u64;
            if pid != 0 {
                let cgroup_v2 = bpf_collector::cgroup_path_for_id(owner.cgroup_id);
                let exe = if owner.exe.is_empty() { owner.comm.clone() } else { owner.exe.clone() };
                procs.entry(pid).or_insert_with(|| ProcessMeta {
                    pid,
                    comm: owner.comm.clone(),
                    exe,
                    cmdline: String::new(),
                    cgroup_v2,
                });
            }
            let stats = bpf_collector::lookup_stats(s.cookie).map(|st| SocketByteStats {
                bytes_received: st.bytes_in,
                bytes_sent: st.bytes_out,
            });
            (pid, stats)
        } else {
            let stats = bpf_collector::lookup_stats(s.cookie).map(|st| SocketByteStats {
                bytes_received: st.bytes_in,
                bytes_sent: st.bytes_out,
            });
            (0, stats)
        };

        let stats = if s.transport == Transport::Tcp {
            tcp_stats.or(bpf_stats)
        } else {
            bpf_stats.filter(|st| st.bytes_received.saturating_add(st.bytes_sent) > 0)
        };
        let kernel_counted = stats.is_some();
        if kernel_counted {
            used_netlink = true;
        }
        let st = stats.unwrap_or_default();
        let dir = if s.local_port >= 32768 {
            Direction::Outbound
        } else {
            Direction::Inbound
        };
        flows.push(FlowRecord {
            pid,
            local_ip: s.local_ip,
            local_port: s.local_port,
            remote_ip: s.remote_ip,
            remote_port: s.remote_port,
            transport: s.transport,
            direction: dir,
            bytes_in: st.bytes_received,
            bytes_out: st.bytes_sent,
            kernel_counted,
        });
    }

    (flows, procs, devs, used_netlink)
}

/// Reads the kernel neighbor (ARP/NDP) table via `NETLINK_ROUTE`.
pub fn sample_arp_table() -> Vec<ArpEntry> {
    netlink_route::neighbors()
}

/// Reads live network interface names via `NETLINK_ROUTE` (`RTM_GETLINK`).
pub fn sample_hardware_devices() -> HashSet<String> {
    netlink_route::links()
        .into_iter()
        .map(|d| format!("net:{}", d.interface))
        .collect()
}

/// Parses `/etc/resolv.conf` DNS nameserver entries (optional userspace enrichment only).
pub fn parse_resolv_conf_dns(content: &str) -> Vec<String> {
    let mut servers = Vec::new();
    for line in content.lines() {
        let trimmed = line.split('#').next().unwrap_or("").trim();
        if let Some(rest) = trimmed.strip_prefix("nameserver") {
            let ip = rest.trim();
            if !ip.is_empty() {
                servers.push(ip.to_string());
            }
        }
    }
    servers
}

/// Computes a fast deterministic FNV-1a 64-bit hash of a file (zero external crates).
pub fn file_fingerprint_hash(path: &Path) -> Option<u64> {
    let bytes = fs::read(path).ok()?;
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in bytes {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    Some(h)
}

/// GrustWire firewall operating modes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FirewallMode {
    ClickToBlock,
    AskToConnect,
    BlockAll,
}

impl FirewallMode {
    pub fn as_str(&self) -> &'static str {
        match self {
            FirewallMode::ClickToBlock => "click_to_block",
            FirewallMode::AskToConnect => "ask_to_connect",
            FirewallMode::BlockAll => "block_all",
        }
    }

    pub fn from_str_lossy(s: &str) -> Self {
        match s {
            "ask_to_connect" => FirewallMode::AskToConnect,
            "block_all" => FirewallMode::BlockAll,
            _ => FirewallMode::ClickToBlock,
        }
    }
}

/// Linux firewall backend detection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FirewallBackend {
    Nftables,
    Iptables,
    ReadOnly,
}

/// Pure rule generator for `nftables` (`inet grustwire`).
/// Uses `socket cgroupv2` for true per-app blocking (all IPs, IPv4/IPv6, TCP/UDP/QUIC)
/// and falls back to destination IP/port rules when a process has no dedicated cgroupv2 scope.
pub fn build_nft_rules(
    mode: FirewallMode,
    blocked_cgroups: &[String],
    blocked_ips: &[String],
    blocked_ports: &[u16],
) -> String {
    build_nft_rules_directional(mode, &[], &[], blocked_cgroups, blocked_ips, blocked_ports)
}

/// Pure directional rule generator for `nftables` (`inet grustwire`) covering
/// both `input` (In Connections) and `output` (Out Connections) chains.
pub fn build_nft_rules_directional(
    mode: FirewallMode,
    blocked_in_cgroups: &[String],
    blocked_in_ips: &[String],
    blocked_out_cgroups: &[String],
    blocked_out_ips: &[String],
    blocked_ports: &[u16],
) -> String {
    let mut s = String::from(
        "# Per-app blocking via Linux socket cgroupv2 (blocks ALL IPs, IPv4/IPv6, TCP/UDP/QUIC)\n\
         table inet grustwire {\n\
         }\n\
         delete table inet grustwire\n\
         table inet grustwire {\n",
    );
    // Input chain (In Connections)
    s.push_str("  chain input {\n    type filter hook input priority 0; policy accept;\n");
    s.push_str("    iifname \"lo\" accept\n");
    if mode == FirewallMode::BlockAll {
        s.push_str("    drop\n");
    } else {
        for cg in blocked_in_cgroups {
            if let Some(rule) = format_nft_cgroup_rule(cg) {
                s.push_str(&rule);
            }
        }
        for ip in blocked_in_ips {
            if ip.contains(':') {
                s.push_str(&format!("    ip6 saddr {ip} drop\n"));
            } else {
                s.push_str(&format!("    ip saddr {ip} drop\n"));
            }
        }
    }
    s.push_str("  }\n");
    // Output chain (Out Connections)
    s.push_str("  chain output {\n    type filter hook output priority 0; policy accept;\n");
    s.push_str("    oifname \"lo\" accept\n");
    if mode == FirewallMode::BlockAll {
        s.push_str("    drop\n");
    } else {
        for cg in blocked_out_cgroups {
            if let Some(rule) = format_nft_cgroup_rule(cg) {
                s.push_str(&rule);
            }
        }
        for ip in blocked_out_ips {
            if ip.contains(':') {
                s.push_str(&format!("    ip6 daddr {ip} drop\n"));
            } else {
                s.push_str(&format!("    ip daddr {ip} drop\n"));
            }
        }
        for port in blocked_ports {
            s.push_str(&format!("    tcp dport {port} drop\n"));
            s.push_str(&format!("    udp dport {port} drop\n"));
        }
    }
    s.push_str("  }\n}\n");
    s
}

/// Pure rule generator for `iptables` fallback.
pub fn build_iptables_rules(mode: FirewallMode, blocked_ips: &[String], blocked_ports: &[u16]) -> Vec<Vec<String>> {
    let mut cmds = Vec::new();
    if mode == FirewallMode::BlockAll {
        cmds.push(vec!["-I".into(), "OUTPUT".into(), "-o".into(), "lo".into(), "-j".into(), "ACCEPT".into()]);
        cmds.push(vec!["-A".into(), "OUTPUT".into(), "-j".into(), "DROP".into()]);
    } else {
        for ip in blocked_ips {
            cmds.push(vec!["-A".into(), "OUTPUT".into(), "-d".into(), ip.clone(), "-j".into(), "DROP".into()]);
        }
        for port in blocked_ports {
            let p = port.to_string();
            cmds.push(vec!["-A".into(), "OUTPUT".into(), "-p".into(), "tcp".into(), "--dport".into(), p.clone(), "-j".into(), "DROP".into()]);
            cmds.push(vec!["-A".into(), "OUTPUT".into(), "-p".into(), "udp".into(), "--dport".into(), p, "-j".into(), "DROP".into()]);
        }
    }
    cmds
}

pub struct FirewallController {
    pub mode: FirewallMode,
    pub backend: FirewallBackend,
    pub privileged: bool,
    pub blocked_apps: HashSet<String>,
    pub blocked_in_apps: HashSet<String>,
    pub blocked_cgroups: Vec<String>,
    pub blocked_ips: Vec<String>,
    pub blocked_in_cgroups: Vec<String>,
    pub blocked_in_ips: Vec<String>,
    pub blocked_ports: Vec<u16>,
    pub bpf_blocked_count: usize,
    pub status_message: String,
}

impl Default for FirewallController {
    fn default() -> Self {
        Self::new()
    }
}

impl FirewallController {
    pub fn new() -> Self {
        let privileged = is_root_user();
        let has_nft = Path::new("/usr/sbin/nft").exists() || Path::new("/sbin/nft").exists();
        let has_ipt = Path::new("/usr/sbin/iptables").exists() || Path::new("/sbin/iptables").exists();
        let (backend, status_message) = if !privileged {
            (
                FirewallBackend::ReadOnly,
                "Read-only monitoring (run as root or with CAP_NET_ADMIN to enforce nftables/iptables)".into(),
            )
        } else if has_nft {
            (FirewallBackend::Nftables, "Active (nftables)".into())
        } else if has_ipt {
            (FirewallBackend::Iptables, "Active (iptables)".into())
        } else {
            (FirewallBackend::ReadOnly, "No nft/iptables binary found — read-only".into())
        };
        Self {
            mode: FirewallMode::ClickToBlock,
            backend,
            privileged,
            blocked_apps: HashSet::new(),
            blocked_in_apps: HashSet::new(),
            blocked_cgroups: Vec::new(),
            blocked_ips: Vec::new(),
            blocked_in_cgroups: Vec::new(),
            blocked_in_ips: Vec::new(),
            blocked_ports: Vec::new(),
            bpf_blocked_count: 0,
            status_message,
        }
    }

    pub fn set_app_blocked(&mut self, app: &str, blocked: bool) {
        if blocked {
            self.blocked_apps.insert(app.to_string());
        } else {
            self.blocked_apps.remove(app);
        }
    }

    pub fn set_app_in_blocked(&mut self, app: &str, blocked: bool) {
        if blocked {
            self.blocked_in_apps.insert(app.to_string());
        } else {
            self.blocked_in_apps.remove(app);
        }
    }

    pub fn preview_nft_ruleset(&self) -> String {
        build_nft_rules_directional(
            self.mode,
            &self.blocked_in_cgroups,
            &self.blocked_in_ips,
            &self.blocked_cgroups,
            &self.blocked_ips,
            &self.blocked_ports,
        )
    }

    /// Applies the generated `nftables` ruleset using `nft -f -` directly when root,
    /// or via `pkexec nft -f -` when `use_pkexec` is true.
    pub fn apply_rules_with_elevation(&self, use_pkexec: bool) -> Result<String, String> {
        if self.backend == FirewallBackend::ReadOnly && !use_pkexec {
            return Err("Unprivileged: click 'Apply Rules (pkexec)' or run as root.".into());
        }
        let script = self.preview_nft_ruleset();
        let mut cmd = if self.privileged {
            let mut c = Command::new("nft");
            c.arg("-f").arg("-");
            c
        } else if use_pkexec {
            let mut c = Command::new("pkexec");
            c.arg("nft").arg("-f").arg("-");
            c
        } else {
            return Err("Root or pkexec required to modify nftables.".into());
        };
        let out = cmd
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .and_then(|mut child| {
                use std::io::Write;
                if let Some(mut stdin) = child.stdin.take() {
                    stdin.write_all(script.as_bytes())?;
                }
                child.wait_with_output()
            })
            .map_err(|e| e.to_string())?;
        if !out.status.success() {
            let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
            return Err(if err.is_empty() { "nft command failed or cancelled".into() } else { err });
        }
        let in_cg = self.blocked_in_cgroups.len();
        let in_ip = self.blocked_in_ips.len();
        let out_cg = self.blocked_cgroups.len();
        let out_ip = self.blocked_ips.len();
        let bpf_cnt = self.bpf_blocked_count;
        let total_rules = in_cg + in_ip + out_cg + out_ip + bpf_cnt;
        if total_rules == 0 && self.mode != FirewallMode::BlockAll {
            return Ok(format!(
                "Rules cleared — all applications are currently allowed (mode={})",
                self.mode.as_str()
            ));
        }
        Ok(format!(
            "Applied firewall: {} process(es) blocked via eBPF kernel hooks (+ {} OUT cgroup, {} OUT IP, {} IN cgroup, {} IN IP, mode={})",
            bpf_cnt,
            out_cg,
            out_ip,
            in_cg,
            in_ip,
            self.mode.as_str()
        ))
    }

    pub fn apply_rules(&self) -> Result<(), String> {
        if !self.privileged || self.backend == FirewallBackend::ReadOnly {
            return Ok(());
        }
        self.apply_rules_with_elevation(false).map(|_| ())
    }
}

fn is_root_user() -> bool {
    extern "C" {
        fn geteuid() -> u32;
    }
    unsafe { geteuid() == 0 }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn attr(kind: u16, val: &[u8]) -> Vec<u8> {
        let len = (4 + val.len()) as u16;
        let mut out = Vec::new();
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&kind.to_le_bytes());
        out.extend_from_slice(val);
        while out.len() % 4 != 0 {
            out.push(0);
        }
        out
    }

    #[test]
    fn parses_netlink_inet_diag_tcp() {
        let mut msg = vec![0u8; 72];
        msg[0] = 2;
        msg[1] = 1;
        msg[4..6].copy_from_slice(&8080u16.to_be_bytes());
        msg[6..8].copy_from_slice(&443u16.to_be_bytes());
        msg[8..12].copy_from_slice(&[127, 0, 0, 1]);
        msg[24..28].copy_from_slice(&[93, 184, 216, 34]);
        msg[68..72].copy_from_slice(&12345u32.to_le_bytes());
        let mut info = [0u8; 136];
        info[120..128].copy_from_slice(&999u64.to_le_bytes());
        info[128..136].copy_from_slice(&555u64.to_le_bytes());
        msg.extend(attr(2, &info));

        let (entry, stats) = netlink_diag::parse_inet_diag_payload(&msg, 6).unwrap();
        assert_eq!(entry.local_ip, "127.0.0.1");
        assert_eq!(entry.local_port, 8080);
        assert_eq!(entry.remote_ip, "93.184.216.34");
        assert_eq!(entry.remote_port, 443);
        assert_eq!(entry.inode, 12345);
        assert_eq!(stats.unwrap().bytes_sent, 999);
        assert_eq!(stats.unwrap().bytes_received, 555);
    }

    #[test]
    fn parses_netlink_route_links_and_neighbors() {
        let mut link_payload = vec![0u8; 16];
        link_payload[4..8].copy_from_slice(&2u32.to_ne_bytes());
        link_payload.extend(attr(3, b"eth0\0"));
        let mut stats = [0u8; 32];
        stats[16..24].copy_from_slice(&102400u64.to_ne_bytes());
        stats[24..32].copy_from_slice(&204800u64.to_ne_bytes());
        link_payload.extend(attr(23, &stats));
        let (ifindex, dev) = netlink_route::parse_link_payload(&link_payload).unwrap();
        assert_eq!(ifindex, 2);
        assert_eq!(dev.interface, "eth0");
        assert_eq!(dev.rx_bytes, 102400);
        assert_eq!(dev.tx_bytes, 204800);

        let mut neigh_payload = vec![0u8; 12];
        neigh_payload[0] = 2;
        neigh_payload[4..8].copy_from_slice(&2u32.to_ne_bytes());
        neigh_payload.extend(attr(1, &[192, 168, 1, 1]));
        neigh_payload.extend(attr(2, &[0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff]));
        let names: HashMap<u32, String> = [(2u32, "eth0".to_string())].into_iter().collect();
        let arp = netlink_route::parse_neighbor_payload(&neigh_payload, &names).unwrap();
        assert_eq!(arp.ip, "192.168.1.1");
        assert_eq!(arp.mac, "aa:bb:cc:dd:ee:ff");
        assert_eq!(arp.device, "eth0");
    }

    #[test]
    fn parses_resolv_conf_dns_optional_enrich() {
        let dns = parse_resolv_conf_dns("# comment\nnameserver 1.1.1.1\nnameserver 8.8.8.8\n");
        assert_eq!(dns, vec!["1.1.1.1", "8.8.8.8"]);
    }

    #[test]
    fn builds_nft_and_iptables_rules_for_all_modes() {
        let cg = parse_cgroupv2_path("0::/user.slice/user-1000.slice/user@1000.service/app.slice/snap.firefox.firefox-abc.scope\n").unwrap();
        let nft = build_nft_rules(
            FirewallMode::ClickToBlock,
            &[cg],
            &["203.0.113.1".into()],
            &[8080],
        );
        assert!(nft.contains("table inet grustwire"));
        assert!(nft.contains("socket cgroupv2 level 5 \"user.slice/user-1000.slice/user@1000.service/app.slice/snap.firefox.firefox-abc.scope\" drop"));
        assert!(nft.contains("ip daddr 203.0.113.1 drop"));
        assert!(nft.contains("tcp dport 8080 drop"));

        let block_all = build_nft_rules(FirewallMode::BlockAll, &[], &[], &[]);
        assert!(block_all.contains("oifname \"lo\" accept"));
        assert!(block_all.contains("drop"));

        let ipt = build_iptables_rules(FirewallMode::BlockAll, &[], &[]);
        assert_eq!(ipt.len(), 2);
    }

    #[test]
    fn netlink_kernel_dumps_do_not_panic() {
        let _stats = query_tcp_socket_bytes();
        let _links = sample_hardware_devices();
        let _neigh = sample_arp_table();
        let _flows = sample_live_flows_with_diag();
    }
}
