//! Embedded Linux monitoring engine, state aggregator, and Unix Domain Socket IPC.

use ra_alerts::AlertEngine;
use ra_enrich::Enricher;
use ra_linux::{
    file_fingerprint_hash, parse_resolv_conf_dns, sample_arp_table, sample_hardware_devices,
    sample_live_flows_with_diag, FirewallController, FirewallMode,
};
use ra_models::{AlertEvent, FlowRecord, ProcessCreateEvent, ThingsAction, Transport};
use ra_storage::SqliteDb;
use std::collections::{HashMap, VecDeque};
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone)]
pub struct TimePoint {
    pub ts: u64,
    pub bytes_in: u64,
    pub bytes_out: u64,
    pub alert_event_id: Option<u16>,
    pub per_app: HashMap<String, u64>,
}

#[derive(Debug, Clone)]
pub struct AppUsage {
    pub app: String,
    pub bytes_in: u64,
    pub bytes_out: u64,
    pub blocked: bool,
    pub protocol: String,
}

#[derive(Debug, Clone)]
pub struct HostUsage {
    pub host: String,
    pub bytes_in: u64,
    pub bytes_out: u64,
    pub protocol: String,
}

#[derive(Debug, Clone)]
pub struct StoredAlert {
    pub id: u64,
    pub ts: u64,
    pub event_id: u16,
    pub severity: &'static str,
    pub summary: String,
    pub read: bool,
}

#[derive(Debug, Clone)]
pub struct LanDevice {
    pub ip: String,
    pub mac: String,
    pub vendor: String,
    pub hostname: String,
    pub alias: String,
    pub online: bool,
    pub is_new: bool,
}

pub struct EngineState {
    pub sim_mode: bool,
    pub running: bool,
    pub incognito: bool,
    pub snooze_alerts: bool,
    pub paused: bool,
    pub data_plan_limit: u64,
    pub app_data_limits: HashMap<String, u64>,
    pub data_plan_75_alerted: bool,
    pub data_plan_100_alerted: bool,
    pub app_limit_alerted: HashMap<String, (bool, bool)>,
    pub config_path: Option<PathBuf>,
    pub bpf_error: Option<String>,
    pub total_in: u64,
    pub total_out: u64,
    pub last_rx_total: u64,
    pub last_tx_total: u64,
    pub last_socket_totals: HashMap<String, (u64, u64)>,
    pub socket_baseline_ready: bool,
    pub accounting_mode: &'static str,
    pub next_alert_id: u64,
    pub timeline: VecDeque<TimePoint>,
    pub timeline_1m: VecDeque<TimePoint>,
    min_bucket_id: u64,
    min_bucket_in: u64,
    min_bucket_out: u64,
    min_bucket_count: u64,
    min_bucket_alert: Option<u16>,
    pub apps: HashMap<String, AppUsage>,
    pub app_cgroups: HashMap<String, Vec<String>>,
    pub app_endpoints: HashMap<String, Vec<String>>,
    pub hosts: HashMap<String, HostUsage>,
    pub traffic_types: HashMap<String, u64>,
    pub alerts: Vec<StoredAlert>,
    pub devices: HashMap<String, LanDevice>,
    pub pending_ask: Vec<String>,
    pub firewall: FirewallController,
    pub alert_engine: AlertEngine,
    pub storage_db_path: Option<PathBuf>,
    pub history_db: Option<SqliteDb>,
}

impl EngineState {
    pub fn new(sim_mode: bool, storage_db_path: Option<PathBuf>) -> Self {
        let limit = 10 * 1024 * 1024 * 1024u64; // 10 GiB default data plan
        let history_db = open_history_db(sim_mode).ok();
        let mut st = Self {
            sim_mode,
            running: false,
            incognito: false,
            snooze_alerts: false,
            paused: false,
            data_plan_limit: limit,
            app_data_limits: HashMap::new(),
            data_plan_75_alerted: false,
            data_plan_100_alerted: false,
            app_limit_alerted: HashMap::new(),
            config_path: if sim_mode { None } else { data_plan_config_path() },
            bpf_error: None,
            total_in: 0,
            total_out: 0,
            last_rx_total: 0,
            last_tx_total: 0,
            last_socket_totals: HashMap::new(),
            socket_baseline_ready: false,
            accounting_mode: if sim_mode { "sim" } else { "netlink_route" },
            next_alert_id: 1,
            timeline: VecDeque::with_capacity(3600),
            timeline_1m: VecDeque::with_capacity(1440),
            min_bucket_id: 0,
            min_bucket_in: 0,
            min_bucket_out: 0,
            min_bucket_count: 0,
            min_bucket_alert: None,
            apps: HashMap::new(),
            app_cgroups: HashMap::new(),
            app_endpoints: HashMap::new(),
            hosts: HashMap::new(),
            traffic_types: HashMap::new(),
            alerts: Vec::new(),
            devices: HashMap::new(),
            pending_ask: Vec::new(),
            firewall: FirewallController::new(),
            alert_engine: AlertEngine::new(),
            storage_db_path,
            history_db,
        };
        if sim_mode {
            st.seed_simulation_data();
        } else {
            match ra_linux::bpf_init() {
                Ok(()) => {
                    st.load_data_plan_config();
                    st.load_timeline_history();
                    st.tick_live();
                }
                Err(e) => {
                    st.bpf_error = Some(e);
                    st.accounting_mode = "bpf_unavailable";
                }
            }
        }
        st
    }

    fn push_alert(&mut self, ev: &AlertEvent) {
        let eid = ev.event_id();
        let severity = match eid {
            6 | 12 | 14 | 15 => "high",
            2 | 3 | 4 | 7 | 8 | 9 | 10 => "medium",
            _ => "info",
        };
        let summary = format_alert_summary(ev);
        self.push_alert_stored(eid, severity, summary);
    }

    fn push_alert_stored(&mut self, eid: u16, severity: &'static str, summary: String) {
        if self.snooze_alerts || self.incognito {
            return;
        }
        let id = self.next_alert_id;
        self.next_alert_id += 1;
        let ts = now_secs();
        if let Some(db) = &self.history_db {
            let _ = db.record_alert(eid, &summary, ts as i64);
        }
        self.alerts.push(StoredAlert {
            id,
            ts,
            event_id: eid,
            severity,
            summary,
            read: false,
        });
        if let Some(last) = self.timeline.back_mut() {
            last.alert_event_id = Some(eid);
        }
    }

    fn seed_simulation_data(&mut self) {
        let now = now_secs();
        let sim_apps = [
            ("firefox", 184_000_000u64, 32_000_000u64, "HTTPS"),
            ("code", 68_000_000, 14_000_000, "TLS"),
            ("curl", 24_000_000, 6_000_000, "HTTPS"),
            ("systemd-resolved", 4_200_000, 3_900_000, "DNS"),
            ("ssh", 12_500_000, 9_800_000, "SSH"),
            ("apt", 142_000_000, 4_100_000, "HTTP"),
        ];
        for (app, bi, bo, proto) in sim_apps {
            self.apps.insert(
                app.into(),
                AppUsage {
                    app: app.into(),
                    bytes_in: bi,
                    bytes_out: bo,
                    blocked: false,
                    protocol: proto.into(),
                },
            );
            *self.traffic_types.entry(proto.into()).or_default() += bi + bo;
            self.total_in += bi;
            self.total_out += bo;
        }
        self.app_endpoints.insert("firefox".into(), vec!["34.117.237.239".into()]);
        self.app_endpoints.insert("code".into(), vec!["140.82.121.6".into()]);
        self.app_endpoints.insert("curl".into(), vec!["93.184.216.34".into()]);
        self.app_endpoints.insert("systemd-resolved".into(), vec!["1.1.1.1".into()]);
        self.app_endpoints.insert("ssh".into(), vec!["192.168.1.10".into()]);
        self.app_endpoints.insert("apt".into(), vec!["185.125.190.82".into()]);
        let sim_hosts = [
            ("cdn.mozilla.net", 142_000_000u64, 18_000_000u64, "HTTPS"),
            ("archive.ubuntu.com", 142_000_000, 4_100_000, "HTTP"),
            ("api.github.com", 48_000_000, 12_000_000, "HTTPS"),
            ("1.1.1.1", 4_200_000, 3_900_000, "DNS"),
            ("192.168.1.10", 12_500_000, 9_800_000, "SSH"),
        ];
        for (host, bi, bo, proto) in sim_hosts {
            self.hosts.insert(
                host.into(),
                HostUsage {
                    host: host.into(),
                    bytes_in: bi,
                    bytes_out: bo,
                    protocol: proto.into(),
                },
            );
        }
        for i in 0..90u64 {
            let ts = now.saturating_sub(90 - i);
            let bi = 150_000 + ((i * 73) % 450_000);
            let bo = 40_000 + ((i * 41) % 160_000);
            let pin = match i {
                12 => Some(1),
                31 => Some(13),
                52 => Some(9),
                71 => Some(12),
                _ => None,
            };
            let mut per_app = HashMap::new();
            per_app.insert("firefox".into(), (bi * 45) / 100);
            per_app.insert("apt".into(), (bi * 25) / 100);
            per_app.insert("code".into(), (bi * 15 + bo * 20) / 100);
            per_app.insert("curl".into(), (bi * 8 + bo * 10) / 100);
            per_app.insert("ssh".into(), (bo * 45) / 100);
            per_app.insert("systemd-resolved".into(), 4_000 + ((i * 97) % 12_000));
            self.timeline.push_back(TimePoint {
                ts,
                bytes_in: bi,
                bytes_out: bo,
                alert_event_id: pin,
                per_app,
            });
        }
        let dev_list = [
            ("192.168.1.1", "00:1a:2b:3c:4d:5e", "Gateway Router", "router.lan", true, false),
            ("192.168.1.22", "00:50:56:aa:bb:cc", "VMware Workstation", "dev-linux", true, false),
            ("192.168.1.48", "b8:27:eb:12:34:56", "Raspberry Pi Foundation", "pi-hole", true, true),
            ("192.168.1.77", "dc:a6:32:99:88:77", "Raspberry Pi Trading", "nas-backup", false, false),
        ];
        let enrich = userspace_enrich_enabled();
        let sdb = if enrich {
            self.storage_db_path
                .as_ref()
                .and_then(|p| SqliteDb::open_read_only(p).ok())
        } else {
            None
        };
        for (ip, mac, fallback_vendor, host, online, is_new) in dev_list {
            let vendor = sdb
                .as_ref()
                .and_then(|db| Enricher::new(db).lookup_vendor_by_mac(mac).ok().flatten())
                .unwrap_or_else(|| fallback_vendor.into());
            self.devices.insert(
                mac.into(),
                LanDevice {
                    ip: ip.into(),
                    mac: mac.into(),
                    vendor,
                    hostname: host.into(),
                    alias: String::new(),
                    online,
                    is_new,
                },
            );
        }
        self.push_alert(&AlertEvent::FirstNetworkActivity {
            app_path: "/usr/bin/firefox".into(),
            app_name: "firefox".into(),
            remote_address: "cdn.mozilla.net".into(),
            remote_port: 443,
        });
        self.push_alert(&AlertEvent::ThingsMonitor {
            action: ThingsAction::New,
            vendor: "Raspberry Pi Foundation".into(),
            ip_address: "192.168.1.48".into(),
            mac_address: "b8:27:eb:12:34:56".into(),
        });
        self.push_alert(&AlertEvent::DnsServerSettingsMonitor {
            interface_name: "eth0".into(),
            added_addresses: vec!["1.1.1.1".into()],
            removed_addresses: vec!["192.168.1.1".into()],
        });
        self.push_alert(&AlertEvent::SuspiciousHosts {
            level: ra_models::SuspiciousLevel::Medium,
            hostname: "unverified-cdn.example".into(),
            ip_address: "203.0.113.42".into(),
        });
    }

    pub fn tick(&mut self) {
        if self.paused {
            if !self.sim_mode {
                self.update_incognito_baseline();
            }
            return;
        }
        if self.incognito {
            if !self.sim_mode {
                self.update_incognito_baseline();
            }
            return;
        }
        if self.sim_mode {
            self.tick_sim();
        } else {
            self.tick_live();
        }
        self.check_data_plan_alerts();
        self.save_data_plan_config();
    }

    fn update_incognito_baseline(&mut self) {
        let (flows, _procs, devs, _used) = sample_live_flows_with_diag();
        let rx_sum: u64 = devs.iter().filter(|d| d.interface != "lo").map(|d| d.rx_bytes).sum();
        let tx_sum: u64 = devs.iter().filter(|d| d.interface != "lo").map(|d| d.tx_bytes).sum();
        self.last_rx_total = rx_sum;
        self.last_tx_total = tx_sum;
        let mut cur = HashMap::new();
        for f in flows {
            if f.kernel_counted {
                cur.insert(socket_key(&f), (f.bytes_in, f.bytes_out));
            }
        }
        self.last_socket_totals = cur;
        self.socket_baseline_ready = true;
    }

    fn tick_sim(&mut self) {
        let now = now_secs();
        let bi = 120_000 + ((now * 97) % 380_000);
        let bo = 35_000 + ((now * 53) % 140_000);
        self.total_in += bi;
        self.total_out += bo;
        if let Some(app) = self.apps.get_mut("firefox") {
            app.bytes_in += bi / 2;
            app.bytes_out += bo / 2;
        }
        if let Some(app) = self.apps.get_mut("code") {
            app.bytes_in += bi / 2;
            app.bytes_out += bo / 2;
        }
        let mut per_app = HashMap::new();
        per_app.insert("firefox".into(), (bi * 45) / 100);
        per_app.insert("apt".into(), (bi * 22) / 100);
        per_app.insert("code".into(), (bi * 16 + bo * 20) / 100);
        per_app.insert("curl".into(), (bi * 9 + bo * 10) / 100);
        per_app.insert("ssh".into(), (bo * 45) / 100);
        per_app.insert("systemd-resolved".into(), 4_000 + ((now * 59) % 14_000));
        self.push_timeline_sample(TimePoint {
            ts: now,
            bytes_in: bi,
            bytes_out: bo,
            alert_event_id: None,
            per_app,
        });
    }

    fn load_timeline_history(&mut self) {
        let Some(db) = &self.history_db else { return; };
        let now = now_secs();
        let since = now.saturating_sub(2_592_000); // 30 days
        let _ = db.prune_timeline_minutes(since as i64);
        if let Ok(rows) = db.load_timeline_minutes(since as i64) {
            for (ts, bytes_in, bytes_out, alert_event_id) in rows {
                self.timeline_1m.push_back(TimePoint {
                    ts,
                    bytes_in,
                    bytes_out,
                    alert_event_id,
                    per_app: HashMap::new(),
                });
            }
            while self.timeline_1m.len() > 43_200 {
                self.timeline_1m.pop_front();
            }
        }
    }

    fn push_timeline_sample(&mut self, point: TimePoint) {
        let bucket = point.ts / 60;
        if self.min_bucket_count > 0 && bucket != self.min_bucket_id {
            let b_ts = self.min_bucket_id * 60 + 30;
            let b_in = self.min_bucket_in / self.min_bucket_count;
            let b_out = self.min_bucket_out / self.min_bucket_count;
            let b_alert = self.min_bucket_alert;
            if let Some(db) = &self.history_db {
                let _ = db.upsert_timeline_minute(b_ts as i64, b_in, b_out, b_alert);
            }
            self.timeline_1m.push_back(TimePoint {
                ts: b_ts,
                bytes_in: b_in,
                bytes_out: b_out,
                alert_event_id: b_alert,
                per_app: HashMap::new(),
            });
            while self.timeline_1m.len() > 43_200 {
                self.timeline_1m.pop_front();
            }
            self.min_bucket_in = 0;
            self.min_bucket_out = 0;
            self.min_bucket_count = 0;
            self.min_bucket_alert = None;
        }
        self.min_bucket_id = bucket;
        self.min_bucket_in = self.min_bucket_in.saturating_add(point.bytes_in);
        self.min_bucket_out = self.min_bucket_out.saturating_add(point.bytes_out);
        self.min_bucket_count = self.min_bucket_count.saturating_add(1);
        if point.alert_event_id.is_some() {
            self.min_bucket_alert = point.alert_event_id;
        }
        self.timeline.push_back(point);
        while self.timeline.len() > 3600 {
            self.timeline.pop_front();
        }
    }

    fn tick_live(&mut self) {
        if self.bpf_error.is_some() {
            return;
        }
        let now = now_secs();
        let (mut flows, procs, devs, used_netlink) = sample_live_flows_with_diag();
        self.accounting_mode = if used_netlink {
            "netlink_sock_diag"
        } else {
            "netlink_route"
        };
        let rx_sum: u64 = devs.iter().filter(|d| d.interface != "lo").map(|d| d.rx_bytes).sum();
        let tx_sum: u64 = devs.iter().filter(|d| d.interface != "lo").map(|d| d.tx_bytes).sum();
        let d_in = if self.last_rx_total > 0 { rx_sum.saturating_sub(self.last_rx_total) } else { 0 };
        let d_out = if self.last_tx_total > 0 { tx_sum.saturating_sub(self.last_tx_total) } else { 0 };
        self.last_rx_total = rx_sum;
        self.last_tx_total = tx_sum;
        self.total_in += d_in;
        self.total_out += d_out;

        self.push_timeline_sample(TimePoint {
            ts: now,
            bytes_in: d_in,
            bytes_out: d_out,
            alert_event_id: None,
            per_app: HashMap::new(),
        });

        let enrich = userspace_enrich_enabled();
        let sdb = if enrich {
            self.storage_db_path
                .as_ref()
                .and_then(|p| SqliteDb::open_read_only(p).ok())
        } else {
            None
        };

        let mut new_alerts = Vec::new();
        for (pid, meta) in &procs {
            self.alert_engine.on_process_create(ProcessCreateEvent {
                pid: *pid,
                flag_0: 1,
                flag_1: 0,
                parent_pid: 0,
                creator_pid: 0,
                image_path: meta.exe.clone(),
                command_line: meta.cmdline.clone(),
            });
        }
        let mut cur_socket_totals: HashMap<String, (u64, u64)> = HashMap::new();
        for f in &mut flows {
            if f.kernel_counted {
                let key = socket_key(f);
                let prev = match self.last_socket_totals.get(&key).copied() {
                    Some(p) => p,
                    None if !self.socket_baseline_ready => (f.bytes_in, f.bytes_out),
                    None => (0, 0),
                };
                let di = f.bytes_in.saturating_sub(prev.0);
                let dout = f.bytes_out.saturating_sub(prev.1);
                cur_socket_totals.insert(key, (f.bytes_in, f.bytes_out));
                f.bytes_in = di;
                f.bytes_out = dout;
            }
        }
        self.last_socket_totals = cur_socket_totals;
        self.socket_baseline_ready = true;
        let mut tick_per_app: HashMap<String, u64> = HashMap::new();
        let mut fw_rules_dirty = false;
        for f in flows {
            // Sockets with no visible owning process (kernel sockets, TIME_WAIT/orphan
            // sockets, or processes hidden without root) must not appear as `pid:0`.
            if f.pid == 0 {
                continue;
            }
            let app_name = procs
                .get(&f.pid)
                .map(|m| friendly_app_name(f.pid, m))
                .unwrap_or_else(|| format!("pid:{}", f.pid));
            let app_low = app_name.to_lowercase();
            let is_fw_blocked = self.firewall.blocked_apps.iter().any(|b| b.to_lowercase() == app_low)
                || self.firewall.blocked_in_apps.iter().any(|b| b.to_lowercase() == app_low);
            if let Some(meta) = procs.get(&f.pid) {
                if let Some(cg) = &meta.cgroup_v2 {
                    let cgs = self.app_cgroups.entry(app_name.clone()).or_default();
                    if !cgs.contains(cg) {
                        cgs.push(cg.clone());
                        if is_fw_blocked {
                            fw_rules_dirty = true;
                        }
                    }
                }
            }
            if f.remote_ip != "127.0.0.1" && f.remote_ip != "::1" && f.remote_ip != "0.0.0.0" {
                let eps = self.app_endpoints.entry(app_name.clone()).or_default();
                if !eps.contains(&f.remote_ip) {
                    eps.push(f.remote_ip.clone());
                    if is_fw_blocked {
                        fw_rules_dirty = true;
                    }
                }
            }
            *tick_per_app.entry(app_name.clone()).or_default() += f.bytes_in + f.bytes_out;
            let proto = sdb
                .as_ref()
                .and_then(|db| Enricher::new(db).lookup_port(f.transport, f.remote_port).ok().flatten())
                .unwrap_or_else(|| match f.transport {
                    Transport::Tcp => format!("TCP/{}", f.remote_port),
                    Transport::Udp => format!("UDP/{}", f.remote_port),
                    Transport::Other(n) => format!("IP/{n}"),
                });
            let blocked = self.firewall.blocked_apps.contains(&app_name);
            let entry = self.apps.entry(app_name.clone()).or_insert(AppUsage {
                app: app_name.clone(),
                bytes_in: 0,
                bytes_out: 0,
                blocked,
                protocol: proto.clone(),
            });
            entry.bytes_in += f.bytes_in;
            entry.bytes_out += f.bytes_out;
            entry.blocked = blocked;
            if self.firewall.mode == FirewallMode::AskToConnect
                && !blocked
                && !self.pending_ask.contains(&app_name)
                && self.pending_ask.len() < 3
                && f.pid != 0
            {
                self.pending_ask.push(app_name.clone());
            }
            let h = self.hosts.entry(f.remote_ip.clone()).or_insert(HostUsage {
                host: f.remote_ip.clone(),
                bytes_in: 0,
                bytes_out: 0,
                protocol: proto.clone(),
            });
            h.bytes_in += f.bytes_in;
            h.bytes_out += f.bytes_out;
            *self.traffic_types.entry(proto).or_default() += f.bytes_in + f.bytes_out;
            new_alerts.extend(self.alert_engine.on_flow(&f));
        }

        if let Some(last) = self.timeline.back_mut() {
            last.per_app = tick_per_app;
        }
        if fw_rules_dirty || !self.firewall.blocked_apps.is_empty() || !self.firewall.blocked_in_apps.is_empty() {
            self.sync_firewall_rules_from_blocked_apps();
            if fw_rules_dirty && self.firewall.privileged {
                let _ = self.firewall.apply_rules();
            }
        }

        if enrich {
            // Userland-only signals (not available from the kernel): opt-in via
            // GRUSTWIRE_USERSPACE_ENRICH=1.
            for p in ["/etc/hosts", "/etc/resolv.conf", "/etc/nsswitch.conf"] {
                if let Some(h) = file_fingerprint_hash(Path::new(p)) {
                    if let Some(a) = self.alert_engine.check_system_file(p, h) {
                        new_alerts.push(a);
                    }
                }
            }
            if let Ok(rc) = fs::read_to_string("/etc/resolv.conf") {
                let dns = parse_resolv_conf_dns(&rc);
                if let Some(a) = self.alert_engine.check_dns("default", &dns) {
                    new_alerts.push(a);
                }
            }
        }
        let hw = sample_hardware_devices();
        new_alerts.extend(self.alert_engine.check_hardware(&hw));

        for arp in sample_arp_table() {
            let vendor = sdb
                .as_ref()
                .and_then(|db| Enricher::new(db).lookup_vendor_by_mac(&arp.mac).ok().flatten())
                .unwrap_or_else(|| "Unknown Vendor".into());
            let is_new = !self.devices.contains_key(&arp.mac);
            self.devices
                .entry(arp.mac.clone())
                .and_modify(|d| {
                    d.ip = arp.ip.clone();
                    d.online = true;
                })
                .or_insert(LanDevice {
                    ip: arp.ip.clone(),
                    mac: arp.mac.clone(),
                    vendor: vendor.clone(),
                    hostname: arp.ip.clone(),
                    alias: String::new(),
                    online: true,
                    is_new,
                });
            new_alerts.extend(self.alert_engine.check_arp_entry(&arp.ip, &arp.mac, &vendor));
        }

        for a in new_alerts {
            self.push_alert(&a);
        }
    }

    pub fn sync_firewall_rules_from_blocked_apps(&mut self) {
        let collect = |set: &std::collections::HashSet<String>,
                       app_cgroups: &HashMap<String, Vec<String>>,
                       app_endpoints: &HashMap<String, Vec<String>>|
         -> (Vec<String>, Vec<String>) {
            let mut cgroups: Vec<String> = Vec::new();
            let mut ips: Vec<String> = Vec::new();
            for app in set {
                let app_low = app.to_lowercase();
                let mut matched_valid_cg = false;
                for (k, cgs) in app_cgroups {
                    if k.to_lowercase() == app_low {
                        for cg in cgs {
                            if ra_linux::format_nft_cgroup_rule(cg).is_some() {
                                matched_valid_cg = true;
                                if !cgroups.contains(cg) {
                                    cgroups.push(cg.clone());
                                }
                            }
                        }
                    }
                }
                if !matched_valid_cg {
                    // Fallback: inspect live running processes' cgroupv2 for this blocked app
                    // (handles apps started before GrustWire or loaded from data_plan.conf).
                    for cg in discover_cgroups_for_app(&app_low) {
                        if ra_linux::format_nft_cgroup_rule(&cg).is_some() {
                            matched_valid_cg = true;
                            if !cgroups.contains(&cg) {
                                cgroups.push(cg);
                            }
                        }
                    }
                }
                if matched_valid_cg {
                    continue;
                }
                for (k, eps) in app_endpoints {
                    if k.to_lowercase() == app_low {
                        for ip in eps {
                            if !ips.contains(ip) {
                                ips.push(ip.clone());
                            }
                        }
                    }
                }
            }
            cgroups.sort();
            ips.sort();
            (cgroups, ips)
        };
        let (out_cgroups, out_ips) = collect(&self.firewall.blocked_apps, &self.app_cgroups, &self.app_endpoints);
        let (in_cgroups, in_ips) = collect(&self.firewall.blocked_in_apps, &self.app_cgroups, &self.app_endpoints);
        self.firewall.blocked_cgroups = out_cgroups;
        self.firewall.blocked_ips = out_ips;
        self.firewall.blocked_in_cgroups = in_cgroups;
        self.firewall.blocked_in_ips = in_ips;
        self.firewall.blocked_ports.clear();

        // Kernel-direct eBPF per-tgid enforcement (blocks TCP/UDP/QUIC, IPv4/IPv6,
        // existing keep-alive sockets, shared session cgroups, and local proxies like 127.0.0.1:2499).
        let mut tgid_flags: HashMap<u32, u8> = HashMap::new();
        for app in &self.firewall.blocked_apps {
            let app_low = app.to_lowercase();
            for pid in discover_pids_for_app(&app_low) {
                *tgid_flags.entry(pid).or_insert(0) |= 0x01; // OUT
            }
        }
        for app in &self.firewall.blocked_in_apps {
            let app_low = app.to_lowercase();
            for pid in discover_pids_for_app(&app_low) {
                *tgid_flags.entry(pid).or_insert(0) |= 0x02; // IN
            }
        }
        let entries: Vec<(u32, u8)> = tgid_flags.into_iter().collect();
        if self.firewall.privileged {
            match ra_linux::bpf_set_blocked_tgids(&entries) {
                Ok(n) => self.firewall.bpf_blocked_count = n,
                Err(_) => self.firewall.bpf_blocked_count = 0,
            }
        } else {
            self.firewall.bpf_blocked_count = entries.len();
        }
    }

    pub fn clear_history(&mut self) {
        self.total_in = 0;
        self.total_out = 0;
        self.timeline.clear();
        self.timeline_1m.clear();
        if let Some(db) = &self.history_db {
            let _ = db.clear_timeline_minutes();
        }
        self.min_bucket_id = 0;
        self.min_bucket_in = 0;
        self.min_bucket_out = 0;
        self.min_bucket_count = 0;
        self.min_bucket_alert = None;
        self.apps.clear();
        self.hosts.clear();
        self.traffic_types.clear();
        self.alerts.clear();
        self.data_plan_75_alerted = false;
        self.data_plan_100_alerted = false;
        self.app_limit_alerted.clear();
        self.save_data_plan_config();
    }

    pub fn set_data_plan_limit(&mut self, limit_bytes: u64) {
        self.data_plan_limit = limit_bytes;
        self.data_plan_75_alerted = false;
        self.data_plan_100_alerted = false;
        self.check_data_plan_alerts();
        self.save_data_plan_config();
    }

    pub fn set_app_data_limit(&mut self, app: &str, limit_bytes: u64) {
        if limit_bytes == 0 {
            self.app_data_limits.remove(app);
        } else {
            self.app_data_limits.insert(app.to_string(), limit_bytes);
        }
        self.app_limit_alerted.remove(app);
        self.check_data_plan_alerts();
        self.save_data_plan_config();
    }

    pub fn reset_data_usage(&mut self) {
        self.total_in = 0;
        self.total_out = 0;
        for app in self.apps.values_mut() {
            app.bytes_in = 0;
            app.bytes_out = 0;
        }
        self.data_plan_75_alerted = false;
        self.data_plan_100_alerted = false;
        self.app_limit_alerted.clear();
        self.save_data_plan_config();
    }

    fn check_data_plan_alerts(&mut self) {
        let used = self.total_in.saturating_add(self.total_out);
        let limit = self.data_plan_limit;
        if limit > 0 {
            if !self.data_plan_100_alerted && used >= limit {
                self.data_plan_100_alerted = true;
                self.push_alert(&AlertEvent::DataPlan {
                    alert_type: ra_models::DataPlanAlertType::LimitOver100,
                    traffic_limit: limit,
                    exclude_local: false,
                });
            } else if !self.data_plan_75_alerted && used.saturating_mul(100) >= limit.saturating_mul(75) {
                self.data_plan_75_alerted = true;
                self.push_alert(&AlertEvent::DataPlan {
                    alert_type: ra_models::DataPlanAlertType::LimitUsed75,
                    traffic_limit: limit,
                    exclude_local: false,
                });
            }
        }

        let mut updates: Vec<(String, (bool, bool), String)> = Vec::new();
        for (app, usage) in &self.apps {
            let Some(&app_limit) = self.app_data_limits.get(app) else { continue };
            if app_limit == 0 {
                continue;
            }
            let app_used = usage.bytes_in.saturating_add(usage.bytes_out);
            let (mut a75, mut a100) = self.app_limit_alerted.get(app).copied().unwrap_or((false, false));
            if !a100 && app_used >= app_limit {
                a100 = true;
                updates.push((
                    app.clone(),
                    (a75, a100),
                    format!("Per-app data limit reached for {app}: {app_used} B / {app_limit} B"),
                ));
            } else if !a75 && app_used.saturating_mul(100) >= app_limit.saturating_mul(75) {
                a75 = true;
                updates.push((
                    app.clone(),
                    (a75, a100),
                    format!("Per-app data usage at 75% for {app}: {app_used} B / {app_limit} B"),
                ));
            }
        }
        for (app, flags, msg) in updates {
            self.app_limit_alerted.insert(app, flags);
            self.push_alert_stored(7, "medium", msg);
        }
    }

    fn load_data_plan_config(&mut self) {
        let Some(path) = self.config_path.clone() else { return };
        let Ok(content) = fs::read_to_string(&path) else { return };
        for line in content.lines() {
            if let Some((key, val)) = line.split_once('=') {
                match key {
                    "total_limit" => {
                        if let Ok(v) = val.trim().parse::<u64>() {
                            self.data_plan_limit = v;
                        }
                    }
                    "total_in" => {
                        if let Ok(v) = val.trim().parse::<u64>() {
                            self.total_in = v;
                        }
                    }
                    "total_out" => {
                        if let Ok(v) = val.trim().parse::<u64>() {
                            self.total_out = v;
                        }
                    }
                    _ => {}
                }
                continue;
            }
            let parts: Vec<&str> = line.split('\t').collect();
            match parts.first().copied() {
                Some("limit") if parts.len() >= 3 => {
                    if let Ok(limit) = parts[2].parse::<u64>() {
                        if limit > 0 {
                            self.app_data_limits.insert(normalize_app_name(parts[1]), limit);
                        }
                    }
                }
                Some("usage") if parts.len() >= 5 => {
                    let bytes_in = parts[2].parse::<u64>().unwrap_or(0);
                    let bytes_out = parts[3].parse::<u64>().unwrap_or(0);
                    let name = normalize_app_name(parts[1]);
                    let entry = self.apps.entry(name.clone()).or_insert(AppUsage {
                        app: name,
                        bytes_in: 0,
                        bytes_out: 0,
                        blocked: false,
                        protocol: parts[4].to_string(),
                    });
                    entry.bytes_in = entry.bytes_in.saturating_add(bytes_in);
                    entry.bytes_out = entry.bytes_out.saturating_add(bytes_out);
                }
                _ => {}
            }
        }
    }

    fn save_data_plan_config(&self) {
        let Some(path) = &self.config_path else { return };
        if let Some(parent) = path.parent() {
            let _ = fs::create_dir_all(parent);
            fix_pkexec_owner(parent);
        }
        let clean = |s: &str| s.replace(['\t', '\n', '\r'], " ");
        let mut out = String::new();
        out.push_str(&format!("total_limit={}\n", self.data_plan_limit));
        out.push_str(&format!("total_in={}\n", self.total_in));
        out.push_str(&format!("total_out={}\n", self.total_out));
        for (app, limit) in &self.app_data_limits {
            out.push_str(&format!("limit\t{}\t{}\n", clean(app), limit));
        }
        for a in self.apps.values() {
            out.push_str(&format!(
                "usage\t{}\t{}\t{}\t{}\n",
                clean(&a.app),
                a.bytes_in,
                a.bytes_out,
                clean(&a.protocol)
            ));
        }
        if fs::write(path, out).is_ok() {
            fix_pkexec_owner(path);
        }
    }

    pub fn unread_alert_count(&self) -> usize {
        self.alerts.iter().filter(|a| !a.read).count()
    }

    pub fn mark_all_read(&mut self) {
        for a in &mut self.alerts {
            a.read = true;
        }
    }

    pub fn to_status_json(&self) -> String {
        let mut bin: Vec<String> = self.firewall.blocked_in_apps.iter().cloned().collect();
        bin.sort();
        let mut bout: Vec<String> = self.firewall.blocked_apps.iter().cloned().collect();
        bout.sort();
        format!(
            "{{\"sim_mode\":{},\"bpf_ready\":{},\"bpf_error\":\"{}\",\"running\":{},\"incognito\":{},\"snooze\":{},\"paused\":{},\"accounting_mode\":\"{}\",\"total_in\":{},\"total_out\":{},\"data_plan_limit\":{},\"unread_alerts\":{},\"app_count\":{},\"device_count\":{},\"firewall_mode\":\"{}\",\"firewall_privileged\":{},\"firewall_status\":\"{}\",\"nft_preview\":\"{}\",\"pending_ask\":{},\"blocked_in_apps\":{},\"blocked_out_apps\":{}}}",
            self.sim_mode,
            self.sim_mode || self.bpf_error.is_none(),
            esc(self.bpf_error.as_deref().unwrap_or("")),
            self.running,
            self.incognito,
            self.snooze_alerts,
            self.paused,
            self.accounting_mode,
            self.total_in,
            self.total_out,
            self.data_plan_limit,
            self.unread_alert_count(),
            self.apps.len(),
            self.devices.len(),
            self.firewall.mode.as_str(),
            self.firewall.privileged,
            esc(&self.firewall.status_message),
            esc(&self.firewall.preview_nft_ruleset()),
            json_str_array(&self.pending_ask),
            json_str_array(&bin),
            json_str_array(&bout)
        )
    }

    pub fn to_timeline_json(&self, range_secs: u64) -> String {
        let now = now_secs();
        let cutoff = now.saturating_sub(range_secs);
        let raw: Vec<&TimePoint> = if range_secs > 3600 {
            let mut merged: Vec<&TimePoint> = self
                .timeline_1m
                .iter()
                .filter(|p| p.ts >= cutoff)
                .collect();
            let last_min_ts = merged.last().map(|p| p.ts).unwrap_or(0);
            for p in self.timeline.iter().filter(|p| p.ts >= cutoff && p.ts > last_min_ts) {
                merged.push(p);
            }
            merged
        } else {
            self.timeline
                .iter()
                .filter(|p| range_secs == 0 || p.ts >= cutoff)
                .collect()
        };

        let max_points = 240usize;
        let items: Vec<String> = if raw.len() <= max_points {
            raw.into_iter()
                .map(|p| {
                    let pin = p
                        .alert_event_id
                        .map(|id| id.to_string())
                        .unwrap_or_else(|| "null".into());
                    let app_entries: Vec<String> = p
                        .per_app
                        .iter()
                        .map(|(k, v)| format!("\"{}\":{}", esc(k), v))
                        .collect();
                    format!(
                        "{{\"ts\":{},\"in\":{},\"out\":{},\"alert\":{},\"apps\":{{{}}}}}",
                        p.ts,
                        p.bytes_in,
                        p.bytes_out,
                        pin,
                        app_entries.join(",")
                    )
                })
                .collect()
        } else {
            let chunk = (raw.len() + max_points - 1) / max_points;
            raw.chunks(chunk)
                .map(|c| {
                    let ts = c.last().map(|p| p.ts).unwrap_or(now);
                    let bytes_in = c.iter().map(|p| p.bytes_in).max().unwrap_or(0);
                    let bytes_out = c.iter().map(|p| p.bytes_out).max().unwrap_or(0);
                    let pin = c
                        .iter()
                        .rev()
                        .find_map(|p| p.alert_event_id)
                        .map(|id| id.to_string())
                        .unwrap_or_else(|| "null".into());
                    format!(
                        "{{\"ts\":{},\"in\":{},\"out\":{},\"alert\":{},\"apps\":{{}}}}",
                        ts, bytes_in, bytes_out, pin
                    )
                })
                .collect()
        };
        format!("[{}]", items.join(","))
    }

    pub fn to_apps_json(&self) -> String {
        let mut list: Vec<&AppUsage> = self.apps.values().collect();
        list.sort_by(|a, b| (b.bytes_in + b.bytes_out).cmp(&(a.bytes_in + a.bytes_out)));
        let items: Vec<String> = list
            .into_iter()
            .map(|a| {
                format!(
                    "{{\"app\":\"{}\",\"in\":{},\"out\":{},\"blocked\":{},\"protocol\":\"{}\",\"limit\":{}}}",
                    esc(&a.app),
                    a.bytes_in,
                    a.bytes_out,
                    a.blocked,
                    esc(&a.protocol),
                    self.app_data_limits.get(&a.app).copied().unwrap_or(0)
                )
            })
            .collect();
        format!("[{}]", items.join(","))
    }

    pub fn to_hosts_json(&self) -> String {
        let mut list: Vec<&HostUsage> = self.hosts.values().collect();
        list.sort_by(|a, b| (b.bytes_in + b.bytes_out).cmp(&(a.bytes_in + a.bytes_out)));
        let items: Vec<String> = list
            .into_iter()
            .map(|h| {
                format!(
                    "{{\"host\":\"{}\",\"in\":{},\"out\":{},\"protocol\":\"{}\"}}",
                    esc(&h.host),
                    h.bytes_in,
                    h.bytes_out,
                    esc(&h.protocol)
                )
            })
            .collect();
        format!("[{}]", items.join(","))
    }

    pub fn to_traffic_json(&self) -> String {
        let mut list: Vec<(&String, &u64)> = self.traffic_types.iter().collect();
        list.sort_by(|a, b| b.1.cmp(a.1));
        let items: Vec<String> = list
            .into_iter()
            .map(|(k, v)| format!("{{\"type\":\"{}\",\"bytes\":{}}}", esc(k), v))
            .collect();
        format!("[{}]", items.join(","))
    }

    pub fn to_alerts_json(&self, filter_event_id: u16) -> String {
        let items: Vec<String> = self
            .alerts
            .iter()
            .rev()
            .filter(|a| filter_event_id == 0 || a.event_id == filter_event_id)
            .map(|a| {
                format!(
                    "{{\"id\":{},\"ts\":{},\"event_id\":{},\"severity\":\"{}\",\"summary\":\"{}\",\"read\":{}}}",
                    a.id,
                    a.ts,
                    a.event_id,
                    a.severity,
                    esc(&a.summary),
                    a.read
                )
            })
            .collect();
        format!("[{}]", items.join(","))
    }

    pub fn to_things_json(&self) -> String {
        let mut list: Vec<&LanDevice> = self.devices.values().collect();
        list.sort_by(|a, b| a.ip.cmp(&b.ip));
        let items: Vec<String> = list
            .into_iter()
            .map(|d| {
                format!(
                    "{{\"ip\":\"{}\",\"mac\":\"{}\",\"vendor\":\"{}\",\"hostname\":\"{}\",\"alias\":\"{}\",\"online\":{},\"is_new\":{}}}",
                    esc(&d.ip),
                    esc(&d.mac),
                    esc(&d.vendor),
                    esc(&d.hostname),
                    esc(&d.alias),
                    d.online,
                    d.is_new
                )
            })
            .collect();
        format!("[{}]", items.join(","))
    }
}

pub struct Engine {
    pub state: Arc<Mutex<EngineState>>,
}

impl Engine {
    pub fn new(sim_mode: bool, storage_db_path: Option<PathBuf>) -> Self {
        Self {
            state: Arc::new(Mutex::new(EngineState::new(sim_mode, storage_db_path))),
        }
    }

    pub fn start(&self) {
        let st = Arc::clone(&self.state);
        if let Ok(mut g) = st.lock() {
            if g.running {
                return;
            }
            g.running = true;
        }
        thread::spawn(move || loop {
            thread::sleep(Duration::from_secs(1));
            let Ok(mut g) = st.lock() else { break };
            if !g.running {
                break;
            }
            g.tick();
        });
    }

    pub fn stop(&self) {
        if let Ok(mut g) = self.state.lock() {
            g.running = false;
        }
    }

    /// Starts a Unix Domain Socket IPC server responding to line-delimited commands.
    pub fn start_ipc_server(&self, sock_path: PathBuf) -> Result<(), String> {
        let _ = fs::remove_file(&sock_path);
        let listener = UnixListener::bind(&sock_path).map_err(|e| e.to_string())?;
        let st = Arc::clone(&self.state);
        thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let st2 = Arc::clone(&st);
                thread::spawn(move || handle_ipc_client(stream, st2));
            }
        });
        Ok(())
    }
}

fn handle_ipc_client(stream: UnixStream, st: Arc<Mutex<EngineState>>) {
    let Ok(clone) = stream.try_clone() else { return };
    let mut reader = BufReader::new(stream);
    let mut writer = clone;
    let mut line = String::new();
    if reader.read_line(&mut line).is_ok() {
        let cmd = line.trim();
        let resp = if let Ok(g) = st.lock() {
            match cmd {
                "status" => g.to_status_json(),
                "flows" | "apps" => g.to_apps_json(),
                "hosts" => g.to_hosts_json(),
                "traffic" => g.to_traffic_json(),
                "alerts" => g.to_alerts_json(0),
                "things" => g.to_things_json(),
                "firewall" => format!(
                    "{{\"mode\":\"{}\",\"privileged\":{},\"status\":\"{}\"}}",
                    g.firewall.mode.as_str(),
                    g.firewall.privileged,
                    esc(&g.firewall.status_message)
                ),
                _ => "{\"error\":\"unknown command\"}".into(),
            }
        } else {
            "{\"error\":\"lock failed\"}".into()
        };
        let _ = writeln!(writer, "{resp}");
    }
}

pub fn default_socket_path() -> PathBuf {
    if let Ok(dir) = std::env::var("XDG_RUNTIME_DIR") {
        PathBuf::from(dir).join("rust-anything.sock")
    } else {
        PathBuf::from("/tmp/rust-anything.sock")
    }
}

fn history_db_path() -> Option<PathBuf> {
    let cfg = data_plan_config_path()?;
    Some(cfg.parent()?.join("history.db"))
}

fn open_history_db(sim_mode: bool) -> Result<SqliteDb, ra_storage::StorageError> {
    let db = if sim_mode {
        SqliteDb::open_in_memory()?
    } else if let Some(path) = history_db_path() {
        if let Some(parent) = path.parent() {
            let _ = fs::create_dir_all(parent);
            fix_pkexec_owner(parent);
        }
        match SqliteDb::open_read_write(&path) {
            Ok(d) => {
                fix_pkexec_owner(&path);
                d
            }
            Err(_) => SqliteDb::open_in_memory()?,
        }
    } else {
        SqliteDb::open_in_memory()?
    };
    db.init_runtime_schema()?;
    Ok(db)
}

fn fix_pkexec_owner(path: &Path) {
    extern "C" {
        fn geteuid() -> u32;
        fn chown(path: *const i8, owner: u32, group: u32) -> i32;
    }
    use std::os::unix::ffi::OsStrExt;
    if unsafe { geteuid() } != 0 {
        return;
    }
    let Some(uid) = std::env::var("PKEXEC_UID").ok().and_then(|v| v.parse::<u32>().ok()) else {
        return;
    };
    if let Ok(c_path) = std::ffi::CString::new(path.as_os_str().as_bytes()) {
        unsafe {
            chown(c_path.as_ptr(), uid, u32::MAX);
        }
    }
}

fn normalize_app_name(raw: &str) -> String {
    let c = raw.trim();
    if c.eq_ignore_ascii_case("Socket Thread") || c.starts_with("GeckoMain") {
        return "firefox".to_string();
    }
    if c.eq_ignore_ascii_case("Chrome_ChildIOT") || c.eq_ignore_ascii_case("Chrome_IOThread") {
        return "chromium".to_string();
    }
    if c.contains("CSteamEngin") || c.starts_with("steamerrorrepor") || c == "CGamepadAPITask" {
        return "steam".to_string();
    }
    if c == "systemd-resolve" {
        return "systemd-resolved".to_string();
    }
    if c == "git-remote-http" {
        return "git-remote-https".to_string();
    }
    c.to_string()
}

fn friendly_app_name(pid: u64, meta: &ra_linux::ProcessMeta) -> String {
    // 1. Prefer real executable basename captured by eBPF sched_process_exec
    if !meta.exe.is_empty() {
        if let Some(base) = Path::new(&meta.exe).file_name().and_then(|s| s.to_str()) {
            let trimmed = base.trim();
            if !trimmed.is_empty() && trimmed != "sh" && trimmed != "bash" {
                return trimmed.to_string();
            }
        }
    }
    // 2. For processes started before eBPF attached, resolve only the binary name via /proc/<tgid>/exe
    //    (traffic/socket accounting remains strictly kernel-native eBPF + netlink).
    if pid > 0 {
        if let Ok(target) = fs::read_link(format!("/proc/{pid}/exe")) {
            let raw = target.to_string_lossy();
            let clean = raw.strip_suffix(" (deleted)").unwrap_or(&raw);
            if let Some(base) = Path::new(clean).file_name().and_then(|s| s.to_str()) {
                let trimmed = base.trim();
                if !trimmed.is_empty() && trimmed != "sh" && trimmed != "bash" {
                    return trimmed.to_string();
                }
            }
        }
    }
    // 3. Try extracting systemd app/service name from cgroupv2 path (cgroupfs)
    if let Some(cg) = &meta.cgroup_v2 {
        if let Some(last) = cg.rsplit('/').next() {
            if let Some(name) = last.strip_suffix(".service") {
                if !name.is_empty() {
                    return name.to_string();
                }
            }
            if let Some(rest) = last.strip_prefix("app-").and_then(|s| s.strip_suffix(".scope")) {
                // Strip trailing random/PID suffix like "firefox-12345" or "brave@abc123"
                let clean = rest.split('@').next().unwrap_or(rest);
                let clean = if let Some((prefix, tail)) = clean.rsplit_once('-') {
                    if !tail.is_empty() && tail.chars().all(|c| c.is_ascii_hexdigit() || c == '_') {
                        prefix
                    } else {
                        clean
                    }
                } else {
                    clean
                };
                if !clean.is_empty() {
                    return clean.to_string();
                }
            }
        }
    }
    // 3. Fallback to comm, normalizing well-known truncated/internal thread names
    let c = meta.comm.trim();
    if !c.is_empty() {
        normalize_app_name(c)
    } else {
        meta.exe.clone()
    }
}

fn matches_app_name(candidate: &str, app_low: &str) -> bool {
    let cand = candidate.trim().to_lowercase();
    if cand.is_empty() || app_low.is_empty() {
        return false;
    }
    if cand == app_low || normalize_app_name(&cand).to_lowercase() == app_low {
        return true;
    }
    // Handle distro binary variants (e.g. firefox-bin, firefox-esr, brave-browser, code-oss)
    if app_low.len() >= 3 {
        if cand == format!("{app_low}-bin")
            || cand == format!("{app_low}-esr")
            || cand == format!("{app_low}-browser")
            || cand.starts_with(&format!("{app_low}-"))
        {
            return true;
        }
    }
    false
}

fn discover_pids_for_app(app_low: &str) -> Vec<u32> {
    let mut found = Vec::new();
    let Ok(rd) = fs::read_dir("/proc") else { return found };
    for entry in rd.flatten() {
        let name = entry.file_name();
        let pid_str = name.to_string_lossy();
        if !pid_str.bytes().all(|b| b.is_ascii_digit()) {
            continue;
        }
        let Ok(pid) = pid_str.parse::<u32>() else { continue };
        let proc_dir = entry.path();
        let mut matched = false;
        if let Ok(target) = fs::read_link(proc_dir.join("exe")) {
            let raw = target.to_string_lossy();
            let clean = raw.strip_suffix(" (deleted)").unwrap_or(&raw);
            if let Some(base) = Path::new(clean).file_name().and_then(|s| s.to_str()) {
                if matches_app_name(base, app_low) {
                    matched = true;
                }
            }
        }
        if !matched {
            if let Ok(comm) = fs::read_to_string(proc_dir.join("comm")) {
                if matches_app_name(&comm, app_low) {
                    matched = true;
                }
            }
        }
        if matched && !found.contains(&pid) {
            found.push(pid);
        }
    }
    found
}

fn discover_cgroups_for_app(app_low: &str) -> Vec<String> {
    let mut found = Vec::new();
    for pid in discover_pids_for_app(app_low) {
        let Ok(cg_text) = fs::read_to_string(format!("/proc/{pid}/cgroup")) else { continue };
        for line in cg_text.lines() {
            if let Some(rel) = line.strip_prefix("0::") {
                let rel = rel.trim().trim_start_matches('/').to_string();
                if !rel.is_empty() && !found.contains(&rel) {
                    found.push(rel);
                }
            }
        }
    }
    found
}

fn socket_key(f: &FlowRecord) -> String {
    format!(
        "{}:{}|{}:{}|{:?}",
        f.local_ip, f.local_port, f.remote_ip, f.remote_port, f.transport
    )
}

fn data_plan_config_path() -> Option<PathBuf> {
    if let Ok(p) = std::env::var("GRUSTWIRE_DATA_PLAN_CONFIG") {
        if !p.is_empty() {
            return Some(PathBuf::from(p));
        }
    }
    let base = std::env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config")))?;
    Some(base.join("GrustWire").join("data_plan.conf"))
}

fn userspace_enrich_enabled() -> bool {
    std::env::var("GRUSTWIRE_USERSPACE_ENRICH")
        .map(|v| matches!(v.to_ascii_lowercase().as_str(), "1" | "true" | "yes" | "on"))
        .unwrap_or(false)
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn format_alert_summary(ev: &AlertEvent) -> String {
    match ev {
        AlertEvent::FirstNetworkActivity { app_name, remote_address, remote_port, .. } => {
            format!("{app_name} made its first connection to {remote_address}:{remote_port}")
        }
        AlertEvent::SystemFileMonitor { file_path } => format!("System file changed: {file_path}"),
        AlertEvent::HardwareMonitor { device_name, .. } => format!("Hardware device changed: {device_name}"),
        AlertEvent::AppInfoChanged { app_name, .. } => format!("Application binary changed: {app_name}"),
        AlertEvent::AwayReport { idle_start, idle_stop } => format!("Idle from {idle_start} to {idle_stop}"),
        AlertEvent::ArpTableMonitor { ip_address, mac_address, old_mac_address } => {
            format!("ARP changed for {ip_address}: {old_mac_address} -> {mac_address}")
        }
        AlertEvent::DataPlan { traffic_limit, .. } => format!("Data plan threshold reached (limit {traffic_limit} B)"),
        AlertEvent::ProxySettingsMonitor { proxy_server, .. } => format!("Proxy changed: {proxy_server}"),
        AlertEvent::DnsServerSettingsMonitor { interface_name, added_addresses, .. } => {
            format!("DNS changed on {interface_name}: added {}", added_addresses.join(", "))
        }
        AlertEvent::InternetAccessMonitor { connected } => {
            if *connected { "Internet access restored".into() } else { "Internet access lost".into() }
        }
        AlertEvent::GwClientsMonitor { connected, hostname, .. } => {
            format!("Remote client {hostname} connected={connected}")
        }
        AlertEvent::SuspiciousHosts { hostname, ip_address, .. } => {
            format!("Suspicious host: {hostname} ({ip_address})")
        }
        AlertEvent::ThingsMonitor { vendor, ip_address, mac_address, .. } => {
            format!("New LAN device: {vendor} ({ip_address} / {mac_address})")
        }
        AlertEvent::WlanMonitor { ssid, .. } => format!("Unsecured Wi-Fi network: {ssid}"),
        AlertEvent::VirusTotalReport { url } => format!("Reputation report ready: {url}"),
        AlertEvent::UserSessionsMonitor { user, ip_address, .. } => {
            format!("User session event: {user} ({ip_address})")
        }
    }
}

fn esc(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
        .replace('\r', "")
}

fn json_str_array(items: &[String]) -> String {
    let parts: Vec<String> = items.iter().map(|s| format!("\"{}\"", esc(s))).collect();
    format!("[{}]", parts.join(","))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn data_plan_config_persists_and_incognito_pauses_tick() {
        let path = std::env::temp_dir().join(format!("grustwire-dp-{}.conf", std::process::id()));
        let _ = fs::remove_file(&path);
        let mut st = EngineState::new(true, None);
        st.config_path = Some(path.clone());
        st.set_data_plan_limit(4096);
        st.set_app_data_limit("firefox", 100);
        st.total_in = 111;
        st.total_out = 222;
        st.save_data_plan_config();

        let mut st2 = EngineState::new(true, None);
        st2.config_path = Some(path.clone());
        st2.load_data_plan_config();
        assert_eq!(st2.data_plan_limit, 4096);
        assert_eq!(st2.total_in, 111);
        assert_eq!(st2.total_out, 222);
        assert_eq!(st2.app_data_limits.get("firefox"), Some(&100));

        st.incognito = true;
        let before = st.total_in;
        st.tick();
        assert_eq!(st.total_in, before);
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn data_plan_limits_and_reset_work() {
        let mut st = EngineState::new(true, None);
        st.set_data_plan_limit(5000);
        st.set_app_data_limit("firefox", 100);
        let apps = st.to_apps_json();
        assert!(apps.contains("\"limit\":100"));
        assert_eq!(st.data_plan_limit, 5000);
        st.reset_data_usage();
        assert_eq!(st.total_in, 0);
        assert_eq!(st.total_out, 0);
        assert!(st.apps.values().all(|a| a.bytes_in == 0 && a.bytes_out == 0));
        st.set_app_data_limit("firefox", 0);
        assert!(!st.to_apps_json().contains("\"limit\":100"));
    }

    #[test]
    fn unix_socket_ipc_responds_with_status_and_alerts() {
        let eng = Engine::new(true, None);
        let sock = PathBuf::from(format!("/tmp/ra-ipc-test-{}.sock", std::process::id()));
        eng.start_ipc_server(sock.clone()).unwrap();
        thread::sleep(Duration::from_millis(50));

        let mut stream = UnixStream::connect(&sock).unwrap();
        writeln!(stream, "status").unwrap();
        let mut resp = String::new();
        BufReader::new(stream).read_line(&mut resp).unwrap();
        assert!(resp.contains("\"sim_mode\":true"));
        assert!(resp.contains("\"unread_alerts\":"));

        let _ = fs::remove_file(&sock);
    }
}
