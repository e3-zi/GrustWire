//! Alert engine covering all 16 GrustWire alert event types.

use ra_models::{
    AlertEvent, AppInfoChangeType, DataPlanAlertType, FlowRecord, HardwareAction,
    ProcessCreateEvent, SuspiciousLevel, ThingsAction, UserSessionAction,
};
use std::collections::{HashMap, HashSet};

#[derive(Debug, Default)]
pub struct AlertEngine {
    seen_apps: HashSet<String>,
    processes: HashMap<u64, ProcessCreateEvent>,
    sys_file_hashes: HashMap<String, u64>,
    hardware_devices: HashSet<String>,
    app_hashes: HashMap<String, u64>,
    arp_table: HashMap<String, String>,
    known_devices: HashSet<String>,
    dns_servers: Vec<String>,
    proxy_server: String,
    internet_connected: Option<bool>,
    data_plan_limit: Option<u64>,
    total_bytes: u64,
    alerted_75: bool,
    alerted_100: bool,
    pub snoozed: bool,
}

impl AlertEngine {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_data_plan_limit(mut self, limit_bytes: u64) -> Self {
        self.data_plan_limit = Some(limit_bytes);
        self
    }

    pub fn on_process_create(&mut self, ev: ProcessCreateEvent) {
        self.processes.insert(ev.pid, ev);
    }

    pub fn on_process_exit(&mut self, pid: u64) {
        self.processes.remove(&pid);
    }

    /// Event #1 (`FirstNetworkActivity`) + Event #7 (`DataPlan`).
    pub fn on_flow(&mut self, flow: &FlowRecord) -> Vec<AlertEvent> {
        let mut alerts = Vec::new();
        let (app_path, app_name) = self
            .processes
            .get(&flow.pid)
            .map(|p| {
                let name = p
                    .image_path
                    .rsplit(['\\', '/'])
                    .next()
                    .unwrap_or(&p.image_path)
                    .to_string();
                (p.image_path.clone(), name)
            })
            .unwrap_or_else(|| (format!("pid:{}", flow.pid), format!("pid:{}", flow.pid)));

        if self.seen_apps.insert(app_path.clone()) {
            alerts.push(AlertEvent::FirstNetworkActivity {
                app_path,
                app_name,
                remote_address: flow.remote_ip.clone(),
                remote_port: flow.remote_port,
            });
        }

        self.total_bytes = self
            .total_bytes
            .saturating_add(flow.bytes_in)
            .saturating_add(flow.bytes_out);

        if let Some(limit) = self.data_plan_limit {
            if limit > 0 {
                if !self.alerted_100 && self.total_bytes >= limit {
                    self.alerted_100 = true;
                    alerts.push(AlertEvent::DataPlan {
                        alert_type: DataPlanAlertType::LimitOver100,
                        traffic_limit: limit,
                        exclude_local: false,
                    });
                } else if !self.alerted_75
                    && self.total_bytes.saturating_mul(100) >= limit.saturating_mul(75)
                {
                    self.alerted_75 = true;
                    alerts.push(AlertEvent::DataPlan {
                        alert_type: DataPlanAlertType::LimitUsed75,
                        traffic_limit: limit,
                        exclude_local: false,
                    });
                }
            }
        }
        self.filter_snooze(alerts)
    }

    /// Event #2 (`SystemFileMonitor`).
    pub fn check_system_file(&mut self, path: &str, hash: u64) -> Option<AlertEvent> {
        let prev = self.sys_file_hashes.insert(path.to_string(), hash);
        if prev.is_some() && prev != Some(hash) && !self.snoozed {
            return Some(AlertEvent::SystemFileMonitor {
                file_path: path.to_string(),
            });
        }
        None
    }

    /// Event #3 (`HardwareMonitor`).
    pub fn check_hardware(&mut self, current: &HashSet<String>) -> Vec<AlertEvent> {
        let mut alerts = Vec::new();
        if !self.hardware_devices.is_empty() {
            for dev in current.difference(&self.hardware_devices) {
                alerts.push(AlertEvent::HardwareMonitor {
                    action: HardwareAction::Add,
                    device_name: dev.clone(),
                    device_description: dev.clone(),
                });
            }
            for dev in self.hardware_devices.difference(current) {
                alerts.push(AlertEvent::HardwareMonitor {
                    action: HardwareAction::Remove,
                    device_name: dev.clone(),
                    device_description: dev.clone(),
                });
            }
        }
        self.hardware_devices = current.clone();
        self.filter_snooze(alerts)
    }

    /// Event #4 (`AppInfoChanged`).
    pub fn check_app_binary_hash(&mut self, app_path: &str, app_name: &str, hash: u64) -> Option<AlertEvent> {
        let prev = self.app_hashes.insert(app_path.to_string(), hash);
        if prev.is_some() && prev != Some(hash) && !self.snoozed {
            return Some(AlertEvent::AppInfoChanged {
                change_type: AppInfoChangeType::BinaryChanged,
                app_path: app_path.to_string(),
                app_name: app_name.to_string(),
            });
        }
        None
    }

    /// Event #5 (`AwayReport`).
    pub fn report_away(&self, idle_start: u64, idle_stop: u64) -> Option<AlertEvent> {
        (!self.snoozed).then_some(AlertEvent::AwayReport {
            idle_start,
            idle_stop,
        })
    }

    /// Event #6 (`ArpTableMonitor`) + Event #13 (`ThingsMonitor`).
    pub fn check_arp_entry(&mut self, ip: &str, mac: &str, vendor: &str) -> Vec<AlertEvent> {
        let mut alerts = Vec::new();
        if let Some(old_mac) = self.arp_table.get(ip) {
            if old_mac != mac {
                alerts.push(AlertEvent::ArpTableMonitor {
                    ip_address: ip.to_string(),
                    mac_address: mac.to_string(),
                    old_mac_address: old_mac.clone(),
                });
            }
        }
        self.arp_table.insert(ip.to_string(), mac.to_string());
        if self.known_devices.insert(mac.to_string()) {
            alerts.push(AlertEvent::ThingsMonitor {
                action: ThingsAction::New,
                vendor: vendor.to_string(),
                ip_address: ip.to_string(),
                mac_address: mac.to_string(),
            });
        }
        self.filter_snooze(alerts)
    }

    /// Event #8 (`ProxySettingsMonitor`).
    pub fn check_proxy(&mut self, user: &str, proxy: &str, bypass: &str) -> Option<AlertEvent> {
        if self.proxy_server != proxy {
            let changed = !self.proxy_server.is_empty() || !proxy.is_empty();
            self.proxy_server = proxy.to_string();
            if changed && !self.snoozed {
                return Some(AlertEvent::ProxySettingsMonitor {
                    user: user.to_string(),
                    proxy_server: proxy.to_string(),
                    bypass_addresses: bypass.to_string(),
                });
            }
        }
        None
    }

    /// Event #9 (`DnsServerSettingsMonitor`).
    pub fn check_dns(&mut self, iface: &str, current: &[String]) -> Option<AlertEvent> {
        if !self.dns_servers.is_empty() && self.dns_servers != current {
            let added: Vec<String> = current
                .iter()
                .filter(|x| !self.dns_servers.contains(x))
                .cloned()
                .collect();
            let removed: Vec<String> = self
                .dns_servers
                .iter()
                .filter(|x| !current.contains(x))
                .cloned()
                .collect();
            self.dns_servers = current.to_vec();
            if !self.snoozed && (!added.is_empty() || !removed.is_empty()) {
                return Some(AlertEvent::DnsServerSettingsMonitor {
                    interface_name: iface.to_string(),
                    added_addresses: added,
                    removed_addresses: removed,
                });
            }
        } else {
            self.dns_servers = current.to_vec();
        }
        None
    }

    /// Event #10 (`InternetAccessMonitor`).
    pub fn check_internet_access(&mut self, connected: bool) -> Option<AlertEvent> {
        let prev = self.internet_connected.replace(connected);
        if prev.is_some() && prev != Some(connected) && !self.snoozed {
            return Some(AlertEvent::InternetAccessMonitor { connected });
        }
        None
    }

    /// Event #11 (`GwClientsMonitor`).
    pub fn report_remote_client(&self, connected: bool, host: &str, ip: &str) -> Option<AlertEvent> {
        (!self.snoozed).then(|| AlertEvent::GwClientsMonitor {
            connected,
            hostname: host.to_string(),
            ip_address: ip.to_string(),
        })
    }

    /// Event #12 (`SuspiciousHosts`).
    pub fn report_suspicious_host(&self, level: SuspiciousLevel, host: &str, ip: &str) -> Option<AlertEvent> {
        (!self.snoozed).then(|| AlertEvent::SuspiciousHosts {
            level,
            hostname: host.to_string(),
            ip_address: ip.to_string(),
        })
    }

    /// Event #14 (`WlanMonitor`).
    pub fn report_wlan(&self, ssid: &str, mac: &str, secure: bool) -> Option<AlertEvent> {
        (!self.snoozed && !secure).then(|| AlertEvent::WlanMonitor {
            ssid: ssid.to_string(),
            mac_address: mac.to_string(),
            secure_connection: secure,
        })
    }

    /// Event #15 (`VirusTotalReport` local reputation hook).
    pub fn report_virustotal(&self, url: &str) -> Option<AlertEvent> {
        (!self.snoozed).then(|| AlertEvent::VirusTotalReport {
            url: url.to_string(),
        })
    }

    /// Event #16 (`UserSessionsMonitor`).
    pub fn report_user_session(&self, action: UserSessionAction, user: &str, ip: &str) -> Option<AlertEvent> {
        (!self.snoozed).then(|| AlertEvent::UserSessionsMonitor {
            action,
            user: user.to_string(),
            ip_address: ip.to_string(),
        })
    }

    fn filter_snooze(&self, alerts: Vec<AlertEvent>) -> Vec<AlertEvent> {
        if self.snoozed {
            Vec::new()
        } else {
            alerts
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ra_models::{Direction, Transport};

    #[test]
    fn covers_all_16_alert_event_ids() {
        let mut engine = AlertEngine::new().with_data_plan_limit(1000);
        engine.on_process_create(ProcessCreateEvent {
            pid: 55,
            flag_0: 1,
            flag_1: 0,
            parent_pid: 4,
            creator_pid: 4,
            image_path: "/usr/bin/curl".into(),
            command_line: "curl https://example.com".into(),
        });

        let mut ids = HashSet::new();
        for a in engine.on_flow(&FlowRecord {
            pid: 55,
            local_ip: "10.0.0.2".into(),
            local_port: 50000,
            remote_ip: "93.184.216.34".into(),
            remote_port: 443,
            transport: Transport::Tcp,
            direction: Direction::Outbound,
            bytes_in: 400,
            bytes_out: 400,
            kernel_counted: false,
        }) {
            ids.insert(a.event_id()); // 1, 7
        }

        assert!(engine.check_system_file("/etc/hosts", 1).is_none());
        ids.insert(engine.check_system_file("/etc/hosts", 2).unwrap().event_id()); // 2

        let h1: HashSet<String> = ["net:eth0".to_string()].into();
        let h2: HashSet<String> = ["net:eth0".to_string(), "usb:1-2".to_string()].into();
        assert!(engine.check_hardware(&h1).is_empty());
        ids.insert(engine.check_hardware(&h2)[0].event_id()); // 3

        assert!(engine.check_app_binary_hash("/usr/bin/curl", "curl", 10).is_none());
        ids.insert(engine.check_app_binary_hash("/usr/bin/curl", "curl", 11).unwrap().event_id()); // 4

        ids.insert(engine.report_away(100, 200).unwrap().event_id()); // 5
        for a in engine.check_arp_entry("192.168.1.1", "aa:bb:cc:dd:ee:01", "VendorA") {
            ids.insert(a.event_id()); // 13
        }
        for a in engine.check_arp_entry("192.168.1.1", "aa:bb:cc:dd:ee:02", "VendorB") {
            ids.insert(a.event_id()); // 6
        }
        ids.insert(engine.check_proxy("user", "http://127.0.0.1:8080", "localhost").unwrap().event_id()); // 8
        assert!(engine.check_dns("eth0", &["1.1.1.1".into()]).is_none());
        ids.insert(engine.check_dns("eth0", &["8.8.8.8".into()]).unwrap().event_id()); // 9
        assert!(engine.check_internet_access(true).is_none());
        ids.insert(engine.check_internet_access(false).unwrap().event_id()); // 10
        ids.insert(engine.report_remote_client(true, "peer", "10.0.0.5").unwrap().event_id()); // 11
        ids.insert(engine.report_suspicious_host(SuspiciousLevel::High, "bad.host", "203.0.113.9").unwrap().event_id()); // 12
        ids.insert(engine.report_wlan("OpenCafe", "00:11:22:33:44:55", false).unwrap().event_id()); // 14
        ids.insert(engine.report_virustotal("https://example.invalid/report").unwrap().event_id()); // 15
        ids.insert(engine.report_user_session(UserSessionAction::Login, "alice", "10.0.0.9").unwrap().event_id()); // 16

        for expected in 1..=16u16 {
            assert!(ids.contains(&expected), "missing alert event ID {expected}");
        }
    }
}
