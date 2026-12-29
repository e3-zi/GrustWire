//! Core domain models for `GrustWire` (`rust-anything`).

/// Windows Event Log provider GUID confirmed in `$PLUGINSDIR/eventlog.man`.
pub const EVENTLOG_PROVIDER_GUID: &str = "{E1A51A95-B1B8-45BD-B370-83748B932E1A}";

/// Direction of a network flow or packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Direction {
    Inbound,
    Outbound,
    Unknown,
}

/// Transport protocol identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Transport {
    Tcp,
    Udp,
    Other(u8),
}

/// Process creation telemetry (maps to `gwdrv.sys` event `0x0d`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessCreateEvent {
    pub pid: u64,
    pub flag_0: u8,
    pub flag_1: u8,
    pub parent_pid: u64,
    pub creator_pid: u64,
    pub image_path: String,
    pub command_line: String,
}

/// Process termination telemetry (maps to `gwdrv.sys` event `0x0e`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessExitEvent {
    pub pid: u64,
}

/// Network flow summary record (clean-room enriched view).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FlowRecord {
    pub pid: u64,
    pub local_ip: String,
    pub local_port: u16,
    pub remote_ip: String,
    pub remote_port: u16,
    pub transport: Transport,
    pub direction: Direction,
    pub bytes_in: u64,
    pub bytes_out: u64,
    /// True when byte counters came directly from kernel `INET_DIAG_INFO` (cumulative per socket).
    pub kernel_counted: bool,
}

/// App information change alert subtype (`eventlog.man` `AppInfoChangedAlertType`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum AppInfoChangeType {
    Unsigned = 1,
    PublisherChanged = 2,
    VersionChanged = 3,
    BinaryChanged = 4,
}

/// Data plan threshold subtype (`eventlog.man` `DataPlanAlertType`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum DataPlanAlertType {
    LimitOver100 = 1,
    LimitUsed75 = 2,
}

/// Suspicious host risk level (`eventlog.man` `SuspiciousHostsLevelType`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum SuspiciousLevel {
    Low = 1,
    Medium = 2,
    High = 3,
}

/// Hardware monitor action (`eventlog.man` `HardwareMonitorActionType`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum HardwareAction {
    Add = 1,
    Remove = 2,
}

/// LAN device monitor action (`eventlog.man` `ThingsMonitorActionType`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum ThingsAction {
    Connected = 1,
    Disconnected = 2,
    New = 3,
}

/// RDP user session action (`eventlog.man` `UserSessionsMonitorType`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum UserSessionAction {
    Login = 1,
    Logout = 2,
}

/// All 16 operational alert event types defined in `eventlog.man`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AlertEvent {
    FirstNetworkActivity {
        app_path: String,
        app_name: String,
        remote_address: String,
        remote_port: u16,
    },
    SystemFileMonitor {
        file_path: String,
    },
    HardwareMonitor {
        action: HardwareAction,
        device_name: String,
        device_description: String,
    },
    AppInfoChanged {
        change_type: AppInfoChangeType,
        app_path: String,
        app_name: String,
    },
    AwayReport {
        idle_start: u64,
        idle_stop: u64,
    },
    ArpTableMonitor {
        ip_address: String,
        mac_address: String,
        old_mac_address: String,
    },
    DataPlan {
        alert_type: DataPlanAlertType,
        traffic_limit: u64,
        exclude_local: bool,
    },
    ProxySettingsMonitor {
        user: String,
        proxy_server: String,
        bypass_addresses: String,
    },
    DnsServerSettingsMonitor {
        interface_name: String,
        added_addresses: Vec<String>,
        removed_addresses: Vec<String>,
    },
    InternetAccessMonitor {
        connected: bool,
    },
    GwClientsMonitor {
        connected: bool,
        hostname: String,
        ip_address: String,
    },
    SuspiciousHosts {
        level: SuspiciousLevel,
        hostname: String,
        ip_address: String,
    },
    ThingsMonitor {
        action: ThingsAction,
        vendor: String,
        ip_address: String,
        mac_address: String,
    },
    WlanMonitor {
        ssid: String,
        mac_address: String,
        secure_connection: bool,
    },
    VirusTotalReport {
        url: String,
    },
    UserSessionsMonitor {
        action: UserSessionAction,
        user: String,
        ip_address: String,
    },
}

impl AlertEvent {
    /// Numeric Windows Event Log ID matching `eventlog.man` (`1..=16`).
    pub fn event_id(&self) -> u16 {
        match self {
            AlertEvent::FirstNetworkActivity { .. } => 1,
            AlertEvent::SystemFileMonitor { .. } => 2,
            AlertEvent::HardwareMonitor { .. } => 3,
            AlertEvent::AppInfoChanged { .. } => 4,
            AlertEvent::AwayReport { .. } => 5,
            AlertEvent::ArpTableMonitor { .. } => 6,
            AlertEvent::DataPlan { .. } => 7,
            AlertEvent::ProxySettingsMonitor { .. } => 8,
            AlertEvent::DnsServerSettingsMonitor { .. } => 9,
            AlertEvent::InternetAccessMonitor { .. } => 10,
            AlertEvent::GwClientsMonitor { .. } => 11,
            AlertEvent::SuspiciousHosts { .. } => 12,
            AlertEvent::ThingsMonitor { .. } => 13,
            AlertEvent::WlanMonitor { .. } => 14,
            AlertEvent::VirusTotalReport { .. } => 15,
            AlertEvent::UserSessionsMonitor { .. } => 16,
        }
    }
}
