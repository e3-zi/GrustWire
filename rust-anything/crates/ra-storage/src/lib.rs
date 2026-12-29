//! Safe minimal SQLite wrapper linked against system `libsqlite3`.
//! Supports read-only access to the 14-table `storage.db` reference database
//! plus a clean-room WAL-mode runtime history schema.

use std::ffi::{CStr, CString};
use std::os::raw::{c_char, c_int, c_void};
use std::path::Path;
use std::ptr;

#[link(name = "sqlite3")]
extern "C" {
    fn sqlite3_open_v2(
        filename: *const c_char,
        pp_db: *mut *mut c_void,
        flags: c_int,
        z_vfs: *const c_char,
    ) -> c_int;
    fn sqlite3_close(db: *mut c_void) -> c_int;
    fn sqlite3_errmsg(db: *mut c_void) -> *const c_char;
    fn sqlite3_exec(
        db: *mut c_void,
        sql: *const c_char,
        callback: Option<extern "C" fn(*mut c_void, c_int, *mut *mut c_char, *mut *mut c_char) -> c_int>,
        arg: *mut c_void,
        errmsg: *mut *mut c_char,
    ) -> c_int;
    fn sqlite3_prepare_v2(
        db: *mut c_void,
        z_sql: *const c_char,
        n_byte: c_int,
        pp_stmt: *mut *mut c_void,
        pz_tail: *mut *const c_char,
    ) -> c_int;
    fn sqlite3_step(stmt: *mut c_void) -> c_int;
    fn sqlite3_finalize(stmt: *mut c_void) -> c_int;
    fn sqlite3_column_text(stmt: *mut c_void, col: c_int) -> *const u8;
    fn sqlite3_column_int64(stmt: *mut c_void, col: c_int) -> i64;
    fn sqlite3_bind_int64(stmt: *mut c_void, idx: c_int, val: i64) -> c_int;
    fn sqlite3_bind_text(
        stmt: *mut c_void,
        idx: c_int,
        val: *const c_char,
        n: c_int,
        destructor: isize,
    ) -> c_int;
}

const SQLITE_OK: c_int = 0;
const SQLITE_ROW: c_int = 100;
const SQLITE_DONE: c_int = 101;
const SQLITE_OPEN_READONLY: c_int = 0x0000_0001;
const SQLITE_OPEN_READWRITE: c_int = 0x0000_0002;
const SQLITE_OPEN_CREATE: c_int = 0x0000_0004;
const SQLITE_TRANSIENT: isize = -1;

/// All 14 tables in the `storage.db` reference database.
pub const STORAGE_DB_TABLES: &[&str] = &[
    "app_info",
    "app_types",
    "device_vendor_info",
    "fingerprint_dhcp_params",
    "fingerprint_http_servers",
    "fingerprint_mdns_device_info",
    "fingerprint_op_system",
    "fingerprint_snmp_sys_desc",
    "fingerprint_snmp_sys_obj_id",
    "fingerprint_tables",
    "proto_app_info",
    "proto_description",
    "proto_port_info",
    "traffic_types",
];

/// Clean-room runtime history database schema (WAL mode).
pub const RUNTIME_HISTORY_DDL: &str = r#"
PRAGMA journal_mode = WAL;
PRAGMA foreign_keys = ON;
CREATE TABLE IF NOT EXISTS processes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    pid INTEGER NOT NULL,
    parent_pid INTEGER NOT NULL,
    image_path TEXT NOT NULL,
    command_line TEXT NOT NULL,
    started_at INTEGER NOT NULL,
    ended_at INTEGER
);
CREATE TABLE IF NOT EXISTS flows (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    pid INTEGER NOT NULL,
    local_ip TEXT NOT NULL,
    local_port INTEGER NOT NULL,
    remote_ip TEXT NOT NULL,
    remote_port INTEGER NOT NULL,
    transport TEXT NOT NULL,
    direction TEXT NOT NULL,
    bytes_in INTEGER NOT NULL DEFAULT 0,
    bytes_out INTEGER NOT NULL DEFAULT 0,
    observed_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    event_id INTEGER NOT NULL,
    summary TEXT NOT NULL,
    created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS firewall_rules (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    image_path TEXT NOT NULL UNIQUE,
    blocked INTEGER NOT NULL DEFAULT 0,
    updated_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS timeline_1m (
    ts INTEGER PRIMARY KEY,
    bytes_in INTEGER NOT NULL DEFAULT 0,
    bytes_out INTEGER NOT NULL DEFAULT 0,
    alert_event_id INTEGER
);
"#;

#[derive(Debug)]
pub struct StorageError(pub String);

impl core::fmt::Display for StorageError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for StorageError {}

pub struct SqliteDb {
    raw: *mut c_void,
}

unsafe impl Send for SqliteDb {}

impl SqliteDb {
    pub fn open_read_only<P: AsRef<Path>>(path: P) -> Result<Self, StorageError> {
        let c_path = CString::new(path.as_ref().to_string_lossy().as_bytes())
            .map_err(|e| StorageError(e.to_string()))?;
        let mut raw = ptr::null_mut();
        let rc = unsafe { sqlite3_open_v2(c_path.as_ptr(), &mut raw, SQLITE_OPEN_READONLY, ptr::null()) };
        if rc != SQLITE_OK {
            let msg = last_err(raw);
            if !raw.is_null() {
                unsafe { sqlite3_close(raw) };
            }
            return Err(StorageError(format!("sqlite3_open_v2 failed ({rc}): {msg}")));
        }
        Ok(Self { raw })
    }

    pub fn open_read_write<P: AsRef<Path>>(path: P) -> Result<Self, StorageError> {
        let c_path = CString::new(path.as_ref().to_string_lossy().as_bytes())
            .map_err(|e| StorageError(e.to_string()))?;
        let mut raw = ptr::null_mut();
        let rc = unsafe {
            sqlite3_open_v2(
                c_path.as_ptr(),
                &mut raw,
                SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE,
                ptr::null(),
            )
        };
        if rc != SQLITE_OK {
            let msg = last_err(raw);
            if !raw.is_null() {
                unsafe { sqlite3_close(raw) };
            }
            return Err(StorageError(format!("sqlite3_open_v2 rw failed ({rc}): {msg}")));
        }
        Ok(Self { raw })
    }

    pub fn open_in_memory() -> Result<Self, StorageError> {
        let c_path = CString::new(":memory:").unwrap();
        let mut raw = ptr::null_mut();
        let rc = unsafe {
            sqlite3_open_v2(
                c_path.as_ptr(),
                &mut raw,
                SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE,
                ptr::null(),
            )
        };
        if rc != SQLITE_OK {
            let msg = last_err(raw);
            if !raw.is_null() {
                unsafe { sqlite3_close(raw) };
            }
            return Err(StorageError(format!("sqlite3_open_v2 failed ({rc}): {msg}")));
        }
        Ok(Self { raw })
    }

    pub fn exec(&self, sql: &str) -> Result<(), StorageError> {
        let c_sql = CString::new(sql).map_err(|e| StorageError(e.to_string()))?;
        let rc = unsafe { sqlite3_exec(self.raw, c_sql.as_ptr(), None, ptr::null_mut(), ptr::null_mut()) };
        if rc != SQLITE_OK {
            return Err(StorageError(format!("sqlite3_exec failed ({rc}): {}", last_err(self.raw))));
        }
        Ok(())
    }

    pub fn init_runtime_schema(&self) -> Result<(), StorageError> {
        self.exec(RUNTIME_HISTORY_DDL)
    }

    pub fn list_tables(&self) -> Result<Vec<String>, StorageError> {
        let stmt = Stmt::prepare(
            self.raw,
            "SELECT name FROM sqlite_master WHERE type='table' ORDER BY name",
        )?;
        let mut out = Vec::new();
        while stmt.step()? == SQLITE_ROW {
            out.push(stmt.col_text(0));
        }
        Ok(out)
    }

    pub fn table_row_count(&self, table: &str) -> Result<i64, StorageError> {
        let sql = format!("SELECT COUNT(*) FROM \"{table}\"");
        let stmt = Stmt::prepare(self.raw, &sql)?;
        if stmt.step()? == SQLITE_ROW {
            Ok(stmt.col_i64(0))
        } else {
            Err(StorageError("no row returned".into()))
        }
    }

    /// Look up IEEE OUI vendor name from `device_vendor_info` by 24-bit prefix.
    pub fn lookup_vendor_by_oui(&self, oui_prefix: u32) -> Result<Option<String>, StorageError> {
        let stmt = Stmt::prepare(
            self.raw,
            "SELECT vendor_name FROM device_vendor_info WHERE mac_prefix = ?1 LIMIT 1",
        )?;
        stmt.bind_i64(1, i64::from(oui_prefix & 0x00ff_ffff))?;
        if stmt.step()? == SQLITE_ROW {
            Ok(Some(stmt.col_text(0)))
        } else {
            Ok(None)
        }
    }

    /// Look up protocol description for a transport (`6`=TCP, `17`=UDP, etc.) and port.
    pub fn lookup_port_description(&self, transport: i64, port: i64) -> Result<Option<String>, StorageError> {
        let stmt = Stmt::prepare(
            self.raw,
            "SELECT d.description FROM proto_port_info p \
             JOIN proto_description d ON p.description_id = d.id \
             WHERE p.transport = ?1 AND p.port_l <= ?2 AND p.port_h >= ?2 \
             ORDER BY (p.port_h - p.port_l) ASC LIMIT 1",
        )?;
        stmt.bind_i64(1, transport)?;
        stmt.bind_i64(2, port)?;
        if stmt.step()? == SQLITE_ROW {
            Ok(Some(stmt.col_text(0)))
        } else {
            Ok(None)
        }
    }

    /// Load fingerprint `(pattern, description, params)` rows from a Recog-style table.
    pub fn load_fingerprints(&self, table_name: &str) -> Result<Vec<(String, String, String)>, StorageError> {
        let allowed = [
            "fingerprint_dhcp_params",
            "fingerprint_http_servers",
            "fingerprint_mdns_device_info",
            "fingerprint_op_system",
            "fingerprint_snmp_sys_desc",
            "fingerprint_snmp_sys_obj_id",
        ];
        if !allowed.contains(&table_name) {
            return Err(StorageError(format!("disallowed fingerprint table: {table_name}")));
        }
        let sql = format!("SELECT pattern, description, params FROM \"{table_name}\"");
        let stmt = Stmt::prepare(self.raw, &sql)?;
        let mut out = Vec::new();
        while stmt.step()? == SQLITE_ROW {
            out.push((stmt.col_text(0), stmt.col_text(1), stmt.col_text(2)));
        }
        Ok(out)
    }

    pub fn record_alert(&self, event_id: u16, summary: &str, created_at: i64) -> Result<(), StorageError> {
        let stmt = Stmt::prepare(
            self.raw,
            "INSERT INTO alerts(event_id, summary, created_at) VALUES (?1, ?2, ?3)",
        )?;
        stmt.bind_i64(1, i64::from(event_id))?;
        stmt.bind_text(2, summary)?;
        stmt.bind_i64(3, created_at)?;
        let rc = stmt.step()?;
        if rc != SQLITE_DONE {
            return Err(StorageError(format!("insert alert failed ({rc})")));
        }
        Ok(())
    }

    pub fn upsert_timeline_minute(
        &self,
        ts: i64,
        bytes_in: u64,
        bytes_out: u64,
        alert_event_id: Option<u16>,
    ) -> Result<(), StorageError> {
        let stmt = Stmt::prepare(
            self.raw,
            "INSERT INTO timeline_1m(ts, bytes_in, bytes_out, alert_event_id) \
             VALUES (?1, ?2, ?3, ?4) \
             ON CONFLICT(ts) DO UPDATE SET bytes_in=excluded.bytes_in, bytes_out=excluded.bytes_out, alert_event_id=excluded.alert_event_id",
        )?;
        stmt.bind_i64(1, ts)?;
        stmt.bind_i64(2, bytes_in.min(i64::MAX as u64) as i64)?;
        stmt.bind_i64(3, bytes_out.min(i64::MAX as u64) as i64)?;
        stmt.bind_i64(4, i64::from(alert_event_id.unwrap_or(0)))?;
        let rc = stmt.step()?;
        if rc != SQLITE_DONE {
            return Err(StorageError(format!("upsert timeline_1m failed ({rc})")));
        }
        Ok(())
    }

    pub fn load_timeline_minutes(&self, since_ts: i64) -> Result<Vec<(u64, u64, u64, Option<u16>)>, StorageError> {
        let stmt = Stmt::prepare(
            self.raw,
            "SELECT ts, bytes_in, bytes_out, alert_event_id FROM timeline_1m WHERE ts >= ?1 ORDER BY ts ASC",
        )?;
        stmt.bind_i64(1, since_ts)?;
        let mut out = Vec::new();
        while stmt.step()? == SQLITE_ROW {
            let ts = stmt.col_i64(0).max(0) as u64;
            let bi = stmt.col_i64(1).max(0) as u64;
            let bo = stmt.col_i64(2).max(0) as u64;
            let aid = stmt.col_i64(3);
            let alert = if aid > 0 && aid <= i64::from(u16::MAX) {
                Some(aid as u16)
            } else {
                None
            };
            out.push((ts, bi, bo, alert));
        }
        Ok(out)
    }

    pub fn prune_timeline_minutes(&self, before_ts: i64) -> Result<(), StorageError> {
        let stmt = Stmt::prepare(self.raw, "DELETE FROM timeline_1m WHERE ts < ?1")?;
        stmt.bind_i64(1, before_ts)?;
        let rc = stmt.step()?;
        if rc != SQLITE_DONE {
            return Err(StorageError(format!("prune timeline_1m failed ({rc})")));
        }
        Ok(())
    }

    pub fn clear_timeline_minutes(&self) -> Result<(), StorageError> {
        self.exec("DELETE FROM timeline_1m")
    }
}

impl Drop for SqliteDb {
    fn drop(&mut self) {
        if !self.raw.is_null() {
            unsafe { sqlite3_close(self.raw) };
        }
    }
}

struct Stmt {
    db: *mut c_void,
    raw: *mut c_void,
}

impl Stmt {
    fn prepare(db: *mut c_void, sql: &str) -> Result<Self, StorageError> {
        let c_sql = CString::new(sql).map_err(|e| StorageError(e.to_string()))?;
        let mut raw = ptr::null_mut();
        let rc = unsafe { sqlite3_prepare_v2(db, c_sql.as_ptr(), -1, &mut raw, ptr::null_mut()) };
        if rc != SQLITE_OK {
            return Err(StorageError(format!("sqlite3_prepare_v2 failed ({rc}): {}", last_err(db))));
        }
        Ok(Self { db, raw })
    }

    fn bind_i64(&self, idx: c_int, val: i64) -> Result<(), StorageError> {
        let rc = unsafe { sqlite3_bind_int64(self.raw, idx, val) };
        if rc != SQLITE_OK {
            return Err(StorageError(format!("bind_i64 failed ({rc}): {}", last_err(self.db))));
        }
        Ok(())
    }

    fn bind_text(&self, idx: c_int, val: &str) -> Result<(), StorageError> {
        let rc = unsafe {
            sqlite3_bind_text(
                self.raw,
                idx,
                val.as_ptr() as *const c_char,
                val.len() as c_int,
                SQLITE_TRANSIENT,
            )
        };
        if rc != SQLITE_OK {
            return Err(StorageError(format!("bind_text failed ({rc}): {}", last_err(self.db))));
        }
        Ok(())
    }

    fn step(&self) -> Result<c_int, StorageError> {
        let rc = unsafe { sqlite3_step(self.raw) };
        if rc != SQLITE_ROW && rc != SQLITE_DONE {
            return Err(StorageError(format!("sqlite3_step failed ({rc}): {}", last_err(self.db))));
        }
        Ok(rc)
    }

    fn col_text(&self, col: c_int) -> String {
        let p = unsafe { sqlite3_column_text(self.raw, col) };
        if p.is_null() {
            return String::new();
        }
        unsafe { CStr::from_ptr(p as *const c_char) }
            .to_string_lossy()
            .into_owned()
    }

    fn col_i64(&self, col: c_int) -> i64 {
        unsafe { sqlite3_column_int64(self.raw, col) }
    }
}

impl Drop for Stmt {
    fn drop(&mut self) {
        if !self.raw.is_null() {
            unsafe { sqlite3_finalize(self.raw) };
        }
    }
}

fn last_err(db: *mut c_void) -> String {
    if db.is_null() {
        return "null db".into();
    }
    let p = unsafe { sqlite3_errmsg(db) };
    if p.is_null() {
        return "unknown error".into();
    }
    unsafe { CStr::from_ptr(p) }.to_string_lossy().into_owned()
}
