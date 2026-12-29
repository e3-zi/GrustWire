//! C ABI static library exposing `ra-service` directly to the native Qt6 GUI (`ra-app`).

use ra_linux::FirewallMode;
use ra_service::Engine;
use std::ffi::{CStr, CString};
use std::os::raw::{c_char, c_int};
use std::path::PathBuf;

pub struct RaEngineHandle {
    engine: Engine,
}

fn to_c_str(s: String) -> *mut c_char {
    CString::new(s).unwrap_or_else(|_| CString::new("{}").unwrap()).into_raw()
}

#[no_mangle]
pub unsafe extern "C" fn ra_bpf_init() -> *mut c_char {
    match ra_linux::bpf_init() {
        Ok(()) => to_c_str(String::new()),
        Err(e) => to_c_str(e),
    }
}

#[no_mangle]
pub unsafe extern "C" fn ra_engine_new(sim_mode: c_int, storage_db_path: *const c_char) -> *mut RaEngineHandle {
    let db_path = if storage_db_path.is_null() {
        None
    } else {
        let s = CStr::from_ptr(storage_db_path).to_string_lossy();
        if s.is_empty() { None } else { Some(PathBuf::from(s.into_owned())) }
    };
    Box::into_raw(Box::new(RaEngineHandle {
        engine: Engine::new(sim_mode != 0, db_path),
    }))
}

#[no_mangle]
pub unsafe extern "C" fn ra_engine_start(handle: *mut RaEngineHandle) {
    if let Some(h) = handle.as_ref() {
        h.engine.start();
    }
}

#[no_mangle]
pub unsafe extern "C" fn ra_engine_destroy(handle: *mut RaEngineHandle) {
    if !handle.is_null() {
        let h = Box::from_raw(handle);
        h.engine.stop();
    }
}

#[no_mangle]
pub unsafe extern "C" fn ra_free_string(ptr: *mut c_char) {
    if !ptr.is_null() {
        let _ = CString::from_raw(ptr);
    }
}

#[no_mangle]
pub unsafe extern "C" fn ra_get_status_json(handle: *mut RaEngineHandle) -> *mut c_char {
    let Some(h) = handle.as_ref() else { return to_c_str("{}".into()); };
    let out = h.engine.state.lock().map(|g| g.to_status_json()).unwrap_or_else(|_| "{}".into());
    to_c_str(out)
}

#[no_mangle]
pub unsafe extern "C" fn ra_get_timeline_json(handle: *mut RaEngineHandle, range_secs: u64) -> *mut c_char {
    let Some(h) = handle.as_ref() else { return to_c_str("[]".into()); };
    let out = h.engine.state.lock().map(|g| g.to_timeline_json(range_secs)).unwrap_or_else(|_| "[]".into());
    to_c_str(out)
}

#[no_mangle]
pub unsafe extern "C" fn ra_get_apps_json(handle: *mut RaEngineHandle) -> *mut c_char {
    let Some(h) = handle.as_ref() else { return to_c_str("[]".into()); };
    let out = h.engine.state.lock().map(|g| g.to_apps_json()).unwrap_or_else(|_| "[]".into());
    to_c_str(out)
}

#[no_mangle]
pub unsafe extern "C" fn ra_get_hosts_json(handle: *mut RaEngineHandle) -> *mut c_char {
    let Some(h) = handle.as_ref() else { return to_c_str("[]".into()); };
    let out = h.engine.state.lock().map(|g| g.to_hosts_json()).unwrap_or_else(|_| "[]".into());
    to_c_str(out)
}

#[no_mangle]
pub unsafe extern "C" fn ra_get_traffic_json(handle: *mut RaEngineHandle) -> *mut c_char {
    let Some(h) = handle.as_ref() else { return to_c_str("[]".into()); };
    let out = h.engine.state.lock().map(|g| g.to_traffic_json()).unwrap_or_else(|_| "[]".into());
    to_c_str(out)
}

#[no_mangle]
pub unsafe extern "C" fn ra_get_alerts_json(handle: *mut RaEngineHandle, filter_event_id: u16) -> *mut c_char {
    let Some(h) = handle.as_ref() else { return to_c_str("[]".into()); };
    let out = h.engine.state.lock().map(|g| g.to_alerts_json(filter_event_id)).unwrap_or_else(|_| "[]".into());
    to_c_str(out)
}

#[no_mangle]
pub unsafe extern "C" fn ra_get_things_json(handle: *mut RaEngineHandle) -> *mut c_char {
    let Some(h) = handle.as_ref() else { return to_c_str("[]".into()); };
    let out = h.engine.state.lock().map(|g| g.to_things_json()).unwrap_or_else(|_| "[]".into());
    to_c_str(out)
}

#[no_mangle]
pub unsafe extern "C" fn ra_set_firewall_mode(handle: *mut RaEngineHandle, mode: *const c_char) {
    let (Some(h), false) = (handle.as_ref(), mode.is_null()) else { return };
    let m = CStr::from_ptr(mode).to_string_lossy();
    if let Ok(mut g) = h.engine.state.lock() {
        g.firewall.mode = FirewallMode::from_str_lossy(&m);
        let _ = g.firewall.apply_rules();
    }
}

#[no_mangle]
pub unsafe extern "C" fn ra_set_app_blocked(handle: *mut RaEngineHandle, app: *const c_char, blocked: c_int) {
    let (Some(h), false) = (handle.as_ref(), app.is_null()) else { return };
    let name = CStr::from_ptr(app).to_string_lossy().into_owned();
    if let Ok(mut g) = h.engine.state.lock() {
        g.firewall.set_app_blocked(&name, blocked != 0);
        g.sync_firewall_rules_from_blocked_apps();
        if let Some(a) = g.apps.get_mut(&name) {
            a.blocked = blocked != 0;
        }
        g.pending_ask.retain(|x| x != &name);
        if g.firewall.privileged {
            match g.firewall.apply_rules_with_elevation(false) {
                Ok(msg) => g.firewall.status_message = msg,
                Err(e) => g.firewall.status_message = e,
            }
        }
    }
}

#[no_mangle]
pub unsafe extern "C" fn ra_set_app_in_blocked(handle: *mut RaEngineHandle, app: *const c_char, blocked: c_int) {
    let (Some(h), false) = (handle.as_ref(), app.is_null()) else { return };
    let name = CStr::from_ptr(app).to_string_lossy().into_owned();
    if let Ok(mut g) = h.engine.state.lock() {
        g.firewall.set_app_in_blocked(&name, blocked != 0);
        g.sync_firewall_rules_from_blocked_apps();
        if g.firewall.privileged {
            match g.firewall.apply_rules_with_elevation(false) {
                Ok(msg) => g.firewall.status_message = msg,
                Err(e) => g.firewall.status_message = e,
            }
        }
    }
}

#[no_mangle]
pub unsafe extern "C" fn ra_apply_firewall_rules(handle: *mut RaEngineHandle) -> *mut c_char {
    let Some(h) = handle.as_ref() else { return to_c_str("No engine handle".into()); };
    let msg = if let Ok(mut g) = h.engine.state.lock() {
        g.sync_firewall_rules_from_blocked_apps();
        match g.firewall.apply_rules_with_elevation(true) {
            Ok(m) => {
                g.firewall.status_message = m.clone();
                m
            }
            Err(e) => {
                g.firewall.status_message = e.clone();
                format!("ERROR: {e}")
            }
        }
    } else {
        "ERROR: lock failed".into()
    };
    to_c_str(msg)
}

#[no_mangle]
pub unsafe extern "C" fn ra_mark_all_alerts_read(handle: *mut RaEngineHandle) {
    if let Some(h) = handle.as_ref() {
        if let Ok(mut g) = h.engine.state.lock() {
            g.mark_all_read();
        }
    }
}

#[no_mangle]
pub unsafe extern "C" fn ra_set_snooze(handle: *mut RaEngineHandle, snooze: c_int) {
    if let Some(h) = handle.as_ref() {
        if let Ok(mut g) = h.engine.state.lock() {
            g.snooze_alerts = snooze != 0;
            g.alert_engine.snoozed = snooze != 0;
        }
    }
}

#[no_mangle]
pub unsafe extern "C" fn ra_set_incognito(handle: *mut RaEngineHandle, incognito: c_int) {
    if let Some(h) = handle.as_ref() {
        if let Ok(mut g) = h.engine.state.lock() {
            g.incognito = incognito != 0;
        }
    }
}

#[no_mangle]
pub unsafe extern "C" fn ra_set_paused(handle: *mut RaEngineHandle, paused: c_int) {
    if let Some(h) = handle.as_ref() {
        if let Ok(mut g) = h.engine.state.lock() {
            g.paused = paused != 0;
        }
    }
}

#[no_mangle]
pub unsafe extern "C" fn ra_set_data_plan_limit(handle: *mut RaEngineHandle, limit_bytes: u64) {
    if let Some(h) = handle.as_ref() {
        if let Ok(mut g) = h.engine.state.lock() {
            g.set_data_plan_limit(limit_bytes);
        }
    }
}

#[no_mangle]
pub unsafe extern "C" fn ra_set_app_data_limit(handle: *mut RaEngineHandle, app: *const c_char, limit_bytes: u64) {
    let (Some(h), false) = (handle.as_ref(), app.is_null()) else { return };
    let name = CStr::from_ptr(app).to_string_lossy().into_owned();
    if let Ok(mut g) = h.engine.state.lock() {
        g.set_app_data_limit(&name, limit_bytes);
    }
}

#[no_mangle]
pub unsafe extern "C" fn ra_reset_data_usage(handle: *mut RaEngineHandle) {
    if let Some(h) = handle.as_ref() {
        if let Ok(mut g) = h.engine.state.lock() {
            g.reset_data_usage();
        }
    }
}

#[no_mangle]
pub unsafe extern "C" fn ra_clear_history(handle: *mut RaEngineHandle) {
    if let Some(h) = handle.as_ref() {
        if let Ok(mut g) = h.engine.state.lock() {
            g.clear_history();
        }
    }
}

#[no_mangle]
pub unsafe extern "C" fn ra_set_device_alias(handle: *mut RaEngineHandle, mac: *const c_char, alias: *const c_char) {
    let (Some(h), false, false) = (handle.as_ref(), mac.is_null(), alias.is_null()) else { return };
    let mac_s = CStr::from_ptr(mac).to_string_lossy().into_owned();
    let alias_s = CStr::from_ptr(alias).to_string_lossy().into_owned();
    if let Ok(mut g) = h.engine.state.lock() {
        if let Some(d) = g.devices.get_mut(&mac_s) {
            d.alias = alias_s;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn c_abi_smoke_test() {
        unsafe {
            let h = ra_engine_new(1, std::ptr::null());
            assert!(!h.is_null());
            let st = ra_get_status_json(h);
            let s = CStr::from_ptr(st).to_string_lossy().into_owned();
            ra_free_string(st);
            assert!(s.contains("\"sim_mode\":true"));
            assert!(s.contains("\"app_count\":6"));

            let apps = ra_get_apps_json(h);
            let as_str = CStr::from_ptr(apps).to_string_lossy().into_owned();
            ra_free_string(apps);
            assert!(as_str.contains("firefox"));

            ra_mark_all_alerts_read(h);
            let st2 = ra_get_status_json(h);
            let s2 = CStr::from_ptr(st2).to_string_lossy().into_owned();
            ra_free_string(st2);
            assert!(s2.contains("\"unread_alerts\":0"));

            ra_set_data_plan_limit(h, 5000);
            let ff = CString::new("firefox").unwrap();
            ra_set_app_data_limit(h, ff.as_ptr(), 100);
            let apps2 = ra_get_apps_json(h);
            let apps2_str = CStr::from_ptr(apps2).to_string_lossy().into_owned();
            ra_free_string(apps2);
            assert!(apps2_str.contains("\"limit\":100"));
            ra_reset_data_usage(h);
            let st_r = ra_get_status_json(h);
            let s_r = CStr::from_ptr(st_r).to_string_lossy().into_owned();
            ra_free_string(st_r);
            assert!(s_r.contains("\"total_in\":0"));

            ra_set_app_blocked(h, ff.as_ptr(), 1);
            let st3 = ra_get_status_json(h);
            let s3 = CStr::from_ptr(st3).to_string_lossy().into_owned();
            ra_free_string(st3);
            assert!(s3.contains("ip daddr 34.117.237.239 drop"));

            ra_set_app_blocked(h, ff.as_ptr(), 0);
            let st4 = ra_get_status_json(h);
            let s4 = CStr::from_ptr(st4).to_string_lossy().into_owned();
            ra_free_string(st4);
            assert!(!s4.contains("ip daddr 34.117.237.239 drop"));

            ra_engine_destroy(h);
        }
    }
}
