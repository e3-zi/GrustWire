//! eBPF collector loaded at startup when running as root via libbpf.
//! Provides kernel-direct socket cookie -> process attribution, process exec
//! metadata and per-socket byte counters for TCP/UDP. No procfs fallback:
//! initialization returns an explicit error if the collector cannot attach.

use std::collections::HashMap;
use std::ffi::{c_char, c_int, c_long, c_void, CStr};
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::os::unix::io::AsRawFd;
use std::path::Path;
use std::sync::{Mutex, OnceLock};

#[derive(Debug, Clone)]
pub struct BpfOwner {
    pub tgid: u32,
    pub cgroup_id: u64,
    pub comm: String,
    pub exe: String,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct BpfStats {
    pub bytes_in: u64,
    pub bytes_out: u64,
}

#[cfg(bpf_available)]
mod imp {
    use super::*;

    const BPF_OBJECT: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/grustwire.bpf.o"));

    #[repr(C)]
    #[derive(Clone, Copy)]
    pub(super) struct OwnerInfo {
        tgid: u32,
        pid: u32,
        cgroup_id: u64,
        comm: [u8; 16],
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    pub(super) struct SockStat {
        bytes_in: u64,
        bytes_out: u64,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    pub(super) struct ProcExe {
        exe: [u8; 128],
    }

    type OpenMem = unsafe extern "C" fn(*const c_void, usize, *const c_void) -> *mut c_void;
    type ObjLoad = unsafe extern "C" fn(*mut c_void) -> c_int;
    type ObjClose = unsafe extern "C" fn(*mut c_void);
    type ProgNext = unsafe extern "C" fn(*mut c_void, *const c_void) -> *mut c_void;
    type ProgSectionName = unsafe extern "C" fn(*const c_void) -> *const c_char;
    type AttachTracepoint = unsafe extern "C" fn(*mut c_void, *const c_char, *const c_char) -> *mut c_void;
    type AttachCgroup = unsafe extern "C" fn(*mut c_void, c_int) -> *mut c_void;
    type FindMap = unsafe extern "C" fn(*const c_void, *const c_char) -> *mut c_void;
    type MapFd = unsafe extern "C" fn(*const c_void) -> c_int;
    type MapLookup = unsafe extern "C" fn(c_int, *const c_void, *mut c_void) -> c_int;
    type MapUpdate = unsafe extern "C" fn(c_int, *const c_void, *const c_void, u64) -> c_int;
    type MapDelete = unsafe extern "C" fn(c_int, *const c_void) -> c_int;
    type MapNextKey = unsafe extern "C" fn(c_int, *const c_void, *mut c_void) -> c_int;
    type LibbpfGetError = unsafe extern "C" fn(*const c_void) -> c_long;
    type LinkDestroy = unsafe extern "C" fn(*mut c_void) -> c_int;

    #[repr(C)]
    struct Rlimit {
        cur: u64,
        max: u64,
    }

    extern "C" {
        fn dlopen(filename: *const c_char, flags: c_int) -> *mut c_void;
        fn dlsym(handle: *mut c_void, symbol: *const c_char) -> *mut c_void;
        fn geteuid() -> u32;
        fn setrlimit(resource: c_int, rlim: *const Rlimit) -> c_int;
    }

    struct Collector {
        obj: *mut c_void,
        _obj_buf: Vec<u8>,
        links: Vec<*mut c_void>,
        owner_fd: c_int,
        stats_fd: c_int,
        exe_fd: c_int,
        port_fd: c_int,
        blocked_fd: c_int,
        lookup: MapLookup,
        update_elem: MapUpdate,
        delete_elem: MapDelete,
        next_key: MapNextKey,
        close_obj: ObjClose,
        destroy_link: LinkDestroy,
    }

    unsafe impl Send for Collector {}
    unsafe impl Sync for Collector {}

    impl Drop for Collector {
        fn drop(&mut self) {
            unsafe {
                for link in &self.links {
                    (self.destroy_link)(*link);
                }
                (self.close_obj)(self.obj);
            }
        }
    }

    static COLLECTOR: OnceLock<Result<Collector, String>> = OnceLock::new();

    unsafe fn load_sym<T>(handle: *mut c_void, name: &[u8]) -> Option<T> {
        let p = dlsym(handle, name.as_ptr() as *const c_char);
        if p.is_null() {
            None
        } else {
            Some(std::mem::transmute_copy(&p))
        }
    }

    fn load_collector() -> Result<Collector, String> {
        if unsafe { geteuid() } != 0 {
            return Err("eBPF collector requires root privileges. Start GrustWire normally (pkexec) or run as root.".to_string());
        }
        let rlim = Rlimit { cur: u64::MAX, max: u64::MAX };
        let _ = unsafe { setrlimit(8, &rlim) }; // RLIMIT_MEMLOCK

        let lib = unsafe { dlopen(b"libbpf.so.0\0".as_ptr() as *const c_char, 2) };
        if lib.is_null() {
            return Err("libbpf.so.0 was not found. Install libbpf0/libelf1 or use the official AppImage.".to_string());
        }

        unsafe {
            let open_mem: OpenMem = load_sym(lib, b"bpf_object__open_mem\0")
                .ok_or_else(|| "libbpf symbol bpf_object__open_mem is missing".to_string())?;
            let obj_load: ObjLoad = load_sym(lib, b"bpf_object__load\0")
                .ok_or_else(|| "libbpf symbol bpf_object__load is missing".to_string())?;
            let obj_close: ObjClose = load_sym(lib, b"bpf_object__close\0")
                .ok_or_else(|| "libbpf symbol bpf_object__close is missing".to_string())?;
            let prog_next: ProgNext = load_sym(lib, b"bpf_program__next\0")
                .ok_or_else(|| "libbpf symbol bpf_program__next is missing".to_string())?;
            let prog_section: ProgSectionName = load_sym(lib, b"bpf_program__section_name\0")
                .ok_or_else(|| "libbpf symbol bpf_program__section_name is missing".to_string())?;
            let attach_tp: AttachTracepoint = load_sym(lib, b"bpf_program__attach_tracepoint\0")
                .ok_or_else(|| "libbpf symbol bpf_program__attach_tracepoint is missing".to_string())?;
            let attach_cg: AttachCgroup = load_sym(lib, b"bpf_program__attach_cgroup\0")
                .ok_or_else(|| "libbpf symbol bpf_program__attach_cgroup is missing".to_string())?;
            let find_map: FindMap = load_sym(lib, b"bpf_object__find_map_by_name\0")
                .ok_or_else(|| "libbpf symbol bpf_object__find_map_by_name is missing".to_string())?;
            let map_fd: MapFd = load_sym(lib, b"bpf_map__fd\0")
                .ok_or_else(|| "libbpf symbol bpf_map__fd is missing".to_string())?;
            let lookup: MapLookup = load_sym(lib, b"bpf_map_lookup_elem\0")
                .ok_or_else(|| "libbpf symbol bpf_map_lookup_elem is missing".to_string())?;
            let update_elem: MapUpdate = load_sym(lib, b"bpf_map_update_elem\0")
                .ok_or_else(|| "libbpf symbol bpf_map_update_elem is missing".to_string())?;
            let delete_elem: MapDelete = load_sym(lib, b"bpf_map_delete_elem\0")
                .ok_or_else(|| "libbpf symbol bpf_map_delete_elem is missing".to_string())?;
            let next_key: MapNextKey = load_sym(lib, b"bpf_map_get_next_key\0")
                .ok_or_else(|| "libbpf symbol bpf_map_get_next_key is missing".to_string())?;
            let get_error: LibbpfGetError = load_sym(lib, b"libbpf_get_error\0")
                .ok_or_else(|| "libbpf symbol libbpf_get_error is missing".to_string())?;
            let destroy_link: LinkDestroy = load_sym(lib, b"bpf_link__destroy\0")
                .ok_or_else(|| "libbpf symbol bpf_link__destroy is missing".to_string())?;

            let buf = BPF_OBJECT.to_vec();
            let obj = open_mem(buf.as_ptr() as *const c_void, buf.len(), std::ptr::null());
            if obj.is_null() || get_error(obj) != 0 {
                if !obj.is_null() {
                    obj_close(obj);
                }
                return Err("Could not parse the embedded eBPF object.".to_string());
            }
            if obj_load(obj) != 0 {
                obj_close(obj);
                return Err("Kernel rejected loading the eBPF programs. Check that BPF is enabled (CONFIG_BPF_SYSCALL), BTF is available (/sys/kernel/btf/vmlinux), and GrustWire has root/CAP_BPF privileges.".to_string());
            }

            let cgroup_file = fs::File::open("/sys/fs/cgroup")
                .map_err(|e| format!("Could not open /sys/fs/cgroup for eBPF attachment: {e}"))?;
            let cgroup_fd = cgroup_file.as_raw_fd();
            let mut links: Vec<*mut c_void> = Vec::new();
            let mut attach_err: Option<String> = None;
            let mut prog = std::ptr::null_mut();
            loop {
                prog = prog_next(prog, obj);
                if prog.is_null() {
                    break;
                }
                let sec_ptr = prog_section(prog);
                if sec_ptr.is_null() {
                    continue;
                }
                let sec = CStr::from_ptr(sec_ptr).to_string_lossy();
                let link = match sec.as_ref() {
                    "tracepoint/sched/sched_process_exec" => attach_tp(
                        prog,
                        b"sched\0".as_ptr() as *const c_char,
                        b"sched_process_exec\0".as_ptr() as *const c_char,
                    ),
                    "tracepoint/sched/sched_process_fork" => attach_tp(
                        prog,
                        b"sched\0".as_ptr() as *const c_char,
                        b"sched_process_fork\0".as_ptr() as *const c_char,
                    ),
                    "cgroup_skb/egress" | "cgroup_skb/ingress" | "cgroup/bind4" | "cgroup/bind6"
                    | "cgroup/connect4" | "cgroup/connect6" | "cgroup/sendmsg4" | "cgroup/sendmsg6"
                    | "cgroup/recvmsg4" | "cgroup/recvmsg6" => attach_cg(prog, cgroup_fd),
                    _ => continue,
                };
                if link.is_null() || get_error(link) != 0 {
                    attach_err = Some(format!("Could not attach eBPF program '{sec}' to the kernel."));
                    break;
                }
                links.push(link);
            }
            if attach_err.is_none() && links.len() < 12 {
                attach_err = Some("The embedded eBPF object is missing required programs.".to_string());
            }
            if let Some(err) = attach_err {
                for l in &links {
                    destroy_link(*l);
                }
                obj_close(obj);
                return Err(err);
            }

            let owner = find_map(obj, b"cookie_owner\0".as_ptr() as *const c_char);
            let stats = find_map(obj, b"sock_stats\0".as_ptr() as *const c_char);
            let exe = find_map(obj, b"proc_exe\0".as_ptr() as *const c_char);
            let port = find_map(obj, b"port_owner\0".as_ptr() as *const c_char);
            let blocked = find_map(obj, b"blocked_tgids\0".as_ptr() as *const c_char);
            if owner.is_null() || stats.is_null() || exe.is_null() || port.is_null() || blocked.is_null() {
                for l in &links {
                    destroy_link(*l);
                }
                obj_close(obj);
                return Err("The embedded eBPF object is missing required maps.".to_string());
            }
            let owner_fd = map_fd(owner);
            let stats_fd = map_fd(stats);
            let exe_fd = map_fd(exe);
            let port_fd = map_fd(port);
            let blocked_fd = map_fd(blocked);
            if owner_fd < 0 || stats_fd < 0 || exe_fd < 0 || port_fd < 0 || blocked_fd < 0 {
                for l in &links {
                    destroy_link(*l);
                }
                obj_close(obj);
                return Err("Could not obtain eBPF map file descriptors.".to_string());
            }
            Ok(Collector {
                obj,
                _obj_buf: buf,
                links,
                owner_fd,
                stats_fd,
                exe_fd,
                port_fd,
                blocked_fd,
                lookup,
                update_elem,
                delete_elem,
                next_key,
                close_obj: obj_close,
                destroy_link,
            })
        }
    }

    fn collector() -> Result<&'static Collector, String> {
        match COLLECTOR.get_or_init(load_collector) {
            Ok(c) => Ok(c),
            Err(e) => Err(e.clone()),
        }
    }

    fn c_string(bytes: &[u8]) -> String {
        let end = bytes.iter().position(|b| *b == 0).unwrap_or(bytes.len());
        String::from_utf8_lossy(&bytes[..end]).trim().to_string()
    }

    pub fn ensure_loaded() -> bool {
        collector().is_ok()
    }

    pub fn ensure_loaded_strict() -> Result<(), String> {
        collector().map(|_| ())
    }

    pub fn lookup_owner(cookie: u64) -> Option<BpfOwner> {
        let c = collector().ok()?;
        let mut info = OwnerInfo { tgid: 0, pid: 0, cgroup_id: 0, comm: [0; 16] };
        let rc = unsafe {
            (c.lookup)(c.owner_fd, &cookie as *const u64 as *const c_void, &mut info as *mut _ as *mut c_void)
        };
        if rc != 0 {
            return None;
        }
        let mut exe_buf = ProcExe { exe: [0; 128] };
        let rc_exe = unsafe {
            (c.lookup)(c.exe_fd, &info.tgid as *const u32 as *const c_void, &mut exe_buf as *mut _ as *mut c_void)
        };
        let exe = if rc_exe == 0 { c_string(&exe_buf.exe) } else { String::new() };
        Some(BpfOwner {
            tgid: info.tgid,
            cgroup_id: info.cgroup_id,
            comm: c_string(&info.comm),
            exe,
        })
    }

    pub fn lookup_port_owner(port: u32) -> Option<BpfOwner> {
        let c = collector().ok()?;
        let mut info = OwnerInfo { tgid: 0, pid: 0, cgroup_id: 0, comm: [0; 16] };
        let rc = unsafe {
            (c.lookup)(c.port_fd, &port as *const u32 as *const c_void, &mut info as *mut _ as *mut c_void)
        };
        if rc != 0 {
            return None;
        }
        let mut exe_buf = ProcExe { exe: [0; 128] };
        let rc_exe = unsafe {
            (c.lookup)(c.exe_fd, &info.tgid as *const u32 as *const c_void, &mut exe_buf as *mut _ as *mut c_void)
        };
        let exe = if rc_exe == 0 { c_string(&exe_buf.exe) } else { String::new() };
        Some(BpfOwner {
            tgid: info.tgid,
            cgroup_id: info.cgroup_id,
            comm: c_string(&info.comm),
            exe,
        })
    }

    pub fn lookup_stats(cookie: u64) -> Option<BpfStats> {
        let c = collector().ok()?;
        let mut st = SockStat { bytes_in: 0, bytes_out: 0 };
        let rc = unsafe {
            (c.lookup)(c.stats_fd, &cookie as *const u64 as *const c_void, &mut st as *mut _ as *mut c_void)
        };
        if rc != 0 {
            return None;
        }
        Some(BpfStats { bytes_in: st.bytes_in, bytes_out: st.bytes_out })
    }

    pub fn set_blocked_tgids(entries: &[(u32, u8)]) -> Result<usize, String> {
        let c = collector()?;
        // Clear existing keys first so unblocked apps regain access immediately.
        let mut existing: Vec<u32> = Vec::new();
        let mut cur: u32 = 0;
        let mut prev: *const c_void = std::ptr::null();
        loop {
            let rc = unsafe { (c.next_key)(c.blocked_fd, prev, &mut cur as *mut u32 as *mut c_void) };
            if rc != 0 {
                break;
            }
            existing.push(cur);
            prev = &existing[existing.len() - 1] as *const u32 as *const c_void;
        }
        for key in existing {
            unsafe {
                let _ = (c.delete_elem)(c.blocked_fd, &key as *const u32 as *const c_void);
            }
        }
        let mut written = 0usize;
        for &(tgid, flags) in entries {
            if tgid == 0 || flags == 0 {
                continue;
            }
            let rc = unsafe {
                (c.update_elem)(
                    c.blocked_fd,
                    &tgid as *const u32 as *const c_void,
                    &flags as *const u8 as *const c_void,
                    0, // BPF_ANY
                )
            };
            if rc == 0 {
                written += 1;
            }
        }
        Ok(written)
    }

    #[cfg(test)]
    pub fn object_parses() -> Option<bool> {
        let lib = unsafe { dlopen(b"libbpf.so.0\0".as_ptr() as *const c_char, 2) };
        if lib.is_null() {
            return None;
        }
        unsafe {
            let open_mem: OpenMem = load_sym(lib, b"bpf_object__open_mem\0")?;
            let obj_close: ObjClose = load_sym(lib, b"bpf_object__close\0")?;
            let get_error: LibbpfGetError = load_sym(lib, b"libbpf_get_error\0")?;
            let buf = BPF_OBJECT.to_vec();
            let obj = open_mem(buf.as_ptr() as *const c_void, buf.len(), std::ptr::null());
            let ok = !obj.is_null() && get_error(obj) == 0;
            if !obj.is_null() {
                obj_close(obj);
            }
            Some(ok)
        }
    }
}

#[cfg(not(bpf_available))]
mod imp {
    use super::*;

    pub fn ensure_loaded() -> bool {
        false
    }
    pub fn ensure_loaded_strict() -> Result<(), String> {
        Err("eBPF collector was not compiled: clang with BPF target is required at build time.".to_string())
    }
    pub fn lookup_owner(_cookie: u64) -> Option<BpfOwner> {
        None
    }
    pub fn lookup_port_owner(_port: u32) -> Option<BpfOwner> {
        None
    }
    pub fn lookup_stats(_cookie: u64) -> Option<BpfStats> {
        None
    }
    pub fn set_blocked_tgids(_entries: &[(u32, u8)]) -> Result<usize, String> {
        Err("eBPF collector is not available.".to_string())
    }
    #[cfg(test)]
    pub fn object_parses() -> Option<bool> {
        None
    }
}

pub use imp::{ensure_loaded, ensure_loaded_strict, lookup_owner, lookup_port_owner, lookup_stats, set_blocked_tgids};

static CGROUP_CACHE: OnceLock<Mutex<HashMap<u64, String>>> = OnceLock::new();

fn find_cgroup_path(dir: &Path, rel: &str, target: u64) -> Option<String> {
    let md = fs::symlink_metadata(dir).ok()?;
    if md.ino() == target {
        return Some(rel.to_string());
    }
    let rd = fs::read_dir(dir).ok()?;
    for entry in rd.flatten() {
        if let Ok(ft) = entry.file_type() {
            if ft.is_dir() {
                let name = entry.file_name().to_string_lossy().into_owned();
                let child_rel = if rel.is_empty() { name } else { format!("{rel}/{name}") };
                if let Some(found) = find_cgroup_path(&entry.path(), &child_rel, target) {
                    return Some(found);
                }
            }
        }
    }
    None
}

/// Resolves a kernel cgroup id (kernfs inode) to its cgroupv2 path via cgroupfs.
pub fn cgroup_path_for_id(cgroup_id: u64) -> Option<String> {
    if cgroup_id == 0 {
        return None;
    }
    let cache = CGROUP_CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    if let Ok(map) = cache.lock() {
        if let Some(p) = map.get(&cgroup_id) {
            return Some(p.clone());
        }
    }
    let found = find_cgroup_path(Path::new("/sys/fs/cgroup"), "", cgroup_id)?;
    if let Ok(mut map) = cache.lock() {
        map.insert(cgroup_id, found.clone());
    }
    Some(found)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bpf_object_is_valid_when_available() {
        if let Some(ok) = imp::object_parses() {
            assert!(ok, "embedded eBPF object failed libbpf open/parse");
        }
    }

    #[test]
    fn struct_sizes_match_bpf_maps() {
        #[cfg(bpf_available)]
        {
            assert_eq!(std::mem::size_of::<self::imp::OwnerInfo>(), 32);
            assert_eq!(std::mem::size_of::<self::imp::SockStat>(), 16);
            assert_eq!(std::mem::size_of::<self::imp::ProcExe>(), 128);
        }
    }
}
