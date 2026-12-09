//! The detailed trace: a kernel-owned ETW session writing Procmon-grade detail
//! (process, thread, image, disk, file, registry, network, hard faults) to a
//! rolling set of .etl files. See ARCHITECTURE.md §3, tier 1.
//!
//! * Sequential files, rotated by the service (`EVENT_TRACE_CONTROL_UPDATE`
//!   with a new file name) when the current file reaches `trace_file_mb`
//!   (checked every second) or `trace_roll_s`, so all but the newest file
//!   are always complete, even after a power cut. (Kernel/system-logger
//!   sessions reject the self-rolling NEWFILE mode.) Each file is capped by
//!   the kernel at 8x the roll size, so a dead service can't fill the disk.
//! * Every ETW control call runs on its own thread with a timeout: once, a
//!   file switch during a heavy event storm never returned, and the
//!   collector sat stuck for a day without saying so. Now a stuck call is
//!   reported (status record, and `public\health.json` for the tray) and no
//!   further calls are made until it returns.
//! * The session outlives the service: a collector crash doesn't stop it,
//!   and a restarted service adopts it by name.
//! * Blackbox never parses these files while recording.

use crate::util::{below_normal_priority, from_wide, wide, wide_path};
use crate::Ctx;
use anyhow::{anyhow, Result};
use bbx_core::records::{RecordType, TraceSession};
use bbx_core::time::{ft_to_utc, utc_to_ft, FT_PER_SEC};
use std::ffi::c_void;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};

pub const SESSION_NAME: &str = "Blackbox-Trace";

#[repr(C)]
#[derive(Clone, Copy)]
pub struct Guid {
    pub d1: u32,
    pub d2: u16,
    pub d3: u16,
    pub d4: [u8; 8],
}

const fn guid(d1: u32, d2: u16, d3: u16, d4: [u8; 8]) -> Guid {
    Guid { d1, d2, d3, d4 }
}

#[repr(C)]
pub(crate) struct WnodeHeader {
    pub(crate) buffer_size: u32,
    pub(crate) provider_id: u32,
    pub(crate) historical_context: u64,
    pub(crate) timestamp: i64,
    pub(crate) guid: Guid,
    pub(crate) client_context: u32,
    pub(crate) flags: u32,
}

#[repr(C)]
pub(crate) struct EventTraceProperties {
    pub(crate) wnode: WnodeHeader,
    pub(crate) buffer_size: u32,
    pub(crate) minimum_buffers: u32,
    pub(crate) maximum_buffers: u32,
    pub(crate) maximum_file_size: u32,
    pub(crate) log_file_mode: u32,
    pub(crate) flush_timer: u32,
    pub(crate) enable_flags: u32,
    pub(crate) age_limit: i32,
    pub(crate) number_of_buffers: u32,
    pub(crate) free_buffers: u32,
    pub(crate) events_lost: u32,
    pub(crate) buffers_written: u32,
    pub(crate) log_buffers_lost: u32,
    pub(crate) real_time_buffers_lost: u32,
    pub(crate) logger_thread_id: *mut c_void,
    pub(crate) log_file_name_offset: u32,
    pub(crate) logger_name_offset: u32,
}

const _: () = assert!(std::mem::size_of::<EventTraceProperties>() == 120);

#[link(name = "advapi32", kind = "raw-dylib")]
extern "system" {
    pub(crate) fn StartTraceW(handle: *mut u64, name: *const u16, props: *mut EventTraceProperties) -> u32;
    pub(crate) fn ControlTraceW(handle: u64, name: *const u16, props: *mut EventTraceProperties, code: u32) -> u32;
    pub(crate) fn EnableTraceEx2(
        handle: u64,
        provider: *const Guid,
        control: u32,
        level: u8,
        any: u64,
        all: u64,
        timeout: u32,
        params: *const c_void,
    ) -> u32;
}

pub(crate) const WNODE_FLAG_TRACED_GUID: u32 = 0x0002_0000;
const EVENT_TRACE_FILE_MODE_SEQUENTIAL: u32 = 0x0000_0001;
#[cfg(test)]
const EVENT_TRACE_FILE_MODE_NEWFILE: u32 = 0x0000_0008;
pub(crate) const EVENT_TRACE_SYSTEM_LOGGER_MODE: u32 = 0x0200_0000;
pub(crate) const CONTROL_QUERY: u32 = 0;
pub(crate) const CONTROL_STOP: u32 = 1;
const CONTROL_UPDATE: u32 = 2;
pub(crate) const CONTROL_FLUSH: u32 = 3;
pub(crate) const ENABLE_PROVIDER: u32 = 1;
pub(crate) const ERROR_ALREADY_EXISTS: u32 = 183;
pub(crate) const ERROR_ACCESS_DENIED: u32 = 5;
pub(crate) const ERROR_WMI_INSTANCE_NOT_FOUND: u32 = 4201;

// Kernel (SystemTraceProvider) flags.
pub(crate) const F_PROCESS: u32 = 0x0000_0001;
pub(crate) const F_THREAD: u32 = 0x0000_0002;
pub(crate) const F_IMAGE_LOAD: u32 = 0x0000_0004;
const F_PROCESS_COUNTERS: u32 = 0x0000_0008;
const F_CSWITCH: u32 = 0x0000_0010;
const F_DPC: u32 = 0x0000_0020;
const F_INTERRUPT: u32 = 0x0000_0040;
pub(crate) const F_DISK_IO: u32 = 0x0000_0100;
pub(crate) const F_DISK_FILE_IO: u32 = 0x0000_0200;
const F_DISPATCHER: u32 = 0x0000_0800;
const F_MEMORY_HARD_FAULTS: u32 = 0x0000_2000;
pub(crate) const F_NETWORK_TCPIP: u32 = 0x0001_0000;
pub(crate) const F_REGISTRY: u32 = 0x0002_0000;
const F_PROFILE: u32 = 0x0100_0000;
const F_FILE_IO: u32 = 0x0200_0000;
pub(crate) const F_FILE_IO_INIT: u32 = 0x0400_0000;

pub fn kernel_flags(deep: bool) -> u32 {
    let standard = F_PROCESS
        | F_THREAD
        | F_IMAGE_LOAD
        | F_PROCESS_COUNTERS
        | F_DISK_IO
        | F_DISK_FILE_IO
        | F_MEMORY_HARD_FAULTS
        | F_NETWORK_TCPIP
        | F_FILE_IO
        | F_FILE_IO_INIT;
    if deep {
        // Registry reads were ~70% of standard volume on a busy desktop
        // (2026-12-07); the live session keeps registry writes regardless.
        standard | F_REGISTRY | F_CSWITCH | F_DPC | F_INTERRUPT | F_DISPATCHER | F_PROFILE
    } else {
        standard
    }
}

/// (name, guid, level, keywords) of manifest providers added to the session.
const PROVIDERS: &[(&str, Guid, u8, u64)] = &[
    // Only events bound for the System log (sleep, resume, shutdown, power
    // source, thermal, unexpected reboot): that channel bit is in their
    // keyword. With all keywords, CPU performance/idle events were half of
    // everything the detailed trace wrote.
    ("Microsoft-Windows-Kernel-Power", guid(0x331C3B3A, 0x2005, 0x44C2, [0xAC, 0x5E, 0x77, 0x22, 0x0C, 0x37, 0xD6, 0xB4]), 4, KERNEL_POWER_SYSTEM_CHANNEL),
    ("Microsoft-Windows-Kernel-PnP", guid(0x9C205A39, 0x1250, 0x487D, [0xAB, 0xD7, 0xE8, 0x31, 0xC6, 0x29, 0x05, 0x39]), 4, u64::MAX),
    ("Microsoft-Windows-DNS-Client", guid(0x1C95126E, 0x7EEA, 0x49A9, [0xA3, 0xFE, 0xA3, 0x78, 0xB0, 0x3D, 0xDB, 0x4D]), 4, u64::MAX),
    // Warnings and errors only: StorPort's verbose keywords log every I/O.
    ("Microsoft-Windows-StorPort", guid(0xC4636A1E, 0x7986, 0x4646, [0xBF, 0x10, 0x7B, 0xC3, 0xB4, 0xA7, 0x6E, 0x8E]), 3, u64::MAX),
];

const KERNEL_POWER_SYSTEM_CHANNEL: u64 = 0x8000_0000_0000_0000;

/// Our session's GUID (identifies the logger, not a provider).
const SESSION_GUID: Guid = guid(0xB1AC_B0C5, 0x5E55, 0x4B1D, [0x9A, 0x7E, 0x0B, 0x1A, 0xC4, 0xB0, 0x00, 0x01]);

const NAME_CHARS: usize = 1024;

/// EVENT_TRACE_PROPERTIES followed by room for the session and file names.
pub(crate) struct PropsBuf(pub(crate) Vec<u64>);

impl PropsBuf {
    pub(crate) fn new() -> Self {
        let bytes = 120 + 2 * NAME_CHARS * 2;
        let mut v = PropsBuf(vec![0u64; bytes.div_ceil(8)]);
        let p = v.props();
        p.wnode.buffer_size = bytes as u32;
        p.wnode.flags = WNODE_FLAG_TRACED_GUID;
        p.logger_name_offset = 120;
        p.log_file_name_offset = (120 + NAME_CHARS * 2) as u32;
        v
    }
    pub(crate) fn props(&mut self) -> &mut EventTraceProperties {
        unsafe { &mut *(self.0.as_mut_ptr() as *mut EventTraceProperties) }
    }
    #[cfg(test)]
    pub(crate) fn set_file_pub(&mut self, path: &Path) {
        self.set_file(path)
    }
    fn set_file(&mut self, path: &Path) {
        let w = wide_path(path);
        let off = self.props().log_file_name_offset as usize;
        let n = w.len().min(NAME_CHARS);
        unsafe {
            let dst = (self.0.as_mut_ptr() as *mut u8).add(off) as *mut u16;
            std::ptr::copy_nonoverlapping(w.as_ptr(), dst, n);
        }
    }
    fn file(&mut self) -> String {
        let off = self.props().log_file_name_offset as usize;
        unsafe {
            let p = (self.0.as_ptr() as *const u8).add(off) as *const u16;
            from_wide(std::slice::from_raw_parts(p, NAME_CHARS))
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct SessionInfo {
    pub running: bool,
    pub file: String,
    pub buffers_written: u32,
    pub events_lost: u32,
    pub log_buffers_lost: u32,
    pub handle: u64,
}

/// How long an ETW control call may take before it counts as stuck.
const CALL_TIMEOUT: Duration = Duration::from_secs(30);
/// Returned in place of a Win32 error when a call is (or was) stuck.
const STUCK: u32 = 0xB1AC_0001;

/// The outstanding call that timed out: (call id, what it was, when it began).
static STUCK_CALL: Mutex<Option<(u64, &'static str, Instant)>> = Mutex::new(None);
static NEXT_CALL: AtomicU64 = AtomicU64::new(1);

/// If an ETW call is stuck inside Windows: what it was and for how long.
pub fn stuck() -> Option<(&'static str, Duration)> {
    STUCK_CALL.lock().unwrap().map(|(_, what, t)| (what, t.elapsed()))
}

/// Run an ETW control call on its own thread so one that hangs inside
/// Windows can't take the caller with it. While a call is stuck, further
/// calls fail at once rather than piling up more stuck threads.
fn guarded<T: Send + 'static>(what: &'static str, f: impl FnOnce() -> T + Send + 'static) -> std::result::Result<T, u32> {
    guarded_for(CALL_TIMEOUT, what, f)
}

fn guarded_for<T: Send + 'static>(timeout: Duration, what: &'static str, f: impl FnOnce() -> T + Send + 'static) -> std::result::Result<T, u32> {
    if STUCK_CALL.lock().unwrap().is_some() {
        return Err(STUCK);
    }
    let id = NEXT_CALL.fetch_add(1, Ordering::Relaxed);
    let started = Instant::now();
    let (tx, rx) = std::sync::mpsc::channel();
    let spawned = std::thread::Builder::new().name("trace-etw".into()).spawn(move || {
        let r = f();
        // Under the lock, so the caller sees either the result or "stuck".
        let mut g = STUCK_CALL.lock().unwrap();
        let _ = tx.send(r);
        if matches!(*g, Some((i, ..)) if i == id) {
            *g = None;
            log::warn!("trace {what} returned after {} s", started.elapsed().as_secs());
        }
    });
    if spawned.is_err() {
        return Err(STUCK);
    }
    match rx.recv_timeout(timeout) {
        Ok(r) => Ok(r),
        Err(_) => {
            let mut g = STUCK_CALL.lock().unwrap();
            match rx.try_recv() {
                Ok(r) => Ok(r),
                Err(_) => {
                    *g = Some((id, what, started));
                    log::error!("trace {what} has not returned after {} s", timeout.as_secs());
                    Err(STUCK)
                }
            }
        }
    }
}

fn control(code: u32) -> std::result::Result<SessionInfo, u32> {
    control_named(SESSION_NAME, code)
}

fn control_named(session: &'static str, code: u32) -> std::result::Result<SessionInfo, u32> {
    let what = match code {
        CONTROL_QUERY => "query",
        CONTROL_STOP => "stop",
        CONTROL_FLUSH => "flush",
        _ => "control call",
    };
    let (rc, mut pb) = guarded(what, move || {
        let mut pb = PropsBuf::new();
        let name = wide(session);
        let rc = unsafe { ControlTraceW(0, name.as_ptr(), pb.props(), code) };
        (rc, pb)
    })?;
    if rc != 0 {
        return Err(rc);
    }
    let file = pb.file();
    let p = pb.props();
    Ok(SessionInfo {
        running: true,
        file,
        buffers_written: p.buffers_written,
        events_lost: p.events_lost,
        log_buffers_lost: p.log_buffers_lost,
        handle: p.wnode.historical_context,
    })
}

fn stuck_message() -> String {
    match stuck() {
        Some((what, d)) => format!("a trace {what} has been waiting on Windows for {} min; restarting Windows clears it", d.as_secs() / 60),
        None => "a trace call is waiting on Windows".into(),
    }
}

/// Current state of the trace session.
pub fn query() -> std::result::Result<SessionInfo, String> {
    match control(CONTROL_QUERY) {
        Ok(i) => Ok(i),
        Err(ERROR_WMI_INSTANCE_NOT_FOUND) => Ok(SessionInfo::default()),
        Err(ERROR_ACCESS_DENIED) => Err("access denied (run as administrator)".into()),
        Err(STUCK) => Err(stuck_message()),
        Err(e) => Err(format!("ControlTrace query failed: {e}")),
    }
}

pub fn stop() -> Result<()> {
    match control(CONTROL_STOP) {
        Ok(_) | Err(ERROR_WMI_INSTANCE_NOT_FOUND) => Ok(()),
        Err(STUCK) => Err(anyhow!("stopping trace session failed: {}", stuck_message())),
        Err(e) => Err(anyhow!("stopping trace session failed: {e}")),
    }
}

/// The trace session's name in 0.1.2 and earlier. It outlives the service,
/// so after an upgrade it would go on writing to the old folder: stopped
/// when the new version starts the trace (and by `bbx stop` / install).
pub const LEGACY_SESSION_NAME: &str = "BlackBox-Recorder";

/// Stop the session an older version left running, if any.
pub fn stop_legacy() {
    let _ = control_named(LEGACY_SESSION_NAME, CONTROL_STOP);
}

/// Move what older versions kept in `blackbox` folders (the data folder's
/// trace files, and each incident's) to the `trace` folders used now. Files
/// still in use stay behind and move on a later start.
pub fn migrate_legacy_folders(paths: &bbx_core::paths::Paths) {
    move_dir(&paths.root.join("blackbox"), &paths.trace());
    if let Ok(rd) = std::fs::read_dir(paths.incidents()) {
        for inc in rd.flatten() {
            move_dir(&inc.path().join("blackbox"), &inc.path().join("trace"));
        }
    }
}

fn move_dir(old: &Path, new: &Path) {
    if !old.is_dir() {
        return;
    }
    if !new.exists() && std::fs::rename(old, new).is_ok() {
        return;
    }
    if std::fs::create_dir_all(new).is_err() {
        return;
    }
    if let Ok(rd) = std::fs::read_dir(old) {
        for e in rd.flatten() {
            let dest = new.join(e.file_name());
            if !dest.exists() {
                let _ = std::fs::rename(e.path(), dest);
            }
        }
    }
    let _ = std::fs::remove_dir(old); // only once it's empty
}

fn next_file(dir: &Path) -> PathBuf {
    let stamp = chrono::Local::now().format("%Y%m%d-%H%M%S-%3f");
    dir.join(format!("bb-{stamp}.etl"))
}

fn fill(pb: &mut PropsBuf, file: &Path, deep: bool, file_mb: u32, buffer_kb: u32) {
    pb.set_file(file);
    let p = pb.props();
    p.wnode.guid = SESSION_GUID;
    p.wnode.client_context = 1; // QPC timestamps
    p.buffer_size = buffer_kb.clamp(64, 1024);
    p.minimum_buffers = 16;
    p.maximum_buffers = 64; // at most 64 x buffer_size of nonpaged memory
    // Hard cap if rotation stops. 4x was reached between two 5-second checks
    // at ~40 MB/s, right before a file switch hung (2026-12-02).
    p.maximum_file_size = file_mb.max(8) * 8;
    p.log_file_mode = EVENT_TRACE_FILE_MODE_SEQUENTIAL | EVENT_TRACE_SYSTEM_LOGGER_MODE;
    p.flush_timer = 1;
    p.enable_flags = kernel_flags(deep);
}

/// Switch the running session to a fresh file; the previous file is closed
/// and complete. Returns the new file's path.
pub fn rotate(dir: &Path, deep: bool, file_mb: u32, buffer_kb: u32) -> Result<PathBuf> {
    control(CONTROL_FLUSH).ok();
    let file = next_file(dir);
    let mut pb = PropsBuf::new();
    fill(&mut pb, &file, deep, file_mb, buffer_kb);
    let rc = guarded("file switch", move || {
        let name = wide(SESSION_NAME);
        unsafe { ControlTraceW(0, name.as_ptr(), pb.props(), CONTROL_UPDATE) }
    });
    match rc {
        Ok(0) => Ok(file),
        Ok(rc) => Err(anyhow!("switching trace file failed: {rc}")),
        Err(_) => Err(anyhow!("switching trace file failed: {}", stuck_message())),
    }
}

/// Rotate using the settings in config.json (CLI and incidents).
pub fn roll() -> Result<()> {
    let paths = bbx_core::paths::Paths::from_env();
    let cfg = bbx_core::config::Config::load(&paths.config());
    rotate(&paths.trace(), cfg.deep(), cfg.trace_file_mb, cfg.trace_buffer_kb).map(|_| ())
}

/// Start a new session writing to `<dir>\bb-<timestamp>.etl`.
pub fn start(dir: &Path, deep: bool, file_mb: u32, buffer_kb: u32) -> Result<SessionInfo> {
    std::fs::create_dir_all(dir)?;
    let file = next_file(dir);
    let mut pb = PropsBuf::new();
    fill(&mut pb, &file, deep, file_mb, buffer_kb);
    let started = guarded("start", move || {
        let name = wide(SESSION_NAME);
        let mut handle = 0u64;
        let rc = unsafe { StartTraceW(&mut handle, name.as_ptr(), pb.props()) };
        if rc == 0 {
            for (pname, g, level, kw) in PROVIDERS {
                let rc = unsafe { EnableTraceEx2(handle, g, ENABLE_PROVIDER, *level, *kw, 0, 0, std::ptr::null()) };
                if rc != 0 {
                    log::warn!("enabling {pname} in the detailed trace failed: {rc}");
                }
            }
        }
        (rc, handle)
    });
    let handle = match started {
        Ok((0, h)) => h,
        Ok((ERROR_ALREADY_EXISTS, _)) => return query().map_err(|e| anyhow!(e)),
        Ok((ERROR_ACCESS_DENIED, _)) => return Err(anyhow!("starting the trace ETW session needs administrator rights")),
        Ok((e, _)) => return Err(anyhow!("StartTrace failed: {e}")),
        Err(_) => return Err(anyhow!("starting the detailed trace failed: {}", stuck_message())),
    };
    Ok(SessionInfo { running: true, file: file.display().to_string(), handle, ..Default::default() })
}

#[derive(Debug, Clone)]
pub struct EtlFile {
    pub path: PathBuf,
    pub size: u64,
    pub created_ft: i64,
    pub modified_ft: i64,
}

pub fn list_files(dir: &Path) -> Vec<EtlFile> {
    let mut v = Vec::new();
    let Ok(rd) = std::fs::read_dir(dir) else { return v };
    for e in rd.flatten() {
        let p = e.path();
        if p.extension().is_none_or(|x| !x.eq_ignore_ascii_case("etl")) {
            continue;
        }
        let Ok(m) = e.metadata() else { continue };
        let ft = |t: std::io::Result<std::time::SystemTime>| t.map(|t| utc_to_ft(chrono::DateTime::<chrono::Utc>::from(t))).unwrap_or(0);
        v.push(EtlFile { size: m.len(), created_ft: ft(m.created()), modified_ft: ft(m.modified()), path: p });
    }
    v.sort_by_key(|f| f.modified_ft);
    v
}

/// Delete the oldest .etl files until the directory fits `max_bytes`.
/// Files in use by the kernel fail to delete and are skipped.
pub fn prune(dir: &Path, max_bytes: u64) -> (usize, u64) {
    let files = list_files(dir);
    let mut total: u64 = files.iter().map(|f| f.size).sum();
    let (mut n, mut freed) = (0, 0);
    for f in &files {
        if total <= max_bytes {
            break;
        }
        if std::fs::remove_file(&f.path).is_ok() {
            total -= f.size;
            freed += f.size;
            n += 1;
        }
    }
    (n, freed)
}

/// Hard-link (or copy, across volumes) every .etl overlapping [from, to]
/// into `dest`. Hard links keep the data alive after the detailed trace prunes
/// its own copy, at no extra disk cost.
pub fn link_window(dir: &Path, dest: &Path, from_ft: i64, to_ft: i64) -> Result<usize> {
    use windows_sys::Win32::Storage::FileSystem::CreateHardLinkW;
    std::fs::create_dir_all(dest)?;
    let mut n = 0;
    for f in list_files(dir) {
        if f.modified_ft < from_ft || f.created_ft > to_ft {
            continue;
        }
        let target = dest.join(f.path.file_name().unwrap());
        if target.exists() {
            continue;
        }
        let (a, b) = (wide_path(&target), wide_path(&f.path));
        if unsafe { CreateHardLinkW(a.as_ptr(), b.as_ptr(), std::ptr::null()) } == 0 {
            std::fs::copy(&f.path, &target)?;
        }
        n += 1;
    }
    Ok(n)
}

/// Collector loop: ensure the session runs, roll on schedule, prune to budget.
pub fn run(ctx: &Ctx) -> Result<()> {
    below_normal_priority();
    let cfg = &ctx.cfg;
    let dir = ctx.paths.trace();
    if !cfg.trace_enabled {
        ctx.status("trace", "info", "detailed trace disabled in config");
        return Ok(());
    }
    // Upgraded from 0.1.2 or earlier: stop the old session and move its files.
    stop_legacy();
    migrate_legacy_folders(&ctx.paths);
    let ensure = |ctx: &Ctx| -> Result<SessionInfo> {
        match query() {
            Ok(i) if i.running => Ok(i),
            Ok(_) => {
                let i = start(&dir, cfg.deep(), cfg.trace_file_mb, cfg.trace_buffer_kb)?;
                ctx.emit(RecordType::Trace, &TraceSession { action: "started".into(), session: SESSION_NAME.into(), detail: i.file.clone() });
                Ok(i)
            }
            Err(e) => Err(anyhow!(e)),
        }
    };
    let mut info = ensure(ctx)?;
    ctx.emit(RecordType::Trace, &TraceSession { action: "active".into(), session: SESSION_NAME.into(), detail: info.file.clone() });
    set_health(ctx, None);

    let roll_every = Duration::from_secs(cfg.trace_roll_s.max(30));
    let mut last_roll = Instant::now();
    let mut last_check = Instant::now();
    let mut last_prune = Instant::now() - Duration::from_secs(3600);
    let mut last_lost = info.events_lost + info.log_buffers_lost;
    // Is the trace still growing? (buffers written, when that last changed)
    let mut progress = (info.buffers_written, Instant::now());
    // A problem being reported, and when it was last repeated.
    let mut problem: Option<(String, Instant)> = None;
    let mut report = |ctx: &Ctx, p: Option<String>| match (&p, &problem) {
        (None, None) => {}
        (None, Some(_)) => {
            ctx.status("trace", "info", "detailed trace recording again");
            set_health(ctx, None);
            problem = None;
        }
        (Some(msg), prev) => {
            // New problems at once; the same one again hourly.
            if prev.as_ref().is_none_or(|(m, t)| m != msg || t.elapsed() >= Duration::from_secs(3600)) {
                ctx.status("trace", "error", msg.clone());
                set_health(ctx, Some(msg));
                problem = Some((msg.clone(), Instant::now()));
            }
        }
    };
    // Size is checked every second (a storm wrote ~40 MB/s); the session
    // itself every 5 s.
    while !ctx.stop.wait(Duration::from_secs(1)) {
        if last_check.elapsed() >= Duration::from_secs(5) {
            last_check = Instant::now();
            match ensure(ctx) {
                Ok(i) => info = i,
                Err(e) => {
                    let msg = if stuck().is_some() { stuck_message() } else { format!("detailed trace not running and could not be restarted: {e:#}") };
                    report(ctx, Some(msg));
                    continue;
                }
            }
            let lost = info.events_lost + info.log_buffers_lost;
            if lost > last_lost {
                ctx.status("trace", "warn", format!("detailed trace dropped {} buffers/events (system under heavy load)", lost - last_lost));
                last_lost = lost;
            }
            if info.buffers_written != progress.0 {
                progress = (info.buffers_written, Instant::now());
                report(ctx, None);
            } else if progress.1.elapsed() >= Duration::from_secs(300) {
                // Even an idle PC fills a buffer within minutes; try a new file.
                report(ctx, Some(format!("detailed trace has written nothing for {} min", progress.1.elapsed().as_secs() / 60)));
                last_roll = Instant::now() - roll_every;
            }
        }
        if stuck().is_some() {
            continue;
        }
        let current_mb = std::fs::metadata(&info.file).map(|m| m.len() / 1048576).unwrap_or(0);
        if last_roll.elapsed() >= roll_every || current_mb >= cfg.trace_file_mb as u64 {
            last_roll = Instant::now();
            match rotate(&dir, cfg.deep(), cfg.trace_file_mb, cfg.trace_buffer_kb) {
                Ok(f) => info.file = f.display().to_string(),
                Err(e) if stuck().is_some() => report(ctx, Some(format!("{e:#}"))),
                Err(e) => ctx.status("trace", "warn", format!("{e:#}")),
            }
        }
        if last_prune.elapsed() >= Duration::from_secs(60) {
            last_prune = Instant::now();
            let (n, freed) = prune(&dir, cfg.trace_max_mb * 1048576);
            if n > 0 {
                log::debug!("detailed trace pruned {n} files ({} MB)", freed / 1048576);
            }
        }
    }
    // Deliberately leave the session running: it keeps recording through a
    // service restart, and is stopped only by `bbx uninstall`.
    Ok(())
}

/// `public\health.json`, read by the tray icon: a problem the person at the
/// PC should know about (written), or none (removed).
pub const HEALTH_FILE: &str = "health.json";

fn set_health(ctx: &Ctx, problem: Option<&str>) {
    let path = ctx.paths.public().join(HEALTH_FILE);
    match problem {
        None => {
            let _ = std::fs::remove_file(&path);
        }
        Some(p) => {
            let body = serde_json::json!({ "problem": p, "since_ft": bbx_core::time::now_ft() });
            let _ = bbx_core::runstate::write_atomic(&path, body.to_string().as_bytes());
        }
    }
}

pub fn fmt_window(from_ft: i64, to_ft: i64) -> String {
    format!("{} .. {} ({} s)", ft_to_utc(from_ft), ft_to_utc(to_ft), (to_ft - from_ft) / FT_PER_SEC)
}

#[cfg(test)]
mod guard_tests {
    use super::*;

    /// A call that outlives its timeout is reported as stuck, further calls
    /// are refused (no pile-up of stuck threads), and all clears once it
    /// returns. The only test touching the guard, so the global is ours.
    #[test]
    fn stuck_call_is_reported_and_blocks_until_it_returns() {
        let fast = guarded_for(Duration::from_millis(500), "test", || 7);
        assert_eq!(fast, Ok(7));
        assert!(stuck().is_none());

        let slow = guarded_for(Duration::from_millis(100), "test", || std::thread::sleep(Duration::from_millis(600)));
        assert_eq!(slow, Err(STUCK));
        assert_eq!(stuck().map(|(what, _)| what), Some("test"));
        assert_eq!(guarded_for(Duration::from_millis(100), "next", || 1), Err(STUCK), "refused while stuck");

        std::thread::sleep(Duration::from_millis(900));
        assert!(stuck().is_none(), "cleared once the call returned");
        assert_eq!(guarded_for(Duration::from_millis(500), "after", || 2), Ok(2));
    }
}

#[cfg(test)]
mod migrate_tests {
    use super::*;

    #[test]
    fn old_blackbox_folders_move_to_trace() {
        let d = tempfile::tempdir().unwrap();
        let paths = bbx_core::paths::Paths::at(d.path());
        let old = d.path().join("blackbox");
        std::fs::create_dir_all(&old).unwrap();
        std::fs::write(old.join("bb-1.etl"), b"a").unwrap();
        let inc = paths.incidents().join("20261208-1");
        std::fs::create_dir_all(inc.join("blackbox")).unwrap();
        std::fs::write(inc.join("blackbox").join("bb-1.etl"), b"b").unwrap();

        migrate_legacy_folders(&paths);
        assert!(!old.exists());
        assert_eq!(std::fs::read(paths.trace().join("bb-1.etl")).unwrap(), b"a");
        assert_eq!(std::fs::read(inc.join("trace").join("bb-1.etl")).unwrap(), b"b");

        // trace\ already there (a newer start made it): files are merged in.
        std::fs::create_dir_all(&old).unwrap();
        std::fs::write(old.join("bb-2.etl"), b"c").unwrap();
        migrate_legacy_folders(&paths);
        assert!(!old.exists());
        assert!(paths.trace().join("bb-1.etl").exists() && paths.trace().join("bb-2.etl").exists());
    }
}

#[cfg(test)]
mod probe {
    use super::*;

    fn try_start(mode: u32, flags: u32, file_mb: u32) -> u32 {
        let dir = std::env::temp_dir().join("bbx-probe");
        std::fs::create_dir_all(&dir).unwrap();
        let mut pb = PropsBuf::new();
        let file = if mode & EVENT_TRACE_FILE_MODE_NEWFILE != 0 { "probe-%d.etl" } else { "probe.etl" };
        pb.set_file(&dir.join(file));
        {
            let p = pb.props();
            p.wnode.guid = SESSION_GUID;
            p.wnode.client_context = 1;
            p.buffer_size = 256;
            p.minimum_buffers = 16;
            p.maximum_buffers = 64;
            p.maximum_file_size = file_mb;
            p.log_file_mode = mode;
            p.flush_timer = 1;
            p.enable_flags = flags;
        }
        let name = wide("Blackbox-Probe");
        let mut h = 0u64;
        let rc = unsafe { StartTraceW(&mut h, name.as_ptr(), pb.props()) };
        if rc == 0 {
            let mut pb2 = PropsBuf::new();
            unsafe { ControlTraceW(0, name.as_ptr(), pb2.props(), CONTROL_STOP) };
        }
        rc
    }

    #[test]
    #[ignore]
    fn probe_modes() {
        let sys = EVENT_TRACE_SYSTEM_LOGGER_MODE;
        let nf = EVENT_TRACE_FILE_MODE_NEWFILE;
        let seq = 0x1u32; // SEQUENTIAL
        let k = kernel_flags(false);
        for (label, mode, flags, mb) in [
            ("newfile+sys+flags", nf | sys, k, 64),
            ("newfile+sys", nf | sys, 0, 64),
            ("seq+sys+flags", seq | sys, k, 64),
            ("seq+sys+flags nomax", seq | sys, k, 0),
            ("newfile only", nf, 0, 64),
            ("seq only", seq, 0, 64),
        ] {
            println!("{label:<24} -> {}", try_start(mode, flags, mb));
        }
    }
}
