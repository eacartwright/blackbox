//! `bbx install` / `bbx uninstall`.

use crate::service::{DESCRIPTION, DISPLAY_NAME, SERVICE_NAME};
use anyhow::{anyhow, bail, Context, Result};
use bbx_collect::{trace, bootinfo};
use bbx_core::config::Config;
use bbx_core::paths::Paths;
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};
use windows_service::service::{
    ServiceAccess, ServiceAction, ServiceActionType, ServiceErrorControl, ServiceFailureActions,
    ServiceFailureResetPeriod, ServiceInfo, ServiceStartType, ServiceState, ServiceType,
};
use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};

pub struct InstallOptions {
    pub profile: Option<String>,
    pub system_changes: bool,
    pub start: bool,
    /// age public keys to add to `export_recipients`.
    pub recipients: Vec<String>,
}

pub fn is_elevated() -> bool {
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
    use windows_sys::Win32::Security::{GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY};
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
    unsafe {
        let mut tok: HANDLE = std::ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut tok) == 0 {
            return false;
        }
        let mut e = TOKEN_ELEVATION { TokenIsElevated: 0 };
        let mut len = 0u32;
        let ok = GetTokenInformation(tok, TokenElevation, (&mut e as *mut TOKEN_ELEVATION).cast(), 4, &mut len);
        CloseHandle(tok);
        ok != 0 && e.TokenIsElevated != 0
    }
}

pub fn require_admin() -> Result<()> {
    if !is_elevated() {
        bail!("this command must be run from an elevated (Administrator) prompt");
    }
    Ok(())
}

/// Protected DACL: SYSTEM and Administrators, full control, inherited by
/// subfolders and files. Nothing else.
pub const ROOT_SDDL: &str = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";

/// Replace a path's DACL with the one in `sddl` (and its protected flag).
pub fn set_exact_dacl(path: &Path, sddl: &str) -> Result<()> {
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Authorization::{ConvertStringSecurityDescriptorToSecurityDescriptorW, SetNamedSecurityInfoW, SE_FILE_OBJECT};
    use windows_sys::Win32::Security::{GetSecurityDescriptorDacl, ACL, DACL_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION};
    const SDDL_REVISION_1: u32 = 1;
    let w: Vec<u16> = sddl.encode_utf16().chain(Some(0)).collect();
    let p: Vec<u16> = path.as_os_str().to_string_lossy().encode_utf16().chain(Some(0)).collect();
    unsafe {
        let mut sd = std::ptr::null_mut();
        if ConvertStringSecurityDescriptorToSecurityDescriptorW(w.as_ptr(), SDDL_REVISION_1, &mut sd, std::ptr::null_mut()) == 0 {
            bail!("invalid SDDL: {}", std::io::Error::last_os_error());
        }
        let (mut present, mut defaulted) = (0, 0);
        let mut dacl: *mut ACL = std::ptr::null_mut();
        GetSecurityDescriptorDacl(sd, &mut present, &mut dacl, &mut defaulted);
        let rc = SetNamedSecurityInfoW(
            p.as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            dacl,
            std::ptr::null(),
        );
        LocalFree(sd as _);
        if rc != 0 {
            bail!("SetNamedSecurityInfo failed: {}", std::io::Error::from_raw_os_error(rc as i32));
        }
    }
    Ok(())
}

/// End any bbx.exe still running from the install folder (never this
/// process): a service process that failed to exit would lock the exe.
fn kill_installed_bbx() {
    let me = std::process::id();
    let filter_pid = format!("PID ne {me}");
    let out = Command::new("wmic").args(["process", "where", "name='bbx.exe'", "get", "ProcessId,ExecutablePath", "/format:csv"]).output();
    let dir = install_dir().join("bbx.exe").display().to_string().to_ascii_lowercase();
    let mut killed = false;
    if let Ok(o) = out {
        for line in String::from_utf8_lossy(&o.stdout).lines() {
            let cols: Vec<&str> = line.trim().split(',').collect();
            if cols.len() >= 3 && cols[1].to_ascii_lowercase() == dir {
                if let Ok(pid) = cols[2].trim().parse::<u32>() {
                    if pid != me && run("taskkill", &["/PID", &pid.to_string(), "/F"]) {
                        killed = true;
                    }
                }
            }
        }
    } else {
        // wmic missing (newer Windows): fall back to all other bbx.exe processes.
        killed = run("taskkill", &["/F", "/FI", "IMAGENAME eq bbx.exe", "/FI", &filter_pid]);
    }
    if killed {
        println!("Ended a leftover Blackbox process that was still running");
        std::thread::sleep(Duration::from_millis(500));
    }
}

const RUN_KEY: &str = r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run";

fn install_dir() -> PathBuf {
    let pf = std::env::var_os("ProgramFiles").map(PathBuf::from).unwrap_or_else(|| PathBuf::from(r"C:\Program Files"));
    pf.join("Blackbox")
}

fn run(cmd: &str, args: &[&str]) -> bool {
    match Command::new(cmd).args(args).output() {
        Ok(o) if o.status.success() => true,
        Ok(o) => {
            eprintln!("  ! {cmd} {} failed: {}", args.join(" "), String::from_utf8_lossy(&o.stderr).trim());
            false
        }
        Err(e) => {
            eprintln!("  ! could not run {cmd}: {e}");
            false
        }
    }
}

/// Suffix of a program file moved aside because it was still locked.
const SET_ASIDE: &str = ".old-";

/// Copy `src` over `dst`. If `dst` is locked (an old process that can't
/// exit, e.g. stuck in a Windows call, still has it mapped), move it aside:
/// Windows allows renaming a running program's file, just not replacing it.
fn replace_file(src: &Path, dst: &Path) -> Result<()> {
    match std::fs::copy(src, dst) {
        Ok(_) => Ok(()),
        Err(first) if dst.exists() => {
            let name = dst.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
            let aside = dst.with_file_name(format!("{name}{SET_ASIDE}{}", chrono::Local::now().format("%Y%m%d%H%M%S")));
            std::fs::rename(dst, &aside).with_context(|| format!("copy to {} failed ({first}), and moving it aside failed", dst.display()))?;
            println!("{} was still in use; moved it aside to {}", dst.display(), aside.display());
            std::fs::copy(src, dst).with_context(|| format!("copy to {}", dst.display()))?;
            Ok(())
        }
        Err(e) => Err(e).with_context(|| format!("copy to {}", dst.display())),
    }
}

/// Delete program files moved aside by earlier upgrades (those still locked
/// stay until the next one).
fn remove_set_aside(dir: &Path) {
    let Ok(rd) = std::fs::read_dir(dir) else { return };
    for e in rd.flatten() {
        if e.file_name().to_string_lossy().contains(SET_ASIDE) {
            let _ = std::fs::remove_file(e.path());
        }
    }
}

fn wait_for_state(svc: &windows_service::service::Service, want: ServiceState, timeout: Duration) -> bool {
    let t0 = Instant::now();
    while t0.elapsed() < timeout {
        if svc.query_status().map(|s| s.current_state == want).unwrap_or(false) {
            return true;
        }
        std::thread::sleep(Duration::from_millis(250));
    }
    false
}

pub fn install(opts: InstallOptions) -> Result<()> {
    require_admin()?;
    // Reject a mistyped key before changing anything.
    let recipients: Vec<String> = opts.recipients.iter().map(|r| r.trim().to_string()).filter(|r| !r.is_empty()).collect();
    crate::crypto::parse_recipients(&recipients)?;
    let paths = Paths::from_env();
    let mgr = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT | ServiceManagerAccess::CREATE_SERVICE)?;

    // Stop an existing instance so its exe can be replaced.
    let existing = mgr
        .open_service(SERVICE_NAME, ServiceAccess::QUERY_STATUS | ServiceAccess::QUERY_CONFIG | ServiceAccess::STOP | ServiceAccess::CHANGE_CONFIG | ServiceAccess::START)
        .ok();
    // An upgrade keeps "don't start with Windows" if it was turned off.
    let autostart = existing
        .as_ref()
        .and_then(|s| s.query_config().ok())
        .map_or(true, |c| c.start_type != ServiceStartType::OnDemand);
    if let Some(svc) = &existing {
        if svc.query_status()?.current_state != ServiceState::Stopped {
            println!("Stopping the running Blackbox service...");
            svc.stop().ok();
            wait_for_state(svc, ServiceState::Stopped, Duration::from_secs(30));
        }
    }

    // 1. Program files (stop user agents first: their exe would be locked).
    //    Not running is the normal case, so don't report a failure.
    let _ = Command::new("taskkill").args(["/IM", "bbx-agent.exe", "/F"]).output();
    kill_installed_bbx();
    let dir = install_dir();
    std::fs::create_dir_all(&dir)?;
    remove_set_aside(&dir);
    let exe_src = std::env::current_exe()?;
    let exe_dst = dir.join("bbx.exe");
    if !same_file(&exe_src, &exe_dst) {
        replace_file(&exe_src, &exe_dst)?;
    }
    println!("Installed {}", exe_dst.display());
    let agent_src = exe_src.with_file_name("bbx-agent.exe");
    let agent_dst = dir.join("bbx-agent.exe");
    let have_agent = if agent_src.exists() {
        if !same_file(&agent_src, &agent_dst) {
            replace_file(&agent_src, &agent_dst)?;
        }
        println!("Installed {}", agent_dst.display());
        true
    } else {
        println!("Note: bbx-agent.exe not found next to bbx.exe; the user-session agent will not be installed");
        false
    };

    // 2. Data directories, locked to SYSTEM + Administrators; users may only
    //    drop marker files into triggers\. Upgrading from 0.1.2 or earlier:
    //    stop its ETW sessions (they outlive the service) and move its
    //    blackbox\ folders and setting names to the trace ones first.
    stop_legacy_sessions();
    trace::migrate_legacy_folders(&paths);
    if Config::upgrade_file(&paths.config()).unwrap_or(false) {
        println!("Updated setting names in {}", paths.config().display());
    }
    paths.ensure()?;
    let root = paths.root.display().to_string();
    // Exactly SYSTEM + Administrators, protected from inheritance. Replacing
    // the whole DACL also removes entries added later by hand (e.g. Explorer's
    // "Continue" prompt grants the clicking account full control).
    if let Err(e) = set_exact_dacl(&paths.root, ROOT_SDDL) {
        eprintln!("  ! could not set permissions on {root}: {e:#}");
    }
    let children = format!("{root}\\*");
    if !run("icacls", &[&children, "/reset", "/T", "/C", "/Q"]) {
        // Files with a broken ACL can't be reset until Administrators own them.
        run("takeown", &["/F", &root, "/R", "/A", "/D", "Y"]);
        if !run("icacls", &[&children, "/reset", "/T", "/C", "/Q"]) {
            eprintln!("  ! some files under {root} could not be reset; see the messages above");
        }
    }
    // Users: create files in triggers\ (and only touch their own), read public\.
    run("icacls", &[&paths.triggers().display().to_string(), "/grant", "*S-1-5-32-545:(WD,AD,S)", "*S-1-3-0:(OI)(CI)(IO)M", "/Q"]);
    run("icacls", &[&paths.public().display().to_string(), "/grant", "*S-1-5-32-545:(OI)(CI)RX", "/Q"]);
    println!("Data directory {root} (SYSTEM and Administrators only; users can drop marks and read agent settings)");

    // 3. Config.
    let cfg_path = paths.config();
    let mut cfg = Config::load(&cfg_path);
    if let Some(p) = &opts.profile {
        cfg.profile = p.clone();
    }
    let mut added_key = false;
    for r in &recipients {
        if !cfg.export_recipients.contains(r) {
            cfg.export_recipients.push(r.clone());
            added_key = true;
        }
    }
    if added_key {
        println!("Exports will be encrypted for: {}", cfg.export_recipients.join(", "));
    }
    if !cfg_path.exists() || opts.profile.is_some() || added_key {
        std::fs::write(&cfg_path, serde_json::to_vec_pretty(&cfg)?)?;
        println!("Wrote {}", cfg_path.display());
    }

    // 4. Service with automatic restart on failure.
    let info = ServiceInfo {
        name: OsString::from(SERVICE_NAME),
        display_name: OsString::from(DISPLAY_NAME),
        service_type: ServiceType::OWN_PROCESS,
        start_type: if autostart { ServiceStartType::AutoStart } else { ServiceStartType::OnDemand },
        error_control: ServiceErrorControl::Normal,
        executable_path: exe_dst.clone(),
        launch_arguments: vec![OsString::from("service")],
        dependencies: vec![],
        account_name: None,
        account_password: None,
    };
    let svc = match existing {
        Some(svc) => {
            svc.change_config(&info)?;
            svc
        }
        None => mgr.create_service(&info, ServiceAccess::CHANGE_CONFIG | ServiceAccess::START | ServiceAccess::QUERY_STATUS)?,
    };
    svc.set_description(DESCRIPTION)?;
    svc.update_failure_actions(ServiceFailureActions {
        reset_period: ServiceFailureResetPeriod::After(Duration::from_secs(86400)),
        reboot_msg: None,
        command: None,
        actions: Some(vec![
            ServiceAction { action_type: ServiceActionType::Restart, delay: Duration::from_secs(5) },
            ServiceAction { action_type: ServiceActionType::Restart, delay: Duration::from_secs(5) },
            ServiceAction { action_type: ServiceActionType::Restart, delay: Duration::from_secs(60) },
        ]),
    })?;
    svc.set_failure_actions_on_non_crash_failures(true)?;
    let when = if autostart { "starts with Windows" } else { "does not start with Windows; `bbx autostart on` to change" };
    println!("Service '{SERVICE_NAME}' registered ({when}, restarts on failure)");

    // 5. Make Windows record more.
    if opts.system_changes {
        apply_system_changes();
    } else {
        println!("Skipping system changes (--no-system-changes)");
    }

    // 6. User-session agent at every sign-in, and now for this user.
    if have_agent {
        if autostart && set_agent_at_signin(true) {
            println!("Tray agent will start at every user sign-in");
        }
        // Launch through Explorer so it runs unelevated as the signed-in user.
        if std::process::Command::new("explorer.exe").arg(&agent_dst).spawn().is_ok() {
            println!("Tray agent started for this session");
        }
    }

    if opts.start {
        svc.start(&[] as &[&str])?;
        if wait_for_state(&svc, ServiceState::Running, Duration::from_secs(15)) {
            println!("Service started. Recording.");
        } else {
            println!("Service start requested; check `bbx status` in a few seconds.");
        }
    }
    Ok(())
}

fn apply_system_changes() {
    println!("Configuring Windows to keep more evidence:");
    for ch in ["Microsoft-Windows-TaskScheduler/Operational", "Microsoft-Windows-DriverFrameworks-UserMode/Operational"] {
        if run("wevtutil", &["sl", ch, "/e:true"]) {
            println!("  - enabled event channel {ch}");
        }
    }
    for log in ["System", "Application"] {
        if run("wevtutil", &["sl", log, "/ms:134217728"]) {
            println!("  - {log} event log size set to 128 MB");
        }
    }
    // Keep a kernel dump on bugcheck (Automatic memory dump) unless dumps are
    // already set to kernel/complete/automatic/active.
    const CC: &str = r"SYSTEM\CurrentControlSet\Control\CrashControl";
    let current = bootinfo::reg_dword(CC, "CrashDumpEnabled").unwrap_or(7);
    if current == 0 || current == 3 {
        if run("reg", &["add", &format!(r"HKLM\{CC}"), "/v", "CrashDumpEnabled", "/t", "REG_DWORD", "/d", "7", "/f"]) {
            println!("  - crash dumps changed from {current} to Automatic memory dump");
        }
    }
    // Manual crash for total freezes: hold Right Ctrl, press Scroll Lock twice.
    for svc in ["kbdhid", "i8042prt", "hyperkbd"] {
        let key = format!(r"HKLM\SYSTEM\CurrentControlSet\Services\{svc}\Parameters");
        run("reg", &["add", &key, "/v", "CrashOnCtrlScroll", "/t", "REG_DWORD", "/d", "1", "/f"]);
    }
    println!("  - CrashOnCtrlScroll enabled (after the next reboot, hold Right Ctrl + press Scroll Lock twice to force a dump during a total freeze)");
}

/// ETW sessions an older version (0.1.2 and earlier) may have left running
/// under their old names. Only call with the service stopped: Windows may
/// match session names without regard to case.
fn stop_legacy_sessions() {
    trace::stop_legacy();
    bbx_collect::etwlive::stop_session(bbx_collect::etwlive::LEGACY_LIVE_SESSION);
}

/// Deliberate stop: the service and both ETW sessions. (A crashed service
/// leaves the detailed trace running on purpose; a requested stop must not, or
/// nothing would prune its files.)
pub fn stop_recording() -> Result<()> {
    require_admin()?;
    let mgr = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)?;
    let svc = mgr.open_service(SERVICE_NAME, ServiceAccess::QUERY_STATUS | ServiceAccess::STOP).context("Blackbox is not installed")?;
    if svc.query_status()?.current_state != ServiceState::Stopped {
        svc.stop()?;
        if !wait_for_state(&svc, ServiceState::Stopped, Duration::from_secs(30)) {
            bail!("the service did not stop within 30 s");
        }
    }
    trace::stop()?;
    bbx_collect::etwlive::stop_session(bbx_collect::etwlive::LIVE_SESSION);
    stop_legacy_sessions();
    let next_boot = if autostart_enabled() == Some(true) { " (it also starts at the next boot)" } else { "" };
    println!("Blackbox stopped recording. Start it again with `bbx start`{next_boot}.");
    Ok(())
}

pub fn start_recording() -> Result<()> {
    require_admin()?;
    let mgr = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)?;
    let svc = mgr.open_service(SERVICE_NAME, ServiceAccess::QUERY_STATUS | ServiceAccess::START).context("Blackbox is not installed")?;
    if svc.query_status()?.current_state != ServiceState::Running {
        svc.start(&[] as &[&str])?;
        if !wait_for_state(&svc, ServiceState::Running, Duration::from_secs(15)) {
            bail!("the service did not report running within 15 s; see `bbx status`");
        }
    }
    println!("Blackbox is recording.");
    Ok(())
}

fn set_agent_at_signin(on: bool) -> bool {
    if on {
        let cmd = format!("\"{}\"", install_dir().join("bbx-agent.exe").display());
        run("reg", &["add", RUN_KEY, "/v", "BlackboxAgent", "/t", "REG_SZ", "/d", &cmd, "/f"])
    } else {
        // Already absent counts as done.
        let present = Command::new("reg").args(["query", RUN_KEY, "/v", "BlackboxAgent"]).output().is_ok_and(|o| o.status.success());
        !present || run("reg", &["delete", RUN_KEY, "/v", "BlackboxAgent", "/f"])
    }
}

/// Some(true) if the service starts with Windows, Some(false) if it only
/// starts when asked, None if it isn't installed.
pub fn autostart_enabled() -> Option<bool> {
    let mgr = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT).ok()?;
    let svc = mgr.open_service(SERVICE_NAME, ServiceAccess::QUERY_CONFIG).ok()?;
    Some(svc.query_config().ok()?.start_type == ServiceStartType::AutoStart)
}

/// `bbx autostart [on|off]`: whether the service and tray icon start with
/// Windows. Doesn't start or stop recording now.
pub fn autostart(want: Option<bool>) -> Result<()> {
    let Some(on) = want else {
        match autostart_enabled() {
            Some(true) => println!("Blackbox starts with Windows."),
            Some(false) => println!("Blackbox does not start with Windows (turn it on with `bbx autostart on`)."),
            None => bail!("Blackbox is not installed"),
        }
        return Ok(());
    };
    apply_autostart(on)?;
    if on {
        println!("Blackbox will start with Windows.");
    } else {
        println!(
            "Blackbox will no longer start with Windows. Recording carries on until you stop it or restart;\n\
             start it again any time from the Blackbox shortcut in the Start menu or with `bbx start`."
        );
    }
    Ok(())
}

/// Make the service and tray icon start with Windows, or not. Run elevated.
pub fn apply_autostart(on: bool) -> Result<()> {
    require_admin()?;
    let mgr = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)?;
    mgr.open_service(SERVICE_NAME, ServiceAccess::QUERY_CONFIG).context("Blackbox is not installed")?;
    if !run("sc.exe", &["config", SERVICE_NAME, "start=", if on { "auto" } else { "demand" }]) {
        bail!("could not change the service's start type");
    }
    if !set_agent_at_signin(on) {
        bail!("could not change whether the tray icon starts at sign-in");
    }
    Ok(())
}

/// What `clear_recordings` deletes: the recordings themselves, not settings
/// or bookkeeping (event log bookmarks stop old events being read again).
pub fn recordings_size(paths: &Paths) -> u64 {
    [paths.journal(), paths.trace(), paths.incidents()].iter().map(|d| crate::agent::dir_size(d)).sum()
}

/// Delete everything recorded so far and carry on recording: stop the
/// service and ETW sessions (they hold the files open), empty journal\,
/// trace\ and incidents\, then start again if it was running. Returns
/// the bytes freed and how many files could not be deleted.
pub fn clear_recordings() -> Result<(u64, usize)> {
    require_admin()?;
    let paths = Paths::from_env();
    let was_running = crate::cli::service_running();
    let before = recordings_size(&paths);
    stop_recording()?;
    if Config::load(&paths.config()).packet_capture {
        bbx_collect::pktmon::stop(); // its ring file is in the trace folder
    }
    let mut failed = 0;
    for dir in [paths.journal(), paths.trace(), paths.incidents()] {
        let Ok(rd) = std::fs::read_dir(&dir) else { continue };
        for e in rd.flatten() {
            let p = e.path();
            let r = if p.is_dir() { std::fs::remove_dir_all(&p) } else { std::fs::remove_file(&p) };
            if r.is_err() {
                failed += 1;
            }
        }
    }
    // These describe what was just deleted.
    let _ = std::fs::remove_file(paths.state().join(crate::agent::LAST_VERDICT_FILE));
    let _ = std::fs::remove_file(paths.public().join("incident.json"));
    let freed = before.saturating_sub(recordings_size(&paths));
    if was_running {
        start_recording()?;
    }
    Ok((freed, failed))
}

pub fn uninstall(purge: bool) -> Result<()> {
    require_admin()?;
    let mgr = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)?;
    match mgr.open_service(SERVICE_NAME, ServiceAccess::QUERY_STATUS | ServiceAccess::STOP | ServiceAccess::DELETE) {
        Ok(svc) => {
            if svc.query_status()?.current_state != ServiceState::Stopped {
                svc.stop().ok();
                wait_for_state(&svc, ServiceState::Stopped, Duration::from_secs(30));
            }
            svc.delete()?;
            println!("Service removed");
        }
        Err(_) => println!("Service was not installed"),
    }
    trace::stop()?;
    bbx_collect::etwlive::stop_session(bbx_collect::etwlive::LIVE_SESSION);
    stop_legacy_sessions();
    if Config::load(&Paths::from_env().config()).packet_capture {
        bbx_collect::pktmon::stop();
    }
    run("reg", &["delete", RUN_KEY, "/v", "BlackboxAgent", "/f"]);
    run("taskkill", &["/IM", "bbx-agent.exe", "/F"]);
    println!("Tray agent removed");
    println!("Trace and live ETW sessions stopped");
    let paths = Paths::from_env();
    if purge {
        std::fs::remove_dir_all(&paths.root).map_err(|e| anyhow!("removing {}: {e}", paths.root.display()))?;
        println!("Deleted {}", paths.root.display());
    } else {
        println!("Recorded data kept in {} (use --purge to delete it)", paths.root.display());
    }
    println!(
        "Note: event log sizes, crash-dump and CrashOnCtrlScroll settings were left as they are.\n\
         The program itself is in {}; delete that folder once the service is gone.",
        install_dir().display()
    );
    Ok(())
}

fn same_file(a: &Path, b: &Path) -> bool {
    match (std::fs::canonicalize(a), std::fs::canonicalize(b)) {
        (Ok(x), Ok(y)) => x == y,
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn acl(p: &Path) -> String {
        let o = Command::new("icacls").arg(p).output().unwrap();
        String::from_utf8_lossy(&o.stdout).into_owned()
    }

    #[test]
    fn exact_dacl_removes_extra_entries() {
        let d = tempfile::tempdir().unwrap();
        let dir = d.path().join("root");
        std::fs::create_dir(&dir).unwrap();
        std::fs::write(dir.join("f.bin"), b"x").unwrap();
        // An extra explicit entry, like Explorer's "Continue" adds.
        assert!(Command::new("icacls").arg(&dir).args(["/grant", "*S-1-5-32-545:(OI)(CI)F", "/Q"]).status().unwrap().success());
        assert!(acl(&dir).contains(r"BUILTIN\Users"));

        set_exact_dacl(&dir, ROOT_SDDL).unwrap();
        let a = acl(&dir);
        assert!(!a.contains(r"BUILTIN\Users"), "{a}");
        assert!(a.contains(r"NT AUTHORITY\SYSTEM:(OI)(CI)(F)") && a.contains(r"BUILTIN\Administrators:(OI)(CI)(F)"), "{a}");
        assert_eq!(a.lines().filter(|l| l.contains(":(")).count(), 2, "{a}");

        // Give ourselves back access so the temp dir can be removed.
        set_exact_dacl(&dir, "D:P(A;OICI;FA;;;WD)").unwrap();
    }
}
