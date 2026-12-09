//! `bbx settings`: the Settings window (plain Win32), opened elevated from the
//! tray. Edits config.json, whether Blackbox starts with Windows, and
//! restarts recording so changes take effect.

use crate::install;
use anyhow::{anyhow, bail, Result};
use bbx_core::agentproto::AgentSettings;
use bbx_core::config::Config;
use bbx_core::paths::Paths;
use serde_json::{json, Map, Value};
use std::cell::{Cell, OnceCell, RefCell};
use std::path::Path;
use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, WPARAM};
use windows_sys::Win32::Graphics::Gdi::*;
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::UI::Controls::{
    InitCommonControlsEx, ICC_STANDARD_CLASSES, ICC_TAB_CLASSES, INITCOMMONCONTROLSEX, NMHDR, TCIF_TEXT, TCITEMW,
    EM_SETSEL, TCM_GETCURSEL, TCM_INSERTITEMW, TCM_SETCURSEL, TCN_SELCHANGE,
};
use windows_sys::Win32::UI::Input::KeyboardAndMouse::{EnableWindow, SetFocus};
use windows_sys::Win32::UI::WindowsAndMessaging::*;

const CLASS: &str = "BlackBoxSettings";
const TABS: &[&str] = &["General", "Storage", "Screenshots && network", "Privacy && sharing", "Advanced"];

const ID_SAVE: usize = 1; // IDOK: Enter
const ID_CLOSE: usize = 2; // IDCANCEL: Esc
const ID_TAB: usize = 900;
const ID_DEFAULTS: usize = 902;
const ID_FIELD: usize = 1000;
const WM_APPLIED: u32 = WM_APP + 1;
const WM_CLEARED: u32 = WM_APP + 2;

/// Pseudo-keys that aren't in config.json.
const AUTOSTART: &str = "_autostart";
const USAGE: &str = "_usage";
const CLEAR: &str = "_clear";

#[derive(Clone, Copy)]
enum Kind {
    Check,
    Num(u64, u64),
    Choice(&'static [(&'static str, &'static str)]),
    /// One string per line.
    Lines(i32),
    /// Event log channels: "Channel" or "Channel | filter" per line.
    Channels(i32),
    /// Grey explanatory text, this many lines tall.
    Note(i32),
    /// A push button that acts at once (not part of the saved form).
    Button,
}

/// Column: 0 or 1 on a two-column tab, `FULL` across both.
const FULL: u8 = 9;

struct Field {
    key: &'static str,
    tab: usize,
    col: u8,
    label: &'static str,
    unit: &'static str,
    kind: Kind,
}

const fn f(tab: usize, col: u8, key: &'static str, label: &'static str, unit: &'static str, kind: Kind) -> Field {
    Field { key, tab, col, label, unit, kind }
}

const PROFILES: &[(&str, &str)] = &[("standard", "Standard"), ("deep", "Deep (more detail, more disk)")];

#[rustfmt::skip]
const FIELDS: &[Field] = &[
    // General
    f(0, 0, AUTOSTART, "Start recording when Windows starts (and show the tray icon at sign-in)", "", Kind::Check),
    f(0, 0, "", "Turned off, Blackbox only records after you start it from the Start menu or the tray icon.", "", Kind::Note(1)),
    f(0, 0, "profile", "Detailed trace level", "", Kind::Choice(PROFILES)),
    f(0, 0, "trace_enabled", "Keep a detailed trace (rolling ETW trace for Windows Performance Analyzer)", "", Kind::Check),
    f(0, 0, "hung_window_s", "A window counts as hung after", "seconds", Kind::Num(1, 600)),
    f(0, 0, "incident_before_min", "Each incident keeps the detailed trace from before it", "minutes", Kind::Num(1, 120)),
    f(0, 0, "incident_after_s", "...and after it", "seconds", Kind::Num(0, 600)),
    f(0, 0, "disk_health_minutes", "Check disk health (SMART, temperature) every", "minutes", Kind::Num(5, 1440)),
    f(0, 0, "", "Saving restarts recording for a few seconds so the changes take effect.", "", Kind::Note(1)),
    // Storage
    f(1, 0, USAGE, "", "", Kind::Note(1)),
    f(1, 0, CLEAR, "Delete recordings now...", "", Kind::Button),
    f(1, 0, "journal_max_mb", "Journal (the main recording): at most", "MB", Kind::Num(64, 262_144)),
    f(1, 0, "journal_max_days", "Journal: keep at most", "days", Kind::Num(1, 3650)),
    f(1, 0, "trace_max_mb", "Detailed trace: at most", "MB", Kind::Num(256, 262_144)),
    f(1, 0, "incidents_max_mb", "Saved incidents: at most", "MB", Kind::Num(64, 262_144)),
    f(1, 0, "min_free_disk_mb", "Shrink all limits to a quarter while the drive has less free than", "MB", Kind::Num(256, 1_048_576)),
    f(1, 0, "", "Once a limit is reached the oldest data is deleted first, so Blackbox can run for months. \
                 The most it can ever use is the sum of these limits plus the packet capture ring.", "", Kind::Note(2)),
    // Screenshots & network
    f(2, 0, "screenshots", "Keep screenshots of the desktop with incidents", "", Kind::Check),
    f(2, 0, "", "Small grayscale frames are kept in memory and only written to disk when an incident happens. \
                 Off by default for privacy; turn on when users report visual problems.", "", Kind::Note(2)),
    f(2, 0, "screenshot_interval_s", "Take one every", "seconds", Kind::Num(1, 600)),
    f(2, 0, "screenshot_frames", "Frames kept (interval x frames = history)", "frames", Kind::Num(1, 240)),
    f(2, 0, "screenshot_width", "Width", "pixels", Kind::Num(160, 3840)),
    f(2, 0, "packet_capture", "Capture network packet headers (pktmon ring)", "", Kind::Check),
    f(2, 0, "packet_capture_mb", "Packet capture ring", "MB", Kind::Num(16, 4096)),
    f(2, 0, "packet_snaplen", "Bytes kept per packet", "bytes", Kind::Num(64, 65_535)),
    // Privacy & sharing
    f(3, 0, "export_recipients", "Technician keys (age1..., one per line). Exports are encrypted for these:", "", Kind::Lines(4)),
    f(3, 0, "redact_patterns", "Extra patterns to hide in command lines (regular expressions, one per line):", "", Kind::Lines(5)),
    f(3, 0, "", "Passwords, tokens, keys and URL credentials in command lines are always hidden; these patterns add to that.", "", Kind::Note(2)),
    // Advanced
    f(4, 0, "heartbeat_ms", "Heartbeat", "ms", Kind::Num(250, 10_000)),
    f(4, 0, "system_sample_ms", "System totals", "ms", Kind::Num(500, 60_000)),
    f(4, 0, "process_sample_ms", "Processes", "ms", Kind::Num(500, 60_000)),
    f(4, 0, "process_full_s", "Full process table", "s", Kind::Num(10, 3600)),
    f(4, 0, "pdh_sample_ms", "Disk / NIC / CPU counters", "ms", Kind::Num(500, 60_000)),
    f(4, 0, "gpu_sample_ms", "GPU", "ms", Kind::Num(1000, 60_000)),
    f(4, 0, "device_poll_ms", "Devices", "ms", Kind::Num(1000, 60_000)),
    f(4, 1, "pool_sample_s", "Kernel pool tags", "s", Kind::Num(5, 3600)),
    f(4, 1, "journal_segment_mb", "Journal file size", "MB", Kind::Num(4, 256)),
    f(4, 1, "journal_segment_minutes", "New journal file every", "min", Kind::Num(5, 1440)),
    f(4, 1, "trace_file_mb", "Trace file size", "MB", Kind::Num(16, 1024)),
    f(4, 1, "trace_roll_s", "Trace: new file every", "s", Kind::Num(30, 3600)),
    f(4, 1, "trace_buffer_kb", "Trace buffer", "KB", Kind::Num(16, 16_384)),
    f(4, 1, "eventlog_backfill_hours", "Event log backfill", "hours", Kind::Num(0, 720)),
    f(4, FULL, "eventlog_channels", "Event logs recorded (one per line; an optional XPath filter after |):", "", Kind::Channels(7)),
];

/// Controls created for one field: label, input, unit (any may be null).
#[derive(Clone, Copy)]
struct Ctl {
    label: HWND,
    input: HWND,
    unit: HWND,
}

/// Window handles, fixed once built. Kept apart from the mutable state so
/// Win32 calls (which can re-enter `wndproc`) never run inside a borrow.
struct Ui {
    hwnd: HWND,
    tab: HWND,
    status: HWND,
    save: HWND,
    ctls: Vec<Ctl>,
    notes: Vec<HWND>,
}

thread_local! {
    static UI: OnceCell<Ui> = const { OnceCell::new() };
    /// The form as last loaded or saved, to tell whether anything changed.
    static SAVED: RefCell<Value> = const { RefCell::new(Value::Null) };
    /// Recording is restarting after a save.
    static BUSY: Cell<bool> = const { Cell::new(false) };
}

fn ui<R>(f: impl FnOnce(&Ui) -> R) -> Option<R> {
    UI.with(|u| u.get().map(f))
}

fn saved() -> Value {
    SAVED.with(|s| s.borrow().clone())
}

fn busy() -> bool {
    BUSY.with(Cell::get)
}

fn w(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(Some(0)).collect()
}

fn get_text(h: HWND) -> String {
    unsafe {
        let n = GetWindowTextLengthW(h);
        let mut buf = vec![0u16; n as usize + 1];
        let got = GetWindowTextW(h, buf.as_mut_ptr(), buf.len() as i32);
        String::from_utf16_lossy(&buf[..got.max(0) as usize])
    }
}

fn set_text(h: HWND, s: &str) {
    unsafe { SetWindowTextW(h, w(s).as_ptr()) };
}

fn checked(h: HWND) -> bool {
    unsafe { SendMessageW(h, BM_GETCHECK, 0, 0) == 1 }
}

fn mb(bytes: u64) -> String {
    let m = bytes as f64 / 1_048_576.0;
    if m >= 1024.0 {
        format!("{:.1} GB", m / 1024.0)
    } else {
        format!("{m:.0} MB")
    }
}

fn dir_size(p: &Path) -> u64 {
    crate::agent::dir_size(p)
}

fn usage_text(paths: &Paths) -> String {
    let free = bbx_collect::util::free_disk_bytes(&paths.root).map(|b| format!(", {} free on the drive", mb(b))).unwrap_or_default();
    format!(
        "In use now: journal {}, detailed trace {}, incidents {}{free}.",
        mb(dir_size(&paths.journal())),
        mb(dir_size(&paths.trace())),
        mb(dir_size(&paths.incidents()))
    )
}

/// config.json as JSON with every field present (defaults filled in), plus
/// any keys this version doesn't know, which are kept as they are.
fn load_config_value(paths: &Paths) -> Value {
    let mut raw: Value = std::fs::read(paths.config())
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .filter(Value::is_object)
        .unwrap_or_else(|| json!({}));
    // Old setting names (0.1.2 and earlier) aren't unknown keys to keep.
    bbx_core::config::upgrade_keys(&mut raw);
    let mut full = serde_json::to_value(Config::load(&paths.config())).unwrap_or_else(|_| json!({}));
    if let (Some(full), Some(raw)) = (full.as_object_mut(), raw.as_object()) {
        for (k, v) in raw {
            full.entry(k.clone()).or_insert_with(|| v.clone());
        }
    }
    full
}

/// Values for the form fields only (config keys plus `_autostart`).
fn form_from(cfg: &Value, autostart: bool) -> Value {
    let mut m = Map::new();
    for fd in FIELDS.iter().filter(|fd| !fd.key.is_empty() && fd.key != USAGE) {
        let v = if fd.key == AUTOSTART { Value::Bool(autostart) } else { cfg.get(fd.key).cloned().unwrap_or(Value::Null) };
        m.insert(fd.key.into(), v);
    }
    Value::Object(m)
}

fn defaults_form(autostart: bool) -> Value {
    form_from(&serde_json::to_value(Config::default()).unwrap_or_else(|_| json!({})), autostart)
}

pub fn run() -> Result<()> {
    install::require_admin()?;
    unsafe {
        // Already open: bring it forward instead.
        let existing = FindWindowW(w(CLASS).as_ptr(), std::ptr::null());
        if !existing.is_null() {
            ShowWindow(existing, SW_RESTORE);
            SetForegroundWindow(existing);
            return Ok(());
        }
        let icc = INITCOMMONCONTROLSEX { dwSize: std::mem::size_of::<INITCOMMONCONTROLSEX>() as u32, dwICC: ICC_TAB_CLASSES | ICC_STANDARD_CLASSES };
        InitCommonControlsEx(&icc);
        let hinst = GetModuleHandleW(std::ptr::null());
        let class = w(CLASS);
        let icon = LoadImageW(hinst, 1 as *const u16, IMAGE_ICON, 0, 0, LR_DEFAULTSIZE) as HICON;
        let wc = WNDCLASSEXW {
            cbSize: std::mem::size_of::<WNDCLASSEXW>() as u32,
            style: CS_HREDRAW | CS_VREDRAW,
            lpfnWndProc: Some(wndproc),
            cbClsExtra: 0,
            cbWndExtra: 0,
            hInstance: hinst,
            hIcon: icon,
            hCursor: LoadCursorW(std::ptr::null_mut(), IDC_ARROW),
            hbrBackground: GetSysColorBrush(COLOR_WINDOW),
            lpszMenuName: std::ptr::null(),
            lpszClassName: class.as_ptr(),
            hIconSm: icon,
        };
        if RegisterClassExW(&wc) == 0 {
            bail!("could not register the Settings window class");
        }
        let style = WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX | WS_CLIPCHILDREN;
        let hwnd = CreateWindowExW(
            WS_EX_CONTROLPARENT,
            class.as_ptr(),
            w("Blackbox Settings").as_ptr(),
            style,
            CW_USEDEFAULT,
            CW_USEDEFAULT,
            100,
            100,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            hinst,
            std::ptr::null(),
        );
        if hwnd.is_null() {
            bail!("could not create the Settings window");
        }
        build(hwnd)?;
        // Launched with SW_HIDE (to hide the console): the first ShowWindow
        // may take that from STARTUPINFO, so show twice.
        ShowWindow(hwnd, SW_SHOWNORMAL);
        ShowWindow(hwnd, SW_SHOWNORMAL);
        SetForegroundWindow(hwnd);
        let mut msg: MSG = std::mem::zeroed();
        while GetMessageW(&mut msg, std::ptr::null_mut(), 0, 0) > 0 {
            if IsDialogMessageW(hwnd, &msg) == 0 {
                TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
        }
    }
    Ok(())
}

/// Create every control, size the window to fit, fill in current values.
unsafe fn build(hwnd: HWND) -> Result<()> {
    let hinst = GetModuleHandleW(std::ptr::null());
    let dc = GetDC(std::ptr::null_mut());
    let dpi = GetDeviceCaps(dc, LOGPIXELSX as _);
    ReleaseDC(std::ptr::null_mut(), dc);
    let s = |v: i32| v * dpi / 96;

    let mut ncm: NONCLIENTMETRICSW = std::mem::zeroed();
    ncm.cbSize = std::mem::size_of::<NONCLIENTMETRICSW>() as u32;
    SystemParametersInfoW(SPI_GETNONCLIENTMETRICS, ncm.cbSize, &mut ncm as *mut _ as *mut _, 0);
    let font = CreateFontIndirectW(&ncm.lfMessageFont);

    let mk = |ex: u32, class: &str, text: &str, style: u32, x: i32, y: i32, cw: i32, ch: i32, id: usize| -> HWND {
        let h = CreateWindowExW(
            ex,
            w(class).as_ptr(),
            w(text).as_ptr(),
            WS_CHILD | style,
            s(x),
            s(y),
            s(cw),
            s(ch),
            hwnd,
            id as _,
            hinst,
            std::ptr::null(),
        );
        SendMessageW(h, WM_SETFONT, font as usize, 1);
        h
    };

    const WIDTH: i32 = 660; // client width, in 96-dpi units
    const MARGIN: i32 = 12;
    const PAD: i32 = 24; // inside the tab page
    const TOP: i32 = MARGIN + 34; // below the tab strip
    const ROW: i32 = 30;
    const LINE: i32 = 17;
    const EDIT_W: i32 = 76;

    // Lay out every tab; the tallest decides the window height.
    let mut ctls = Vec::with_capacity(FIELDS.len());
    let mut notes = Vec::new();
    let mut bottom = 0;
    let paths = Paths::from_env();
    for tab in 0..TABS.len() {
        let two_cols = FIELDS.iter().any(|fd| fd.tab == tab && fd.col == 1);
        let inner = WIDTH - 2 * MARGIN - 2 * PAD;
        let col_w = if two_cols { (inner - PAD) / 2 } else { inner };
        let mut y = [TOP + 10; 2];
        for (i, fd) in FIELDS.iter().enumerate().filter(|(_, fd)| fd.tab == tab) {
            let (x, cw, yy) = match fd.col {
                FULL => {
                    let m = y[0].max(y[1]);
                    (MARGIN + PAD, inner, m)
                }
                c => (MARGIN + PAD + c as i32 * (col_w + PAD), col_w, y[c as usize]),
            };
            let id = ID_FIELD + i;
            let null = std::ptr::null_mut();
            let mut c = Ctl { label: null, input: null, unit: null };
            let h = match fd.kind {
                Kind::Check => {
                    c.input = mk(0, "BUTTON", fd.label, WS_TABSTOP | 3 /* BS_AUTOCHECKBOX */, x, yy + 2, cw, 22, id);
                    ROW
                }
                Kind::Num(..) => {
                    let unit_w = if fd.unit.is_empty() { 0 } else { 56 };
                    let label_w = cw - EDIT_W - unit_w - 8;
                    c.label = mk(0, "STATIC", fd.label, 0, x, yy + 6, label_w, 20, 0);
                    c.input = mk(WS_EX_CLIENTEDGE, "EDIT", "", WS_TABSTOP | 0x2000 /* ES_NUMBER */ | 0x80 /* ES_AUTOHSCROLL */, x + label_w + 4, yy + 2, EDIT_W, 23, id);
                    if unit_w > 0 {
                        c.unit = mk(0, "STATIC", fd.unit, 0, x + label_w + EDIT_W + 10, yy + 6, unit_w, 20, 0);
                    }
                    ROW
                }
                Kind::Choice(opts) => {
                    let label_w = cw - 230;
                    c.label = mk(0, "STATIC", fd.label, 0, x, yy + 6, label_w, 20, 0);
                    c.input = mk(0, "COMBOBOX", "", WS_TABSTOP | WS_VSCROLL | 3 /* CBS_DROPDOWNLIST */, x + label_w + 4, yy + 2, 226, 200, id);
                    for (_, text) in opts {
                        SendMessageW(c.input, CB_ADDSTRING, 0, w(text).as_ptr() as LPARAM);
                    }
                    ROW
                }
                Kind::Lines(rows) | Kind::Channels(rows) => {
                    c.label = mk(0, "STATIC", fd.label, 0, x, yy + 4, cw, 20, 0);
                    let eh = rows * LINE + 8;
                    let style = WS_TABSTOP | WS_VSCROLL | WS_HSCROLL | 0x4 /* ES_MULTILINE */ | 0x40 | 0x80 /* auto scroll */ | 0x1000 /* ES_WANTRETURN */;
                    c.input = mk(WS_EX_CLIENTEDGE, "EDIT", "", style, x, yy + 26, cw, eh, id);
                    26 + eh + 12
                }
                Kind::Button => {
                    c.input = mk(0, "BUTTON", fd.label, WS_TABSTOP, x, yy + 2, 190, 28, id);
                    ROW + 10
                }
                Kind::Note(lines) => {
                    let text = if fd.key == USAGE { usage_text(&paths) } else { fd.label.to_string() };
                    c.label = mk(0, "STATIC", &text, 0, x, yy + 4, cw, lines * LINE + 2, 0);
                    notes.push(c.label);
                    lines * LINE + 12
                }
            };
            match fd.col {
                FULL => y = [yy + h; 2],
                c => y[c as usize] = yy + h,
            }
            ctls.push(c);
        }
        bottom = bottom.max(y[0].max(y[1]));
    }

    let page_h = bottom + 12 - MARGIN;
    // Only the tab strip: the page below is the plain window background, so
    // labels and check boxes match it in every theme.
    let tab = mk(0, "SysTabControl32", "", WS_VISIBLE | WS_TABSTOP, MARGIN, MARGIN, WIDTH - 2 * MARGIN, 26, ID_TAB);
    let _ = page_h;
    for (i, name) in TABS.iter().enumerate() {
        let mut text = w(name);
        let mut item: TCITEMW = std::mem::zeroed();
        item.mask = TCIF_TEXT;
        item.pszText = text.as_mut_ptr();
        SendMessageW(tab, TCM_INSERTITEMW, i, &item as *const _ as LPARAM);
    }

    let by = MARGIN + page_h + 12;
    let status = mk(0, "STATIC", "", WS_VISIBLE | 0x100 /* SS_NOTIFY */, MARGIN, by + 6, WIDTH - 2 * MARGIN - 330, 34, 0);
    mk(0, "BUTTON", "Restore defaults", WS_VISIBLE | WS_TABSTOP, WIDTH - MARGIN - 320, by, 120, 28, ID_DEFAULTS);
    let save = mk(0, "BUTTON", "Save", WS_VISIBLE | WS_TABSTOP | 1 /* BS_DEFPUSHBUTTON */, WIDTH - MARGIN - 192, by, 90, 28, ID_SAVE);
    mk(0, "BUTTON", "Close", WS_VISIBLE | WS_TABSTOP, WIDTH - MARGIN - 94, by, 94, 28, ID_CLOSE);
    notes.push(status);

    // Size the window around the client area.
    let mut r = windows_sys::Win32::Foundation::RECT { left: 0, top: 0, right: s(WIDTH), bottom: s(by + 28 + MARGIN) };
    AdjustWindowRectEx(&mut r, GetWindowLongW(hwnd, GWL_STYLE) as u32, 0, WS_EX_CONTROLPARENT);
    SetWindowPos(hwnd, std::ptr::null_mut(), 0, 0, r.right - r.left, r.bottom - r.top, SWP_NOMOVE | SWP_NOZORDER);
    center(hwnd);

    let autostart = install::autostart_enabled().ok_or_else(|| anyhow!("Blackbox is not installed on this PC"))?;
    let form = form_from(&load_config_value(&paths), autostart);
    UI.with(|u| u.set(Ui { hwnd, tab, status, save, ctls, notes })).map_err(|_| anyhow!("Settings window built twice"))?;
    SAVED.with(|s| *s.borrow_mut() = form.clone());
    fill(&form);
    show_tab(0);
    Ok(())
}

unsafe fn center(hwnd: HWND) {
    let mut r = std::mem::zeroed();
    GetWindowRect(hwnd, &mut r);
    let (cw, ch) = (r.right - r.left, r.bottom - r.top);
    let mut wa: windows_sys::Win32::Foundation::RECT = std::mem::zeroed();
    SystemParametersInfoW(SPI_GETWORKAREA, 0, &mut wa as *mut _ as *mut _, 0);
    let x = wa.left + ((wa.right - wa.left) - cw).max(0) / 2;
    let y = wa.top + ((wa.bottom - wa.top) - ch).max(0) / 2;
    SetWindowPos(hwnd, std::ptr::null_mut(), x, y, 0, 0, SWP_NOSIZE | SWP_NOZORDER);
}

fn show_tab(n: usize) {
    ui(|st| unsafe {
        SendMessageW(st.tab, TCM_SETCURSEL, n, 0);
        for (fd, c) in FIELDS.iter().zip(&st.ctls) {
            let how = if fd.tab == n { SW_SHOW } else { SW_HIDE };
            for h in [c.label, c.input, c.unit] {
                if !h.is_null() {
                    ShowWindow(h, how);
                }
            }
        }
    });
}

/// Put form values into the controls.
fn fill(form: &Value) {
    ui(|st| unsafe {
        for (fd, c) in FIELDS.iter().zip(&st.ctls) {
            let Some(v) = form.get(fd.key) else { continue };
            match fd.kind {
                Kind::Check => {
                    SendMessageW(c.input, BM_SETCHECK, v.as_bool().unwrap_or(false) as usize, 0);
                }
                Kind::Num(..) => set_text(c.input, &v.as_u64().map(|n| n.to_string()).unwrap_or_default()),
                Kind::Choice(opts) => {
                    let cur = v.as_str().unwrap_or("");
                    let i = opts.iter().position(|(k, _)| k.eq_ignore_ascii_case(cur)).unwrap_or(0);
                    SendMessageW(c.input, CB_SETCURSEL, i, 0);
                }
                Kind::Lines(_) => {
                    let lines: Vec<&str> = v.as_array().map(|a| a.iter().filter_map(Value::as_str).collect()).unwrap_or_default();
                    set_text(c.input, &lines.join("\r\n"));
                }
                Kind::Channels(_) => {
                    let lines: Vec<String> = v
                        .as_array()
                        .map(|a| {
                            a.iter()
                                .map(|c| {
                                    let ch = c.get("channel").and_then(Value::as_str).unwrap_or("");
                                    match c.get("filter").and_then(Value::as_str).unwrap_or("") {
                                        "" => ch.to_string(),
                                        flt => format!("{ch} | {flt}"),
                                    }
                                })
                                .collect()
                        })
                        .unwrap_or_default();
                    set_text(c.input, &lines.join("\r\n"));
                }
                Kind::Note(_) | Kind::Button => {}
            }
        }
    });
}

/// A field that failed validation: which one and why.
struct Invalid {
    index: usize,
    why: String,
}

/// Read and check the controls.
fn read_form() -> Result<Value, Invalid> {
    let ctls = ui(|st| st.ctls.clone()).unwrap_or_default();
    let mut m = Map::new();
    for (i, (fd, c)) in FIELDS.iter().zip(&ctls).enumerate() {
        let bad = |why: String| Invalid { index: i, why };
        let v = match fd.kind {
            Kind::Note(_) | Kind::Button => continue,
            Kind::Check => Value::Bool(checked(c.input)),
            Kind::Num(lo, hi) => {
                let t = get_text(c.input);
                let what = format!("\"{}\"", fd.label.trim_start_matches("..."));
                let n: u64 = t.trim().parse().map_err(|_| bad(format!("{what} needs a number.")))?;
                if !(lo..=hi).contains(&n) {
                    return Err(bad(format!("{what} must be between {lo} and {hi} {}.", fd.unit)));
                }
                json!(n)
            }
            Kind::Choice(opts) => {
                let sel = unsafe { SendMessageW(c.input, CB_GETCURSEL, 0, 0) };
                json!(opts.get(sel.max(0) as usize).unwrap_or(&opts[0]).0)
            }
            Kind::Lines(_) => {
                let lines: Vec<String> = get_text(c.input).lines().map(str::trim).filter(|l| !l.is_empty()).map(String::from).collect();
                if fd.key == "export_recipients" {
                    crate::crypto::parse_recipients(&lines).map_err(|e| bad(format!("Technician key: {e:#}")))?;
                }
                if fd.key == "redact_patterns" {
                    for p in &lines {
                        regex::Regex::new(p).map_err(|e| bad(format!("Pattern {p:?} isn't a valid regular expression: {e}")))?;
                    }
                }
                json!(lines)
            }
            Kind::Channels(_) => {
                let mut v = Vec::new();
                for line in get_text(c.input).lines().map(str::trim).filter(|l| !l.is_empty()) {
                    let (ch, flt) = line.split_once('|').unwrap_or((line, ""));
                    if ch.trim().is_empty() {
                        return Err(bad(format!("Event log line {line:?} has no channel name.")));
                    }
                    v.push(json!({ "channel": ch.trim(), "filter": flt.trim() }));
                }
                json!(v)
            }
        };
        m.insert(fd.key.into(), v);
    }
    Ok(Value::Object(m))
}

fn set_status(text: &str) {
    ui(|st| set_text(st.status, text));
}

fn focus_field(index: usize) {
    show_tab(FIELDS[index].tab);
    ui(|st| unsafe {
        let h = st.ctls[index].input;
        SetFocus(h);
        SendMessageW(h, EM_SETSEL, 0, -1);
    });
}

fn dirty() -> bool {
    let saved = saved();
    read_form().map_or(true, |f| f != saved)
}

fn save() {
    if busy() {
        return;
    }
    let form = match read_form() {
        Ok(f) => f,
        Err(e) => {
            set_status("");
            focus_field(e.index);
            let hwnd = ui(|st| st.hwnd).unwrap_or(std::ptr::null_mut());
            unsafe { MessageBoxW(hwnd, w(&e.why).as_ptr(), w("Blackbox Settings").as_ptr(), MB_OK | MB_ICONWARNING) };
            return;
        }
    };
    let saved = saved();
    if form == saved {
        set_status("Nothing changed.");
        return;
    }
    let paths = Paths::from_env();
    let result = (|| -> Result<bool> {
        // Write config.json: current file with the form's keys replaced.
        let mut cfg = load_config_value(&paths);
        let before: Config = serde_json::from_value(cfg.clone())?;
        if let (Some(c), Some(f)) = (cfg.as_object_mut(), form.as_object()) {
            for (k, v) in f.iter().filter(|(k, _)| !k.starts_with('_')) {
                c.insert(k.clone(), v.clone());
            }
        }
        let after: Config = serde_json::from_value(cfg.clone())?;
        let config_changed = serde_json::to_value(&before)? != serde_json::to_value(&after)?;
        if config_changed {
            bbx_core::runstate::write_atomic(&paths.config(), &serde_json::to_vec_pretty(&cfg)?)?;
            // The tray icon reads this within a minute, even with recording stopped.
            let agent = serde_json::to_vec_pretty(&AgentSettings::from_config(&after))?;
            std::fs::create_dir_all(paths.public())?;
            bbx_core::runstate::write_atomic(&paths.public().join("agent.json"), &agent)?;
            if before.packet_capture && !after.packet_capture {
                bbx_collect::pktmon::stop();
            }
        }
        let want = form.get(AUTOSTART).and_then(Value::as_bool);
        if want.is_some() && want != saved.get(AUTOSTART).and_then(Value::as_bool) {
            install::apply_autostart(want.unwrap_or(true))?;
        }
        Ok(config_changed)
    })();
    match result {
        Err(e) => set_status(&format!("Not saved: {e:#}")),
        Ok(config_changed) => {
            SAVED.with(|s| *s.borrow_mut() = form);
            if !config_changed {
                set_status("Saved.");
            } else if crate::cli::service_running() {
                set_status("Saved. Restarting recording to apply the changes...");
                restart_recording();
            } else {
                set_status("Saved. The changes apply when recording starts.");
            }
        }
    }
}

/// Stop and start the service (and both ETW sessions) off the UI thread.
fn restart_recording() {
    let Some((hwnd, save)) = ui(|st| (st.hwnd as isize, st.save)) else { return };
    BUSY.with(|b| b.set(true));
    unsafe { EnableWindow(save, 0) };
    std::thread::spawn(move || {
        let r = install::stop_recording().and_then(|_| install::start_recording());
        let ok = r.is_ok() as usize;
        if let Err(e) = r {
            *RESTART_ERROR.lock().unwrap() = Some(format!("{e:#}"));
        }
        unsafe { PostMessageW(hwnd as HWND, WM_APPLIED, ok, 0) };
    });
}

/// "Delete recordings now...": confirm, then clear off the UI thread
/// (recording stops for a few seconds while the files are deleted).
fn clear_recordings(hwnd: HWND) {
    if busy() {
        return;
    }
    let size = install::recordings_size(&Paths::from_env());
    let text = format!(
        "Delete everything Blackbox has recorded on this PC so far ({})?\n\n\
         This includes saved incidents. Recording carries on from now, and your settings are kept.\n\n\
         This can't be undone.",
        mb(size)
    );
    let r = unsafe { MessageBoxW(hwnd, w(&text).as_ptr(), w("Delete recordings").as_ptr(), MB_YESNO | MB_ICONWARNING | MB_DEFBUTTON2) };
    if r != IDYES {
        return;
    }
    let Some(save) = ui(|st| st.save) else { return };
    BUSY.with(|b| b.set(true));
    unsafe { EnableWindow(save, 0) };
    set_status("Deleting recordings...");
    let h = hwnd as isize;
    std::thread::spawn(move || {
        let msg = match install::clear_recordings() {
            Ok((freed, 0)) => format!("Deleted {} of recordings. Recording carries on.", mb(freed)),
            Ok((freed, failed)) => format!("Deleted {}; {failed} file(s) were in use and will be pruned later.", mb(freed)),
            Err(e) => format!("Not fully deleted: {e:#}"),
        };
        *CLEAR_RESULT.lock().unwrap() = Some(msg);
        unsafe { PostMessageW(h as HWND, WM_CLEARED, 0, 0) };
    });
}

static CLEAR_RESULT: std::sync::Mutex<Option<String>> = std::sync::Mutex::new(None);

fn cleared() {
    BUSY.with(|b| b.set(false));
    let msg = CLEAR_RESULT.lock().unwrap().take().unwrap_or_default();
    let usage = usage_text(&Paths::from_env());
    let i = FIELDS.iter().position(|fd| fd.key == USAGE);
    ui(|st| unsafe {
        EnableWindow(st.save, 1);
        if let Some(i) = i {
            set_text(st.ctls[i].label, &usage);
        }
    });
    set_status(&msg);
}

static RESTART_ERROR: std::sync::Mutex<Option<String>> = std::sync::Mutex::new(None);

fn applied(ok: bool) {
    BUSY.with(|b| b.set(false));
    ui(|st| unsafe { EnableWindow(st.save, 1) });
    if ok {
        set_status("Saved and applied. Recording.");
    } else {
        let why = RESTART_ERROR.lock().unwrap().take().unwrap_or_default();
        set_status(&format!("Saved, but recording didn't restart: {why}"));
    }
}

fn close(hwnd: HWND) {
    if busy() {
        set_status("Please wait: Blackbox is restarting recording.");
        return;
    }
    if dirty() {
        let r = unsafe {
            MessageBoxW(hwnd, w("Discard the changes you haven't saved?").as_ptr(), w("Blackbox Settings").as_ptr(), MB_YESNO | MB_ICONQUESTION | MB_DEFBUTTON2)
        };
        if r != IDYES {
            return;
        }
    }
    unsafe { DestroyWindow(hwnd) };
}

unsafe extern "system" fn wndproc(hwnd: HWND, msg: u32, wp: WPARAM, lp: LPARAM) -> LRESULT {
    match msg {
        WM_COMMAND => {
            match wp & 0xFFFF {
                ID_SAVE => save(),
                ID_CLOSE => close(hwnd),
                ID_DEFAULTS => {
                    // Keep start-with-Windows and the technician keys: neither
                    // has a meaningful default, and losing a key would leave
                    // exports unencrypted.
                    let saved = saved();
                    let mut form = defaults_form(saved.get(AUTOSTART).and_then(Value::as_bool).unwrap_or(true));
                    form["export_recipients"] = saved.get("export_recipients").cloned().unwrap_or_else(|| json!([]));
                    fill(&form);
                    set_status("Defaults filled in (technician keys kept). Save to keep them.");
                }
                id if FIELDS.get(id.wrapping_sub(ID_FIELD)).is_some_and(|fd| fd.key == CLEAR) => clear_recordings(hwnd),
                _ => {}
            }
            0
        }
        WM_NOTIFY => {
            let n = &*(lp as *const NMHDR);
            if n.idFrom == ID_TAB && n.code == TCN_SELCHANGE {
                let tab = ui(|st| SendMessageW(st.tab, TCM_GETCURSEL, 0, 0)).unwrap_or(0);
                show_tab(tab.max(0) as usize);
            }
            0
        }
        WM_CTLCOLORSTATIC => {
            let dc = wp as HDC;
            let is_note = ui(|st| st.notes.contains(&(lp as HWND))).unwrap_or(false);
            SetTextColor(dc, GetSysColor(if is_note { COLOR_GRAYTEXT } else { COLOR_WINDOWTEXT }));
            SetBkColor(dc, GetSysColor(COLOR_WINDOW));
            GetSysColorBrush(COLOR_WINDOW) as LRESULT
        }
        WM_APPLIED => {
            applied(wp != 0);
            0
        }
        WM_CLEARED => {
            cleared();
            0
        }
        WM_CLOSE => {
            close(hwnd);
            0
        }
        WM_DESTROY => {
            PostQuitMessage(0);
            0
        }
        _ => DefWindowProcW(hwnd, msg, wp, lp),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_field_is_a_config_key() {
        let cfg = serde_json::to_value(Config::default()).unwrap();
        for fd in FIELDS {
            if fd.key.is_empty() || fd.key.starts_with('_') {
                continue;
            }
            assert!(cfg.get(fd.key).is_some(), "{} is not in Config", fd.key);
        }
    }

    #[test]
    fn defaults_are_within_ranges() {
        let form = defaults_form(true);
        for fd in FIELDS {
            if let Kind::Num(lo, hi) = fd.kind {
                let n = form[fd.key].as_u64().unwrap();
                assert!((lo..=hi).contains(&n), "{} default {n} outside {lo}..={hi}", fd.key);
            }
        }
    }
}
