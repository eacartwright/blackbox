//! bbx — Blackbox for Windows.

mod agent;
mod ai;
mod cli;
mod crypto;
mod dataset;
mod digest;
mod export;
mod incidents;
mod ingest;
mod install;
mod report;
mod service;
mod settings;
mod suspects;
mod viewer;

use anyhow::Result;
use clap::{Parser, Subcommand};

#[derive(Parser)]
#[command(name = "bbx", version, about = "Blackbox: records what a Windows PC is doing, to diagnose freezes and crashes", long_about = None)]
struct Args {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Install (or update) and start the Blackbox service. Run elevated.
    Install {
        /// Trace detail: "standard" (default) or "deep".
        #[arg(long)]
        profile: Option<String>,
        /// Don't change event log sizes, crash-dump or CrashOnCtrlScroll settings.
        #[arg(long)]
        no_system_changes: bool,
        /// Register the service but don't start it.
        #[arg(long)]
        no_start: bool,
        /// Technician public key (age1...) that exports are encrypted for.
        /// Added to export_recipients in config.json. Repeatable.
        #[arg(long = "recipient")]
        recipients: Vec<String>,
    },
    /// Stop recording: stops the service and both ETW sessions. Run elevated.
    Stop,
    /// Start recording again. Run elevated.
    Start,
    /// Show or change whether Blackbox starts with Windows (the service and
    /// the tray icon). Changing it needs an elevated prompt.
    Autostart {
        #[arg(value_parser = ["on", "off"])]
        state: Option<String>,
    },
    /// Delete everything recorded so far (journal, detailed trace, incidents) and
    /// keep recording from now on. Settings are kept. Run elevated.
    Clear {
        /// Don't ask for confirmation.
        #[arg(long)]
        yes: bool,
    },
    /// Open the Settings window. Run elevated (the tray's Settings… does).
    Settings,
    /// Stop and remove the service and the trace session. Run elevated.
    Uninstall {
        /// Also delete all recorded data.
        #[arg(long)]
        purge: bool,
    },
    /// Show whether recording is healthy.
    Status,
    /// Record in the foreground (for testing). Ctrl+C to stop.
    Run {
        #[arg(short, long)]
        verbose: bool,
        /// Stop automatically after this many seconds.
        #[arg(long)]
        for_secs: Option<u64>,
    },
    /// Show what the machine was doing around a moment, e.g. `bbx around 16:30`.
    Around {
        /// When: "16:30", "4:30pm", "2026-11-19 16:30", "-15m".
        #[arg(allow_hyphen_values = true)]
        time: String,
        /// Minutes before the moment to show.
        #[arg(short, long, default_value_t = 5)]
        minutes: u64,
        /// Minutes after the moment to show.
        #[arg(short, long, default_value_t = 1)]
        after: u64,
    },
    /// How did the last boot end? (power loss, freeze, bugcheck, clean...)
    LastShutdown,
    /// Print raw journal records.
    Dump {
        #[arg(long, allow_hyphen_values = true)]
        from: Option<String>,
        #[arg(long, allow_hyphen_values = true)]
        to: Option<String>,
        /// Comma-separated record types, e.g. Heartbeat,EventLog.
        #[arg(long, short = 't')]
        types: Option<String>,
        /// Only the newest N matching records.
        #[arg(long, short = 'n')]
        last: Option<usize>,
        /// JSON lines output.
        #[arg(long)]
        json: bool,
    },
    /// Mark "it just happened": saves the trace window with a note.
    Mark {
        /// What the user saw.
        note: Vec<String>,
    },
    /// Package a time range or incident into one .zip for analysis elsewhere.
    Export {
        /// An incident id (folder name under incidents\).
        #[arg(long)]
        incident: Option<String>,
        /// The newest incident from the last 24 hours, or else the last
        /// 30 minutes (used by the tray's "Send to technician").
        #[arg(long)]
        latest: bool,
        /// Centre time, e.g. "16:30" (with --minutes / --after).
        #[arg(long, allow_hyphen_values = true)]
        around: Option<String>,
        #[arg(long, allow_hyphen_values = true)]
        from: Option<String>,
        #[arg(long, allow_hyphen_values = true)]
        to: Option<String>,
        #[arg(short, long, default_value_t = 15)]
        minutes: u64,
        #[arg(short, long, default_value_t = 2)]
        after: u64,
        /// Output .zip path.
        #[arg(short, long)]
        out: Option<std::path::PathBuf>,
        /// Leave out trace .etl files (much smaller).
        #[arg(long)]
        no_etl: bool,
        /// Encrypt to this age public key (repeatable). Defaults to
        /// export_recipients from config.json.
        #[arg(long = "recipient")]
        recipients: Vec<String>,
    },
    /// Create a technician key pair for encrypted bundles.
    /// Saved in %APPDATA%\Blackbox, where `view` and `decrypt` find it.
    Keygen {
        /// Save the key somewhere else instead.
        #[arg(short, long)]
        out: Option<std::path::PathBuf>,
    },
    /// Use a technician key file you already have on this PC: copies it to
    /// %APPDATA%\Blackbox (keys already there are kept). With no file, asks
    /// for one.
    ImportKey { file: Option<std::path::PathBuf> },
    /// Decrypt a bundle made with --recipient / export_recipients.
    Decrypt {
        file: std::path::PathBuf,
        /// Technician key (default: the one `bbx keygen` saved).
        #[arg(short, long)]
        identity: Option<std::path::PathBuf>,
        #[arg(short, long)]
        out: Option<std::path::PathBuf>,
    },
    /// List saved incidents.
    Incidents,
    /// Diagnostics. `bbx diag live` checks live ETW decoding (elevated).
    Diag {
        #[command(subcommand)]
        what: DiagCmd,
    },
    /// Open the viewer: timeline playback, suspects, trace drill-down
    /// and Claude analysis, in the browser.
    View {
        #[command(flatten)]
        src: Source,
        /// Port on 127.0.0.1 (0 = any free port).
        #[arg(long, default_value_t = 0)]
        port: u16,
        /// Print the URL but don't open a browser.
        #[arg(long)]
        no_browser: bool,
        /// Claude model for analysis.
        #[arg(long, default_value = ai::DEFAULT_MODEL)]
        model: String,
        /// Quit after this many seconds with the page closed (the tray's
        /// "View recordings" runs it hidden). 0 = keep running.
        #[arg(long, default_value_t = 0)]
        idle_exit: u64,
        /// Write the page address (or "EMPTY" / "ERROR: ...") to this file
        /// instead of opening a browser. The tray uses it: an elevated
        /// process can't open the user's browser.
        #[arg(long, hide = true)]
        url_file: Option<std::path::PathBuf>,
    },
    /// Print the rule-based suspects for a bundle.
    Suspects {
        #[command(flatten)]
        src: Source,
    },
    /// Write the digest that `analyze` sends to Claude (to review it first).
    Digest {
        #[command(flatten)]
        src: Source,
        #[arg(short, long)]
        out: Option<std::path::PathBuf>,
    },
    /// Ask Claude what happened (needs ANTHROPIC_API_KEY).
    Analyze {
        #[command(flatten)]
        src: Source,
        /// An optional question to focus the analysis.
        #[arg(short, long)]
        question: Option<String>,
        #[arg(long, default_value = ai::DEFAULT_MODEL)]
        model: String,
        /// Also save the answer (Markdown).
        #[arg(short, long)]
        out: Option<std::path::PathBuf>,
    },
    /// Detailed trace (ETW session) control. Was `bbx blackbox`, still accepted.
    #[command(name = "trace", alias = "blackbox")]
    Blackbox {
        #[command(subcommand)]
        action: BlackboxCmd,
    },
    /// Entry point used by the Windows service manager.
    #[command(hide = true)]
    Service,
}

/// Where the data comes from: a bundle, or this machine's own journal.
#[derive(clap::Args)]
struct Source {
    /// Export bundle (.zip, or .zip.age with -i).
    bundle: Option<std::path::PathBuf>,
    /// Technician key for encrypted bundles.
    #[arg(short, long)]
    identity: Option<std::path::PathBuf>,
    /// Read this machine's journal instead of a bundle (elevated).
    #[arg(long)]
    local: bool,
    /// With --local: centre time, e.g. "16:30" or "-20m".
    #[arg(long, allow_hyphen_values = true)]
    around: Option<String>,
    /// With --local: minutes before / after the centre time.
    #[arg(short, long, default_value_t = 30)]
    minutes: u64,
    #[arg(short, long, default_value_t = 5)]
    after: u64,
}

#[derive(Subcommand)]
enum DiagCmd {
    /// Run the live ETW consumer for a few seconds and show what it decoded.
    Live {
        #[arg(long, default_value_t = 15)]
        secs: u64,
    },
}

#[derive(Subcommand)]
enum BlackboxCmd {
    /// Show the session state and files.
    Status,
    /// Close the current .etl file and start the next.
    Roll,
    /// Stop the session (the service restarts it unless stopped too).
    Stop,
}

/// The Windows "Open" dialog, for a bundle from a client.
fn pick_bundle() -> Option<std::path::PathBuf> {
    pick_file("Blackbox bundles (*.zip.age, *.zip)\0*.age;*.zip\0All files\0*.*\0\0", "Open a Blackbox bundle")
}

/// The Windows "Open" dialog, for a technician key file the technician
/// already has (from another PC or a backup).
fn pick_key() -> Option<std::path::PathBuf> {
    pick_file("Technician key (*.key)\0*.key\0All files\0*.*\0\0", "Choose your Blackbox technician key")
}

/// A message box (for the viewer started by double-click, where console
/// output would vanish). Returns true for OK / Yes.
fn ask(text: &str, buttons: u32) -> bool {
    use windows_sys::Win32::UI::WindowsAndMessaging::{MessageBoxW, IDOK, IDYES, MB_SETFOREGROUND};
    let w = |s: &str| s.encode_utf16().chain(Some(0)).collect::<Vec<u16>>();
    let r = unsafe { MessageBoxW(std::ptr::null_mut(), w(text).as_ptr(), w("Blackbox").as_ptr(), buttons | MB_SETFOREGROUND) };
    r == IDOK || r == IDYES
}

/// Open a bundle. An encrypted one that the saved technician key can't open
/// (or with no key saved yet) asks for the key file once, saves it to
/// %APPDATA%\Blackbox, and from then on bundles just open.
fn open_bundle(b: &std::path::Path, identity: Option<&std::path::Path>) -> Result<dataset::Dataset> {
    use windows_sys::Win32::UI::WindowsAndMessaging::{MB_ICONINFORMATION, MB_ICONWARNING, MB_OKCANCEL};
    let encrypted = b.extension().is_some_and(|e| e.eq_ignore_ascii_case("age"));
    if !encrypted || identity.is_some() {
        return dataset::Dataset::open_bundle(b, identity);
    }
    let key = crypto::default_key_path();
    let mut text = if key.exists() {
        match dataset::Dataset::open_bundle(b, None) {
            Err(e) if e.downcast_ref::<crypto::WrongKey>().is_some() => {
                "This bundle was encrypted for a different technician key than the one saved on this PC.\n\nChoose the key file it was made for (a .key file). It's added to this PC, and your current key keeps working too.".to_string()
            }
            other => return other,
        }
    } else {
        "This bundle is encrypted. To open it, choose your technician key file (blackbox-tech.key).\n\nBlackbox saves it on this PC, so you only do this once.".to_string()
    };
    loop {
        if !ask(&text, MB_OKCANCEL | MB_ICONINFORMATION) {
            anyhow::bail!("no technician key chosen, so {} can't be opened", b.display());
        }
        let Some(file) = pick_key() else { anyhow::bail!("no technician key chosen, so {} can't be opened", b.display()) };
        // Check the key opens this bundle before saving it.
        match crypto::read_identities(&file).and_then(|_| dataset::Dataset::open_bundle(b, Some(&file))) {
            Ok(ds) => {
                if let Err(e) = crypto::import_key(&file, &key) {
                    ask(&format!("The bundle opened, but the key couldn't be saved for next time:\n\n{e:#}"), MB_OKCANCEL | MB_ICONWARNING);
                }
                return Ok(ds);
            }
            Err(e) if e.downcast_ref::<crypto::WrongKey>().is_some() => {
                text = format!("{} can't open this bundle: it was encrypted for a different technician key.\n\nChoose another key file?", file.display());
            }
            Err(e) => text = format!("That file didn't work:\n\n{e:#}\n\nChoose another key file?"),
        }
    }
}

fn pick_file(filter: &str, title: &str) -> Option<std::path::PathBuf> {
    use windows_sys::Win32::UI::Controls::Dialogs::{GetOpenFileNameW, OFN_FILEMUSTEXIST, OFN_PATHMUSTEXIST, OPENFILENAMEW};
    let filter: Vec<u16> = filter.encode_utf16().collect();
    let title: Vec<u16> = title.encode_utf16().chain(Some(0)).collect();
    let mut buf = vec![0u16; 4096];
    let mut ofn: OPENFILENAMEW = unsafe { std::mem::zeroed() };
    ofn.lStructSize = std::mem::size_of::<OPENFILENAMEW>() as u32;
    ofn.lpstrFilter = filter.as_ptr();
    ofn.lpstrFile = buf.as_mut_ptr();
    ofn.nMaxFile = buf.len() as u32;
    ofn.lpstrTitle = title.as_ptr();
    ofn.Flags = OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST;
    if unsafe { GetOpenFileNameW(&mut ofn) } == 0 {
        return None;
    }
    let len = buf.iter().position(|&c| c == 0).unwrap_or(0);
    Some(String::from_utf16_lossy(&buf[..len]).into())
}

fn load(src: &Source, ask_for_key: bool) -> Result<dataset::Dataset> {
    use bbx_core::time::{now_ft, parse_user_time, FT_PER_SEC};
    if src.local {
        let paths = bbx_core::paths::Paths::from_env();
        let at = src.around.as_deref().map(parse_user_time).transpose()?.unwrap_or_else(now_ft);
        let from = at - src.minutes as i64 * 60 * FT_PER_SEC;
        let to = (at + src.after as i64 * 60 * FT_PER_SEC).min(now_ft());
        return dataset::Dataset::open_local(&paths, from, to, at);
    }
    // No bundle given (the Start menu "Blackbox Viewer"): ask for one.
    let picked = if src.bundle.is_none() { pick_bundle() } else { None };
    let b = src.bundle.as_ref().or(picked.as_ref()).ok_or_else(|| anyhow::anyhow!("no bundle chosen: give a bundle path, or --local"))?;
    let ds = if ask_for_key { open_bundle(b, src.identity.as_deref())? } else { dataset::Dataset::open_bundle(b, src.identity.as_deref())? };
    eprintln!("Loaded {} records from {}", ds.records.len(), b.display());
    Ok(ds)
}

fn main() {
    let args = Args::parse();
    let res: Result<()> = match args.cmd {
        Cmd::Install { profile, no_system_changes, no_start, recipients } => install::install(install::InstallOptions {
            profile,
            system_changes: !no_system_changes,
            start: !no_start,
            recipients,
        }),
        Cmd::Uninstall { purge } => install::uninstall(purge),
        Cmd::Stop => install::stop_recording(),
        Cmd::Start => install::start_recording(),
        Cmd::Settings => settings::run(),
        Cmd::Clear { yes } => cli::clear(yes),
        Cmd::Autostart { state } => install::autostart(state.map(|s| s == "on")),
        Cmd::Status => cli::status(),
        Cmd::Run { verbose, for_secs } => cli::run_console(verbose, for_secs),
        Cmd::Around { time, minutes, after } => cli::around(&time, minutes, after),
        Cmd::LastShutdown => cli::last_shutdown(),
        Cmd::Dump { from, to, types, last, json } => cli::dump(from, to, types, last, json),
        Cmd::Mark { note } => cli::mark(&note.join(" ")),
        Cmd::Export { incident, latest, around, from, to, minutes, after, out, no_etl, recipients } => {
            cli::export(incident, latest, around, from, to, minutes, after, out, !no_etl, recipients)
        }
        Cmd::Keygen { out } => {
            let out = out.unwrap_or_else(crypto::default_key_path);
            if out.exists() {
                // Already set up: show the public key again instead of failing.
                crypto::public_key_of(&out).map(|public| {
                    println!("You already have a technician key: {}", out.display());
                    println!("Its public key, for the client setup or --recipient:");
                    println!("  {public}");
                })
            } else {
                crypto::keygen(&out).map(|public| {
                    println!("Wrote {} (keep it private, and back it up: bundles can't be opened without it).", out.display());
                    println!("Public key, for the client setup or --recipient:");
                    println!("  {public}");
                })
            }
        }
        Cmd::ImportKey { file } => match file.or_else(pick_key) {
            None => Err(anyhow::anyhow!("no key file chosen")),
            Some(f) => crypto::import_key(&f, &crypto::default_key_path()).map(|public| {
                println!("Saved to {}", crypto::default_key_path().display());
                println!("Its public key, for the client setup or --recipient:");
                println!("  {public}");
            }),
        },
        Cmd::Decrypt { file, identity, out } => {
            let identity = identity.unwrap_or_else(crypto::default_key_path);
            let out = out.unwrap_or_else(|| file.with_extension(""));
            crypto::read_identities(&identity).and_then(|ids| crypto::decrypt_file(&file, &out, &ids)).map(|_| println!("Wrote {}", out.display()))
        }
        Cmd::Incidents => cli::incidents(),
        Cmd::View { src, port, no_browser, model, idle_exit, url_file } => (|| -> Result<()> {
            let local = src.local.then(bbx_core::paths::Paths::from_env);
            let idle_exit = (idle_exit > 0).then(|| std::time::Duration::from_secs(idle_exit));
            let ds = match load(&src, true) {
                Ok(ds) => ds,
                Err(e) => {
                    if let Some(f) = &url_file {
                        viewer::write_url_file(f, &format!("ERROR: {e:#}"));
                    }
                    return Err(e);
                }
            };
            // Nothing recorded at all yet: say so rather than show an empty page.
            if let (Some(f), Some(paths)) = (&url_file, &local) {
                if ds.records.is_empty() && dataset::list_incidents(paths).is_empty() {
                    viewer::write_url_file(f, "EMPTY");
                    return Ok(());
                }
            }
            let open_browser = !no_browser && url_file.is_none();
            viewer::serve(ds, viewer::ViewOptions { port, open_browser, model, local, idle_exit, url_file })
        })(),
        Cmd::Suspects { src } => load(&src, false).map(|ds| print!("{}", suspects::to_text(&suspects::analyze(&ds)))),
        Cmd::Digest { src, out } => load(&src, false).and_then(|ds| {
            let d = digest::build(&ds, &suspects::analyze(&ds));
            match out {
                Some(p) => std::fs::write(&p, &d).map(|_| println!("Wrote {} ({} KB)", p.display(), d.len() / 1024)).map_err(Into::into),
                None => {
                    print!("{d}");
                    Ok(())
                }
            }
        }),
        Cmd::Analyze { src, question, model, out } => load(&src, false).and_then(|ds| {
            let d = digest::build(&ds, &suspects::analyze(&ds));
            eprintln!("Sending a {} KB digest to {model}...", d.len() / 1024);
            let r = ai::analyze(&model, &d, question.as_deref(), None, |t| {
                use std::io::Write;
                print!("{t}");
                std::io::stdout().flush().ok();
            })?;
            println!();
            eprintln!(
                "[{}: {} input tokens ({} cached), {} output tokens{}]",
                r.model,
                r.input_tokens + r.cache_read_tokens + r.cache_write_tokens,
                r.cache_read_tokens,
                r.output_tokens,
                if r.fallback { ", answered by the fallback model" } else { "" }
            );
            if let Some(p) = out {
                std::fs::write(&p, &r.text)?;
                eprintln!("Saved {}", p.display());
            }
            Ok(())
        }),
        Cmd::Diag { what: DiagCmd::Live { secs } } => cli::diag_live(secs),
        Cmd::Blackbox { action } => match action {
            BlackboxCmd::Status => cli::blackbox_status(),
            BlackboxCmd::Roll => bbx_collect::blackbox::roll(),
            BlackboxCmd::Stop => bbx_collect::blackbox::stop(),
        },
        Cmd::Service => service::run_dispatcher(),
    };
    if let Err(e) = res {
        eprintln!("error: {e:#}");
        pause_if_own_window();
        std::process::exit(1);
    }
}

/// Started by a double-click or the Start menu, the console window is ours
/// alone and would close before the error could be read: wait for Enter.
/// Not when the window is hidden (the tray runs bbx that way) or shared
/// with a terminal.
fn pause_if_own_window() {
    use windows_sys::Win32::System::Console::{GetConsoleProcessList, GetConsoleWindow};
    use windows_sys::Win32::UI::WindowsAndMessaging::IsWindowVisible;
    let mut ids = [0u32; 4];
    let alone = unsafe { GetConsoleProcessList(ids.as_mut_ptr(), ids.len() as u32) } == 1;
    let visible = unsafe {
        let w = GetConsoleWindow();
        !w.is_null() && IsWindowVisible(w) != 0
    };
    if alone && visible {
        eprintln!("\nPress Enter to close this window.");
        let _ = std::io::stdin().read_line(&mut String::new());
    }
}
