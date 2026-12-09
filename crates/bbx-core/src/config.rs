//! Configuration (`%ProgramData%\Blackbox\config.json`). Every field has a
//! default, so a partial or missing file is fine.

use serde::{Deserialize, Serialize};
use std::path::Path;

/// Settings renamed since earlier versions: (old name, new name).
pub const RENAMED_KEYS: &[(&str, &str)] = &[
    ("blackbox_enabled", "trace_enabled"),
    ("blackbox_max_mb", "trace_max_mb"),
    ("blackbox_file_mb", "trace_file_mb"),
    ("blackbox_roll_s", "trace_roll_s"),
    ("blackbox_buffer_kb", "trace_buffer_kb"),
];

/// Rename old setting names in a config.json object to the current ones (if
/// both are there, the current one wins and the old one is dropped).
/// Returns whether anything changed.
pub fn upgrade_keys(v: &mut serde_json::Value) -> bool {
    let Some(m) = v.as_object_mut() else { return false };
    let mut changed = false;
    for (old, new) in RENAMED_KEYS {
        if let Some(val) = m.remove(*old) {
            m.entry(new.to_string()).or_insert(val);
            changed = true;
        }
    }
    changed
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Config {
    /// "standard" or "deep" (trace ETW detail level).
    pub profile: String,

    pub heartbeat_ms: u64,
    pub system_sample_ms: u64,
    pub pool_sample_s: u64,
    pub process_sample_ms: u64,
    /// Full process table every N seconds (between those, only active rows).
    pub process_full_s: u64,
    pub pdh_sample_ms: u64,
    pub gpu_sample_ms: u64,
    pub device_poll_ms: u64,

    pub journal_max_mb: u64,
    pub journal_max_days: u64,
    pub journal_segment_mb: u64,
    pub journal_segment_minutes: u64,

    /// The detailed trace (rolling kernel ETW files in `trace`).
    pub trace_enabled: bool,
    pub trace_max_mb: u64,
    pub trace_file_mb: u32,
    pub trace_roll_s: u64,
    pub trace_buffer_kb: u32,

    pub incidents_max_mb: u64,
    /// Minutes of detailed trace before / after a trigger to keep with an incident.
    pub incident_before_min: u64,
    pub incident_after_s: u64,

    /// Stop growing data when the volume has less than this free.
    pub min_free_disk_mb: u64,

    pub eventlog_channels: Vec<ChannelConfig>,
    /// On first install, also read this much existing history per channel.
    pub eventlog_backfill_hours: u64,

    /// Extra regexes to redact from command lines (value replaced by ***).
    pub redact_patterns: Vec<String>,

    /// Disk health (SMART / NVMe log / temperature) sampling interval.
    pub disk_health_minutes: u64,

    /// User-session agent: keep a ring of low-resolution grayscale
    /// screenshots in memory and save it only with incidents. Off by default
    /// (privacy); turn on for machines where users report visual problems.
    pub screenshots: bool,
    pub screenshot_interval_s: u64,
    /// Frames kept in the ring (interval x frames = seconds of history).
    pub screenshot_frames: usize,
    pub screenshot_width: u32,
    /// Seconds a window must be unresponsive before it counts as hung.
    pub hung_window_s: u64,

    /// Packet capture ring via pktmon (headers only). Off by default.
    pub packet_capture: bool,
    pub packet_capture_mb: u64,
    pub packet_snaplen: u32,

    /// age public keys (age1...). When set, `bbx export` encrypts bundles to
    /// them and never leaves a plaintext copy.
    pub export_recipients: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ChannelConfig {
    pub channel: String,
    /// Condition inside `*[System[ ... ]]`; empty = everything.
    #[serde(default)]
    pub filter: String,
}

fn ch(channel: &str, filter: &str) -> ChannelConfig {
    ChannelConfig { channel: channel.into(), filter: filter.into() }
}

impl Default for Config {
    fn default() -> Self {
        Self {
            profile: "standard".into(),
            heartbeat_ms: 1000,
            system_sample_ms: 2000,
            pool_sample_s: 30,
            process_sample_ms: 2000,
            process_full_s: 60,
            pdh_sample_ms: 2000,
            gpu_sample_ms: 5000,
            device_poll_ms: 5000,
            journal_max_mb: 1536,
            journal_max_days: 30,
            journal_segment_mb: 32,
            journal_segment_minutes: 60,
            trace_enabled: true,
            trace_max_mb: 2048,
            trace_file_mb: 64,
            trace_roll_s: 120,
            trace_buffer_kb: 256,
            incidents_max_mb: 1536,
            incident_before_min: 15,
            incident_after_s: 60,
            min_free_disk_mb: 2048,
            eventlog_channels: vec![
                ch("System", ""),
                ch(
                    "Application",
                    "(Level=1 or Level=2 or Level=3) or Provider[@Name='Application Hang' or \
                     @Name='Windows Error Reporting' or @Name='Application Error' or @Name='MsiInstaller']",
                ),
                ch("Microsoft-Windows-TaskScheduler/Operational", ""),
                ch("Microsoft-Windows-Kernel-PnP/Configuration", ""),
                ch("Microsoft-Windows-DriverFrameworks-UserMode/Operational", ""),
                ch("Microsoft-Windows-Diagnostics-Performance/Operational", ""),
                ch("Microsoft-Windows-Resource-Exhaustion-Detector/Operational", ""),
                ch("Microsoft-Windows-Kernel-Power/Thermal-Operational", ""),
                ch("Microsoft-Windows-Storage-Storport/Operational", ""),
                ch("Microsoft-Windows-Ntfs/Operational", "Level<=3"),
                ch("Microsoft-Windows-WindowsUpdateClient/Operational", ""),
                ch("Microsoft-Windows-Windows Defender/Operational", ""),
                ch("Microsoft-Windows-WLAN-AutoConfig/Operational", ""),
                ch("Microsoft-Windows-NetworkProfile/Operational", ""),
                ch("Microsoft-Windows-Dhcp-Client/Admin", ""),
                ch("Microsoft-Windows-Bits-Client/Operational", "Level<=3"),
                ch("Microsoft-Windows-GroupPolicy/Operational", "Level<=3"),
            ],
            eventlog_backfill_hours: 24,
            redact_patterns: vec![],
            disk_health_minutes: 60,
            screenshots: false,
            screenshot_interval_s: 5,
            screenshot_frames: 24,
            screenshot_width: 800,
            hung_window_s: 5,
            packet_capture: false,
            packet_capture_mb: 256,
            packet_snaplen: 128,
            export_recipients: vec![],
        }
    }
}

impl Config {
    pub fn load(path: &Path) -> Config {
        let Ok(b) = std::fs::read(path) else { return Config::default() };
        let parsed = serde_json::from_slice::<serde_json::Value>(&b).and_then(|mut v| {
            upgrade_keys(&mut v);
            serde_json::from_value(v)
        });
        parsed.unwrap_or_else(|e| {
            log::warn!("config {} is invalid ({e}); using defaults", path.display());
            Config::default()
        })
    }

    /// Rewrite config.json if it still uses setting names from an earlier
    /// version, keeping everything else in it as it is. Returns whether it
    /// changed.
    pub fn upgrade_file(path: &Path) -> std::io::Result<bool> {
        let Ok(b) = std::fs::read(path) else { return Ok(false) };
        let Ok(mut v) = serde_json::from_slice::<serde_json::Value>(&b) else { return Ok(false) };
        if !upgrade_keys(&mut v) {
            return Ok(false);
        }
        std::fs::write(path, serde_json::to_vec_pretty(&v)?)?;
        Ok(true)
    }

    pub fn deep(&self) -> bool {
        self.profile.eq_ignore_ascii_case("deep")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn old_setting_names_still_load() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("config.json");
        std::fs::write(&p, r#"{"blackbox_max_mb": 4096, "blackbox_enabled": false, "screenshots": true, "someday": 1}"#).unwrap();
        let c = Config::load(&p);
        assert_eq!((c.trace_max_mb, c.trace_enabled, c.screenshots), (4096, false, true));

        assert!(Config::upgrade_file(&p).unwrap());
        let v: serde_json::Value = serde_json::from_slice(&std::fs::read(&p).unwrap()).unwrap();
        assert_eq!(v["trace_max_mb"], 4096);
        assert!(v.get("blackbox_max_mb").is_none());
        assert_eq!(v["someday"], 1, "unknown keys are kept");
        assert!(!Config::upgrade_file(&p).unwrap(), "nothing left to upgrade");

        // Both present: the current name wins.
        let mut v = serde_json::json!({"blackbox_roll_s": 60, "trace_roll_s": 300});
        assert!(upgrade_keys(&mut v));
        assert_eq!(v, serde_json::json!({"trace_roll_s": 300}));
    }
}
