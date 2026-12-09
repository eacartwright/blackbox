// Embed the tray icons in bbx-agent.exe. Resource 1 (recording) is also the
// exe's own icon; resource 2 is shown while recording is stopped.
// Keep the ids in sync with ICON_RECORDING / ICON_STOPPED in main.rs.
//
// Also sets BBX_BUILD_YEAR, the year shown in the About box's copyright line:
// the year the build was made. Build scripts rerun only when the files above
// change, so it is refreshed at each version bump (the workspace Cargo.toml).
fn main() {
    println!("cargo:rerun-if-changed=Cargo.toml"); // version info (package.metadata.winresource)
    println!("cargo:rerun-if-changed=../../Cargo.toml"); // the workspace version
    println!("cargo:rerun-if-changed=../../assets/blackbox.ico");
    println!("cargo:rerun-if-changed=../../assets/blackbox-stopped.ico");
    println!("cargo:rustc-env=BBX_BUILD_YEAR={}", build_year());
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        let mut res = winresource::WindowsResource::new();
        res.set_icon_with_id("../../assets/blackbox.ico", "1");
        res.set_icon_with_id("../../assets/blackbox-stopped.ico", "2");
        res.compile().expect("embedding the icon resources");
    }
}

/// The current year (UTC), from the system clock.
fn build_year() -> i64 {
    let secs = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    year_of_day((secs / 86_400) as i64)
}

/// The year of a day counted from 1970-01-01 (proleptic Gregorian;
/// Howard Hinnant's civil_from_days).
fn year_of_day(days: i64) -> i64 {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    yoe + era * 400 + i64::from(month <= 2)
}
