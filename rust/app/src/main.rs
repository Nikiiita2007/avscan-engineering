//! AVScan desktop executable. The administrator manifest applies to this binary.
#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]

fn main() -> eframe::Result {
    avscan_app::run()
}
