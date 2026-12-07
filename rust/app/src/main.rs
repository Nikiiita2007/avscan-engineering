//! AVScan window: starts the orchestrator from the packaged folder and shows its modules.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod api;
mod app;
mod events;
mod findings;
mod form;
mod history;
mod text;
mod theme;
mod tray;
mod worker;

use eframe::egui;
use std::net::TcpListener;

/// While the window lives it keeps this port, so a second window cannot open.
const INSTANCE_PORT: u16 = 48787;

fn main() -> eframe::Result {
    let _instance = match TcpListener::bind(("127.0.0.1", INSTANCE_PORT)) {
        Ok(listener) => listener,
        Err(_) => return Ok(()),
    };
    let args: Vec<String> = std::env::args().skip(1).collect();
    let icon = egui::IconData {
        rgba: tray::icon_rgba(32),
        width: 32,
        height: 32,
    };
    let viewport = egui::ViewportBuilder::default()
        .with_inner_size([1040.0, 720.0])
        .with_min_inner_size([560.0, 420.0])
        .with_title("AVScan")
        .with_icon(icon);
    let native = eframe::NativeOptions {
        viewport,
        ..Default::default()
    };
    eframe::run_native(
        "AVScan",
        native,
        Box::new(move |cc| Ok(Box::new(app::App::new(cc.egui_ctx.clone(), args)))),
    )
}
