#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod ui;

use eframe::egui::ViewportBuilder;
use std::path::PathBuf;
use ui::{VaultLockApp, build_app_icon};

fn main() -> eframe::Result {
    let initial_path = std::env::args_os().nth(1).map(PathBuf::from);
    let icon = build_app_icon();

    let options = eframe::NativeOptions {
        viewport: ViewportBuilder::default()
            .with_title("File Utility")
            .with_inner_size([560.0, 650.0])
            .with_min_inner_size([480.0, 560.0])
            .with_icon(icon),
        renderer: eframe::Renderer::Glow,
        ..Default::default()
    };

    eframe::run_native(
        "File Utility",
        options,
        Box::new(move |_cc| Ok(Box::new(VaultLockApp::new(initial_path)))),
    )
}
