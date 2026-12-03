#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod app;
mod core;
mod database;
mod theme;
mod ui;
mod utils;

use std::sync::Arc;

fn main() -> eframe::Result<()> {
    let runtime = Arc::new(
        tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .expect("Failed to initialize Tokio runtime"),
    );

    let native_options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("NETSENTINEL — анализ безопасности сети")
            .with_inner_size([1360.0, 840.0])
            .with_min_inner_size([1080.0, 680.0])
            .with_icon(load_app_icon()),
        ..Default::default()
    };

    eframe::run_native(
        "NETSENTINEL",
        native_options,
        Box::new(move |cc| Ok(Box::new(app::NetSentinelApp::new(cc, runtime)))),
    )
}

fn load_app_icon() -> egui::IconData {
    let image = image::load_from_memory(include_bytes!("../assets/netsentinel_icon.png"))
        .expect("NETSENTINEL app icon is a valid PNG")
        .into_rgba8();
    let (width, height) = image.dimensions();
    egui::IconData {
        rgba: image.into_raw(),
        width,
        height,
    }
}
