#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use orvex_wallet::OrvexWalletApp;

fn main() -> eframe::Result {
    let options = eframe::NativeOptions {
        persist_window: false,
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([1200.0, 800.0])
            .with_min_inner_size([1000.0, 700.0])
            .with_title("ORVEX Wallet"),
        ..Default::default()
    };
    eframe::run_native(
        "ORVEX Wallet",
        options,
        Box::new(|cc| Ok(Box::new(OrvexWalletApp::new(cc)))),
    )
}
