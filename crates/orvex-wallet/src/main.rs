use orvex_wallet::OrvexWalletApp;

fn main() -> eframe::Result {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([1100.0, 700.0])
            .with_min_inner_size([900.0, 600.0])
            .with_title("ORVEX Wallet"),
        ..Default::default()
    };
    eframe::run_native(
        "ORVEX Wallet",
        options,
        Box::new(|cc| Ok(Box::new(OrvexWalletApp::new(cc)))),
    )
}
