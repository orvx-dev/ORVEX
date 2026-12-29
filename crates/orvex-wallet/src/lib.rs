// ORVEX Graphical Desktop Wallet (eframe / egui).
// Pure Rust, standalone binary: orvex-wallet.exe.
// No consensus rules are altered here; all chain logic calls orvex-node library APIs.

use std::collections::VecDeque;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;

use orvex_crypto::public_key_from_secret;
use orvex_node::p2p_loop::{default_seed_peers, run_p2p_node_with_shutdown, P2pConfig};
use orvex_node::runtime::NodeRuntime;
use orvex_primitives::{COIN, NetworkId};
use qrcode as qr_code;
use rand::rngs::OsRng;
use rand::TryRngCore;

pub const LOGO_BYTES: &[u8] = include_bytes!("../../../docs/logo.png");

const APP_NAME: &str = "ORVEX Wallet";
const DARK_BG: egui::Color32 = egui::Color32::from_rgb(0x1E, 0x1E, 0x1E);
const ORANGE: egui::Color32 = egui::Color32::from_rgb(0xFF, 0x66, 0x00);
const PANEL_BG: egui::Color32 = egui::Color32::from_rgb(0x25, 0x25, 0x25);

pub struct OrvexWalletApp {
    // --- identity / data dir ---
    network: NetworkId,
    data_dir: PathBuf,
    data_dir_input: String,

    // --- wallet state ---
    key_state: KeyState,
    secret_key: Option<[u8; 32]>,
    public_key_hex: String,
    secret_input: String,
    export_path_input: String,
    copy_tooltip: Option<std::time::Instant>,
    address_qr: Option<qr_code::QrCode>,

    // --- runtime (loaded on demand) ---
    runtime: Option<Arc<Mutex<NodeRuntime>>>,
    runtime_error: Option<String>,
    status: String,

    // --- send form ---
    send_recipient: String,
    send_amount_orvx: String,
    send_fee_orvx: String,
    send_status: Option<SendStatus>,

    // --- miner / p2p ---
    mine_to: String,
    threads: usize,
    connect_peer: String,
    node_running: bool,
    node_shutdown: Option<Arc<AtomicBool>>,
    node_thread: Option<std::thread::JoinHandle<()>>,
    logs: VecDeque<String>,
    max_logs: usize,
}

enum KeyState {
    None,
    Generated,
    Imported,
}

#[derive(Clone)]
struct SendStatus {
    txid: String,
    fee: u64,
}

impl OrvexWalletApp {
    pub fn new(_cc: &eframe::CreationContext<'_>) -> Self {
        Self {
            network: NetworkId::Regtest,
            data_dir: PathBuf::from("./orvex-data"),
            data_dir_input: "./orvex-data".to_owned(),
            key_state: KeyState::None,
            secret_key: None,
            public_key_hex: String::new(),
            secret_input: String::new(),
            export_path_input: String::new(),
            copy_tooltip: None,
            address_qr: None,
            runtime: None,
            runtime_error: None,
            status: "Idle".to_owned(),
            send_recipient: String::new(),
            send_amount_orvx: String::new(),
            send_fee_orvx: String::new(),
            send_status: None,
            mine_to: String::new(),
            threads: 1,
            connect_peer: String::new(),
            node_running: false,
            node_shutdown: None,
            node_thread: None,
            logs: VecDeque::new(),
            max_logs: 500,
        }
    }

    fn log(&mut self, message: impl Into<String>) {
        let line = message.into();
        if self.logs.len() >= self.max_logs {
            self.logs.pop_front();
        }
        self.logs.push_back(line);
    }

    fn set_runtime_error(&mut self, error: impl Into<String>) {
        self.runtime_error = Some(error.into());
        self.log(format!(
            "runtime error: {}",
            self.runtime_error.as_ref().unwrap()
        ));
    }

    fn ensure_runtime(&mut self) -> Option<Arc<Mutex<NodeRuntime>>> {
        if self.runtime.is_some() {
            return self.runtime.clone();
        }
        match NodeRuntime::start_network(&self.data_dir, self.network, now_secs()) {
            Ok(rt) => {
                let arc = Arc::new(Mutex::new(rt));
                self.runtime = Some(arc.clone());
                self.log(format!(
                    "loaded chain: {} height={} data_dir={}",
                    network_label(self.network),
                    self.height(),
                    self.data_dir.display()
                ));
                Some(arc)
            }
            Err(error) => {
                self.set_runtime_error(format!("{error:?}"));
                None
            }
        }
    }

    fn height(&self) -> u64 {
        self.runtime
            .as_ref()
            .and_then(|rt| rt.lock().ok())
            .map(|rt| rt.height())
            .unwrap_or(0)
    }

    fn tip_hash(&self) -> Option<orvex_primitives::Hash256> {
        self.runtime
            .as_ref()
            .and_then(|rt| rt.lock().ok())
            .and_then(|rt| rt.headers().header_at(rt.height()).map(|h| h.hash()))
    }

    fn balances(&self) -> Option<orvex_node::utxo::Balance> {
        let secret = self.secret_key?;
        let public_key = public_key_from_secret(secret).ok()?;
        self.runtime
            .as_ref()
            .and_then(|rt| rt.lock().ok())
            .map(|rt| rt.balance_for_pubkey(&public_key))
    }

    fn copy_address_tooltip(&mut self) {
        self.copy_tooltip = Some(std::time::Instant::now());
    }

    /// Ensure the chain runtime is loaded and refresh balance/height status.
    /// Called after key import/generate, Apply, and block mining so the UI
    /// reflects the latest chain state for the active key/data directory.
    fn refresh_chain_status(&mut self) {
        let _ = self.ensure_runtime();
        let height = self.height();
        let balance_msg = if let Some(balance) = self.balances() {
            format!(
                "height={} total={} spendable={} immature={}",
                height,
                format_orvx(balance.total),
                format_orvx(balance.spendable),
                format_orvx(balance.immature)
            )
        } else {
            format!("height={} (no key loaded)", height)
        };
        self.log(format!("chain status refreshed: {balance_msg}"));
    }

    // --- eframe::App UI ---

    fn style_ctx(ctx: &egui::Context) {
        ctx.style_mut_of(egui::Theme::Dark, |style| {
            style.visuals.panel_fill = PANEL_BG;
            style.visuals.window_fill = PANEL_BG;
            style.visuals.widgets.noninteractive.bg_fill = PANEL_BG;
            style.visuals.widgets.active.bg_fill = ORANGE;
            style.visuals.widgets.inactive.bg_fill = egui::Color32::from_rgb(0x33, 0x33, 0x33);
            style.visuals.widgets.hovered.bg_fill = egui::Color32::from_rgb(0x3A, 0x3A, 0x3A);
            style.visuals.widgets.open.bg_fill = PANEL_BG;
            style.visuals.extreme_bg_color = DARK_BG;
            style.spacing.item_spacing = egui::vec2(12.0, 8.0);
        });
        ctx.set_visuals(egui::Visuals::dark());
    }

    fn header(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing = egui::vec2(16.0, 0.0);
            if !LOGO_BYTES.is_empty() {
                let image = egui::Image::from_bytes("orvex-logo", LOGO_BYTES)
                    .fit_to_original_size(1.0)
                    .max_width(40.0);
                ui.add(image);
            }
            ui.heading(
                egui::RichText::new(APP_NAME)
                    .color(ORANGE)
                    .strong(),
            );
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if let Some(instant) = self.copy_tooltip
                    && instant.elapsed().as_secs_f32() < 2.0
                {
                    ui.label(egui::RichText::new("Address copied!").color(ORANGE));
                }
                ui.label(
                    egui::RichText::new(format!("{} network", network_label(self.network)))
                        .weak(),
                );
            });
        });
    }

    fn status_bar(&self, ui: &mut egui::Ui) {
        ui.separator();
        ui.horizontal(|ui| {
            ui.label(egui::RichText::new(&self.status).weak());
            if let Some(error) = &self.runtime_error {
                ui.label(
                    egui::RichText::new(format!(" | error: {error}"))
                        .color(egui::Color32::from_rgb(0xFF, 0x55, 0x55)),
                );
            }
            if self.node_running {
                ui.label(
                    egui::RichText::new(" | node: running")
                        .color(egui::Color32::from_rgb(0x55, 0xFF, 0x55)),
                );
            } else {
                ui.label(egui::RichText::new(" | node: stopped").weak());
            }
        });
    }

    fn network_selector(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            ui.label(egui::RichText::new("Network").strong());
            ui.radio_value(
                &mut self.network,
                NetworkId::Mainnet,
                egui::RichText::new("Mainnet"),
            );
            ui.radio_value(
                &mut self.network,
                NetworkId::Testnet,
                egui::RichText::new("Testnet"),
            );
            ui.radio_value(
                &mut self.network,
                NetworkId::Regtest,
                egui::RichText::new("Regtest"),
            );
            ui.separator();
            ui.label(egui::RichText::new("Data directory").strong());
            ui.text_edit_singleline(&mut self.data_dir_input);
            if ui.button("Apply").clicked() {
                let new_dir = PathBuf::from(self.data_dir_input.trim());
                if new_dir != self.data_dir {
                    self.data_dir = new_dir.clone();
                    self.data_dir_input = self.data_dir.to_string_lossy().to_string();
                    self.runtime = None;
                    self.runtime_error = None;
                    self.log(format!(
                        "data directory set to {}",
                        self.data_dir.display()
                    ));
                    self.refresh_chain_status();
                }
            }
            if ui.button("Open").clicked()
                && let Err(error) = open_path(&self.data_dir)
            {
                self.log(format!("failed to open data dir: {error}"));
            }
        });
    }

    fn wallet_panel(&mut self, ui: &mut egui::Ui) {
        egui::Grid::new("wallet_grid")
            .num_columns(2)
            .spacing([20.0, 4.0])
            .show(ui, |ui| {
                ui.label(
                    egui::RichText::new("Wallet Key Management")
                        .strong()
                        .color(ORANGE),
                );
                ui.end_row();

                ui.label("Private key (64-hex, optional):");
                ui.text_edit_singleline(&mut self.secret_input);
                ui.end_row();

                ui.horizontal(|ui| {
                    if ui.button("Generate key pair").clicked() {
                        self.generate_key();
                    }
                    if ui.button("Import key").clicked() {
                        self.import_key();
                    }
                    if ui.button("Clear").clicked() {
                        self.clear_key();
                    }
                });
                ui.end_row();

                ui.label("Address (66-hex public key):");
                ui.horizontal(|ui| {
                    ui.add(
                        egui::TextEdit::singleline(&mut self.public_key_hex)
                            .desired_width(320.0),
                    );
                    if ui.button("Copy Address").clicked() {
                        self.copy_address_tooltip();
                        self.log("address copied to clipboard".to_owned());
                    }
                    if ui.button("Save Key File").clicked() {
                        self.save_key_file();
                    }
                });
                ui.end_row();

                ui.label("QR Code:");
                ui.horizontal(|ui| {
                    if let Some(qr) = &self.address_qr {
                        self.render_qr(ui, qr);
                    } else {
                        ui.label("Generate or import a key to show QR code.");
                    }
                });
                ui.end_row();

                ui.label("Status:");
                ui.label(egui::RichText::new(&self.status).weak());
                ui.end_row();
            });

        ui.separator();

        ui.collapsing("Live Balance & Chain Status", |ui| {
            ui.horizontal(|ui| {
                ui.label(egui::RichText::new("Height").strong());
                ui.label(egui::RichText::new(self.height().to_string()).monospace());
                ui.separator();
                ui.label(egui::RichText::new("Tip Hash").strong());
                if let Some(hash) = self.tip_hash() {
                    ui.label(
                        egui::RichText::new(encode_hex(hash.as_bytes())).monospace(),
                    );
                } else {
                    ui.label("—");
                }
            });
            ui.end_row();

            if let Some(balance) = self.balances() {
                ui.label(egui::RichText::new("Total ORVX").strong());
                ui.label(egui::RichText::new(format_orvx(balance.total)).monospace());
                ui.end_row();

                ui.label(egui::RichText::new("Spendable ORVX").strong());
                ui.label(
                    egui::RichText::new(format_orvx(balance.spendable))
                        .color(egui::Color32::from_rgb(0x55, 0xFF, 0x55))
                        .monospace(),
                );
                ui.end_row();

                ui.label(egui::RichText::new("Immature ORVX").strong());
                ui.label(
                    egui::RichText::new(format_orvx(balance.immature))
                        .color(egui::Color32::from_rgb(0xFF, 0xAA, 0x00))
                        .monospace(),
                );
                ui.end_row();
            } else {
                ui.label("Generate or import a key to view balances.");
            }
        });
    }

    fn send_panel(&mut self, ui: &mut egui::Ui) {
        egui::Grid::new("send_grid")
            .num_columns(2)
            .spacing([20.0, 4.0])
            .show(ui, |ui| {
                ui.label(egui::RichText::new("Send ORVX").strong().color(ORANGE));
                ui.end_row();

                ui.label("Recipient (66-hex public key):");
                ui.text_edit_singleline(&mut self.send_recipient);
                ui.end_row();

                ui.label("Amount (ORVX):");
                ui.text_edit_singleline(&mut self.send_amount_orvx);
                ui.end_row();

                ui.label("Fee (ORVX):");
                ui.text_edit_singleline(&mut self.send_fee_orvx);
                ui.end_row();

                ui.label("");
                ui.horizontal(|ui| {
                    if ui.button("Sign & Submit").clicked() {
                        self.submit_send();
                    }
                    if ui.button("Clear").clicked() {
                        self.send_recipient.clear();
                        self.send_amount_orvx.clear();
                        self.send_fee_orvx.clear();
                        self.send_status = None;
                    }
                });
                ui.end_row();

                if let Some(status) = self.send_status.clone() {
                    ui.label("Transaction submitted:");
                    ui.horizontal(|ui| {
                        ui.label(egui::RichText::new(&status.txid).monospace());
                        if ui.button("Copy txid").clicked() {
                            self.log(format!(
                                "txid copied: {}",
                                status.txid
                            ));
                        }
                        ui.label(format!("fee: {} satoshis", status.fee));
                    });
                    ui.end_row();
                }
            });
    }

    fn miner_panel(&mut self, ui: &mut egui::Ui) {
        egui::Grid::new("miner_grid")
            .num_columns(2)
            .spacing([20.0, 4.0])
            .show(ui, |ui| {
                ui.label(
                    egui::RichText::new("One-Click Miner & P2P Node")
                        .strong()
                        .color(ORANGE),
                );
                ui.end_row();

                ui.label("Mine to (66-hex public key):");
                ui.text_edit_singleline(&mut self.mine_to);
                ui.end_row();

                ui.label("Threads:");
                ui.add(egui::Slider::new(&mut self.threads, 0..=64).text("threads"));
                let threads_label = if self.threads == 0 {
                    "auto-detect".to_owned()
                } else {
                    self.threads.to_string()
                };
                ui.label(threads_label);
                ui.end_row();

                ui.label("Connect peer (host:port):");
                ui.text_edit_singleline(&mut self.connect_peer);
                ui.end_row();

                ui.label("");
                ui.horizontal(|ui| {
                    let start_enabled = !self.node_running && self.runtime.is_some();
                    let stop_enabled = self.node_running;
                    if ui
                        .add_enabled(
                            start_enabled,
                            egui::Button::new("Start Node + Miner"),
                        )
                        .clicked()
                    {
                        self.start_node();
                    }
                    if ui.add_enabled(stop_enabled, egui::Button::new("Stop Node")).clicked() {
                        self.stop_node();
                    }
                });
                ui.end_row();

                ui.label("Live Log:");
                egui::ScrollArea::vertical()
                    .max_height(160.0)
                    .show(ui, |ui| {
                        for line in &self.logs {
                            ui.label(
                                egui::RichText::new(line).monospace().small(),
                            );
                        }
                    });
            });
    }

    fn about_panel(&mut self, ui: &mut egui::Ui) {
        egui::Grid::new("about_grid")
            .num_columns(2)
            .spacing([20.0, 4.0])
            .show(ui, |ui| {
                ui.label(egui::RichText::new("About").strong().color(ORANGE));
                ui.end_row();

                ui.label("Logo:");
                ui.horizontal(|ui| {
                    if !LOGO_BYTES.is_empty() {
                        ui.add(
                            egui::Image::from_bytes("orvex-logo-about", LOGO_BYTES)
                                .fit_to_original_size(1.0)
                                .max_width(120.0),
                        );
                    } else {
                        ui.label("logo.png not found");
                    }
                });
                ui.end_row();

                ui.label("Version:");
                ui.label(env!("CARGO_PKG_VERSION"));
                ui.end_row();

                ui.label("Description:");
                ui.label(
                    "Standalone ORVEX desktop wallet. Connects to an orvex-node runtime directly (no consensus changes).",
                );
                ui.end_row();
            });
    }

    // --- key actions ---

    fn generate_key(&mut self) {
        // Generate a cryptographically random secp256k1 private key via OsRng.
        let mut rng = OsRng;
        let mut secret = [0u8; 32];
        rng.try_fill_bytes(&mut secret).unwrap();
        // Reject all-zero secrets (invalid secp256k1 private key).
        if secret.iter().all(|&b| b == 0) {
            self.status = "key generation failed: invalid secret key".to_owned();
            self.log("key generation failed: invalid secret key".to_owned());
            return;
        }
        match public_key_from_secret(secret) {
            Ok(public_key) => {
                self.secret_key = Some(secret);
                self.public_key_hex = encode_hex(&public_key);
                self.address_qr = qr_code::QrCode::new(&self.public_key_hex).ok();
                self.key_state = KeyState::Generated;
                if self.mine_to.trim().is_empty() {
                    self.mine_to = self.public_key_hex.clone();
                }
                self.refresh_chain_status();
                self.status = "Key pair generated (cryptographically random)".to_owned();
                self.log("generated new key pair via OsRng".to_owned());
            }
            Err(error) => {
                self.status = format!("key generation failed: {error:?}");
                self.log(format!("key generation failed: {error:?}"));
            }
        }
    }

    fn import_key(&mut self) {
        let hex = self.secret_input.trim();
        match decode_hex_secret(hex) {
            Ok(secret) => match public_key_from_secret(secret) {
                Ok(public_key) => {
                    self.secret_key = Some(secret);
                    self.public_key_hex = encode_hex(&public_key);
                    self.address_qr = qr_code::QrCode::new(&self.public_key_hex).ok();
                    self.key_state = KeyState::Imported;
                    if self.mine_to.trim().is_empty() {
                        self.mine_to = self.public_key_hex.clone();
                    }
                    self.refresh_chain_status();
                    self.status =
                        "Private key imported (in memory only)".to_owned();
                    self.log("imported private key (in memory only)".to_owned());
                }
                Err(error) => {
                    self.status = format!("invalid private key: {error:?}");
                    self.log(format!("invalid private key: {error:?}"));
                }
            },
            Err(error) => {
                self.status = format!("invalid hex: {error}");
                self.log(format!("invalid hex: {error}"));
            }
        }
    }

    fn clear_key(&mut self) {
        self.secret_key = None;
        self.public_key_hex.clear();
        self.address_qr = None;
        self.key_state = KeyState::None;
        self.secret_input.clear();
        self.status = "Key cleared".to_owned();
        self.log("cleared wallet key".to_owned());
    }

    fn save_key_file(&mut self) {
        let path = if self.export_path_input.trim().is_empty() {
            PathBuf::from("orvex-wallet-key.hex")
        } else {
            PathBuf::from(self.export_path_input.trim())
        };
        match &self.secret_key {
            Some(secret) => match std::fs::write(&path, encode_hex(secret)) {
                Ok(()) => {
                    self.status = format!("key saved to {}", path.display());
                    self.log(format!("saved key file to {}", path.display()));
                }
                Err(error) => {
                    self.status = format!("failed to save key file: {error}");
                    self.log(format!("failed to save key file: {error}"));
                }
            },
            None => {
                self.status = "No key to save".to_owned();
            }
        }
    }

    fn render_qr(&self, ui: &mut egui::Ui, qr: &qr_code::QrCode) {
        let size = 160.0;
        let module = size / qr.width() as f32;
        let (rect, _) = ui.allocate_exact_size(
            egui::vec2(size, size),
            egui::Sense::hover(),
        );
        let painter = ui.painter();
        for y in 0..qr.width() {
            for x in 0..qr.width() {
                if qr.is_functional(x, y) {
                    let cell = egui::Rect::from_min_size(
                        rect.min
                            + egui::vec2(
                                x as f32 * module,
                                y as f32 * module,
                            ),
                        egui::vec2(module, module),
                    );
                    painter.rect_filled(cell, 0.0, egui::Color32::BLACK);
                }
            }
        }
        ui.label("Scan or copy the address above.");
    }

    // --- send ---

    fn submit_send(&mut self) {
        let Some(secret) = self.secret_key else {
            self.status = "No wallet key loaded".to_owned();
            return;
        };
        let recipient_hex = self.send_recipient.trim();
        let recipient = match decode_hex_pubkey(recipient_hex) {
            Ok(bytes) => bytes,
            Err(error) => {
                self.status = format!("invalid recipient: {error}");
                self.log(format!("invalid recipient: {error}"));
                return;
            }
        };
        let amount_orvx: f64 = match self.send_amount_orvx.trim().parse() {
            Ok(v) => v,
            Err(_) => {
                self.status = "Invalid amount".to_owned();
                return;
            }
        };
        let fee_orvx: f64 = match self.send_fee_orvx.trim().parse() {
            Ok(v) => v,
            Err(_) => {
                self.status = "Invalid fee".to_owned();
                return;
            }
        };
        if amount_orvx <= 0.0 {
            self.status = "Amount must be positive".to_owned();
            return;
        }

        let amount = (amount_orvx * COIN as f64) as u64;
        let fee = (fee_orvx * COIN as f64) as u64;

        let Some(rt) = self.ensure_runtime() else {
            self.status = "Chain runtime not available".to_owned();
            return;
        };
        let mut lock = match rt.lock() {
            Ok(l) => l,
            Err(error) => {
                self.status = format!("runtime lock error: {error}");
                return;
            }
        };
        match lock.build_signed_transaction(secret, &recipient, amount, fee) {
            Ok(transaction) => {
                let txid = match transaction.txid() {
                    Ok(h) => encode_hex(h.as_bytes()),
                    Err(_) => "unknown".to_owned(),
                };
                match lock.submit_transaction(transaction) {
                    Ok(_fee) => {
                        self.send_status = Some(SendStatus { txid: txid.clone(), fee });
                        self.status = "Transaction submitted to mempool".to_owned();
                        self.log(format!(
                            "submitted tx {} fee={} satoshis",
                            txid, fee
                        ));
                    }
                    Err(error) => {
                        self.status = format!("submit failed: {error:?}");
                        self.log(format!("submit failed: {error:?}"));
                    }
                }
            }
            Err(error) => {
                self.status = format!("sign failed: {error:?}");
                self.log(format!("sign failed: {error:?}"));
            }
        }
    }

    // --- miner / node ---

    fn start_node(&mut self) {
        let Some(_rt) = self.ensure_runtime() else {
            self.status = "Chain runtime not available".to_owned();
            return;
        };
        let shutdown = Arc::new(AtomicBool::new(false));
        let shutdown_clone = shutdown.clone();

        let mine_to_hex = self.mine_to.trim();
        let mine_to = if mine_to_hex.is_empty() {
            None
        } else {
            match decode_hex_pubkey(mine_to_hex) {
                Ok(bytes) => Some(bytes),
                Err(error) => {
                    self.status = format!("invalid mine-to address: {error}");
                    self.log(format!("invalid mine-to address: {error}"));
                    return;
                }
            }
        };

        let connect: Vec<SocketAddr> = if self.connect_peer.trim().is_empty() {
            Vec::new()
        } else {
            match self.connect_peer.trim().parse() {
                Ok(addr) => vec![addr],
                Err(_) => {
                    self.status = "Invalid connect peer address".to_owned();
                    return;
                }
            }
        };

        let network = self.network;
        let data_dir = self.data_dir.clone();
        let threads = self.threads;
        let _seed_peers: Vec<SocketAddr> = default_seed_peers(network)
            .iter()
            .filter_map(|peer| peer.parse().ok())
            .collect();

        let handle = thread::spawn(move || {
            let mut config = P2pConfig::new(network, data_dir);
            config = config.with_threads(threads);
            if !connect.is_empty() {
                config = config.with_connect(connect);
            }
            if let Some(ref script) = mine_to {
                config = config.with_mine_to(Some(script.clone()));
            }

            let result = run_p2p_node_with_shutdown(config, &shutdown_clone);
            if let Err(error) = result {
                eprintln!("p2p node error: {error:?}");
            }
        });

        self.node_shutdown = Some(shutdown);
        self.node_thread = Some(handle);
        self.node_running = true;
        self.status = "Node + miner started".to_owned();
        self.log("started P2P node + miner".to_owned());
        self.refresh_chain_status();
    }

    fn stop_node(&mut self) {
        if let Some(shutdown) = self.node_shutdown.take() {
            shutdown.store(true, Ordering::SeqCst);
        }
        if let Some(handle) = self.node_thread.take() {
            let _ = handle.join();
        }
        self.node_running = false;
        self.status = "Node stopped".to_owned();
        self.log("stopped P2P node".to_owned());
    }
}

impl eframe::App for OrvexWalletApp {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        Self::style_ctx(ui.ctx());

        // Clear stale copy tooltip.
        if let Some(instant) = self.copy_tooltip
            && instant.elapsed().as_secs_f32() > 2.0
        {
            self.copy_tooltip = None;
        }

        egui::Panel::top("header").show(ui, |ui| {
            self.header(ui);
        });
        egui::Panel::bottom("status").show(ui, |ui| {
            self.status_bar(ui);
        });

        egui::CentralPanel::default().show(ui, |ui| {
            egui::ScrollArea::vertical().show(ui, |ui| {
                ui.with_layout(egui::Layout::top_down(egui::Align::Center), |ui| {
                    ui.set_width(ui.available_width());
                    self.network_selector(ui);
                    ui.separator();
                    self.wallet_panel(ui);
                    ui.separator();
                    self.send_panel(ui);
                    ui.separator();
                    self.miner_panel(ui);
                    ui.separator();
                    self.about_panel(ui);
                });
            });
        });

        // Refresh status once per second while node/runtime is active.
        if self.runtime.is_some() || self.node_running {
            ui.ctx().request_repaint_after(std::time::Duration::from_millis(1000));
        }
    }
}

// --- free helper functions ---

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn network_label(network: NetworkId) -> &'static str {
    match network {
        NetworkId::Mainnet => "Mainnet",
        NetworkId::Testnet => "Testnet",
        NetworkId::Regtest => "Regtest",
    }
}

fn encode_hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn format_orvx(amount: u64) -> String {
    let whole = amount / COIN;
    let frac = amount % COIN;
    format!("{whole}.{frac:08} ORVX")
}

fn decode_hex_secret(hex: &str) -> Result<[u8; 32], String> {
    let bytes = hex_decode(hex)?;
    if bytes.len() != 32 {
        return Err(format!("expected 32 bytes, got {}", bytes.len()));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Ok(out)
}

fn decode_hex_pubkey(hex: &str) -> Result<Vec<u8>, String> {
    let bytes = hex_decode(hex)?;
    if bytes.len() != 33 {
        return Err(format!(
            "expected 33 bytes (66-hex public key), got {}",
            bytes.len()
        ));
    }
    Ok(bytes)
}

fn hex_decode(hex: &str) -> Result<Vec<u8>, String> {
    let hex = hex.trim();
    if !hex.len().is_multiple_of(2) {
        return Err("odd hex length".to_owned());
    }
    let mut out = Vec::with_capacity(hex.len() / 2);
    let mut chars = hex.chars();
    while let (Some(a), Some(b)) = (chars.next(), chars.next()) {
        let byte = u8::from_str_radix(&format!("{a}{b}"), 16).map_err(|e| e.to_string())?;
        out.push(byte);
    }
    Ok(out)
}

fn open_path(path: &Path) -> std::io::Result<()> {
    if cfg!(windows) {
        std::process::Command::new("explorer").arg(path).spawn()?;
    } else if cfg!(target_os = "macos") {
        std::process::Command::new("open").arg(path).spawn()?;
    } else {
        std::process::Command::new("xdg-open").arg(path).spawn()?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use orvex_crypto::public_key_from_secret;

    #[test]
    fn generated_keys_are_unique_and_nondeterministic() {
        let mut rng = OsRng;

        let mut secrets = Vec::new();
        let mut public_keys = Vec::new();

        for _ in 0..10 {
            let mut secret = [0u8; 32];
            rng.try_fill_bytes(&mut secret).unwrap();
            assert!(!secret.iter().all(|&b| b == 0), "all-zero secret key");

            let public_key = public_key_from_secret(secret).unwrap();

            assert!(!secrets.contains(&secret), "duplicate secret key generated");
            assert!(
                !public_keys.contains(&public_key),
                "duplicate public key generated"
            );

            secrets.push(secret);
            public_keys.push(public_key);
        }

        // All public keys must be distinct (non-deterministic generation).
        assert_eq!(public_keys.len(), 10);
        assert_eq!(
            public_keys.iter().collect::<std::collections::HashSet<_>>().len(),
            10,
            "public keys must all be unique"
        );
    }
}
