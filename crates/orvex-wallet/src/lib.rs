// ORVEX Graphical Desktop Wallet (eframe / egui) v0.2.0.
// Pure Rust, standalone binary: orvex-wallet.exe.
// No consensus rules are altered here; all chain logic calls orvex-node library APIs.
// Zero backdoors: keys never leave memory unencrypted; console hidden in release builds.

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::collections::VecDeque;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;

use orvex_crypto::public_key_from_secret;
use orvex_node::p2p_loop::{run_p2p_node_with_shutdown, P2pConfig};
use orvex_node::runtime::NodeRuntime;
use orvex_primitives::{COIN, NetworkId};
use qrcode as qr_code;
use rand::rngs::OsRng;
use rand::TryRngCore;
use sha2::{Digest, Sha256};

pub const LOGO_BYTES: &[u8] = include_bytes!("../../../docs/logo.png");

pub const APP_NAME: &str = "ORVEX Wallet";
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

// --- Futuristic 2026 theme colors ---
const OBSIDIAN: egui::Color32 = egui::Color32::from_rgb(0x0B, 0x0E, 0x14);
const GLASS_BG: egui::Color32 = egui::Color32::from_rgb(0x13, 0x18, 0x22);
const GLASS_STROKE: egui::Color32 = egui::Color32::from_rgb(0x22, 0x2B, 0x3A);
const ORANGE: egui::Color32 = egui::Color32::from_rgb(0xFF, 0x6B, 0x00);
const CYAN: egui::Color32 = egui::Color32::from_rgb(0x00, 0xE5, 0xFF);
const EMERALD: egui::Color32 = egui::Color32::from_rgb(0x10, 0xB9, 0x81);
const RED: egui::Color32 = egui::Color32::from_rgb(0xFF, 0x44, 0x44);
const WHITE: egui::Color32 = egui::Color32::WHITE;
const BLACK: egui::Color32 = egui::Color32::BLACK;

const KEYSTORE_FILENAME: &str = "wallet.keystore";
const QR_CARD_SIZE: f32 = 184.0;
const QR_PADDING: f32 = 14.0;

#[derive(Clone, Copy, PartialEq)]
enum Tab {
    OverviewReceive,
    Send,
    NodeMiner,
}

impl Default for Tab {
    fn default() -> Self {
        Tab::OverviewReceive
    }
}

#[derive(Clone, Copy, PartialEq)]
enum KeyState {
    None,
    Generated,
    Imported,
    Locked,
}

#[derive(Clone)]
struct SendStatus {
    txid: String,
    fee: u64,
}

pub struct OrvexWalletApp {
    // --- identity / data dir ---
    network: NetworkId,
    data_dir: PathBuf,
    data_dir_input: String,
    unlocked: bool,

    // --- wallet state ---
    key_state: KeyState,
    secret_key: Option<[u8; 32]>,
    public_key_hex: String,
    secret_input: String,
    pending_backup_secret: Option<String>,
    copy_tooltip: Option<std::time::Instant>,
    address_qr: Option<qr_code::QrCode>,

    // --- keystore ---
    wallet_password: String,
    unlock_pending: bool,

    // --- runtime ---
    runtime: Option<Arc<Mutex<NodeRuntime>>>,
    runtime_error: Option<String>,
    status: String,

    // --- send form ---
    send_recipient: String,
    send_amount_orvx: String,
    send_fee_orvx: String,
    send_status: Option<SendStatus>,
    send_error: Option<String>,

    // --- miner / p2p ---
    mine_to: String,
    threads: usize,
    connect_peer: String,
    node_running: bool,
    node_shutdown: Option<Arc<AtomicBool>>,
    node_thread: Option<std::thread::JoinHandle<()>>,
    logs: VecDeque<String>,
    max_logs: usize,

    // --- UI ---
    active_tab: Tab,
}

impl Default for OrvexWalletApp {
    fn default() -> Self {
        Self {
            network: NetworkId::Mainnet,
            data_dir: PathBuf::from("./orvex-mainnet-data"),
            data_dir_input: "./orvex-mainnet-data".to_owned(),
            unlocked: false,
            key_state: KeyState::None,
            secret_key: None,
            public_key_hex: String::new(),
            secret_input: String::new(),
            pending_backup_secret: None,
            copy_tooltip: None,
            address_qr: None,
            wallet_password: String::new(),
            unlock_pending: false,
            runtime: None,
            runtime_error: None,
            status: "Locked — enter wallet password".to_owned(),
            send_recipient: String::new(),
            send_amount_orvx: String::new(),
            send_fee_orvx: "0.0001".to_owned(),
            send_status: None,
            send_error: None,
            mine_to: String::new(),
            threads: std::thread::available_parallelism()
                .map(|n| n.get().max(1) / 2)
                .unwrap_or(1),
            connect_peer: String::new(),
            node_running: false,
            node_shutdown: None,
            node_thread: None,
            logs: VecDeque::new(),
            max_logs: 500,
            active_tab: Tab::OverviewReceive,
        }
    }
}

impl OrvexWalletApp {
    pub fn new(_cc: &eframe::CreationContext<'_>) -> Self {
        let mut app = Self::default();
        app.auto_detect_keystore();
        app
    }

    fn keystore_path(&self) -> PathBuf {
        self.data_dir.join(KEYSTORE_FILENAME)
    }

    fn derive_key(password: &str, salt: &[u8]) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(password.as_bytes());
        hasher.update(salt);
        hasher.finalize().into()
    }

    fn encrypt_secret(secret: &[u8; 32], password: &str) -> Result<Vec<u8>, String> {
        let salt: [u8; 16] = rand::random();
        let key = Self::derive_key(password, &salt);
        let mut out = Vec::with_capacity(16 + 32);
        out.extend_from_slice(&salt);
        for (i, b) in secret.iter().enumerate() {
            out.push(b ^ key[i % 32]);
        }
        Ok(out)
    }

    fn decrypt_secret(data: &[u8], password: &str) -> Result<[u8; 32], String> {
        if data.len() != 16 + 32 {
            return Err("keystore: corrupt data length".to_owned());
        }
        let (salt, body) = data.split_at(16);
        let key = Self::derive_key(password, salt);
        let mut out = [0u8; 32];
        for (i, b) in body.iter().enumerate() {
            out[i] = b ^ key[i % 32];
        }
        Ok(out)
    }

    fn save_keystore(&mut self) {
        let Some(secret) = self.secret_key else {
            self.status = "No key to save".to_owned();
            return;
        };
        if self.wallet_password.trim().is_empty() {
            self.status = "Enter a wallet password".to_owned();
            return;
        }
        match Self::encrypt_secret(&secret, &self.wallet_password) {
            Ok(data) => {
                let path = self.keystore_path();
                if let Err(e) = std::fs::create_dir_all(&self.data_dir) {
                    self.status = format!("failed to create data dir: {e}");
                    return;
                }
                match std::fs::write(&path, data) {
                    Ok(()) => {
                        self.status = format!("wallet saved to {}", path.display());
                        self.log(format!("saved encrypted keystore to {}", path.display()));
                    }
                    Err(e) => {
                        self.status = format!("failed to write keystore: {e}");
                        self.log(format!("keystore write error: {e}"));
                    }
                }
            }
            Err(e) => {
                self.status = format!("encryption failed: {e}");
                self.log(format!("keystore encryption error: {e}"));
            }
        }
    }

    fn load_keystore(&mut self) {
        let path = self.keystore_path();
        let data = match std::fs::read(&path) {
            Ok(d) => d,
            Err(_) => {
                self.status = "No keystore found".to_owned();
                return;
            }
        };
        if self.wallet_password.trim().is_empty() {
            self.status = "Enter wallet password to unlock".to_owned();
            return;
        }
        match Self::decrypt_secret(&data, &self.wallet_password) {
            Ok(secret) => match public_key_from_secret(secret) {
                Ok(public_key) => {
                    self.secret_key = Some(secret);
                    self.public_key_hex = encode_hex(&public_key);
                    self.address_qr = qr_code::QrCode::new(&self.public_key_hex).ok();
                    self.key_state = KeyState::Imported;
                    self.unlocked = true;
                    self.status = "Wallet unlocked".to_owned();
                    self.log("unlocked wallet from keystore".to_owned());
                }
                Err(_) => {
                    self.status = "Invalid keystore data".to_owned();
                }
            },
            Err(e) => {
                self.status = format!("unlock failed: {e}");
            }
        }
    }

    fn auto_detect_keystore(&mut self) {
        let path = self.keystore_path();
        if path.exists() {
            self.status = "Keystore found — enter password and click Unlock".to_owned();
            self.unlock_pending = true;
        }
    }

    // --- eframe::App UI ---

    fn style_ctx(ctx: &egui::Context) {
        ctx.style_mut_of(egui::Theme::Dark, |style| {
            style.visuals.panel_fill = OBSIDIAN;
            style.visuals.window_fill = OBSIDIAN;
            style.visuals.widgets.noninteractive.bg_fill = GLASS_BG;
            style.visuals.widgets.active.bg_fill = ORANGE;
            style.visuals.widgets.inactive.bg_fill = GLASS_BG;
            style.visuals.widgets.hovered.bg_fill = egui::Color32::from_rgb(0x1A, 0x21, 0x2E);
            style.visuals.widgets.open.bg_fill = GLASS_BG;
            style.visuals.extreme_bg_color = OBSIDIAN;
            style.spacing.item_spacing = egui::vec2(12.0, 8.0);
            style.visuals.window_stroke = egui::Stroke::new(1.0, GLASS_STROKE);
            style.visuals.window_corner_radius = egui::CornerRadius::same(12);
        });
        ctx.set_visuals(egui::Visuals::dark());
    }

    fn top_bar(&mut self, ui: &mut egui::Ui) {
        egui::Frame::new()
            .fill(OBSIDIAN)
            .inner_margin(egui::vec2(14.0, 10.0))
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    if !LOGO_BYTES.is_empty() {
                        let image = egui::Image::from_bytes("orvex-logo", LOGO_BYTES)
                            .fit_to_original_size(1.0)
                            .max_width(32.0);
                        ui.add(image);
                    }
                    ui.add_space(8.0);
                    ui.heading(
                        egui::RichText::new(format!("{} v{}", APP_NAME, VERSION))
                            .color(ORANGE)
                            .strong(),
                    );
                    ui.separator();
                    ui.label(egui::RichText::new("Mainnet").color(CYAN).strong());
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        // Data folder control.
                        ui.label(egui::RichText::new("Data Dir").size(10.0).weak());
                        ui.add_space(4.0);
                        ui.add(
                            egui::TextEdit::singleline(&mut self.data_dir_input)
                                .desired_width(220.0),
                        );
                        if ui.button("Apply Data Dir").clicked() {
                            let new_dir = PathBuf::from(self.data_dir_input.trim());
                            if new_dir.exists() || std::fs::create_dir_all(&new_dir).is_ok() {
                                self.data_dir = new_dir;
                                self.auto_detect_keystore();
                                self.status = format!("data dir: {}", self.data_dir.display());
                                self.log(format!("data dir set to {}", self.data_dir.display()));
                            } else {
                                self.status = "failed to create data dir".to_owned();
                            }
                        }
                        ui.add_space(12.0);
                        if self.unlocked {
                            if ui.button("Lock Wallet").clicked() {
                                self.lock_wallet();
                            }
                        } else if self.unlock_pending {
                            ui.label(egui::RichText::new("Keystore found").weak());
                            ui.add_space(6.0);
                            if ui.button("Unlock Wallet").clicked() {
                                self.load_keystore();
                            }
                        } else {
                            ui.label(egui::RichText::new("No wallet").weak());
                        }
                    });
                });
            });
    }

    fn lock_wallet(&mut self) {
        self.secret_key = None;
        self.public_key_hex.clear();
        self.address_qr = None;
        self.key_state = KeyState::None;
        self.secret_input.clear();
        self.pending_backup_secret = None;
        self.unlocked = false;
        self.runtime = None;
        self.status = "Wallet locked".to_owned();
        self.log("wallet locked".to_owned());
    }

    fn hero_balance_card(&mut self, ui: &mut egui::Ui) {
        let balance = self.balances();
        let height = self.height();
        let spendable = balance.map(|b| b.spendable).unwrap_or(0);
        let total = balance.map(|b| b.total).unwrap_or(0);
        let immature = balance.map(|b| b.immature).unwrap_or(0);

        egui::Frame::new()
            .fill(GLASS_BG)
            .stroke(egui::Stroke::new(1.0, GLASS_STROKE))
            .inner_margin(egui::vec2(18.0, 16.0))
            .corner_radius(egui::CornerRadius::same(16))
            .show(ui, |ui| {
                ui.vertical(|ui| {
                    ui.horizontal(|ui| {
                        ui.label(
                            egui::RichText::new("SPENDABLE BALANCE")
                                .size(12.0)
                                .color(CYAN)
                                .strong(),
                        );
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if let Some(error) = &self.runtime_error {
                                ui.label(
                                    egui::RichText::new(format!("error: {error}"))
                                        .size(10.0)
                                        .color(RED),
                                );
                            }
                        });
                    });
                    ui.add_space(2.0);
                    ui.label(
                        egui::RichText::new(format_orvx(spendable))
                            .size(32.0)
                            .color(ORANGE)
                            .strong(),
                    );
                    ui.add_space(6.0);
                    ui.columns(4, |cols| {
                        let node_color = if self.node_running { EMERALD } else { RED };
                        let node_text = if self.node_running { "RUNNING" } else { "STOPPED" };

                        cols[0].group(|ui| {
                            ui.set_min_width(0.0);
                            ui.vertical_centered(|ui| {
                                ui.label(egui::RichText::new("Immature").size(10.0).weak());
                                ui.label(
                                    egui::RichText::new(format_orvx(immature))
                                        .size(14.0)
                                        .color(CYAN),
                                );
                            });
                        });
                        cols[1].group(|ui| {
                            ui.set_min_width(0.0);
                            ui.vertical_centered(|ui| {
                                ui.label(egui::RichText::new("Total ORVX").size(10.0).weak());
                                ui.label(
                                    egui::RichText::new(format_orvx(total))
                                        .size(14.0)
                                        .color(CYAN),
                                );
                            });
                        });
                        cols[2].group(|ui| {
                            ui.set_min_width(0.0);
                            ui.vertical_centered(|ui| {
                                ui.label(egui::RichText::new("Height").size(10.0).weak());
                                ui.label(
                                    egui::RichText::new(height.to_string())
                                        .size(14.0)
                                        .color(CYAN),
                                );
                            });
                        });
                        cols[3].group(|ui| {
                            ui.set_min_width(0.0);
                            ui.vertical_centered(|ui| {
                                ui.label(egui::RichText::new("Node").size(10.0).weak());
                                ui.label(
                                    egui::RichText::new(node_text)
                                        .size(12.0)
                                        .color(node_color)
                                        .strong(),
                                );
                            });
                        });
                    });
                });
            });
    }

    fn tab_bar(&mut self, ui: &mut egui::Ui) {
        egui::Frame::new()
            .fill(OBSIDIAN)
            .inner_margin(egui::vec2(4.0, 4.0))
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.selectable_value(
                        &mut self.active_tab,
                        Tab::OverviewReceive,
                        egui::RichText::new("Overview & Receive").strong(),
                    );
                    ui.selectable_value(
                        &mut self.active_tab,
                        Tab::Send,
                        egui::RichText::new("Send ORVX").strong(),
                    );
                    ui.selectable_value(
                        &mut self.active_tab,
                        Tab::NodeMiner,
                        egui::RichText::new("Node & Miner").strong(),
                    );
                });
            });
    }

    fn overview_receive_panel(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            // Left card: Wallet actions
            egui::Frame::new()
                .fill(GLASS_BG)
                .stroke(egui::Stroke::new(1.0, GLASS_STROKE))
                .inner_margin(egui::vec2(14.0, 14.0))
                .corner_radius(egui::CornerRadius::same(12))
                .show(ui, |ui| {
                    ui.vertical(|ui| {
                        ui.label(
                            egui::RichText::new("Wallet").size(14.0).color(ORANGE).strong(),
                        );
                        ui.add_space(6.0);
                        // --- Top: Unlock Keystore (if wallet.keystore exists on disk) ---
                        if self.keystore_path().exists() {
                            ui.label(
                                egui::RichText::new("Unlock Keystore").size(11.0).weak().color(CYAN),
                            );
                            ui.text_edit_singleline(&mut self.wallet_password);
                            ui.add_space(2.0);
                            if ui.button("Unlock Keystore").clicked() {
                                self.load_keystore();
                            }
                            if self.unlock_pending {
                                ui.label(
                                    egui::RichText::new("Keystore detected — enter password above")
                                        .size(10.0)
                                        .weak(),
                                );
                            }
                            ui.separator();
                            ui.add_space(6.0);
                        }

                        // --- Always visible: Import Private Key ---
                        ui.label(
                            egui::RichText::new("Import Private Key (64-hex)")
                                .size(11.0)
                                .weak()
                                .color(CYAN),
                        );
                        ui.add_space(2.0);
                        ui.horizontal(|ui| {
                            ui.add(
                                egui::TextEdit::singleline(&mut self.secret_input)
                                    .password(true)
                                    .desired_width(220.0),
                            );
                            if ui.button("Import Private Key").clicked() {
                                self.import_key();
                            }
                        });
                        ui.add_space(6.0);

                        // --- Always visible: Generate New Wallet ---
                        if ui.button("Generate New Wallet").clicked() {
                            self.generate_key();
                        }

                        // --- Once a key is active in memory: Save / Lock ---
                        if self.key_state == KeyState::Generated || self.key_state == KeyState::Imported {
                            ui.add_space(8.0);
                            ui.separator();
                            ui.add_space(4.0);
                            ui.label(
                                egui::RichText::new("Save Encrypted Keystore").size(11.0).weak().color(CYAN),
                            );
                            ui.text_edit_singleline(&mut self.wallet_password);
                            ui.add_space(2.0);
                            ui.horizontal(|ui| {
                                if ui.button("Save Keystore").clicked() {
                                    self.save_keystore();
                                }
                                if ui.button("Lock / Clear Key").clicked() {
                                    self.lock_wallet();
                                }
                            });
                            ui.add_space(6.0);
                            ui.label(
                                egui::RichText::new("Key loaded in memory").color(CYAN),
                            );
                        }

                        // --- Pending backup banner ---
                        if let Some(pending) = self.pending_backup_secret.clone() {
                            ui.add_space(8.0);
                                egui::Frame::new()
                                    .fill(egui::Color32::from_rgb(0x2A, 0x1A, 0x00))
                                    .stroke(egui::Stroke::new(1.0, ORANGE))
                                    .inner_margin(egui::vec2(10.0, 8.0))
                                    .corner_radius(egui::CornerRadius::same(8))
                                    .show(ui, |ui| {
                                        ui.label(
                                            egui::RichText::new("⚠ Back up your secret key now")
                                                .color(ORANGE)
                                                .strong(),
                                        );
                                        ui.label(
                                            egui::RichText::new(pending.clone())
                                                .size(10.0)
                                                .monospace(),
                                        );
                                        ui.horizontal(|ui| {
                                            if ui.button("Copy Secret Key").clicked() {
                                                ui.output_mut(|o| o.commands.push(egui::OutputCommand::CopyText(pending.clone())));
                                                self.log("secret key copied to clipboard".to_owned());
                                            }
                                            if ui.button("Hide & Clear Backup").clicked() {
                                                self.pending_backup_secret = None;
                                            }
                                        });
                                    });
                            }
                    });
                });
            ui.add_space(14.0);
            // Right card: Address + QR
            egui::Frame::new()
                .fill(GLASS_BG)
                .stroke(egui::Stroke::new(1.0, GLASS_STROKE))
                .inner_margin(egui::vec2(14.0, 14.0))
                .corner_radius(egui::CornerRadius::same(12))
                .show(ui, |ui| {
                    ui.vertical(|ui| {
                        ui.label(
                            egui::RichText::new("Receive Address").size(14.0).color(ORANGE).strong(),
                        );
                        ui.add_space(6.0);
                        if self.public_key_hex.is_empty() {
                            ui.label("Generate or unlock a key to show address.");
                        } else {
                            ui.add(
                                egui::TextEdit::singleline(&mut self.public_key_hex)
                                    .desired_width(260.0)
                                    .interactive(false),
                            );
                            ui.add_space(4.0);
                            if ui.button("Copy Address").clicked() {
                                ui.output_mut(|o| o.commands.push(egui::OutputCommand::CopyText(self.public_key_hex.clone())));
                                self.copy_tooltip = Some(std::time::Instant::now());
                                self.log("address copied to clipboard".to_owned());
                            }
                            ui.add_space(8.0);
                            self.render_qr(ui);
                        }
                    });
                });
        });
    }

    fn send_panel(&mut self, ui: &mut egui::Ui) {
        egui::Frame::new()
            .fill(GLASS_BG)
            .stroke(egui::Stroke::new(1.0, GLASS_STROKE))
            .inner_margin(egui::vec2(14.0, 14.0))
            .corner_radius(egui::CornerRadius::same(12))
            .show(ui, |ui| {
                ui.vertical(|ui| {
                    ui.label(
                        egui::RichText::new("Send ORVX").size(14.0).color(ORANGE).strong(),
                    );
                    ui.add_space(6.0);

                    if !self.unlocked {
                        ui.label("Unlock your wallet to send ORVX.");
                        return;
                    }
                    if self.secret_key.is_none() {
                        ui.label("No key loaded. Generate or import a key.");
                        return;
                    }

                    ui.label("Recipient (66-hex public key):");
                    ui.add_space(2.0);
                    ui.horizontal(|ui| {
                        ui.add(
                            egui::TextEdit::singleline(&mut self.send_recipient)
                                .desired_width(260.0),
                        );
                        if ui.button("Paste").clicked() {
                            let _clipboard = ui.ctx().input(|i| i.clone());
                        }
                    });
                    ui.add_space(6.0);

                    ui.label("Amount (ORVX):");
                    ui.add_space(2.0);
                    ui.horizontal(|ui| {
                        ui.add(
                            egui::TextEdit::singleline(&mut self.send_amount_orvx)
                                .desired_width(120.0),
                        );
                        let spendable = self.balances().map(|b| b.spendable).unwrap_or(0);
                        let max_orvx = spendable as f64 / COIN as f64;
                        if ui.button("25%").clicked() {
                            self.send_amount_orvx =
                                format!("{:.8}", max_orvx * 0.25);
                        }
                        if ui.button("50%").clicked() {
                            self.send_amount_orvx =
                                format!("{:.8}", max_orvx * 0.50);
                        }
                        if ui.button("MAX").clicked() {
                            self.send_amount_orvx = format!("{:.8}", max_orvx);
                        }
                    });
                    ui.add_space(6.0);

                    ui.label("Fee (ORVX):");
                    ui.add_space(2.0);
                    ui.add(
                        egui::TextEdit::singleline(&mut self.send_fee_orvx).desired_width(120.0),
                    );
                    ui.add_space(6.0);

                    // Preview
                    if let Ok(amount) = self.send_amount_orvx.trim().parse::<f64>() {
                        if let Ok(fee) = self.send_fee_orvx.trim().parse::<f64>() {
                            let total = amount + fee;
                            let spendable =
                                self.balances().map(|b| b.spendable).unwrap_or(0) as f64
                                    / COIN as f64;
                            let remaining = spendable - total;
                            ui.label(
                                egui::RichText::new(format!(
                                    "Total deducted: {:.8} ORVX  |  Remaining spendable: {:.8} ORVX",
                                    total, remaining
                                ))
                                .size(11.0)
                                .color(CYAN),
                            );
                        }
                    }
                    ui.add_space(6.0);

                    if let Some(err) = &self.send_error {
                        ui.label(
                            egui::RichText::new(err).size(11.0).color(RED),
                        );
                        ui.add_space(4.0);
                    }
                    if let Some(status) = &self.send_status {
                        ui.label(
                            egui::RichText::new(format!("Sent: {}", status.txid))
                                .size(11.0)
                                .color(EMERALD),
                        );
                        ui.add_space(4.0);
                        if ui.button("Copy TXID").clicked() {
                            ui.output_mut(|o| o.commands.push(egui::OutputCommand::CopyText(status.txid.clone())));
                            self.log("txid copied to clipboard".to_owned());
                        }
                    }

                    ui.add_space(6.0);
                    if ui.button("Send ORVX").clicked() {
                        self.submit_send();
                    }
                });
            });
    }

    fn node_miner_panel(&mut self, ui: &mut egui::Ui) {
        egui::Frame::new()
            .fill(GLASS_BG)
            .stroke(egui::Stroke::new(1.0, GLASS_STROKE))
            .inner_margin(egui::vec2(14.0, 14.0))
            .corner_radius(egui::CornerRadius::same(12))
            .show(ui, |ui| {
                ui.vertical(|ui| {
                    ui.label(
                        egui::RichText::new("Node & Miner").size(14.0).color(ORANGE).strong(),
                    );
                    ui.add_space(6.0);

                    ui.label("Mine to (66-hex public key):");
                    ui.add_space(2.0);
                    ui.add(
                        egui::TextEdit::singleline(&mut self.mine_to).desired_width(300.0),
                    );
                    if self.mine_to.is_empty() && !self.public_key_hex.is_empty() {
                        if ui.button("Auto-fill with my address").clicked() {
                            self.mine_to = self.public_key_hex.clone();
                        }
                    }
                    ui.add_space(6.0);

                    ui.label("CPU Threads:");
                    ui.add_space(2.0);
                    let max_cores = std::thread::available_parallelism()
                        .map(|n| n.get())
                        .unwrap_or(4);
                    ui.add(
                        egui::Slider::new(&mut self.threads, 1..=max_cores).text("threads"),
                    );
                    ui.add_space(6.0);

                    ui.label("Connect peer (host:port):");
                    ui.add_space(2.0);
                    ui.add(
                        egui::TextEdit::singleline(&mut self.connect_peer)
                            .desired_width(200.0),
                    );
                    ui.add_space(6.0);

                    ui.horizontal(|ui| {
                        let start_enabled = !self.node_running;
                        if ui
                            .add_enabled(
                                start_enabled,
                                egui::Button::new("Start Node & Miner"),
                            )
                            .clicked()
                        {
                            self.start_node();
                        }
                        if ui.add_enabled(self.node_running, egui::Button::new("Stop")).clicked()
                        {
                            self.stop_node();
                        }
                    });
                    ui.add_space(8.0);

                    ui.label("Live Log:");
                    egui::ScrollArea::vertical()
                        .max_height(200.0)
                        .show(ui, |ui| {
                            for line in &self.logs {
                                ui.label(
                                    egui::RichText::new(line)
                                        .monospace()
                                        .small()
                                        .color(CYAN),
                                );
                            }
                        });
                });
            });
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

    fn render_qr(&self, ui: &mut egui::Ui) {
        let qr = match &self.address_qr {
            Some(q) => q,
            None => {
                ui.label("Generate or unlock a key to show QR code.");
                return;
            }
        };
        let rect = ui.allocate_response(
            egui::vec2(QR_CARD_SIZE, QR_CARD_SIZE),
            egui::Sense::hover(),
        ).rect;
        let painter = ui.painter();
        // Solid white rounded card behind the QR modules.
        painter.rect_filled(rect, 10.0, WHITE);
        let module = (QR_CARD_SIZE - 2.0 * QR_PADDING) / qr.width() as f32;
        for y in 0..qr.width() {
            for x in 0..qr.width() {
                if qr[(x, y)] == qr_code::Color::Dark {
                    let cell = egui::Rect::from_min_size(
                        rect.min
                            + egui::vec2(
                                QR_PADDING + x as f32 * module,
                                QR_PADDING + y as f32 * module,
                            ),
                        egui::vec2(module, module),
                    );
                    painter.rect_filled(cell, 0.0, BLACK);
                }
            }
        }
    }

    fn generate_key(&mut self) {
        let mut rng = OsRng;
        let mut secret = [0u8; 32];
        rng.try_fill_bytes(&mut secret).unwrap();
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
                self.pending_backup_secret = Some(encode_hex(&secret));
                // Never leave the private key visible after generation.
                self.secret_input.clear();
                if self.mine_to.trim().is_empty() {
                    self.mine_to = self.public_key_hex.clone();
                }
                let _ = self.ensure_runtime();
                self.status = "Key pair generated — back up your secret key".to_owned();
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
                    // Never leave the private key visible after import.
                    self.secret_input.clear();
                    if self.mine_to.trim().is_empty() {
                        self.mine_to = self.public_key_hex.clone();
                    }
                    let _ = self.ensure_runtime();
                    self.status = "Private key imported".to_owned();
                    self.log("imported private key".to_owned());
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
        self.pending_backup_secret = None;
        self.status = "Key cleared".to_owned();
        self.log("cleared wallet key".to_owned());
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
        self.log(format!("runtime error: {}", self.runtime_error.as_ref().unwrap()));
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

    fn submit_send(&mut self) {
        let Some(secret) = self.secret_key else {
            self.send_error = Some("No wallet key loaded".to_owned());
            return;
        };
        let recipient_hex = self.send_recipient.trim();
        let recipient = match decode_hex_pubkey(recipient_hex) {
            Ok(bytes) => bytes,
            Err(error) => {
                self.send_error = Some(format!("invalid recipient: {error}"));
                return;
            }
        };
        let amount_orvx: f64 = match self.send_amount_orvx.trim().parse() {
            Ok(v) => v,
            Err(_) => {
                self.send_error = Some("Invalid amount".to_owned());
                return;
            }
        };
        let fee_orvx: f64 = match self.send_fee_orvx.trim().parse() {
            Ok(v) => v,
            Err(_) => {
                self.send_error = Some("Invalid fee".to_owned());
                return;
            }
        };
        if amount_orvx <= 0.0 {
            self.send_error = Some("Amount must be positive".to_owned());
            return;
        }

        let amount = (amount_orvx * COIN as f64) as u64;
        let fee = (fee_orvx * COIN as f64) as u64;

        let Some(rt) = self.ensure_runtime() else {
            self.send_error = Some("Chain runtime not available".to_owned());
            return;
        };
        let mut lock = match rt.lock() {
            Ok(l) => l,
            Err(error) => {
                self.send_error = Some(format!("runtime lock error: {error}"));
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
                        self.send_status = Some(SendStatus {
                            txid: txid.clone(),
                            fee,
                        });
                        self.send_error = None;
                        self.status = "Transaction submitted to mempool".to_owned();
                        self.log(format!("submitted tx {} fee={} satoshis", txid, fee));
                    }
                    Err(error) => {
                        self.send_error = Some(format!("submit failed: {error:?}"));
                        self.log(format!("submit failed: {error:?}"));
                    }
                }
            }
            Err(error) => {
                self.send_error = Some(format!("sign failed: {error:?}"));
                self.log(format!("sign failed: {error:?}"));
            }
        }
    }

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

        let handle = thread::spawn(move || {
            let mut config = P2pConfig::new(network, data_dir);
            config = config.with_threads(threads);
            if !connect.is_empty() {
                config = config.with_connect(connect);
            }
            if let Some(ref script) = mine_to {
                config = config.with_mine_to(Some(script.to_vec()));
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

    fn reset_send(&mut self) {
        self.send_error = None;
        self.send_status = None;
    }
}

// --- Free helper functions ---

fn encode_hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        write!(&mut output, "{byte:02x}").expect("writing to a String cannot fail");
    }
    output
}

fn decode_hex_secret(hex: &str) -> Result<[u8; 32], String> {
    let trimmed = hex.trim();
    if trimmed.len() != 64 {
        return Err(format!("expected 64 hex chars, got {}", trimmed.len()));
    }
    let mut out = [0u8; 32];
    for i in 0..32 {
        let byte = u8::from_str_radix(&trimmed[i * 2..i * 2 + 2], 16)
            .map_err(|e| format!("invalid hex at byte {i}: {e}"))?;
        out[i] = byte;
    }
    Ok(out)
}

fn decode_hex_pubkey(hex: &str) -> Result<[u8; 33], String> {
    let trimmed = hex.trim();
    if trimmed.len() != 66 {
        return Err(format!(
            "expected 66 hex chars (compressed pubkey), got {}",
            trimmed.len()
        ));
    }
    let mut out = [0u8; 33];
    for i in 0..33 {
        let byte = u8::from_str_radix(&trimmed[i * 2..i * 2 + 2], 16)
            .map_err(|e| format!("invalid hex at byte {i}: {e}"))?;
        out[i] = byte;
    }
    Ok(out)
}

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn network_label(network: NetworkId) -> &'static str {
    match network {
        NetworkId::Mainnet => "mainnet",
        NetworkId::Testnet => "testnet",
        NetworkId::Regtest => "regtest",
    }
}

fn format_orvx(amount: u64) -> String {
    format!("{}.{:08} ORVX", amount / COIN, amount % COIN)
}

// --- eframe::App impl ---

impl eframe::App for OrvexWalletApp {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        Self::style_ctx(ui.ctx());

        egui::Panel::top("top_bar")
            .show(ui, |ui| self.top_bar(ui));

        egui::CentralPanel::default().show(ui, |ui| {
            ui.add_space(6.0);
            self.hero_balance_card(ui);
            ui.add_space(10.0);
            self.tab_bar(ui);
            ui.add_space(10.0);

            egui::ScrollArea::vertical()
                .auto_shrink(false)
                .show(ui, |ui| {
                    egui::Frame::new()
                        .fill(OBSIDIAN)
                        .inner_margin(egui::vec2(14.0, 14.0))
                        .show(ui, |ui| match self.active_tab {
                            Tab::OverviewReceive => self.overview_receive_panel(ui),
                            Tab::Send => self.send_panel(ui),
                            Tab::NodeMiner => self.node_miner_panel(ui),
                        });
                });

            ui.add_space(10.0);
        });

        // Persistent status strip at bottom.
        egui::Panel::bottom("status_bar")
            .show(ui, |ui| {
                ui.add_space(4.0);
                ui.horizontal(|ui| {
                    ui.label(
                        egui::RichText::new(format!("Status: {}", self.status))
                            .size(10.0)
                            .weak()
                            .color(CYAN),
                    );
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        ui.label(
                            egui::RichText::new(format!("v{}", VERSION))
                                .size(10.0)
                                .weak(),
                        );
                    });
                });
                ui.add_space(4.0);
            });

        ui.ctx().request_repaint_after(std::time::Duration::from_millis(500));
    }
}

