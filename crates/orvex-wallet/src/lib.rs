// ORVEX Graphical Desktop Wallet (eframe / egui) v0.3.0.
// Pure Rust, standalone binary: orvex-wallet.exe.
// No consensus rules are altered here; all chain logic calls orvex-node library APIs.
// Zero backdoors, zero telemetry: keys are generated with OsRng and only ever
// leave memory encrypted inside wallet.keystore.

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::collections::VecDeque;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use orvex_crypto::public_key_from_secret;
use orvex_node::p2p_loop::{P2pConfig, P2pNode};
use orvex_node::{P2pEvent, PeerAddress};
use orvex_node::runtime::NodeRuntime;
use orvex_primitives::{COIN, NetworkId};
use qrcode as qr_code;

pub mod keystore;
pub mod seed;
pub mod wordlist;

pub const LOGO_BYTES: &[u8] = include_bytes!("../../../docs/logo.png");

pub const APP_NAME: &str = "ORVEX Wallet";
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

// --- Cyber-dark 2026 theme palette ---
const OBSIDIAN: egui::Color32 = egui::Color32::from_rgb(0x0B, 0x0E, 0x14);
const GLASS_BG: egui::Color32 = egui::Color32::from_rgb(0x13, 0x18, 0x22);
const GLASS_BG_ALT: egui::Color32 = egui::Color32::from_rgb(0x17, 0x1E, 0x2A);
const GLASS_STROKE: egui::Color32 = egui::Color32::from_rgb(0x22, 0x2B, 0x3A);
const ORANGE: egui::Color32 = egui::Color32::from_rgb(0xFF, 0x6B, 0x00);
const ORANGE_DIM: egui::Color32 = egui::Color32::from_rgb(0x7A, 0x35, 0x00);
const CYAN: egui::Color32 = egui::Color32::from_rgb(0x00, 0xE5, 0xFF);
const EMERALD: egui::Color32 = egui::Color32::from_rgb(0x10, 0xB9, 0x81);
const RED: egui::Color32 = egui::Color32::from_rgb(0xFF, 0x44, 0x44);
const WHITE: egui::Color32 = egui::Color32::WHITE;
const BLACK: egui::Color32 = egui::Color32::BLACK;
const TEXT_MAIN: egui::Color32 = egui::Color32::from_rgb(0xE6, 0xEC, 0xF5);
const TEXT_DIM: egui::Color32 = egui::Color32::from_rgb(0x8A, 0x96, 0xAA);
const PILL_TEXT: egui::Color32 = egui::Color32::from_rgb(203, 213, 225);

const KEYSTORE_FILENAME: &str = "wallet.keystore";
const QR_CARD_SIZE: f32 = 184.0;
const QR_PADDING: f32 = 14.0;
const MIN_PASSWORD_CHARS: usize = 6;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Screen {
    Welcome,
    CreateWallet,
    RestoreWallet,
    Unlock,
    Dashboard,
}

#[derive(Clone, Copy, PartialEq, Eq, Default)]
enum Tab {
    #[default]
    OverviewReceive,
    Send,
    NodeMiner,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum RestoreMode {
    Phrase,
    PrivateKey,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum KeyState {
    None,
    Generated,
    Restored,
}

#[derive(Clone)]
struct SendStatus {
    txid: String,
    fee: u64,
}

enum NodeEvent {
    Log(String),
    Block(u64),
    Peers(usize),
    Failed(String),
}

pub struct OrvexWalletApp {
    // --- network / data dir ---
    network: NetworkId,
    data_dir: PathBuf,
    data_dir_input: String,

    // --- screen / navigation ---
    screen: Screen,
    active_tab: Tab,

    // --- create wizard ---
    draft_mnemonic: Option<String>,
    draft_secret: Option<[u8; 32]>,
    create_password: String,
    create_password_confirm: String,
    mnemonic_copied_at: Option<Instant>,
    create_error: Option<String>,

    // --- restore wizard ---
    restore_mode: RestoreMode,
    restore_phrase: String,
    restore_private_key: String,
    restore_password: String,
    restore_password_confirm: String,
    restore_error: Option<String>,

    // --- unlock screen ---
    unlock_password: String,
    unlock_error: Option<String>,

    // --- wallet session ---
    unlocked: bool,
    key_state: KeyState,
    secret_key: Option<[u8; 32]>,
    public_key_hex: String,
    address_qr: Option<qr_code::QrCode>,
    address_copied_at: Option<Instant>,

    // --- runtime ---
    runtime: Option<Arc<Mutex<NodeRuntime>>>,
    runtime_error: Option<String>,
    status: String,
    status_is_error: bool,

    // --- send form ---
    send_recipient: String,
    send_amount_orvx: String,
    send_fee_orvx: String,
    send_status: Option<SendStatus>,
    send_error: Option<String>,
    txid_copied_at: Option<Instant>,

    // --- miner / p2p node ---
    mine_to: String,
    threads: usize,
    connect_peer: String,
    tor_enabled: bool,
    tor_proxy: String,
    node_running: bool,
    node_shutdown: Option<Arc<AtomicBool>>,
    node_thread: Option<thread::JoinHandle<()>>,
    node_rx: Option<Receiver<NodeEvent>>,
    connected_peers: usize,
    observed_height: u64,
    chain_dirty: bool,
    last_chain_refresh: Option<Instant>,
    logs: VecDeque<String>,
    max_logs: usize,
}

impl Default for OrvexWalletApp {
    fn default() -> Self {
        let data_dir = default_data_dir();
        let data_dir_input = data_dir.display().to_string();
        Self {
            network: NetworkId::Mainnet,
            data_dir,
            data_dir_input,
            screen: Screen::Welcome,
            active_tab: Tab::OverviewReceive,
            draft_mnemonic: None,
            draft_secret: None,
            create_password: String::new(),
            create_password_confirm: String::new(),
            mnemonic_copied_at: None,
            create_error: None,
            restore_mode: RestoreMode::Phrase,
            restore_phrase: String::new(),
            restore_private_key: String::new(),
            restore_password: String::new(),
            restore_password_confirm: String::new(),
            restore_error: None,
            unlock_password: String::new(),
            unlock_error: None,
            unlocked: false,
            key_state: KeyState::None,
            secret_key: None,
            public_key_hex: String::new(),
            address_qr: None,
            address_copied_at: None,
            runtime: None,
            runtime_error: None,
            status: "Ready".to_owned(),
            status_is_error: false,
            send_recipient: String::new(),
            send_amount_orvx: String::new(),
            send_fee_orvx: "0.0001".to_owned(),
            send_status: None,
            send_error: None,
            txid_copied_at: None,
            mine_to: String::new(),
            threads: std::thread::available_parallelism()
                .map(|n| (n.get() / 2).max(1))
                .unwrap_or(1),
            connect_peer: String::new(),
            tor_enabled: false,
            tor_proxy: "127.0.0.1:9150".to_owned(),
            node_running: false,
            node_shutdown: None,
            node_thread: None,
            node_rx: None,
            connected_peers: 0,
            observed_height: 0,
            chain_dirty: false,
            last_chain_refresh: None,
            logs: VecDeque::new(),
            max_logs: 500,
        }
    }
}

impl OrvexWalletApp {
    pub fn new(_cc: &eframe::CreationContext<'_>) -> Self {
        let mut app = Self::default();
        app.auto_detect_keystore();
        app
    }

    // --- paths & persistence ---

    fn keystore_path(&self) -> PathBuf {
        self.data_dir.join(KEYSTORE_FILENAME)
    }

    fn save_keystore_bytes(&self, secret: &[u8; 32], password: &str) -> Result<PathBuf, String> {
        let data = keystore::encrypt_secret(secret, password)?;
        std::fs::create_dir_all(&self.data_dir)
            .map_err(|e| format!("failed to create data folder: {e}"))?;
        let path = self.keystore_path();
        let tmp_path = self.data_dir.join("wallet.keystore.tmp");
        std::fs::write(&tmp_path, &data)
            .map_err(|e| format!("failed to write keystore: {e}"))?;
        if path.exists() {
            std::fs::remove_file(&path)
                .map_err(|e| format!("failed to replace existing keystore: {e}"))?;
        }
        std::fs::rename(&tmp_path, &path)
            .map_err(|e| format!("failed to save keystore: {e}"))?;
        Ok(path)
    }

    fn auto_detect_keystore(&mut self) {
        if self.keystore_path().exists() {
            self.screen = Screen::Unlock;
            self.unlock_password.clear();
            self.unlock_error = None;
            self.set_status("Keystore found — enter your wallet password to unlock", false);
        } else {
            self.screen = Screen::Welcome;
            self.set_status(
                format!("No wallet found in {} — create or restore a wallet", self.data_dir.display()),
                false,
            );
        }
    }

    fn set_status(&mut self, message: impl Into<String>, is_error: bool) {
        self.status = message.into();
        self.status_is_error = is_error;
    }

    fn log(&mut self, message: impl Into<String>) {
        let line = message.into();
        if self.logs.len() >= self.max_logs {
            self.logs.pop_front();
        }
        self.logs.push_back(line);
    }

    // --- wizard navigation ---

    fn go_to_welcome(&mut self) {
        self.draft_mnemonic = None;
        self.draft_secret = None;
        self.create_password.clear();
        self.create_password_confirm.clear();
        self.create_error = None;
        self.mnemonic_copied_at = None;
        self.restore_phrase.clear();
        self.restore_private_key.clear();
        self.restore_password.clear();
        self.restore_password_confirm.clear();
        self.restore_error = None;
        self.unlock_error = None;
        self.unlock_password.clear();
        self.screen = Screen::Welcome;
        self.set_status("Choose to create a new wallet or restore an existing one", false);
    }

    fn begin_create_wallet(&mut self) {
        match seed::generate_mnemonic_and_secret() {
            Ok((mnemonic, secret)) => {
                self.draft_mnemonic = Some(mnemonic);
                self.draft_secret = Some(secret);
                self.create_password.clear();
                self.create_password_confirm.clear();
                self.create_error = None;
                self.mnemonic_copied_at = None;
                self.screen = Screen::CreateWallet;
                self.set_status("New 12-word recovery phrase generated with OS entropy", false);
            }
            Err(error) => {
                self.set_status(format!("failed to generate wallet: {error}"), true);
            }
        }
    }

    fn begin_restore_wallet(&mut self) {
        self.restore_mode = RestoreMode::Phrase;
        self.restore_phrase.clear();
        self.restore_private_key.clear();
        self.restore_password.clear();
        self.restore_password_confirm.clear();
        self.restore_error = None;
        self.screen = Screen::RestoreWallet;
        self.set_status("Restore with a 12-word recovery phrase or a 64-hex private key", false);
    }

    fn validate_new_password(&self, password: &str, confirm: &str) -> Result<(), String> {
        if password.chars().count() < MIN_PASSWORD_CHARS {
            return Err(format!(
                "wallet password must be at least {MIN_PASSWORD_CHARS} characters"
            ));
        }
        if password != confirm {
            return Err("passwords do not match".to_owned());
        }
        Ok(())
    }

    fn submit_create_wallet(&mut self) {
        let Some(secret) = self.draft_secret else {
            self.create_error = Some("No generated key in memory — go back and try again".to_owned());
            return;
        };
        if let Err(error) = self.validate_new_password(&self.create_password, &self.create_password_confirm) {
            self.create_error = Some(error);
            return;
        }
        match self.save_keystore_bytes(&secret, &self.create_password) {
            Ok(path) => {
                let message = format!("Wallet created and encrypted — saved to {}", path.display());
                self.log(format!("created new wallet and saved encrypted keystore to {}", path.display()));
                self.draft_mnemonic = None;
                self.draft_secret = None;
                self.create_password.clear();
                self.create_password_confirm.clear();
                self.create_error = None;
                self.finish_unlock(secret, KeyState::Generated, &message);
            }
            Err(error) => {
                self.create_error = Some(error.clone());
                self.set_status(format!("failed to save wallet: {error}"), true);
            }
        }
    }

    fn submit_restore_wallet(&mut self) {
        let secret = match self.restore_mode {
            RestoreMode::Phrase => seed::secret_from_mnemonic(&self.restore_phrase),
            RestoreMode::PrivateKey => {
                let decoded = decode_hex_secret(self.restore_private_key.trim());
                match decoded {
                    Ok(secret) => public_key_from_secret(secret)
                        .map(|_| secret)
                        .map_err(|_| "private key is not a valid secp256k1 key".to_owned()),
                    Err(error) => Err(error),
                }
            }
        };
        let secret = match secret {
            Ok(secret) => secret,
            Err(error) => {
                self.restore_error = Some(error);
                return;
            }
        };
        if let Err(error) = self.validate_new_password(&self.restore_password, &self.restore_password_confirm) {
            self.restore_error = Some(error);
            return;
        }
        match self.save_keystore_bytes(&secret, &self.restore_password) {
            Ok(path) => {
                let message = format!("Wallet restored and encrypted — saved to {}", path.display());
                self.log(format!("restored wallet and saved encrypted keystore to {}", path.display()));
                self.restore_phrase.clear();
                self.restore_private_key.clear();
                self.restore_password.clear();
                self.restore_password_confirm.clear();
                self.restore_error = None;
                self.finish_unlock(secret, KeyState::Restored, &message);
            }
            Err(error) => {
                self.restore_error = Some(error.clone());
                self.set_status(format!("failed to save wallet: {error}"), true);
            }
        }
    }

    fn submit_unlock(&mut self) {
        if self.unlock_password.is_empty() {
            self.unlock_error = Some("Enter your wallet password".to_owned());
            return;
        }
        let data = match std::fs::read(self.keystore_path()) {
            Ok(data) => data,
            Err(error) => {
                self.unlock_error = Some(format!("could not read wallet.keystore: {error}"));
                return;
            }
        };
        let secret = match keystore::decrypt_secret(&data, &self.unlock_password) {
            Ok(secret) => secret,
            Err(error) => {
                self.unlock_error = Some(error);
                self.set_status("Unlock failed — check your password", true);
                return;
            }
        };
        if public_key_from_secret(secret).is_err() {
            self.unlock_error = Some("keystore contains an invalid secp256k1 key".to_owned());
            return;
        }
        self.unlock_password.clear();
        self.unlock_error = None;
        self.log("unlocked wallet from encrypted keystore");
        self.finish_unlock(secret, KeyState::Restored, "Wallet unlocked");
    }

    fn finish_unlock(&mut self, secret: [u8; 32], key_state: KeyState, message: &str) {
        match public_key_from_secret(secret) {
            Ok(public_key) => {
                self.secret_key = Some(secret);
                self.public_key_hex = encode_hex(&public_key);
                self.address_qr = qr_code::QrCode::new(&self.public_key_hex).ok();
                self.key_state = key_state;
                self.unlocked = true;
                self.mine_to = self.public_key_hex.clone();
                self.address_copied_at = None;
                self.send_error = None;
                self.send_status = None;
                self.active_tab = Tab::OverviewReceive;
                self.screen = Screen::Dashboard;
                self.log(format!("active address {}", self.public_key_hex));
                self.set_status(message, false);
                let _ = self.ensure_runtime();
            }
            Err(_) => {
                self.set_status("invalid wallet secret key", true);
            }
        }
    }

    fn lock_wallet(&mut self) {
        self.stop_node();
        self.secret_key = None;
        self.public_key_hex.clear();
        self.address_qr = None;
        self.key_state = KeyState::None;
        self.unlocked = false;
        self.runtime = None;
        self.runtime_error = None;
        self.send_recipient.clear();
        self.send_amount_orvx.clear();
        self.send_status = None;
        self.send_error = None;
        self.txid_copied_at = None;
        self.address_copied_at = None;
        self.observed_height = 0;
        self.chain_dirty = false;
        self.last_chain_refresh = None;
        self.unlock_password.clear();
        self.unlock_error = None;
        self.draft_mnemonic = None;
        self.draft_secret = None;
        self.create_password.clear();
        self.create_password_confirm.clear();
        self.restore_phrase.clear();
        self.restore_private_key.clear();
        self.restore_password.clear();
        self.restore_password_confirm.clear();
        self.log("wallet locked and secret key cleared from memory");
        self.screen = if self.keystore_path().exists() {
            Screen::Unlock
        } else {
            Screen::Welcome
        };
        self.set_status("Wallet locked — secret key cleared from memory", false);
    }

    fn apply_data_dir(&mut self) {
        let trimmed = self.data_dir_input.trim();
        if trimmed.is_empty() {
            self.set_status("Data folder cannot be empty", true);
            return;
        }
        let new_dir = PathBuf::from(trimmed);
        if new_dir == self.data_dir {
            self.set_status(format!("Data folder unchanged: {}", self.data_dir.display()), false);
            return;
        }
        if !new_dir.exists()
            && let Err(error) = std::fs::create_dir_all(&new_dir)
        {
            self.set_status(format!("Failed to create data folder: {error}"), true);
            return;
        }
        self.stop_node();
        self.runtime = None;
        self.runtime_error = None;
        self.secret_key = None;
        self.public_key_hex.clear();
        self.address_qr = None;
        self.key_state = KeyState::None;
        self.unlocked = false;
        self.observed_height = 0;
        self.chain_dirty = false;
        self.logs.clear();
        self.send_error = None;
        self.send_status = None;
        self.data_dir = new_dir;
        self.data_dir_input = self.data_dir.display().to_string();
        self.log(format!("data folder set to {}", self.data_dir.display()));
        if self.keystore_path().exists() {
            self.auto_detect_keystore();
        } else {
            // Keep the current onboarding screen so the user can continue
            // creating/restoring without losing form input.
            match self.screen {
                Screen::Unlock | Screen::Dashboard => self.screen = Screen::Welcome,
                Screen::Welcome | Screen::CreateWallet | Screen::RestoreWallet => {}
            }
            self.unlock_error = None;
            self.set_status(
                format!(
                    "Data folder set to {} — no wallet.keystore found there yet",
                    self.data_dir.display()
                ),
                false,
            );
        }
    }

    fn on_network_changed(&mut self) {
        self.stop_node();
        self.runtime = None;
        self.runtime_error = None;
        self.observed_height = 0;
        self.chain_dirty = false;
        self.last_chain_refresh = None;
        self.send_error = None;
        self.send_status = None;
        self.logs.clear();
        let label = network_title(self.network);
        self.log(format!("network switched to {label}; resetting local runtime"));
        self.set_status(format!("Network switched to {label}"), false);
        if self.unlocked {
            let _ = self.ensure_runtime();
        }
    }

    // --- runtime helpers ---

    fn ensure_runtime(&mut self) -> Option<Arc<Mutex<NodeRuntime>>> {
        if let Some(runtime) = &self.runtime {
            return Some(runtime.clone());
        }
        match NodeRuntime::start_network(&self.data_dir, self.network, now_secs()) {
            Ok(runtime) => {
                let arc = Arc::new(Mutex::new(runtime));
                self.runtime = Some(arc.clone());
                self.runtime_error = None;
                let height = self.height();
                self.log(format!(
                    "loaded {} chain: height={} data_folder={}",
                    network_title(self.network),
                    height,
                    self.data_dir.display()
                ));
                Some(arc)
            }
            Err(error) => {
                let message = format!("{error:?}");
                self.runtime_error = Some(message.clone());
                self.log(format!("runtime load error: {message}"));
                self.set_status(format!("Failed to load chain data: {message}"), true);
                None
            }
        }
    }

    fn refresh_runtime_from_disk(&mut self) {
        match NodeRuntime::start_network(&self.data_dir, self.network, now_secs()) {
            Ok(runtime) => {
                self.runtime = Some(Arc::new(Mutex::new(runtime)));
                self.runtime_error = None;
                self.last_chain_refresh = Some(Instant::now());
                self.chain_dirty = false;
            }
            Err(error) => {
                self.runtime_error = Some(format!("{error:?}"));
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

    fn balances(&self) -> Option<orvex_node::utxo::Balance> {
        let secret = self.secret_key?;
        let public_key = public_key_from_secret(secret).ok()?;
        self.runtime
            .as_ref()
            .and_then(|rt| rt.lock().ok())
            .map(|rt| rt.balance_for_pubkey(&public_key))
    }

    // --- actions ---

    fn copy_address(&mut self, ui: &egui::Ui) {
        copy_to_clipboard(ui, &self.public_key_hex);
        self.address_copied_at = Some(Instant::now());
        self.log("address copied to clipboard");
        self.set_status("Address copied to clipboard", false);
    }

    fn copy_mnemonic(&mut self, ui: &egui::Ui) {
        if let Some(mnemonic) = &self.draft_mnemonic {
            let phrase = mnemonic.clone();
            copy_to_clipboard(ui, &phrase);
            self.mnemonic_copied_at = Some(Instant::now());
            self.set_status("12-word recovery phrase copied to clipboard", false);
        }
    }

    fn copy_txid(&mut self, ui: &egui::Ui) {
        if let Some(status) = &self.send_status {
            let txid = status.txid.clone();
            copy_to_clipboard(ui, &txid);
            self.txid_copied_at = Some(Instant::now());
            self.log("txid copied to clipboard");
            self.set_status("TXID copied to clipboard", false);
        }
    }

    fn paste_recipient(&mut self) {
        match paste_from_clipboard() {
            Ok(text) => {
                let trimmed = text.trim().to_owned();
                if trimmed.is_empty() {
                    self.send_error = Some("Clipboard is empty".to_owned());
                } else {
                    self.send_recipient = trimmed;
                    self.send_error = None;
                    self.set_status("Pasted recipient from clipboard", false);
                }
            }
            Err(error) => {
                self.send_error = Some(error.clone());
                self.set_status(error, true);
            }
        }
    }

    fn apply_percent(&mut self, percent: u64) {
        let spendable = self.balances().map(|b| b.spendable).unwrap_or(0);
        let amount = (spendable as u128 * percent as u128 / 100) as u64;
        self.send_amount_orvx = format_sats(amount);
    }

    fn apply_max(&mut self) {
        let spendable = self.balances().map(|b| b.spendable).unwrap_or(0);
        let fee = parse_orvx_to_sats(&self.send_fee_orvx).unwrap_or(0);
        let amount = spendable.saturating_sub(fee);
        self.send_amount_orvx = format_sats(amount);
    }

    fn submit_send(&mut self) {
        let Some(secret) = self.secret_key else {
            self.send_error = Some("No wallet key loaded".to_owned());
            return;
        };
        let recipient = match decode_hex_pubkey(self.send_recipient.trim()) {
            Ok(bytes) => bytes,
            Err(error) => {
                self.send_error = Some(format!("Invalid recipient: {error}"));
                return;
            }
        };
        let amount = match parse_orvx_to_sats(&self.send_amount_orvx) {
            Ok(value) => value,
            Err(error) => {
                self.send_error = Some(format!("Invalid amount: {error}"));
                return;
            }
        };
        if amount == 0 {
            self.send_error = Some("Amount must be greater than zero".to_owned());
            return;
        }
        let fee = match parse_orvx_to_sats(&self.send_fee_orvx) {
            Ok(value) => value,
            Err(error) => {
                self.send_error = Some(format!("Invalid fee: {error}"));
                return;
            }
        };

        let Some(rt) = self.ensure_runtime() else {
            self.send_error = Some("Chain runtime not available".to_owned());
            return;
        };
        let mut lock = match rt.lock() {
            Ok(lock) => lock,
            Err(error) => {
                self.send_error = Some(format!("Runtime lock error: {error}"));
                return;
            }
        };
        match lock.build_signed_transaction(secret, &recipient, amount, fee) {
            Ok(transaction) => {
                let txid = match transaction.txid() {
                    Ok(hash) => encode_hex(hash.as_bytes()),
                    Err(_) => "unknown".to_owned(),
                };
                match lock.submit_transaction(transaction) {
                    Ok(_fee) => {
                        self.send_status = Some(SendStatus { txid: txid.clone(), fee });
                        self.send_error = None;
                        self.txid_copied_at = None;
                        self.set_status("Transaction submitted to mempool", false);
                        self.log(format!("submitted tx {txid} fee={fee} satoshis"));
                    }
                    Err(error) => {
                        let message = format!("Submit failed: {error:?}");
                        self.send_error = Some(message.clone());
                        self.set_status(message.clone(), true);
                        self.log(message);
                    }
                }
            }
            Err(error) => {
                let message = format!("Sign failed: {error:?}");
                self.send_error = Some(message.clone());
                self.set_status(message.clone(), true);
                self.log(message);
            }
        }
    }

    fn start_node(&mut self) {
        if self.node_running {
            return;
        }
        let Some(_rt) = self.ensure_runtime() else {
            self.set_status("Chain runtime not available", true);
            return;
        };
        if self.mine_to.trim().is_empty() {
            self.mine_to = self.public_key_hex.clone();
        }
        let mine_to_hex = self.mine_to.trim();
        let mine_to = if mine_to_hex.is_empty() {
            None
        } else {
            match decode_hex_pubkey(mine_to_hex) {
                Ok(bytes) => Some(bytes),
                Err(error) => {
                    let message = format!("Invalid mine-to address: {error}");
                    self.set_status(message.clone(), true);
                    self.log(message);
                    return;
                }
            }
        };
        let socks5_proxy = if self.tor_enabled {
            match orvex_node::parse_socks5_proxy_address(&self.tor_proxy) {
                Ok(proxy) => Some(proxy),
                Err(error) => {
                    let message = format!(
                        "Invalid Tor SOCKS5 proxy address (expected host:port): {error}"
                    );
                    self.set_status(message.clone(), true);
                    self.log(message);
                    return;
                }
            }
        } else {
            None
        };
        let custom_peer = self.connect_peer.trim().to_owned();
        let connect: Vec<PeerAddress> = if custom_peer.is_empty() {
            Vec::new()
        } else {
            match orvex_node::resolve_peer_targets(&custom_peer) {
                Ok(targets) => targets,
                Err(error) => {
                    let message = format!("Invalid peer address (expected host:port): {error}");
                    self.set_status(message.clone(), true);
                    self.log(message);
                    return;
                }
            }
        };

        let max_cores = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(1);
        let threads = self.threads.clamp(1, max_cores.max(1));
        let network = self.network;
        let data_dir = self.data_dir.clone();
        let shutdown = Arc::new(AtomicBool::new(false));
        let shutdown_worker = shutdown.clone();
        let (tx, rx): (Sender<NodeEvent>, Receiver<NodeEvent>) = mpsc::channel();

        let handle = thread::spawn(move || {
            let mut connect = connect;
            let mut peer_labels: Vec<(PeerAddress, String)> = Vec::new();

            for address in &connect {
                let label = if custom_peer.is_empty() {
                    address.to_string()
                } else {
                    custom_peer.clone()
                };
                if !peer_labels.iter().any(|(known, _)| known == address) {
                    peer_labels.push((address.clone(), label));
                }
            }

            for seed in orvex_node::default_seed_peers(network) {
                match orvex_node::resolve_peer_targets(seed) {
                    Ok(targets) => {
                        for address in targets {
                            if !connect.contains(&address) {
                                connect.push(address.clone());
                            }
                            if !peer_labels.iter().any(|(known, _)| *known == address) {
                                peer_labels.push((address, (*seed).to_owned()));
                            }
                        }
                    }
                    Err(error) => {
                        let _ = tx.send(NodeEvent::Log(format!(
                            "seed peer {seed} unavailable: {error}"
                        )));
                    }
                }
            }

            if socks5_proxy.is_none() && connect.iter().any(PeerAddress::is_onion) {
                match orvex_node::detect_local_tor_socks5() {
                    Some(proxy) => {
                        let _ = tx.send(NodeEvent::Log(format!(
                            "Tor SOCKS5 proxy auto-detected at {proxy}; routing .onion peers through Tor"
                        )));
                    }
                    None => {
                        let skipped: Vec<String> = connect
                            .iter()
                            .filter(|address| address.is_onion())
                            .map(ToString::to_string)
                            .collect();
                        let _ = tx.send(NodeEvent::Log(format!(
                            "no local Tor SOCKS5 proxy running at 127.0.0.1:9050 or 127.0.0.1:9150; skipping .onion peer(s) {}. Start Tor or enable the Tor SOCKS5 proxy toggle.",
                            skipped.join(", ")
                        )));
                        connect.retain(|address| !address.is_onion());
                    }
                }
            }

            let mut config = P2pConfig::new(network, data_dir);
            config = config.with_threads(threads);
            config = config.with_load_saved_peers(true);
            config = config.with_socks5_proxy(socks5_proxy);
            if !connect.is_empty() {
                config = config.with_peer_targets(connect);
            }
            if let Some(ref pubkey) = mine_to {
                config = config.with_mine_to(Some(pubkey.to_vec()));
            }
            match P2pNode::bind(&config, now_secs()) {
                Ok(mut node) => {
                    let _ = tx.send(NodeEvent::Log(format!(
                        "P2P node listening on {} [{} threads]",
                        node.local_address()
                            .map(|a| a.to_string())
                            .unwrap_or_else(|_| "unknown".to_owned()),
                        node.active_threads()
                    )));
                    if mine_to.is_some() {
                        let _ = tx.send(NodeEvent::Log("CPU miner started".to_owned()));
                    }
                    let mut last_height = node.runtime().height();
                    let mut last_peers = node.peer_count();
                    let _ = tx.send(NodeEvent::Peers(last_peers));
                    while !shutdown_worker.load(Ordering::Relaxed) {
                        if let Err(error) = node.poll_once(now_secs()) {
                            let _ = tx.send(NodeEvent::Log(format!("node error: {error:?}")));
                            break;
                        }
                        let height = node.runtime().height();
                        if height > last_height {
                            last_height = height;
                            let _ = tx.send(NodeEvent::Block(height));
                        }
                        let peers = node.peer_count();
                        if peers != last_peers {
                            last_peers = peers;
                            let _ = tx.send(NodeEvent::Peers(peers));
                            let _ = tx.send(NodeEvent::Log(format!("connected peers: {peers}")));
                        }
                        for event in node.drain_events() {
                            let line = match event {
                                P2pEvent::Connected(address) => {
                                    format!("connected to {}", peer_label(&peer_labels, address))
                                }
                                P2pEvent::Disconnected { address, reason } => format!(
                                    "disconnected from {}: {reason}",
                                    peer_label(&peer_labels, address)
                                ),
                                P2pEvent::ConnectionError { address, error } => format!(
                                    "connection error {}: {error}",
                                    peer_label(&peer_labels, address)
                                ),
                                P2pEvent::HandshakeError { address, error } => format!(
                                    "handshake error {}: {error}",
                                    peer_label(&peer_labels, address)
                                ),
                            };
                            let _ = tx.send(NodeEvent::Log(line));
                        }
                        thread::sleep(Duration::from_millis(10));
                    }
                    let _ = tx.send(NodeEvent::Log("P2P node stopped".to_owned()));
                }
                Err(error) => {
                    let _ = tx.send(NodeEvent::Failed(format!("Failed to start node: {error:?}")));
                }
            }
        });

        self.node_shutdown = Some(shutdown);
        self.node_thread = Some(handle);
        self.node_rx = Some(rx);
        self.node_running = true;
        self.connected_peers = 0;
        self.log(format!(
            "starting {} node + miner with {threads} thread(s)",
            network_title(self.network)
        ));
        self.set_status("Node + miner starting…", false);
    }

    fn stop_node(&mut self) {
        if let Some(shutdown) = self.node_shutdown.take() {
            shutdown.store(true, Ordering::SeqCst);
        }
        if let Some(handle) = self.node_thread.take() {
            let _ = handle.join();
        }
        self.node_rx = None;
        let was_running = self.node_running;
        self.node_running = false;
        self.connected_peers = 0;
        if was_running {
            self.log("stopped P2P node + miner");
            self.set_status("Node + miner stopped", false);
        }
    }

    fn drain_node_events(&mut self) {
        let mut events = Vec::new();
        if let Some(rx) = &self.node_rx {
            while let Ok(event) = rx.try_recv() {
                events.push(event);
            }
        }
        for event in events {
            match event {
                NodeEvent::Log(line) => {
                    if line.starts_with("node error") || line.starts_with("Failed") {
                        self.log(line.clone());
                        self.set_status(line, true);
                    } else {
                        self.log(line.clone());
                        self.set_status(line, false);
                    }
                }
                NodeEvent::Block(height) => {
                    self.observed_height = self.observed_height.max(height);
                    self.chain_dirty = true;
                    let line = format!("synced height {height}");
                    self.log(line.clone());
                    self.set_status(line, false);
                }
                NodeEvent::Peers(count) => {
                    self.connected_peers = count;
                }
                NodeEvent::Failed(message) => {
                    self.log(message.clone());
                    self.set_status(message, true);
                    self.node_running = false;
                    self.connected_peers = 0;
                    self.node_rx = None;
                    if let Some(handle) = self.node_thread.take() {
                        let _ = handle.join();
                    }
                    self.node_shutdown = None;
                }
            }
        }
    }

    fn maybe_refresh_chain(&mut self) {
        if !self.unlocked || !self.chain_dirty {
            return;
        }
        let due = self
            .last_chain_refresh
            .map(|at| at.elapsed() >= Duration::from_millis(1500))
            .unwrap_or(true);
        if due {
            self.refresh_runtime_from_disk();
        }
    }

    // --- UI styling ---

    fn style_ctx(ctx: &egui::Context) {
        let mut visuals = egui::Visuals::dark();
        visuals.panel_fill = OBSIDIAN;
        visuals.window_fill = OBSIDIAN;
        visuals.extreme_bg_color = egui::Color32::from_rgb(0x08, 0x0B, 0x10);
        visuals.faint_bg_color = GLASS_BG;
        visuals.widgets.noninteractive.bg_fill = GLASS_BG;
        visuals.widgets.noninteractive.bg_stroke = egui::Stroke::new(1.0, GLASS_STROKE);
        visuals.widgets.noninteractive.fg_stroke = egui::Stroke::new(1.0, TEXT_MAIN);
        visuals.widgets.inactive.bg_fill = GLASS_BG;
        visuals.widgets.inactive.weak_bg_fill = GLASS_BG;
        visuals.widgets.inactive.bg_stroke = egui::Stroke::new(1.0, GLASS_STROKE);
        visuals.widgets.inactive.fg_stroke = egui::Stroke::new(1.0, TEXT_MAIN);
        visuals.widgets.hovered.bg_fill = egui::Color32::from_rgb(0x1E, 0x27, 0x36);
        visuals.widgets.hovered.weak_bg_fill = egui::Color32::from_rgb(0x1E, 0x27, 0x36);
        visuals.widgets.hovered.bg_stroke = egui::Stroke::new(1.0, ORANGE);
        visuals.widgets.hovered.fg_stroke = egui::Stroke::new(1.0, WHITE);
        visuals.widgets.active.bg_fill = ORANGE;
        visuals.widgets.active.weak_bg_fill = ORANGE;
        visuals.widgets.active.fg_stroke = egui::Stroke::new(1.0, OBSIDIAN);
        visuals.widgets.open.bg_fill = GLASS_BG_ALT;
        visuals.widgets.open.weak_bg_fill = GLASS_BG_ALT;
        visuals.selection.bg_fill = egui::Color32::from_rgba_unmultiplied(0xFF, 0x6B, 0x00, 110);
        visuals.selection.stroke = egui::Stroke::new(1.0, ORANGE);
        visuals.hyperlink_color = ORANGE;
        visuals.window_stroke = egui::Stroke::new(1.0, GLASS_STROKE);
        visuals.window_corner_radius = egui::CornerRadius::same(12);
        ctx.set_visuals(visuals);
        ctx.style_mut_of(egui::Theme::Dark, |style| {
            style.spacing.item_spacing = egui::vec2(10.0, 8.0);
            style.spacing.button_padding = egui::vec2(12.0, 7.0);
            style.spacing.interact_size.y = 30.0;
        });
    }

    fn card_frame() -> egui::Frame {
        egui::Frame::new()
            .fill(GLASS_BG)
            .stroke(egui::Stroke::new(1.0, GLASS_STROKE))
            .inner_margin(egui::vec2(18.0, 16.0))
            .corner_radius(egui::CornerRadius::same(14))
    }

    fn primary_button(text: &str) -> egui::Button<'static> {
        egui::Button::new(
            egui::RichText::new(text.to_owned())
                .color(OBSIDIAN)
                .strong(),
        )
        .fill(ORANGE)
        .stroke(egui::Stroke::new(1.0, ORANGE))
    }

    fn logo(ui: &mut egui::Ui, max_width: f32) {
        if !LOGO_BYTES.is_empty() {
            let image = egui::Image::from_bytes("orvex-logo", LOGO_BYTES)
                .fit_to_original_size(1.0)
                .max_width(max_width);
            ui.add(image);
        }
    }

    fn data_folder_bar(&mut self, ui: &mut egui::Ui) {
        let mut apply_clicked = false;
        ui.add_space(4.0);
        ui.horizontal(|ui| {
            let row_width = 520.0;
            let pad = ((ui.available_width() - row_width) * 0.5).max(0.0);
            ui.add_space(pad);
            ui.label(
                egui::RichText::new("Data Folder")
                    .size(10.5)
                    .color(TEXT_DIM),
            );
            ui.add(
                egui::TextEdit::singleline(&mut self.data_dir_input)
                    .font(egui::TextStyle::Monospace)
                    .desired_width(360.0)
                    .hint_text("Path to mainnet-data folder"),
            );
            if ui.button("Apply").clicked() {
                apply_clicked = true;
            }
        });
        if apply_clicked {
            self.apply_data_dir();
        }
    }

    fn pill(ui: &mut egui::Ui, selected: bool, text: &str) -> egui::Response {
        let text_color = if selected { WHITE } else { PILL_TEXT };
        let fill = if selected {
            egui::Color32::from_rgb(0x4A, 0x27, 0x0A)
        } else {
            GLASS_BG_ALT
        };
        let stroke = if selected {
            egui::Stroke::new(1.0, ORANGE)
        } else {
            egui::Stroke::new(1.0, GLASS_STROKE)
        };
        ui.add(
            egui::Button::new(
                egui::RichText::new(text)
                    .size(13.0)
                    .color(text_color)
                    .strong(),
            )
            .selected(selected)
            .fill(fill)
            .stroke(stroke),
        )
    }

    // --- welcome / onboarding ---

    fn welcome_screen(&mut self, ui: &mut egui::Ui) {
        self.data_folder_bar(ui);
        egui::ScrollArea::vertical()
            .auto_shrink(false)
            .show(ui, |ui| {
                ui.vertical_centered(|ui| {
                    ui.add_space(38.0);
                    Self::logo(ui, 68.0);
                    ui.add_space(10.0);
                    ui.label(
                        egui::RichText::new("Welcome to ORVEX")
                            .size(30.0)
                            .strong()
                            .color(WHITE),
                    );
                    ui.add_space(4.0);
                    ui.label(
                        egui::RichText::new(
                            "Self-custodial desktop wallet · Mainnet · Keys stay encrypted on your device",
                        )
                        .size(12.5)
                        .color(TEXT_DIM),
                    );
                    ui.add_space(28.0);

                    ui.horizontal(|ui| {
                        Self::card_frame()
                            .stroke(egui::Stroke::new(1.0, ORANGE_DIM))
                            .show(ui, |ui| {
                                ui.set_width(350.0);
                                ui.set_min_height(178.0);
                                ui.vertical(|ui| {
                                    ui.label(
                                        egui::RichText::new("CREATE NEW WALLET")
                                            .size(16.0)
                                            .strong()
                                            .color(ORANGE),
                                    );
                                    ui.add_space(6.0);
                                    ui.label(
                                        egui::RichText::new(
                                            "Generate a fresh 12-word recovery phrase and a secure secp256k1 key. Encrypted with your wallet password.",
                                        )
                                        .size(12.5)
                                        .color(TEXT_MAIN),
                                    );
                                    ui.add_space(14.0);
                                    if ui
                                        .add(Self::primary_button("Create New Wallet"))
                                        .clicked()
                                    {
                                        self.begin_create_wallet();
                                    }
                                });
                            });

                        ui.add_space(16.0);

                        Self::card_frame().show(ui, |ui| {
                            ui.set_width(350.0);
                            ui.set_min_height(178.0);
                            ui.vertical(|ui| {
                                ui.label(
                                    egui::RichText::new("RESTORE WALLET")
                                        .size(16.0)
                                        .strong()
                                        .color(CYAN),
                                );
                                ui.add_space(6.0);
                                ui.label(
                                    egui::RichText::new(
                                        "Recover an existing wallet with your 12-word recovery phrase or a 64-hex private key, then set a new password.",
                                    )
                                    .size(12.5)
                                    .color(TEXT_MAIN),
                                );
                                ui.add_space(14.0);
                                if ui.button("Restore Wallet").clicked() {
                                    self.begin_restore_wallet();
                                }
                            });
                        });
                    });

                    ui.add_space(24.0);
                    ui.label(
                        egui::RichText::new(
                            "Zero telemetry · Zero backdoors · Consensus rules are never modified",
                        )
                        .size(11.0)
                        .color(TEXT_DIM),
                    );
                    ui.add_space(16.0);
                });
            });
    }

    fn word_chip(ui: &mut egui::Ui, number: usize, word: &str) {
        egui::Frame::new()
            .fill(GLASS_BG_ALT)
            .stroke(egui::Stroke::new(1.0, GLASS_STROKE))
            .inner_margin(egui::vec2(10.0, 8.0))
            .corner_radius(egui::CornerRadius::same(8))
            .show(ui, |ui| {
                ui.set_min_width(150.0);
                ui.horizontal(|ui| {
                    ui.label(
                        egui::RichText::new(format!("{number:02}"))
                            .monospace()
                            .size(11.0)
                            .color(ORANGE),
                    );
                    ui.label(egui::RichText::new(word).monospace().size(14.0).strong().color(WHITE));
                });
            });
    }

    fn create_wallet_screen(&mut self, ui: &mut egui::Ui) {
        self.data_folder_bar(ui);
        let mnemonic = self.draft_mnemonic.clone().unwrap_or_default();
        let words: Vec<String> = mnemonic.split(' ').map(str::to_owned).collect();
        let copied = recently(self.mnemonic_copied_at);
        let mut copy_clicked = false;
        let mut create_clicked = false;
        let mut back_clicked = false;

        egui::ScrollArea::vertical()
            .auto_shrink(false)
            .show(ui, |ui| {
                ui.vertical_centered(|ui| {
                    ui.add_space(26.0);
                    Self::card_frame().show(ui, |ui| {
                        ui.set_width(700.0);
                        ui.vertical(|ui| {
                            ui.label(
                                egui::RichText::new("Create New Wallet")
                                    .size(24.0)
                                    .strong()
                                    .color(ORANGE),
                            );
                            ui.add_space(4.0);
                            ui.label(
                                egui::RichText::new(
                                    "Write down these 12 words in order and keep them offline. Anyone with this phrase can spend your ORVX.",
                                )
                                .size(12.0)
                                .color(TEXT_DIM),
                            );
                            ui.add_space(14.0);

                            for row in 0..4 {
                                ui.columns(3, |cols| {
                                    for (col_index, col) in cols.iter_mut().enumerate() {
                                        let index = row * 3 + col_index;
                                        if let Some(word) = words.get(index) {
                                            Self::word_chip(col, index + 1, word);
                                        }
                                    }
                                });
                                ui.add_space(4.0);
                            }

                            ui.add_space(8.0);
                            ui.horizontal(|ui| {
                                if ui.button("Copy 12 Words").clicked() {
                                    copy_clicked = true;
                                }
                                if copied {
                                    ui.label(
                                        egui::RichText::new("Copied!")
                                            .size(12.0)
                                            .strong()
                                            .color(EMERALD),
                                    );
                                }
                                ui.label(
                                    egui::RichText::new("Never share these words with anyone.")
                                        .size(11.0)
                                        .color(TEXT_DIM),
                                );
                            });

                            ui.add_space(12.0);
                            ui.separator();
                            ui.add_space(8.0);
                            ui.label(
                                egui::RichText::new("Wallet Password (min 6 characters)")
                                    .size(12.0)
                                    .color(CYAN),
                            );
                            ui.add(
                                egui::TextEdit::singleline(&mut self.create_password)
                                    .password(true)
                                    .desired_width(360.0)
                                    .hint_text("Choose a strong password"),
                            );
                            ui.add_space(6.0);
                            ui.label(
                                egui::RichText::new("Confirm Wallet Password")
                                    .size(12.0)
                                    .color(CYAN),
                            );
                            ui.add(
                                egui::TextEdit::singleline(&mut self.create_password_confirm)
                                    .password(true)
                                    .desired_width(360.0)
                                    .hint_text("Re-enter your password"),
                            );

                            if let Some(error) = &self.create_error {
                                ui.add_space(8.0);
                                ui.label(egui::RichText::new(error).size(12.0).color(RED));
                            }

                            ui.add_space(14.0);
                            ui.horizontal(|ui| {
                                if ui
                                    .add(Self::primary_button("Create Wallet & Save Keystore"))
                                    .clicked()
                                {
                                    create_clicked = true;
                                }
                                if ui.button("Back to Welcome").clicked() {
                                    back_clicked = true;
                                }
                            });
                        });
                    });
                    ui.add_space(20.0);
                });
            });

        if copy_clicked {
            self.copy_mnemonic(ui);
        }
        if create_clicked {
            self.submit_create_wallet();
        }
        if back_clicked {
            self.go_to_welcome();
        }
    }

    fn restore_wallet_screen(&mut self, ui: &mut egui::Ui) {
        self.data_folder_bar(ui);
        let mut restore_clicked = false;
        let mut back_clicked = false;

        egui::ScrollArea::vertical()
            .auto_shrink(false)
            .show(ui, |ui| {
                ui.vertical_centered(|ui| {
                    ui.add_space(34.0);
                    Self::card_frame().show(ui, |ui| {
                        ui.set_width(600.0);
                        ui.vertical(|ui| {
                            ui.label(
                                egui::RichText::new("Restore Wallet")
                                    .size(24.0)
                                    .strong()
                                    .color(ORANGE),
                            );
                            ui.add_space(4.0);
                            ui.label(
                                egui::RichText::new(
                                    "Restore with your 12-word recovery phrase or a 64-hex private key. A new encrypted wallet.keystore will be saved.",
                                )
                                .size(12.0)
                                .color(TEXT_DIM),
                            );
                            ui.add_space(14.0);

                            ui.horizontal(|ui| {
                                if Self::pill(
                                    ui,
                                    self.restore_mode == RestoreMode::Phrase,
                                    "12-Word Phrase",
                                )
                                .clicked()
                                {
                                    self.restore_mode = RestoreMode::Phrase;
                                }
                                if Self::pill(
                                    ui,
                                    self.restore_mode == RestoreMode::PrivateKey,
                                    "Private Key (64-hex)",
                                )
                                .clicked()
                                {
                                    self.restore_mode = RestoreMode::PrivateKey;
                                }
                            });
                            ui.add_space(8.0);

                            match self.restore_mode {
                                RestoreMode::Phrase => {
                                    ui.label(
                                        egui::RichText::new("Recovery Phrase (12 words)")
                                            .size(12.0)
                                            .color(CYAN),
                                    );
                                    ui.add(
                                        egui::TextEdit::multiline(&mut self.restore_phrase)
                                            .desired_width(560.0)
                                            .desired_rows(3)
                                            .hint_text("word1 word2 word3 … word12"),
                                    );
                                }
                                RestoreMode::PrivateKey => {
                                    ui.label(
                                        egui::RichText::new("Private Key (64 hex characters)")
                                            .size(12.0)
                                            .color(CYAN),
                                    );
                                    ui.add(
                                        egui::TextEdit::singleline(&mut self.restore_private_key)
                                            .password(true)
                                            .desired_width(520.0)
                                            .hint_text("64-hex private key"),
                                    );
                                }
                            }

                            ui.add_space(12.0);
                            ui.separator();
                            ui.add_space(8.0);
                            ui.label(
                                egui::RichText::new("New Wallet Password (min 6 characters)")
                                    .size(12.0)
                                    .color(CYAN),
                            );
                            ui.add(
                                egui::TextEdit::singleline(&mut self.restore_password)
                                    .password(true)
                                    .desired_width(360.0)
                                    .hint_text("Choose a strong password"),
                            );
                            ui.add_space(6.0);
                            ui.label(
                                egui::RichText::new("Confirm New Wallet Password")
                                    .size(12.0)
                                    .color(CYAN),
                            );
                            ui.add(
                                egui::TextEdit::singleline(&mut self.restore_password_confirm)
                                    .password(true)
                                    .desired_width(360.0)
                                    .hint_text("Re-enter your password"),
                            );

                            if let Some(error) = &self.restore_error {
                                ui.add_space(8.0);
                                ui.label(egui::RichText::new(error).size(12.0).color(RED));
                            }

                            ui.add_space(14.0);
                            ui.horizontal(|ui| {
                                if ui
                                    .add(Self::primary_button("Restore Wallet & Save Keystore"))
                                    .clicked()
                                {
                                    restore_clicked = true;
                                }
                                if ui.button("Back to Welcome").clicked() {
                                    back_clicked = true;
                                }
                            });
                        });
                    });
                    ui.add_space(20.0);
                });
            });

        if restore_clicked {
            self.submit_restore_wallet();
        }
        if back_clicked {
            self.go_to_welcome();
        }
    }

    fn unlock_screen(&mut self, ui: &mut egui::Ui) {
        self.data_folder_bar(ui);
        let mut unlock_clicked = false;
        let mut different_clicked = false;

        egui::ScrollArea::vertical()
            .auto_shrink(false)
            .show(ui, |ui| {
                ui.vertical_centered(|ui| {
                    ui.add_space(70.0);
                    Self::logo(ui, 72.0);
                    ui.add_space(12.0);
                    ui.label(
                        egui::RichText::new("Unlock ORVEX Wallet")
                            .size(26.0)
                            .strong()
                            .color(WHITE),
                    );
                    ui.add_space(4.0);
                    ui.label(
                        egui::RichText::new(format!(
                            "Encrypted keystore found in {}",
                            self.data_dir.display()
                        ))
                        .size(11.0)
                        .color(TEXT_DIM),
                    );
                    ui.add_space(22.0);
                    Self::card_frame().show(ui, |ui| {
                        ui.set_width(400.0);
                        ui.vertical_centered(|ui| {
                            ui.label(
                                egui::RichText::new("Wallet Password")
                                    .size(12.0)
                                    .color(CYAN),
                            );
                            ui.add_space(4.0);
                            let response = ui.add(
                                egui::TextEdit::singleline(&mut self.unlock_password)
                                    .password(true)
                                    .desired_width(330.0)
                                    .hint_text("Enter your wallet password"),
                            );
                            let enter_pressed = response.lost_focus()
                                && ui.input(|i| i.key_pressed(egui::Key::Enter));
                            ui.add_space(10.0);
                            if ui
                                .add(
                                    Self::primary_button("Unlock")
                                        .min_size(egui::vec2(160.0, 34.0)),
                                )
                                .clicked()
                                || enter_pressed
                            {
                                unlock_clicked = true;
                            }
                            if let Some(error) = &self.unlock_error {
                                ui.add_space(8.0);
                                ui.label(egui::RichText::new(error).size(12.0).color(RED));
                            }
                            ui.add_space(10.0);
                            if ui
                                .link(
                                    egui::RichText::new("Restore or Create Different Wallet")
                                        .size(11.0)
                                        .color(TEXT_DIM),
                                )
                                .clicked()
                            {
                                different_clicked = true;
                            }
                        });
                    });
                    ui.add_space(20.0);
                });
            });

        if unlock_clicked {
            self.submit_unlock();
        }
        if different_clicked {
            self.go_to_welcome();
        }
    }

    // --- dashboard ---

    fn top_bar(&mut self, ui: &mut egui::Ui) {
        let mut apply_clicked = false;
        let mut lock_clicked = false;
        let previous_network = self.network;

        egui::Frame::new()
            .fill(OBSIDIAN)
            .inner_margin(egui::vec2(14.0, 9.0))
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    Self::logo(ui, 28.0);
                    ui.add_space(4.0);
                    ui.label(
                        egui::RichText::new("ORVEX")
                            .size(17.0)
                            .strong()
                            .color(ORANGE),
                    );
                    ui.label(
                        egui::RichText::new(format!("v{VERSION}"))
                            .size(10.0)
                            .color(TEXT_DIM),
                    );
                    ui.add_space(6.0);
                    ui.separator();
                    egui::ComboBox::from_id_salt("network_selector")
                        .selected_text(
                            egui::RichText::new(network_title(self.network)).color(CYAN).strong(),
                        )
                        .width(92.0)
                        .show_ui(ui, |ui| {
                            for network in [NetworkId::Mainnet, NetworkId::Testnet, NetworkId::Regtest] {
                                ui.selectable_value(
                                    &mut self.network,
                                    network,
                                    network_title(network),
                                );
                            }
                        });

                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        // Live node status badge
                        let (badge_color, badge_text) = if self.node_running {
                            (EMERALD, "NODE RUNNING")
                        } else {
                            (RED, "NODE STOPPED")
                        };
                        egui::Frame::new()
                            .fill(GLASS_BG)
                            .stroke(egui::Stroke::new(1.0, badge_color))
                            .inner_margin(egui::vec2(9.0, 4.0))
                            .corner_radius(egui::CornerRadius::same(12))
                            .show(ui, |ui| {
                                ui.label(
                                    egui::RichText::new(format!("● {badge_text}"))
                                        .size(10.0)
                                        .strong()
                                        .color(badge_color),
                                );
                            });

                        ui.add_space(4.0);
                        if ui.button("Lock Wallet").clicked() {
                            lock_clicked = true;
                        }
                        ui.add_space(4.0);

                        if ui.button("Apply").clicked() {
                            apply_clicked = true;
                        }
                        ui.add(
                            egui::TextEdit::singleline(&mut self.data_dir_input)
                                .desired_width(150.0)
                                .font(egui::TextStyle::Monospace)
                                .hint_text("./mainnet-data"),
                        );
                        ui.label(
                            egui::RichText::new("Data Folder")
                                .size(10.0)
                                .color(TEXT_DIM),
                        );
                    });
                });
            });

        if self.network != previous_network {
            self.on_network_changed();
        }
        if apply_clicked {
            self.apply_data_dir();
        }
        if lock_clicked {
            self.lock_wallet();
        }
    }

    fn hero_balance_card(&mut self, ui: &mut egui::Ui) {
        let balance = self.balances();
        let spendable = balance.map(|b| b.spendable).unwrap_or(0);
        let total = balance.map(|b| b.total).unwrap_or(0);
        let immature = balance.map(|b| b.immature).unwrap_or(0);
        let height = self.height().max(self.observed_height);
        let (node_color, node_text) = if self.node_running {
            (EMERALD, "RUNNING")
        } else {
            (RED, "STOPPED")
        };
        let runtime_error = self.runtime_error.clone();

        Self::card_frame().show(ui, |ui| {
            ui.vertical(|ui| {
                ui.horizontal(|ui| {
                    ui.label(
                        egui::RichText::new("SPENDABLE BALANCE")
                            .size(11.5)
                            .color(CYAN)
                            .strong(),
                    );
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if let Some(error) = &runtime_error {
                            ui.label(
                                egui::RichText::new(format!("runtime error: {error}"))
                                    .size(10.0)
                                    .color(RED),
                            );
                        }
                    });
                });
                ui.add_space(2.0);
                ui.label(
                    egui::RichText::new(format_orvx(spendable))
                        .size(34.0)
                        .color(ORANGE)
                        .strong(),
                );
                ui.add_space(8.0);
                ui.columns(4, |cols| {
                    stat_card(&mut cols[0], "Immature", &format_orvx(immature), CYAN);
                    stat_card(&mut cols[1], "Total ORVX", &format_orvx(total), CYAN);
                    stat_card(&mut cols[2], "Block Height", &height.to_string(), WHITE);
                    stat_card(&mut cols[3], "Node Status", node_text, node_color);
                });
            });
        });
    }

    fn tab_bar(&mut self, ui: &mut egui::Ui) {
        egui::Frame::new()
            .fill(OBSIDIAN)
            .inner_margin(egui::vec2(2.0, 4.0))
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    if Self::pill(ui, self.active_tab == Tab::OverviewReceive, "Overview & Receive")
                        .clicked()
                    {
                        self.active_tab = Tab::OverviewReceive;
                    }
                    if Self::pill(ui, self.active_tab == Tab::Send, "Send ORVX").clicked() {
                        self.active_tab = Tab::Send;
                    }
                    if Self::pill(ui, self.active_tab == Tab::NodeMiner, "Node & Miner").clicked() {
                        self.active_tab = Tab::NodeMiner;
                    }
                });
            });
    }

    fn render_qr(&self, ui: &mut egui::Ui) {
        let Some(qr) = &self.address_qr else {
            ui.label(
                egui::RichText::new("QR code unavailable")
                    .size(11.0)
                    .color(TEXT_DIM),
            );
            return;
        };
        // 184x184 solid white card; QR modules are painted in crisp black and
        // no text is painted inside this rectangle.
        let (rect, _response) = ui.allocate_exact_size(
            egui::vec2(QR_CARD_SIZE, QR_CARD_SIZE),
            egui::Sense::hover(),
        );
        let painter = ui.painter_at(rect);
        painter.rect_filled(rect, 0.0, WHITE);
        let width = qr.width();
        let module = (QR_CARD_SIZE - 2.0 * QR_PADDING) / width as f32;
        for y in 0..width {
            for x in 0..width {
                if qr[(x, y)] == qr_code::Color::Dark {
                    let min = rect.min
                        + egui::vec2(
                            QR_PADDING + x as f32 * module,
                            QR_PADDING + y as f32 * module,
                        );
                    let cell = egui::Rect::from_min_size(min, egui::vec2(module, module));
                    painter.rect_filled(cell, 0.0, BLACK);
                }
            }
        }
    }

    fn overview_receive_panel(&mut self, ui: &mut egui::Ui) {
        let mut copy_clicked = false;
        let address = self.public_key_hex.clone();
        let copied = recently(self.address_copied_at);
        let network = network_title(self.network);
        let keystore_display = self.keystore_path().display().to_string();

        ui.horizontal(|ui| {
            Self::card_frame().show(ui, |ui| {
                ui.set_width(540.0);
                ui.vertical(|ui| {
                    ui.label(
                        egui::RichText::new("Receive Address")
                            .size(15.0)
                            .strong()
                            .color(ORANGE),
                    );
                    ui.add_space(2.0);
                    ui.label(
                        egui::RichText::new(
                            "Your 66-hex compressed public key (shared publicly to receive ORVX)",
                        )
                        .size(11.0)
                        .color(TEXT_DIM),
                    );
                    ui.add_space(6.0);
                    egui::Frame::new()
                        .fill(GLASS_BG_ALT)
                        .stroke(egui::Stroke::new(1.0, GLASS_STROKE))
                        .inner_margin(egui::vec2(10.0, 8.0))
                        .corner_radius(egui::CornerRadius::same(8))
                        .show(ui, |ui| {
                            ui.add(
                                egui::Label::new(
                                    egui::RichText::new(&address)
                                        .monospace()
                                        .size(12.0)
                                        .color(WHITE),
                                )
                                .wrap(),
                            );
                        });
                    ui.add_space(8.0);
                    ui.horizontal(|ui| {
                        if ui.add(Self::primary_button("Copy Address")).clicked() {
                            copy_clicked = true;
                        }
                        if copied {
                            ui.label(
                                egui::RichText::new("Copied!")
                                    .size(12.0)
                                    .strong()
                                    .color(EMERALD),
                            );
                        }
                    });

                    ui.add_space(12.0);
                    ui.separator();
                    ui.add_space(8.0);
                    info_row(ui, "Network", network);
                    info_row(ui, "Key Status", if self.unlocked { "Unlocked in memory" } else { "Locked" });
                    info_row(ui, "Keystore", &format!("{keystore_display} (encrypted)"));
                    ui.add_space(8.0);
                    ui.label(
                        egui::RichText::new(
                            "Only share your public address. Never share your 12-word recovery phrase or private key with anyone.",
                        )
                        .size(10.5)
                        .color(TEXT_DIM),
                    );
                });
            });

            ui.add_space(12.0);

            Self::card_frame().show(ui, |ui| {
                ui.set_width(220.0);
                ui.vertical_centered(|ui| {
                    ui.label(
                        egui::RichText::new("Scan to Receive")
                            .size(13.0)
                            .strong()
                            .color(ORANGE),
                    );
                    ui.add_space(10.0);
                    self.render_qr(ui);
                    ui.add_space(8.0);
                    ui.label(
                        egui::RichText::new("ORVEX public address")
                            .size(10.0)
                            .color(TEXT_DIM),
                    );
                });
            });
        });

        if copy_clicked {
            self.copy_address(ui);
        }
    }

    fn send_panel(&mut self, ui: &mut egui::Ui) {
        let mut paste_clicked = false;
        let mut percent_clicked: Option<u64> = None;
        let mut max_clicked = false;
        let mut send_clicked = false;
        let mut copy_txid_clicked = false;

        let spendable = self.balances().map(|b| b.spendable).unwrap_or(0);
        let txid_copied = recently(self.txid_copied_at);

        Self::card_frame().show(ui, |ui| {
            ui.set_max_width(860.0);
            ui.vertical(|ui| {
                ui.label(
                    egui::RichText::new("Send ORVX")
                        .size(16.0)
                        .strong()
                        .color(ORANGE),
                );
                ui.add_space(4.0);
                ui.label(
                    egui::RichText::new(format!("Spendable: {}", format_orvx(spendable)))
                        .size(11.5)
                        .color(CYAN),
                );
                ui.add_space(10.0);

                if !self.unlocked || self.secret_key.is_none() {
                    ui.label("Unlock your wallet to send ORVX.");
                    return;
                }

                ui.label(
                    egui::RichText::new("Recipient (66-hex public key)")
                        .size(12.0)
                        .color(TEXT_DIM),
                );
                ui.horizontal(|ui| {
                    ui.add(
                        egui::TextEdit::singleline(&mut self.send_recipient)
                            .font(egui::TextStyle::Monospace)
                            .desired_width(560.0)
                            .hint_text("02… or 03… (66 hex characters)"),
                    );
                    if ui.button("Paste").clicked() {
                        paste_clicked = true;
                    }
                });

                ui.add_space(8.0);
                ui.label(
                    egui::RichText::new("Amount (ORVX)")
                        .size(12.0)
                        .color(TEXT_DIM),
                );
                ui.horizontal(|ui| {
                    ui.add(
                        egui::TextEdit::singleline(&mut self.send_amount_orvx)
                            .desired_width(180.0)
                            .hint_text("0.00000000"),
                    );
                    if ui.button("25%").clicked() {
                        percent_clicked = Some(25);
                    }
                    if ui.button("50%").clicked() {
                        percent_clicked = Some(50);
                    }
                    if ui.button("MAX").clicked() {
                        max_clicked = true;
                    }
                });

                ui.add_space(8.0);
                ui.label(
                    egui::RichText::new("Fee (ORVX)")
                        .size(12.0)
                        .color(TEXT_DIM),
                );
                ui.add(
                    egui::TextEdit::singleline(&mut self.send_fee_orvx)
                        .desired_width(180.0)
                        .hint_text("0.0001"),
                );

                ui.add_space(12.0);
                // Live remaining balance preview (integer satoshi math, no float drift).
                match (
                    parse_orvx_to_sats(&self.send_amount_orvx),
                    parse_orvx_to_sats(&self.send_fee_orvx),
                ) {
                    (Ok(amount), Ok(fee)) => {
                        let total = amount.saturating_add(fee);
                        let remaining = spendable as i128 - total as i128;
                        egui::Frame::new()
                            .fill(GLASS_BG_ALT)
                            .stroke(egui::Stroke::new(1.0, GLASS_STROKE))
                            .inner_margin(egui::vec2(10.0, 8.0))
                            .corner_radius(egui::CornerRadius::same(8))
                            .show(ui, |ui| {
                                ui.label(
                                    egui::RichText::new(format!(
                                        "Amount: {}   +   Fee: {}   =   Total: {}",
                                        format_orvx(amount),
                                        format_orvx(fee),
                                        format_orvx(total)
                                    ))
                                    .size(11.0)
                                    .color(TEXT_MAIN),
                                );
                                if remaining >= 0 {
                                    ui.label(
                                        egui::RichText::new(format!(
                                            "Remaining spendable after send: {}",
                                            format_orvx(remaining as u64)
                                        ))
                                        .size(11.0)
                                        .color(EMERALD),
                                    );
                                } else {
                                    ui.label(
                                        egui::RichText::new(format!(
                                            "Insufficient balance — short by {}",
                                            format_orvx((-remaining) as u64)
                                        ))
                                        .size(11.0)
                                        .color(RED),
                                    );
                                }
                            });
                    }
                    _ => {
                        ui.label(
                            egui::RichText::new("Enter an amount to preview the remaining balance.")
                                .size(11.0)
                                .color(TEXT_DIM),
                        );
                    }
                }

                if let Some(error) = &self.send_error {
                    ui.add_space(8.0);
                    ui.label(egui::RichText::new(error).size(12.0).color(RED));
                }

                if let Some(status) = &self.send_status {
                    ui.add_space(10.0);
                    egui::Frame::new()
                        .fill(egui::Color32::from_rgb(0x0B, 0x22, 0x1A))
                        .stroke(egui::Stroke::new(1.0, EMERALD))
                        .inner_margin(egui::vec2(12.0, 10.0))
                        .corner_radius(egui::CornerRadius::same(10))
                        .show(ui, |ui| {
                            ui.label(
                                egui::RichText::new("Transaction submitted to mempool")
                                    .size(12.0)
                                    .strong()
                                    .color(EMERALD),
                            );
                            ui.add_space(2.0);
                            ui.add(
                                egui::Label::new(
                                    egui::RichText::new(format!("TXID: {}", status.txid))
                                        .monospace()
                                        .size(11.0)
                                        .color(WHITE),
                                )
                                .wrap(),
                            );
                            ui.label(
                                egui::RichText::new(format!("Fee paid: {}", format_orvx(status.fee)))
                                    .size(11.0)
                                    .color(TEXT_DIM),
                            );
                            ui.add_space(4.0);
                            ui.horizontal(|ui| {
                                if ui.button("Copy TXID").clicked() {
                                    copy_txid_clicked = true;
                                }
                                if txid_copied {
                                    ui.label(
                                        egui::RichText::new("Copied!")
                                            .size(12.0)
                                            .strong()
                                            .color(EMERALD),
                                    );
                                }
                            });
                        });
                }

                ui.add_space(14.0);
                if ui
                    .add(
                        Self::primary_button("Send ORVX")
                            .min_size(egui::vec2(170.0, 36.0)),
                    )
                    .clicked()
                {
                    send_clicked = true;
                }
            });
        });

        if paste_clicked {
            self.paste_recipient();
        }
        if let Some(percent) = percent_clicked {
            self.apply_percent(percent);
        }
        if max_clicked {
            self.apply_max();
        }
        if copy_txid_clicked {
            self.copy_txid(ui);
        }
        if send_clicked {
            self.submit_send();
        }
    }

    fn node_miner_panel(&mut self, ui: &mut egui::Ui) {
        let mut start_clicked = false;
        let mut stop_clicked = false;
        let max_cores = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(1)
            .max(1);
        if self.threads > max_cores {
            self.threads = max_cores;
        }
        if self.mine_to.is_empty() && !self.public_key_hex.is_empty() {
            self.mine_to = self.public_key_hex.clone();
        }
        let listen_port = match self.network {
            NetworkId::Mainnet => 9333,
            NetworkId::Testnet => 19333,
            NetworkId::Regtest => 19444,
        };

        Self::card_frame().show(ui, |ui| {
            ui.set_max_width(900.0);
            ui.vertical(|ui| {
                ui.label(
                    egui::RichText::new("Node & Miner")
                        .size(16.0)
                        .strong()
                        .color(ORANGE),
                );
                ui.add_space(2.0);
                ui.label(
                    egui::RichText::new(format!(
                        "Local P2P node (port {listen_port}) with optional CPU miner. Consensus rules are unchanged.",
                    ))
                    .size(11.0)
                    .color(TEXT_DIM),
                );
                ui.add_space(10.0);

                ui.label(
                    egui::RichText::new("Mine to (66-hex public key)")
                        .size(12.0)
                        .color(CYAN),
                );
                ui.add(
                    egui::TextEdit::singleline(&mut self.mine_to)
                        .font(egui::TextStyle::Monospace)
                        .desired_width(600.0)
                        .hint_text("Auto-filled with your public address"),
                );

                ui.add_space(8.0);
                ui.label(
                    egui::RichText::new("CPU Threads")
                        .size(12.0)
                        .color(CYAN),
                );
                ui.add(egui::Slider::new(&mut self.threads, 1..=max_cores).text("threads"));

                ui.add_space(8.0);
                ui.label(
                    egui::RichText::new("Connect Peer (host:port, optional; .onion supported)")
                        .size(12.0)
                        .color(CYAN),
                );
                ui.add(
                    egui::TextEdit::singleline(&mut self.connect_peer)
                        .desired_width(420.0)
                        .hint_text("127.0.0.1:9333 or <v3-onion>.onion:9333"),
                );

                ui.add_space(10.0);
                ui.checkbox(
                    &mut self.tor_enabled,
                    egui::RichText::new("Tor SOCKS5 Proxy")
                        .size(12.0)
                        .strong()
                        .color(CYAN),
                );
                ui.add_space(4.0);
                ui.horizontal(|ui| {
                    if Self::pill(
                        ui,
                        self.tor_enabled && self.tor_proxy.trim() == "127.0.0.1:9150",
                        "Tor Browser (9150)",
                    )
                    .clicked()
                    {
                        self.tor_proxy = "127.0.0.1:9150".to_owned();
                        self.tor_enabled = true;
                    }
                    if Self::pill(
                        ui,
                        self.tor_enabled && self.tor_proxy.trim() == "127.0.0.1:9050",
                        "Tor Daemon (9050)",
                    )
                    .clicked()
                    {
                        self.tor_proxy = "127.0.0.1:9050".to_owned();
                        self.tor_enabled = true;
                    }
                    ui.add(
                        egui::TextEdit::singleline(&mut self.tor_proxy)
                            .desired_width(180.0)
                            .hint_text("127.0.0.1:9150"),
                    );
                });
                ui.label(
                    egui::RichText::new(
                        "Routes outbound peers through Tor. .onion peers are dialed with SOCKS5 DOMAINNAME CONNECT (no local DNS lookup).",
                    )
                    .size(10.5)
                    .color(TEXT_DIM),
                );

                ui.add_space(12.0);
                ui.horizontal(|ui| {
                    if ui
                        .add_enabled(
                            !self.node_running,
                            Self::primary_button("Start Node & Miner"),
                        )
                        .clicked()
                    {
                        start_clicked = true;
                    }
                    if ui
                        .add_enabled(self.node_running, egui::Button::new("Stop"))
                        .clicked()
                    {
                        stop_clicked = true;
                    }
                    ui.label(
                        egui::RichText::new(if self.node_running {
                            format!(
                                "● Running — height {} — Peers: {}",
                                self.height().max(self.observed_height),
                                self.connected_peers
                            )
                        } else {
                            "● Stopped".to_owned()
                        })
                        .size(11.0)
                        .color(if self.node_running { EMERALD } else { RED }),
                    );
                });

                ui.add_space(10.0);
                ui.separator();
                ui.add_space(6.0);
                ui.label(
                    egui::RichText::new("Live Block Log")
                        .size(12.0)
                        .color(CYAN),
                );
                egui::Frame::new()
                    .fill(egui::Color32::from_rgb(0x07, 0x0A, 0x0F))
                    .stroke(egui::Stroke::new(1.0, GLASS_STROKE))
                    .inner_margin(egui::vec2(10.0, 8.0))
                    .corner_radius(egui::CornerRadius::same(8))
                    .show(ui, |ui| {
                        egui::ScrollArea::vertical()
                            .max_height(240.0)
                            .min_scrolled_height(240.0)
                            .stick_to_bottom(true)
                            .auto_shrink(false)
                            .show(ui, |ui| {
                                if self.logs.is_empty() {
                                    ui.label(
                                        egui::RichText::new("No log entries yet.")
                                            .monospace()
                                            .size(10.5)
                                            .color(TEXT_DIM),
                                    );
                                }
                                for line in &self.logs {
                                    ui.label(
                                        egui::RichText::new(line)
                                            .monospace()
                                            .size(10.5)
                                            .color(CYAN),
                                    );
                                }
                            });
                    });
            });
        });

        if start_clicked {
            self.start_node();
        }
        if stop_clicked {
            self.stop_node();
        }
    }

    fn status_bar(&mut self, ui: &mut egui::Ui) {
        egui::Frame::new()
            .fill(egui::Color32::from_rgb(0x08, 0x0B, 0x10))
            .inner_margin(egui::vec2(14.0, 5.0))
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    let color = if self.status_is_error { RED } else { CYAN };
                    ui.label(
                        egui::RichText::new(format!("● {}", self.status))
                            .size(10.5)
                            .color(color),
                    );
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        ui.label(
                            egui::RichText::new(format!("{} v{}", APP_NAME, VERSION))
                                .size(10.5)
                                .strong()
                                .color(TEXT_DIM),
                        );
                    });
                });
            });
    }

    fn dashboard_screen(&mut self, ui: &mut egui::Ui) {
        ui.add_space(4.0);
        self.hero_balance_card(ui);
        ui.add_space(8.0);
        self.tab_bar(ui);
        ui.add_space(6.0);
        egui::ScrollArea::vertical()
            .auto_shrink(false)
            .show(ui, |ui| match self.active_tab {
                Tab::OverviewReceive => self.overview_receive_panel(ui),
                Tab::Send => self.send_panel(ui),
                Tab::NodeMiner => self.node_miner_panel(ui),
            });
    }
}

// --- helper widgets ---

fn stat_card(ui: &mut egui::Ui, label: &str, value: &str, value_color: egui::Color32) {
    egui::Frame::new()
        .fill(GLASS_BG_ALT)
        .stroke(egui::Stroke::new(1.0, GLASS_STROKE))
        .inner_margin(egui::vec2(10.0, 8.0))
        .corner_radius(egui::CornerRadius::same(10))
        .show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.vertical_centered(|ui| {
                ui.label(
                    egui::RichText::new(label)
                        .size(10.0)
                        .color(TEXT_DIM),
                );
                ui.label(
                    egui::RichText::new(value)
                        .size(14.0)
                        .strong()
                        .color(value_color),
                );
            });
        });
}

fn info_row(ui: &mut egui::Ui, label: &str, value: &str) {
    ui.horizontal(|ui| {
        ui.label(
            egui::RichText::new(format!("{label}:"))
                .size(11.0)
                .color(TEXT_DIM),
        );
        ui.add(
            egui::Label::new(
                egui::RichText::new(value)
                    .size(11.0)
                    .color(TEXT_MAIN),
            )
            .wrap(),
        );
    });
}

fn recently(at: Option<Instant>) -> bool {
    at.map(|t| t.elapsed() < Duration::from_secs(2)).unwrap_or(false)
}

fn copy_to_clipboard(ui: &egui::Ui, text: &str) {
    ui.output_mut(|o| o.commands.push(egui::OutputCommand::CopyText(text.to_owned())));
    if let Ok(mut clipboard) = arboard::Clipboard::new() {
        let _ = clipboard.set_text(text.to_owned());
    }
}

fn paste_from_clipboard() -> Result<String, String> {
    let mut clipboard = arboard::Clipboard::new()
        .map_err(|e| format!("Clipboard unavailable: {e}"))?;
    clipboard
        .get_text()
        .map_err(|e| format!("Could not read clipboard: {e}"))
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
    if out[0] != 2 && out[0] != 3 {
        return Err("compressed public key must start with 02 or 03".to_owned());
    }
    Ok(out)
}

fn parse_orvx_to_sats(input: &str) -> Result<u64, String> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err("enter an amount".to_owned());
    }
    if trimmed.starts_with('-') {
        return Err("amount must be positive".to_owned());
    }
    let (whole, frac) = match trimmed.split_once('.') {
        Some((whole, frac)) => (whole, frac),
        None => (trimmed, ""),
    };
    if whole.is_empty() && frac.is_empty() {
        return Err("invalid amount".to_owned());
    }
    if frac.len() > 8 {
        return Err("at most 8 decimal places are allowed".to_owned());
    }
    if !whole.chars().all(|c| c.is_ascii_digit()) || !frac.chars().all(|c| c.is_ascii_digit()) {
        return Err("invalid amount format".to_owned());
    }
    let whole_value: u64 = if whole.is_empty() {
        0
    } else {
        whole.parse().map_err(|_| "amount is too large".to_owned())?
    };
    let mut frac_value: u64 = 0;
    for (i, ch) in frac.chars().enumerate() {
        let digit = ch.to_digit(10).unwrap_or(0) as u64;
        let place = 10u64.pow(7 - i as u32);
        frac_value = frac_value.saturating_add(digit * place);
    }
    whole_value
        .checked_mul(COIN)
        .and_then(|value| value.checked_add(frac_value))
        .ok_or_else(|| "amount is too large".to_owned())
}

fn format_sats(sats: u64) -> String {
    format!("{}.{:08}", sats / COIN, sats % COIN)
}

fn format_orvx(amount: u64) -> String {
    format!("{} ORVX", format_sats(amount))
}

fn default_data_dir() -> PathBuf {
    if let Some(dir) = std::env::current_exe()
        .ok()
        .and_then(|exe| exe.parent().map(|parent| parent.join("mainnet-data")))
    {
        return dir;
    }
    if let Ok(appdata) = std::env::var("APPDATA") {
        return PathBuf::from(appdata).join("ORVEX").join("mainnet-data");
    }
    PathBuf::from("mainnet-data")
}

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn peer_label(peer_labels: &[(PeerAddress, String)], address: PeerAddress) -> String {
    peer_labels
        .iter()
        .find(|(known, _)| *known == address)
        .map(|(_, label)| label.clone())
        .unwrap_or_else(|| address.to_string())
}

fn network_title(network: NetworkId) -> &'static str {
    match network {
        NetworkId::Mainnet => "Mainnet",
        NetworkId::Testnet => "Testnet",
        NetworkId::Regtest => "Regtest",
    }
}

// --- eframe::App impl ---

impl eframe::App for OrvexWalletApp {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        Self::style_ctx(ui.ctx());
        self.drain_node_events();
        self.maybe_refresh_chain();

        if self.screen == Screen::Dashboard {
            egui::Panel::top("top_bar")
                .frame(egui::Frame::new().fill(OBSIDIAN))
                .show(ui, |ui| self.top_bar(ui));
        }

        egui::Panel::bottom("status_bar")
            .frame(egui::Frame::new().fill(egui::Color32::from_rgb(0x08, 0x0B, 0x10)))
            .show(ui, |ui| self.status_bar(ui));

        egui::CentralPanel::default()
            .frame(egui::Frame::new().fill(OBSIDIAN).inner_margin(egui::vec2(14.0, 8.0)))
            .show(ui, |ui| match self.screen {
                Screen::Welcome => self.welcome_screen(ui),
                Screen::CreateWallet => self.create_wallet_screen(ui),
                Screen::RestoreWallet => self.restore_wallet_screen(ui),
                Screen::Unlock => self.unlock_screen(ui),
                Screen::Dashboard => self.dashboard_screen(ui),
            });

        ui.ctx().request_repaint_after(Duration::from_millis(300));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_orvx_amounts_without_float_drift() {
        assert_eq!(parse_orvx_to_sats("0.0001").unwrap(), 10_000);
        assert_eq!(parse_orvx_to_sats("1").unwrap(), COIN);
        assert_eq!(parse_orvx_to_sats("1.5").unwrap(), 150_000_000);
        assert_eq!(parse_orvx_to_sats("0.00000001").unwrap(), 1);
        assert!(parse_orvx_to_sats("-1").is_err());
        assert!(parse_orvx_to_sats("1.123456789").is_err());
        assert!(parse_orvx_to_sats("abc").is_err());
        assert_eq!(format_sats(10_000), "0.00010000");
    }

    #[test]
    fn decodes_public_keys_and_secrets() {
        let secret = [1u8; 32];
        let public_key = public_key_from_secret(secret).unwrap();
        let pub_hex = encode_hex(&public_key);
        assert_eq!(pub_hex.len(), 66);
        assert_eq!(decode_hex_pubkey(&pub_hex).unwrap(), public_key);
        assert!(decode_hex_pubkey(&encode_hex(&[0u8; 33])).is_err());
        assert_eq!(decode_hex_secret(&encode_hex(&secret)).unwrap(), secret);
        assert!(decode_hex_secret("00").is_err());
    }

    #[test]
    fn version_is_0_3_0() {
        assert_eq!(VERSION, "0.3.0");
    }
}
