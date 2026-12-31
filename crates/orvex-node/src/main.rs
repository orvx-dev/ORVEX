use std::collections::hash_map::RandomState;
use std::env;
use std::fmt::Write as _;
use std::fs;
use std::hash::{BuildHasher, Hasher};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use orvex_crypto::public_key_from_secret;
use orvex_genesis::ChainParams;
use orvex_node::p2p_loop::{
    P2pConfig, default_seed_peers, resolve_peer_targets, run_p2p_node,
};
use orvex_node::PeerAddress;
use orvex_node::socks5::parse_socks5_proxy_address;
use orvex_node::runtime::NodeRuntime;
use orvex_primitives::{Amount, COIN, NetworkId, subsidy_at_height};

const DEFAULT_DATA_DIRECTORY: &str = "./orvex-data";
const DEFAULT_BLOCKS: u64 = 1;
const DEFAULT_FEE: Amount = 0;

const USAGE: &str = "\
ORVEX node CLI

Usage:
  orvex-node keygen
  orvex-node status [--network mainnet|testnet|regtest] [--data <path>]
  orvex-node mine --pubkey <hex> [--blocks <n>] [--threads <n>] [--network mainnet|testnet|regtest] [--data <path>]
  orvex-node balance --pubkey <hex> [--network mainnet|testnet|regtest] [--data <path>]
  orvex-node send (--privkey <64-hex> | --privkey-file <path>) --to <66-hex> --amount <satoshis> [--fee <satoshis>] [--network mainnet|testnet|regtest] [--data <path>]
  orvex-node run [--listen <addr>] [--connect <addr>]... [--socks5 <host:port>] [--mine-to <66-hex>] [--threads <n>] [--no-seeds] [--network mainnet|testnet|regtest] [--data <path>]

Defaults:
  --network regtest
  --data ./orvex-data
  --blocks 1
  --fee 0
  --threads 1 (0 = auto-detect all available CPU cores)
  --listen 0.0.0.0:<network default port>
  --connect accepts host:port (DNS names, raw IP addresses, and .onion hosts)
  --socks5 routes outbound peers through a SOCKS5 proxy (for example Tor at 127.0.0.1:9050)
  --no-seeds disables default seed peers and loading <data>/peers.txt
  .onion peers without --socks5 use a local Tor SOCKS5 proxy at 127.0.0.1:9050 or 127.0.0.1:9150 when running
  ORVEX_PRIVKEY may be set to a 64-hex private key for send instead of --privkey/--privkey-file.";

struct CliOptions {
    network: NetworkId,
    data: PathBuf,
    pubkey: Option<Vec<u8>>,
    blocks: u64,
    secret_key: Option<[u8; 32]>,
    recipient: Option<Vec<u8>>,
    amount: Option<Amount>,
    fee: Amount,
    listen: Option<SocketAddr>,
    connect: Vec<String>,
    socks5: Option<SocketAddr>,
    mine_to: Option<Vec<u8>>,
    threads: usize,
    no_seeds: bool,
}

impl CliOptions {
    fn set_secret_key(&mut self, secret_key: [u8; 32]) {
        if let Some(existing) = self.secret_key.as_mut() {
            zeroize_bytes(existing);
        }

        self.secret_key = Some(secret_key);
    }
}

impl Drop for CliOptions {
    fn drop(&mut self) {
        if let Some(secret_key) = self.secret_key.as_mut() {
            zeroize_bytes(secret_key);
        }
    }
}

fn main() {
    if let Err(error) = run() {
        eprintln!("error: {error}");
        process::exit(1);
    }
}

fn run() -> Result<(), String> {
    let mut args = env::args().skip(1);
    let Some(command) = args.next() else {
        return Err(format!("missing command\n\n{USAGE}"));
    };
    let rest: Vec<String> = args.collect();

    match command.as_str() {
        "keygen" => {
            if !rest.is_empty() {
                return Err("keygen does not accept arguments".to_string());
            }
            command_keygen()
        }
        "status" => {
            let options = parse_options(&rest)?;
            command_status(&options)
        }
        "mine" => {
            let options = parse_options(&rest)?;
            command_mine(&options)
        }
        "balance" => {
            let options = parse_options(&rest)?;
            command_balance(&options)
        }
        "send" => {
            let mut options = parse_options(&rest)?;

            if options.secret_key.is_none()
                && let Some(secret_key) = secret_key_from_env()?
            {
                options.set_secret_key(secret_key);
            }

            command_send(&options)
        }
        "run" => {
            let options = parse_options(&rest)?;
            command_run(&options)
        }
        "help" | "-h" | "--help" => {
            println!("{USAGE}");
            Ok(())
        }
        other => Err(format!("unknown command: {other}\n\n{USAGE}")),
    }
}

fn parse_options(args: &[String]) -> Result<CliOptions, String> {
    let mut options = CliOptions {
        network: NetworkId::Regtest,
        data: PathBuf::from(DEFAULT_DATA_DIRECTORY),
        pubkey: None,
        blocks: DEFAULT_BLOCKS,
        secret_key: None,
        recipient: None,
        amount: None,
        fee: DEFAULT_FEE,
        listen: None,
        connect: Vec::new(),
        socks5: None,
        mine_to: None,
        threads: 1,
        no_seeds: false,
    };

    let mut index = 0;
    while index < args.len() {
        let flag = args[index].clone();

        match flag.as_str() {
            "--network" => {
                let value = take_value(args, &mut index, "--network")?;
                options.network = parse_network(value)?;
            }
            "--data" => {
                let value = take_value(args, &mut index, "--data")?;
                options.data = PathBuf::from(value);
            }
            "--pubkey" => {
                let value = take_value(args, &mut index, "--pubkey")?;
                let bytes = decode_hex(value)?;

                if bytes.len() != 33 {
                    return Err(format!(
                        "--pubkey must decode to exactly 33 bytes, got {}",
                        bytes.len()
                    ));
                }

                options.pubkey = Some(bytes);
            }
            "--blocks" => {
                let value = take_value(args, &mut index, "--blocks")?;
                let blocks = value
                    .parse::<u64>()
                    .map_err(|_| format!("invalid --blocks value: {value}"))?;

                if blocks == 0 {
                    return Err("--blocks must be at least 1".to_string());
                }

                options.blocks = blocks;
            }
            "--privkey" => {
                let value = take_value(args, &mut index, "--privkey")?;
                let secret_key = parse_secret_key_hex(value, "--privkey")?;
                options.set_secret_key(secret_key);
            }
            "--privkey-file" => {
                let path = take_value(args, &mut index, "--privkey-file")?;
                let mut contents = fs::read(path)
                    .map_err(|error| format!("failed to read --privkey-file {path}: {error}"))?;
                let key_result = match std::str::from_utf8(&contents) {
                    Ok(value) => parse_secret_key_hex(value, "--privkey-file"),
                    Err(_) => Err(format!(
                        "--privkey-file {path} must contain UTF-8 hexadecimal text"
                    )),
                };
                zeroize_bytes(&mut contents);
                options.set_secret_key(key_result?);
            }
            "--to" => {
                let value = take_value(args, &mut index, "--to")?;
                let bytes = decode_hex(value)?;

                if bytes.len() != 33 {
                    return Err(format!(
                        "--to must decode to exactly 33 bytes, got {}",
                        bytes.len()
                    ));
                }

                options.recipient = Some(bytes);
            }
            "--amount" => {
                let value = take_value(args, &mut index, "--amount")?;
                let amount = value
                    .parse::<Amount>()
                    .map_err(|_| format!("invalid --amount value: {value}"))?;

                if amount == 0 {
                    return Err("--amount must be at least 1 satoshi".to_string());
                }

                options.amount = Some(amount);
            }
            "--fee" => {
                let value = take_value(args, &mut index, "--fee")?;
                options.fee = value
                    .parse::<Amount>()
                    .map_err(|_| format!("invalid --fee value: {value}"))?;
            }
            "--listen" => {
                let value = take_value(args, &mut index, "--listen")?;
                options.listen = Some(
                    value
                        .parse::<SocketAddr>()
                        .map_err(|_| format!("invalid --listen address: {value}"))?,
                );
            }
            "--connect" => {
                let value = take_value(args, &mut index, "--connect")?;
                if value.trim().is_empty() {
                    return Err("invalid --connect address: empty value".to_string());
                }
                options.connect.push(value.trim().to_owned());
            }
            "--socks5" => {
                let value = take_value(args, &mut index, "--socks5")?;
                options.socks5 = Some(parse_socks5_proxy_address(value)?);
            }
            "--mine-to" => {
                let value = take_value(args, &mut index, "--mine-to")?;
                let bytes = decode_hex(value)?;

                if bytes.len() != 33 {
                    return Err(format!(
                        "--mine-to must decode to exactly 33 bytes, got {}",
                        bytes.len()
                    ));
                }

                options.mine_to = Some(bytes);
            }
            "--threads" => {
                let value = take_value(args, &mut index, "--threads")?;
                options.threads = value
                    .parse::<usize>()
                    .map_err(|_| format!("invalid --threads value: {value}"))?;
            }
            "--no-seeds" => {
                options.no_seeds = true;
            }
            other => return Err(format!("unknown argument: {other}")),
        }

        index += 1;
    }

    Ok(options)
}

fn take_value<'a>(args: &'a [String], index: &mut usize, flag: &str) -> Result<&'a str, String> {
    *index += 1;
    args.get(*index)
        .map(String::as_str)
        .ok_or_else(|| format!("missing value for {flag}"))
}

fn parse_network(value: &str) -> Result<NetworkId, String> {
    match value.to_ascii_lowercase().as_str() {
        "mainnet" => Ok(NetworkId::Mainnet),
        "testnet" => Ok(NetworkId::Testnet),
        "regtest" => Ok(NetworkId::Regtest),
        _ => Err(format!(
            "invalid network: {value} (expected mainnet, testnet, or regtest)"
        )),
    }
}

fn network_name(network: NetworkId) -> &'static str {
    match network {
        NetworkId::Mainnet => "mainnet",
        NetworkId::Testnet => "testnet",
        NetworkId::Regtest => "regtest",
    }
}

fn command_keygen() -> Result<(), String> {
    let mut secret = generate_secret_key();
    let result = match public_key_from_secret(secret) {
        Ok(public_key) => {
            println!("private_key: {}", encode_hex(&secret));
            println!("public_key: {}", encode_hex(&public_key));
            println!(
                "WARNING: Keep the private key secret. Anyone with it can spend all funds sent to this key. Store it securely and never share it."
            );
            Ok(())
        }
        Err(error) => Err(format!("failed to derive public key: {error:?}")),
    };

    zeroize_bytes(&mut secret);
    result
}

fn command_status(options: &CliOptions) -> Result<(), String> {
    let runtime = start_runtime(options)?;
    let header = runtime
        .headers()
        .header_at(runtime.height())
        .ok_or_else(|| "tip header is unavailable".to_string())?;
    let tip_hash = header.hash();

    println!("network: {}", network_name(options.network));
    println!("height: {}", runtime.height());
    println!("tip_hash: {}", encode_hex(tip_hash.as_bytes()));
    println!("utxo_count: {}", runtime.utxo_count());

    Ok(())
}

fn command_mine(options: &CliOptions) -> Result<(), String> {
    let public_key = options
        .pubkey
        .as_deref()
        .ok_or_else(|| "--pubkey is required for mine".to_string())?;
    let mut runtime = start_runtime(options)?;
    load_pending_transactions(&mut runtime, &options.data)?;
    let now = unix_time();

    for _ in 0..options.blocks {
        let previous_header = runtime
            .headers()
            .header_at(runtime.height())
            .ok_or_else(|| "previous header is unavailable".to_string())?;

        // Keep timestamps strictly increasing so every block is after median time past.
        let block_time = now.max(u64::from(previous_header.timestamp).saturating_add(1));
        let timestamp = u32::try_from(block_time)
            .map_err(|_| "block timestamp exceeds the u32 range".to_string())?;

        let height = runtime
            .build_mine_and_process_block_with_threads(
                timestamp,
                block_time,
                public_key.to_vec(),
                u64::MAX,
                options.threads,
            )
            .map_err(|error| format!("failed to mine block: {error:?}"))?;

        let block = runtime
            .block_store()
            .read_block(height)
            .map_err(|error| format!("failed to read mined block {height}: {error:?}"))?;

        println!("height: {height}");
        println!("hash: {}", encode_hex(block.hash().as_bytes()));
        println!("reward: {}", format_orvx(subsidy_at_height(height)));
    }

    save_pending_transactions(&runtime, &options.data)
}

fn command_balance(options: &CliOptions) -> Result<(), String> {
    let public_key = options
        .pubkey
        .as_deref()
        .ok_or_else(|| "--pubkey is required for balance".to_string())?;
    let runtime = start_runtime(options)?;
    let balance = runtime.balance_for_pubkey(public_key);

    println!("total: {}", format_orvx(balance.total));
    println!("spendable: {}", format_orvx(balance.spendable));
    println!("immature: {}", format_orvx(balance.immature));

    Ok(())
}

fn command_send(options: &CliOptions) -> Result<(), String> {
    let recipient = options
        .recipient
        .as_deref()
        .ok_or_else(|| "--to is required for send".to_string())?;
    let amount = options
        .amount
        .ok_or_else(|| "--amount is required for send".to_string())?;

    let mut runtime = start_runtime(options)?;
    load_pending_transactions(&mut runtime, &options.data)?;
    let mut secret_key = options.secret_key.ok_or_else(|| {
        "--privkey, --privkey-file, or ORVEX_PRIVKEY is required for send".to_string()
    })?;
    let transaction_result =
        runtime.build_signed_transaction(secret_key, recipient, amount, options.fee);
    zeroize_bytes(&mut secret_key);
    let transaction =
        transaction_result.map_err(|error| format!("failed to build transaction: {error:?}"))?;
    let txid = transaction
        .txid()
        .map_err(|error| format!("failed to compute transaction id: {error:?}"))?;

    let fee = runtime
        .submit_transaction(transaction)
        .map_err(|error| format!("failed to submit transaction: {error:?}"))?;
    save_pending_transactions(&runtime, &options.data)?;

    println!("txid: {}", encode_hex(txid.as_bytes()));
    println!("fee: {fee} satoshis");

    Ok(())
}

fn command_run(options: &CliOptions) -> Result<(), String> {
    let default_port = ChainParams::for_network(options.network).default_port;
    let listen = options
        .listen
        .unwrap_or_else(|| SocketAddr::from(([0, 0, 0, 0], default_port)));

    let mut connect: Vec<PeerAddress> = Vec::new();

    for peer in &options.connect {
        let addresses = resolve_peer_targets(peer)
            .map_err(|error| format!("invalid --connect address {peer}: {error}"))?;
        for address in addresses {
            if !connect.contains(&address) {
                connect.push(address);
            }
        }
    }

    if !options.no_seeds {
        for seed in default_seed_peers(options.network) {
            match resolve_peer_targets(seed) {
                Ok(addresses) => {
                    for address in addresses {
                        if !connect.contains(&address) {
                            connect.push(address);
                        }
                    }
                }
                Err(error) => {
                    eprintln!("warning: failed to resolve default seed peer {seed}: {error}");
                }
            }
        }
    }

    let config = P2pConfig {
        listen,
        connect,
        socks5_proxy: options.socks5,
        mine_to: options.mine_to.clone(),
        network: options.network,
        data_directory: options.data.clone(),
        mine_interval: Duration::from_secs(1),
        threads: options.threads,
        load_saved_peers: !options.no_seeds,
    };

    run_p2p_node(config).map_err(|error| format!("p2p node failed: {error}"))
}

fn pending_transactions_path(data_directory: &Path) -> PathBuf {
    data_directory.join("mempool.dat")
}

fn load_pending_transactions(runtime: &mut NodeRuntime, data_directory: &Path) -> Result<(), String> {
    let path = pending_transactions_path(data_directory);
    let data = match fs::read(&path) {
        Ok(data) => data,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => {
            return Err(format!(
                "failed to read pending transactions from {}: {error}",
                path.display()
            ));
        }
    };

    let mut position = 0usize;

    while position < data.len() {
        let length_end = position
            .checked_add(8)
            .ok_or_else(|| "pending transaction file is malformed".to_string())?;

        if length_end > data.len() {
            return Err("pending transaction file is malformed".to_string());
        }

        let mut length_bytes = [0u8; 8];
        length_bytes.copy_from_slice(&data[position..length_end]);
        let length = usize::try_from(u64::from_le_bytes(length_bytes))
            .map_err(|_| "pending transaction is too large".to_string())?;
        position = length_end;

        let transaction_end = position
            .checked_add(length)
            .ok_or_else(|| "pending transaction file is malformed".to_string())?;

        if transaction_end > data.len() {
            return Err("pending transaction file is malformed".to_string());
        }

        runtime
            .submit_serialized_transaction(&data[position..transaction_end])
            .map_err(|error| format!("failed to restore pending transaction: {error:?}"))?;

        position = transaction_end;
    }

    Ok(())
}

fn save_pending_transactions(runtime: &NodeRuntime, data_directory: &Path) -> Result<(), String> {
    let path = pending_transactions_path(data_directory);
    let transactions = runtime
        .serialized_mempool()
        .map_err(|error| format!("failed to serialize pending transactions: {error:?}"))?;

    if transactions.is_empty() {
        match fs::remove_file(&path) {
            Ok(()) => return Ok(()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(error) => {
                return Err(format!(
                    "failed to remove pending transaction file {}: {error}",
                    path.display()
                ));
            }
        }
    }

    let mut data = Vec::new();

    for transaction in transactions {
        let length = u64::try_from(transaction.len())
            .map_err(|_| "pending transaction is too large".to_string())?;
        data.extend_from_slice(&length.to_le_bytes());
        data.extend_from_slice(&transaction);
    }

    fs::write(&path, data).map_err(|error| {
        format!(
            "failed to write pending transactions to {}: {error}",
            path.display()
        )
    })
}

fn start_runtime(options: &CliOptions) -> Result<NodeRuntime, String> {
    NodeRuntime::start_network(&options.data, options.network, unix_time())
        .map_err(|error| format!("failed to start node: {error:?}"))
}

fn generate_secret_key() -> [u8; 32] {
    let time = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_nanos())
        .unwrap_or(0);
    let process_id = u128::from(process::id());
    let mut counter = 0u64;

    loop {
        let mut secret = [0u8; 32];

        for chunk in secret.as_chunks_mut::<8>().0 {
            let state = RandomState::new();
            let mut hasher = state.build_hasher();
            hasher.write_u128(time);
            hasher.write_u128(process_id);
            hasher.write_u64(counter);
            counter = counter.wrapping_add(1);
            chunk.copy_from_slice(&hasher.finish().to_le_bytes());
        }

        // Reject zero or out-of-range secp256k1 secrets by deriving the public key.
        if public_key_from_secret(secret).is_ok() {
            return secret;
        }
    }
}

fn unix_time() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0)
}

fn secret_key_from_env() -> Result<Option<[u8; 32]>, String> {
    let Some(value) = env::var_os("ORVEX_PRIVKEY") else {
        return Ok(None);
    };

    let mut raw = value.to_string_lossy().into_owned().into_bytes();
    let result = match std::str::from_utf8(&raw) {
        Ok(text) => parse_secret_key_hex(text, "ORVEX_PRIVKEY"),
        Err(_) => Err("ORVEX_PRIVKEY must contain hexadecimal text".to_string()),
    };
    zeroize_bytes(&mut raw);
    result.map(Some)
}

fn parse_secret_key_hex(value: &str, source: &str) -> Result<[u8; 32], String> {
    let trimmed = value.trim();
    let mut bytes = decode_hex(trimmed)?;

    if bytes.len() != 32 {
        let length = bytes.len();
        zeroize_bytes(&mut bytes);
        return Err(format!(
            "{source} must decode to exactly 32 bytes, got {length}"
        ));
    }

    let mut secret_key = [0u8; 32];
    secret_key.copy_from_slice(&bytes);
    zeroize_bytes(&mut bytes);
    Ok(secret_key)
}

fn zeroize_bytes(bytes: &mut [u8]) {
    for byte in bytes.iter_mut() {
        // SAFETY: `byte` is a valid mutable reference, and the volatile write
        // prevents the compiler from optimizing the clearing away.
        unsafe {
            std::ptr::write_volatile(byte, 0);
        }
    }

    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
}

fn decode_hex(value: &str) -> Result<Vec<u8>, String> {
    let value = value
        .strip_prefix("0x")
        .or_else(|| value.strip_prefix("0X"))
        .unwrap_or(value);

    if !value.len().is_multiple_of(2) {
        return Err("hex string must contain an even number of digits".to_string());
    }

    let bytes = value.as_bytes();
    let mut output = Vec::with_capacity(bytes.len() / 2);

    for pair in bytes.as_chunks::<2>().0 {
        let high = match decode_hex_digit(pair[0]) {
            Ok(value) => value,
            Err(error) => {
                zeroize_bytes(&mut output);
                return Err(error);
            }
        };
        let low = match decode_hex_digit(pair[1]) {
            Ok(value) => value,
            Err(error) => {
                zeroize_bytes(&mut output);
                return Err(error);
            }
        };
        output.push((high << 4) | low);
    }

    Ok(output)
}

fn decode_hex_digit(byte: u8) -> Result<u8, String> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        b'A'..=b'F' => Ok(byte - b'A' + 10),
        _ => Err(format!("invalid hex digit: {}", char::from(byte))),
    }
}

fn encode_hex(bytes: &[u8]) -> String {
    let mut output = String::with_capacity(bytes.len() * 2);

    for byte in bytes {
        write!(&mut output, "{byte:02x}").expect("writing to a String cannot fail");
    }

    output
}

fn format_orvx(amount: Amount) -> String {
    format!("{}.{:08} ORVX", amount / COIN, amount % COIN)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(args: &[&str]) -> Result<CliOptions, String> {
        let args: Vec<String> = args.iter().map(|value| (*value).to_owned()).collect();
        parse_options(&args)
    }

    #[test]
    fn threads_cli_defaults_to_one() {
        let options = parse(&[]).unwrap();

        assert_eq!(options.threads, 1);
    }

    #[test]
    fn threads_cli_parses_explicit_and_auto_values() {
        assert_eq!(parse(&["--threads", "0"]).unwrap().threads, 0);
        assert_eq!(parse(&["--threads", "1"]).unwrap().threads, 1);
        assert_eq!(parse(&["--threads", "8"]).unwrap().threads, 8);
    }

    #[test]
    fn threads_cli_rejects_invalid_values() {
        assert!(parse(&["--threads"]).is_err());
        assert!(parse(&["--threads", "abc"]).is_err());
        assert!(parse(&["--threads", "-1"]).is_err());
    }

    #[test]
    fn no_seeds_flag_defaults_off_and_can_be_enabled() {
        assert!(!parse(&[]).unwrap().no_seeds);
        assert!(parse(&["--no-seeds"]).unwrap().no_seeds);
    }

    #[test]
    fn default_seed_peers_include_mainnet_onion_and_dns_seeds() {
        assert_eq!(
            default_seed_peers(NetworkId::Mainnet),
            &[
                "beis362acmil3gnly77rjrb2duvcyblb6kgc2a5sd2piyirujlda2xyd.onion:9333",
                "orvex-seed1.duckdns.org:9333"
            ]
        );
        assert!(default_seed_peers(NetworkId::Testnet).is_empty());
        assert!(default_seed_peers(NetworkId::Regtest).is_empty());
    }

    #[test]
    fn connect_flag_accepts_host_and_port_strings() {
        let options = parse(&["--connect", "orvex-seed1.duckdns.org:9333"]).unwrap();
        assert_eq!(options.connect, vec!["orvex-seed1.duckdns.org:9333"]);
        assert!(parse(&["--connect"]).is_err());
    }

    #[test]
    fn socks5_flag_parses_proxy_address() {
        let options = parse(&["--socks5", "127.0.0.1:9050"]).unwrap();
        assert_eq!(
            options.socks5,
            Some("127.0.0.1:9050".parse::<SocketAddr>().unwrap())
        );
        assert!(parse(&["--socks5"]).is_err());
        assert!(parse(&["--socks5", "not-an-address:abc"]).is_err());
    }
}
