<p align="center"><img src="docs/logo.png" alt="ORVEX Logo" width="220"></p>

# ORVEX (ORVX)

ORVEX is a peer-to-peer electronic cash network implemented from scratch in
Rust. It uses a Bitcoin-style UTXO ledger, a transparent proof-of-work
consensus ruleset, signed transactions, an in-memory mempool, persisted block
storage, and a live TCP peer-to-peer protocol with multi-node synchronization
and fork choice by cumulative proof-of-work.

The workspace contains the full protocol stack, from cryptographic primitives
through consensus, block/transaction validation, node runtime, P2P networking,
the `orvex-node` command-line wallet/miner/node binary, and the `orvex-wallet`
self-custodial desktop wallet (`orvex-wallet.exe` on Windows).

For the full project overview, monetary policy, security model, and roadmap,
see [WHITEPAPER.md](WHITEPAPER.md).

## Monetary and consensus parameters

| Parameter | Value |
| --- | --- |
| Ticker / base unit | ORVX |
| Smallest unit | satoshi (1 ORVX = 100,000,000 satoshis) |
| Maximum supply | 21,000,000 ORVX (2,100,000,000,000,000 satoshis) |
| Initial block subsidy | 50 ORVX (5,000,000,000 satoshis) |
| Halving interval | 210,000 blocks |
| Genesis subsidy | 0 ORVX |
| Target block spacing | 10 minutes (600 seconds) |
| Difficulty retarget interval | 2,016 blocks |
| Retarget bounds | 1/4x to 4x of the previous target, clamped to the network PoW limit |
| Proof-of-work | Double SHA-256 of the 80-byte block header, compared against the compact target |
| Coinbase maturity | 100 blocks |
| Maximum serialized block size | 4,000,000 bytes |
| Signatures | secp256k1 ECDSA with 33-byte compressed public keys and 64-byte compact signatures |
| Hash / address script | 32-byte hashes; 33-byte compressed public keys are used as locking scripts by the CLI |

### Network parameters

| Network | Default P2P port | PoW limit bits | Genesis block hash |
| --- | --- | --- | --- |
| Mainnet | 9333 | `0x1e00ffff` | `bf976bb86aabdf86a4261068bc3c66f080efb9c757fc9b8403329559e0000000` |
| Testnet | 19333 | `0x1f00ffff` | `855e73aa139595d7e151abbb615c67d43373d852af4552ed32e3791e624e0000` |
| Regtest | 19444 | `0x207fffff` | `08c2afede58c86b470290fce7279d3482830d4cc981a3892c0dc282a5471e10f` |

All networks share the genesis timestamp `1,798,416,000`, the `ORVX` P2P
message magic, and the same consensus subsidy schedule. Mainnet, Testnet, and
Regtest use their own genesis blocks, PoW limits, and default ports.

### Fork choice and reorganization

Every validated header is stored in a header tree with its cumulative
proof-of-work, computed from compact `difficulty_bits` as
`2^256 / (target + 1)`. The active chain is the branch with the greatest
cumulative work.

When a valid competing branch overtakes the active tip:

1. The winning branch becomes the active chain.
2. Canonical block files (`<height>.blk`) are updated from the fork point and
   stale canonical files above the new tip are removed.
3. The UTXO set is rebuilt from the fork point along the winning branch.
4. The mempool is rebuilt against the new UTXO state; non-coinbase transactions
   from disconnected blocks are returned to the mempool when they are still
   valid.

Blocks are also retained in a content-addressed `objects/` directory inside the
node data directory, so side-chain blocks remain available during reorgs.

## Crate architecture

| Crate | Responsibility |
| --- | --- |
| `orvex-primitives` | Base types (`Amount`, `Height`, `Hash256`, `NetworkId`), monetary constants, supply cap, and halving schedule |
| `orvex-crypto` | secp256k1 key derivation, deterministic ECDSA signing, and signature verification |
| `orvex-transaction` | Transaction model, strict serialization/deserialization, transaction IDs, and basic validation |
| `orvex-block` | Block and 80-byte header model, Merkle root calculation, serialization, and block validation |
| `orvex-consensus` | Compact target decoding/encoding, difficulty retargeting, proof-of-work checks, and header/block consensus validation |
| `orvex-genesis` | Mainnet/Testnet/Regtest chain parameters and genesis block construction |
| `orvex-node` | UTXO set, wallet transaction construction, mempool, block templates, mining, block storage/recovery, snapshots, P2P handshake/peer management, sync message handling, fork choice/reorg, polling P2P loop, and the `orvex-node` CLI |
| `orvex-wallet` | Self-custodial `egui` desktop wallet: 12-word recovery wizard, encrypted keystore, dashboard, QR card, send flow, and local node/miner controls |

Key modules in `orvex-node`:

- `runtime.rs` — `NodeRuntime`, block connection, reorgs, mempool handling, and sync message dispatch.
- `lib.rs` — `HeaderIndex` header tree, cumulative work, and fork-choice logic.
- `block_store.rs` — canonical height files and content-addressed block objects.
- `utxo.rs` — UTXO state transitions, balances, and signed transaction building.
- `mempool.rs` — transaction validation, fee-rate selection, and revalidation.
- `p2p_loop.rs` — listening/dialing TCP nodes, handshakes, message polling, relay, and optional continuous mining.
- `network.rs`, `peer.rs`, `peer_manager.rs`, `sync.rs` — P2P framing, handshake, peer lifecycle, and sync payload codecs.
- `main.rs` — `orvex-node` command-line interface.

## Build and test

Requires a current Rust toolchain (the workspace uses Rust 2024 edition).

```bash
cargo build --release -p orvex-node
cargo build --release -p orvex-wallet
cargo test --workspace
cargo clippy --workspace --all-targets
```

On Windows the release binaries are written to
`target\release\orvex-node.exe` and `target\release\orvex-wallet.exe`; on
Unix-like systems they are `target/release/orvex-node` and
`target/release/orvex-wallet`.

Verify the binaries:

```bash
./target/release/orvex-node --help
./target/release/orvex-node status --network regtest --data ./dev-data
./target/release/orvex-wallet
```

## Desktop wallet (`orvex-wallet.exe`)

`orvex-wallet.exe` is the self-custodial desktop wallet for ORVEX. It provides:

- A first-run wizard to generate a new 12-word BIP-39-style recovery phrase or
  restore from a 12-word phrase or 64-hex private key.
- An encrypted `wallet.keystore` unlocked with a user password. Keys are
  generated locally with OS entropy and never leave the machine.
- A dashboard with address, balance, QR code card, and send flow.
- Local node and CPU miner controls, including thread selection, a custom peer
  field, a Tor SOCKS5 proxy toggle (Tor Browser `127.0.0.1:9150`, Tor daemon
  `127.0.0.1:9050`, or a custom proxy), and a live node/miner log.
- A configurable data folder (defaults to `mainnet-data` beside the executable,
  falling back to `%APPDATA%\ORVEX\mainnet-data`).

The wallet connects outbound to the built-in seed peers for the selected
network (Mainnet uses the `.onion` seed
`beis362acmil3gnly77rjrb2duvcyblb6kgc2a5sd2piyirujlda2xyd.onion:9333`) plus
any custom peer you enter.
`.onion` peers are dialed through SOCKS5 using DOMAINNAME CONNECT, so their
hostnames are resolved remotely by Tor without local DNS lookups. Successfully
connected peers are remembered in `<data_dir>/peers.txt`. The wallet never
changes consensus rules; it runs the same `orvex-node` validation and
networking stack as the CLI.

## CLI usage

```text
orvex-node keygen
orvex-node status [--network mainnet|testnet|regtest] [--data <path>]
orvex-node mine --pubkey <66-hex> [--blocks <n>] [--network mainnet|testnet|regtest] [--data <path>]
orvex-node balance --pubkey <66-hex> [--network mainnet|testnet|regtest] [--data <path>]
orvex-node send (--privkey <64-hex> | --privkey-file <path>) --to <66-hex> --amount <satoshis> [--fee <satoshis>] [--network mainnet|testnet|regtest] [--data <path>]
orvex-node run [--listen <addr>] [--connect <host:port>]... [--socks5 <host:port>] [--mine-to <66-hex>] [--threads <n>] [--no-seeds] [--network mainnet|testnet|regtest] [--data <path>]
```

Defaults:

- `--network regtest`
- `--data ./orvex-data`
- `--blocks 1`
- `--fee 0`
- `--threads 1` (`0` auto-detects all available CPU cores)
- `--listen 0.0.0.0:<network default port>`
- `--connect` may be supplied more than once and accepts `host:port` strings
  (DNS hostnames, raw `IP:port` addresses, or `.onion` hidden-service hosts).
- `--socks5 <host:port>` routes outbound peer connections through a SOCKS5 proxy
  (RFC 1928 NO AUTH + DOMAINNAME CONNECT), such as Tor at `127.0.0.1:9050` or
  Tor Browser at `127.0.0.1:9150`.
- Mainnet enables seed discovery by default
  (`beis362acmil3gnly77rjrb2duvcyblb6kgc2a5sd2piyirujlda2xyd.onion:9333`). If
  `--socks5` is not set, `.onion` peers auto-detect a local Tor SOCKS5 proxy at
  `127.0.0.1:9050` or `127.0.0.1:9150` and are skipped with a clear hint when
  no proxy is running. `--no-seeds` disables default seed peers and saved peer
  loading.

Amounts accepted by `--amount` and `--fee` are integer satoshis. Public keys
are 33-byte compressed keys encoded as 66 hexadecimal characters; private keys
are 32 bytes encoded as 64 hexadecimal characters.

### Generate a key pair

```bash
orvex-node keygen
```

Example output:

```text
private_key: <64-hex>
public_key: <66-hex>
WARNING: Keep the private key secret. Anyone with it can spend all funds sent to this key. Store it securely and never share it.
```

Keep `private_key` secret. Fund the corresponding `public_key` by mining to
it or receiving a payment.

### Check node status

```bash
orvex-node status --network regtest --data ./dev-data
```

Prints the network, active height, active tip hash, and UTXO count.

### Mine blocks

Mine 101 blocks to a public key on Regtest so the first coinbase reward becomes
spendable after the 100-block coinbase maturity window:

```bash
orvex-node mine \
  --pubkey <66-hex> \
  --blocks 101 \
  --network regtest \
  --data ./dev-data
```

Each mined block prints its height, hash, and subsidy. Any pending
transactions saved in the data directory are included in mined blocks.

### Check a wallet balance

```bash
orvex-node balance \
  --pubkey <66-hex> \
  --network regtest \
  --data ./dev-data
```

Prints `total`, `spendable`, and `immature` balances in ORVX format.

### Send a signed transaction

```bash
orvex-node send \
  --privkey <64-hex> \
  --to <recipient-66-hex> \
  --amount 12345678 \
  --fee 0 \
  --network regtest \
  --data ./dev-data
```

Instead of passing the key on the command line, provide it in a file with
`--privkey-file <path>` or set the `ORVEX_PRIVKEY` environment variable to a
64-hex private key. The transaction is built from mature spendable UTXOs owned
by the key, signed, validated against the mempool/UTXO set, persisted in the
data directory's pending transaction store, and printed with its transaction ID
and fee. Mine another block to confirm it; change (if any) returns to the sender.

### Run a live P2P node

Start a listening node on Regtest and mine continuously to a public key:

```bash
orvex-node run \
  --listen 127.0.0.1:19444 \
  --network regtest \
  --data ./node1-data \
  --mine-to <66-hex>
```

Start a second node that connects to the first and syncs blocks/transactions:

```bash
orvex-node run \
  --listen 127.0.0.1:19445 \
  --connect 127.0.0.1:19444 \
  --network regtest \
  --data ./node2-data
```

Multiple peers can be supplied:

```bash
orvex-node run \
  --listen 0.0.0.0:19444 \
  --connect 127.0.0.1:19445 \
  --connect 127.0.0.1:19446 \
  --network regtest \
  --data ./node-data
```

`run` performs the version/verack handshake, exchanges headers and blocks,
relays accepted blocks and transactions to other peers, responds to pings, and
keeps the node alive until the process is terminated. If `--mine-to` is
provided, the node mines continuously at its configured interval and broadcasts
each new block. Use `--threads <n>` to control CPU mining threads (`0` uses all
available cores).

### DNS, Tor `.onion` seed discovery, and saved peers

On Mainnet the node bootstraps from the Tor hidden-service seed
`beis362acmil3gnly77rjrb2duvcyblb6kgc2a5sd2piyirujlda2xyd.onion:9333`.
Non-onion `--connect` peer strings are resolved with the operating system
resolver (`std::net::ToSocketAddrs`), so DNS hostnames and raw `IP:port`
addresses work. `.onion` hostnames are never resolved locally; they are sent
through a SOCKS5 proxy using RFC 1928 NO AUTH and DOMAINNAME (0x03) CONNECT so
Tor resolves them remotely without DNS leaks. A failed DNS seed lookup prints a
warning and does not prevent the node from starting.

Use `--socks5 <host:port>` to route outbound peer connections through Tor (or
any RFC 1928 SOCKS5 proxy). Without `--socks5`, `.onion` peers automatically use
a local Tor SOCKS5 proxy at `127.0.0.1:9050` (Tor daemon) or `127.0.0.1:9150`
(Tor Browser) when one is running. If no local Tor proxy is available, `.onion`
peers are skipped gracefully with a clear log hint while direct/DNS peers keep
working. When a SOCKS5 proxy is active, private and loopback IPv4 peers
(`10.x`, `172.16-31.x`, `192.168.x`, `127.x`) are skipped so Tor is not asked to
dial stale LAN peers. `.onion` peers use a 30s handshake timeout, and all
inbound/outbound peers use a 300s idle timeout with 20s Ping keepalives
(flushed immediately) to tolerate normal Tor circuit latency.

Successfully connected outbound peers are persisted to
`<data_dir>/peers.txt` (including `.onion` endpoints) and loaded automatically
on later runs. Pass `--no-seeds` to disable both default seed peers and saved
peer loading when running isolated or private networks.

Example Mainnet node using the default Tor `.onion` seed:

```bash
orvex-node run --network mainnet --data ./mainnet-data --mine-to <66-hex> --threads 4
```

Example Mainnet node through a Tor SOCKS5 proxy:

```bash
orvex-node run \
  --network mainnet \
  --socks5 127.0.0.1:9150 \
  --connect beis362acmil3gnly77rjrb2duvcyblb6kgc2a5sd2piyirujlda2xyd.onion:9333 \
  --data ./mainnet-data
```

Example node connecting to a DNS hostname instead of a raw IP address:

```bash
orvex-node run \
  --listen 0.0.0.0:19444 \
  --connect orvex-seed1.duckdns.org:9333 \
  --network mainnet \
  --data ./mainnet-data
```

## Storage layout

A node data directory contains:

- `<20-digit-height>.blk` — serialized canonical blocks for the active chain.
- `objects/<block-hash>.blk` — content-addressed copies of all processed blocks, including side-chain blocks.
- `mempool.dat` — pending transactions persisted by CLI `send`/`mine` operations.
- `peers.txt` — outbound peer addresses that completed a handshake; reloaded on
  later runs unless `--no-seeds` is passed.
- `wallet.keystore` — encrypted desktop wallet key material (created by
  `orvex-wallet.exe`).

On startup the node recovers and validates the canonical chain from disk,
rebuilds the UTXO set, and initializes the header index.

## License

MIT License, 2026. See [LICENSE](LICENSE).
