# ORVEX Whitepaper

**Version 0.3.0 — 2026**

ORVEX (ORVX) is a self-custodial, peer-to-peer electronic cash network built
from scratch in Rust. It combines a transparent proof-of-work consensus
ruleset, a Bitcoin-style UTXO ledger, and a lightweight desktop wallet with no
premine, no trusted third parties, and no hidden monetary policy.

## 1. Vision

ORVEX exists to provide a simple, auditable, and genuinely decentralized
electronic cash system that anyone can run on ordinary hardware.

- **Sound money first.** Supply is fixed and predictable. There is no admin
  key, no minting switch, and no privileged allocation.
- **Verifiable by default.** Every consensus rule lives in open source code and
  can be checked independently by running a node.
- **Self-custody for everyone.** Users hold their own keys. The desktop wallet
  generates keys locally, stores them encrypted on disk, and never sends them
  anywhere.
- **Fair participation.** Mining is open to all participants from the first
  block. The network bootstraps through public DNS seed peers and then
  remembers the peers it has successfully connected to.
- **Memory-safe implementation.** The entire stack is written in pure Rust,
  eliminating whole classes of memory-safety vulnerabilities.

## 2. Pure-Rust, Memory-Safe Architecture

ORVEX is implemented as a Rust workspace with clear crate boundaries:

| Crate | Responsibility |
| --- | --- |
| `orvex-primitives` | Base types, network identifiers, monetary constants, halving schedule |
| `orvex-crypto` | secp256k1 key derivation, deterministic ECDSA signing and verification |
| `orvex-transaction` | Transaction model, strict serialization, transaction IDs |
| `orvex-block` | Block and 80-byte header model, Merkle roots, block validation |
| `orvex-consensus` | Compact target encoding, difficulty retargeting, proof-of-work checks |
| `orvex-genesis` | Mainnet, Testnet, and Regtest chain parameters and genesis blocks |
| `orvex-node` | UTXO set, mempool, mining, block storage, P2P networking, sync, reorgs, CLI |
| `orvex-wallet` | Self-custodial desktop wallet with encrypted keystore and node/miner controls |

Rust's ownership model, bounds checking, and absence of garbage collection
provide memory safety and data-race safety without sacrificing performance.
Strict parsing and serialization, checked arithmetic, and explicit error
handling are used throughout the consensus-critical path. Cryptographic
primitives and networking are implemented with minimal dependencies and no
telemetry or remote key handling.

## 3. Zero-Premine Fair Launch

ORVEX launched without a premine, pre-sale, developer tax, or foundation
allocation.

- The genesis block pays a subsidy of **0 ORVX**.
- The genesis block creates no spendable outputs.
- Every spendable coin enters circulation through proof-of-work mining under
  the same rules for every participant.
- Block rewards begin with the first mined block after genesis and follow the
  fixed halving schedule described below.

This design removes insider advantage at the protocol level: there is no
privileged wallet, no unlocked allocation, and no mechanism for any party to
mint coins outside the public consensus rules.

## 4. Monetary Policy

ORVEX uses a capped, disinflationary issuance schedule modeled on proven
Bitcoin-style monetary principles.

| Parameter | Value |
| --- | --- |
| Ticker / base unit | ORVX |
| Smallest unit | satoshi (1 ORVX = 100,000,000 satoshis) |
| Maximum supply | 21,000,000 ORVX (2,100,000,000,000,000 satoshis) |
| Initial block subsidy | 50 ORVX (5,000,000,000 satoshis) |
| Halving interval | 210,000 blocks |
| Target block time | 10 minutes (600 seconds) |
| Difficulty retarget interval | 2,016 blocks |
| Coinbase maturity | 100 blocks |
| Genesis subsidy | 0 ORVX |

### Issuance schedule

Each block's subsidy starts at 50 ORVX and halves every 210,000 blocks. The
subsidy is computed deterministically from block height and is capped so that
total issuance never exceeds 21,000,000 ORVX. After enough halvings the subsidy
reaches zero, and miners are sustained solely by transaction fees.

### Difficulty adjustment

Proof-of-work difficulty retargets every 2,016 blocks using the elapsed time
between retarget boundaries. The target is adjusted proportionally toward the
10-minute target block spacing, with retarget bounds of 1/4x to 4x of the
previous target, clamped to each network's proof-of-work limit.

### Coinbase maturity

Coinbase outputs require 100 confirmations before they become spendable. This
protects the network against spending rewards from orphaned or reorganized
blocks and keeps the UTXO set consistent during chain reorganizations.

### Network parameters

| Network | Default P2P port | PoW limit bits |
| --- | --- | --- |
| Mainnet | 9333 | `0x1e00ffff` |
| Testnet | 19333 | `0x1f00ffff` |
| Regtest | 19444 | `0x207fffff` |

All networks share the same consensus subsidy schedule and genesis timestamp,
while using independent genesis blocks, proof-of-work limits, and ports.

## 5. Security Model

### Cryptography

- **Digital signatures:** secp256k1 ECDSA with 33-byte compressed public keys
  and 64-byte compact signatures. Private keys are 32-byte scalars validated
  against the secp256k1 group order.
- **Proof of work:** double SHA-256 (`SHA-256d`) over the 80-byte block header,
  compared against the compact target. Fork choice follows the chain with the
  greatest cumulative proof-of-work.
- **Transaction integrity:** transactions are serialized strictly and
  validated against the UTXO set, including signature verification, value
  conservation, maturity rules, and fee checks.
- **Deterministic wallet derivation:** wallet recovery phrases use a
  BIP-39-style 12-word English mnemonic with a SHA-256 checksum. A
  domain-separated SHA-256 derivation with a validity retry produces a valid
  secp256k1 private key from the recovered entropy.

### Peer-to-peer resilience

- Handshakes are non-blocking and time-bounded so stalled peers cannot freeze
  the node event loop.
- Peers that send invalid messages are disconnected and repeatedly offending
  addresses are temporarily banned.
- Outbound connection failures use exponential backoff with a bounded retry
  delay.
- Mainnet bootstraps through the Tor hidden-service seed
  `beis362acmil3gnly77rjrb2duvcyblb6kgc2a5sd2piyirujlda2xyd.onion:9333`.
  Non-onion hostnames are resolved with the operating system resolver; raw
  `IP:port` addresses are also accepted.
- Native SOCKS5 support (RFC 1928 NO AUTH + DOMAINNAME 0x03 CONNECT) dials
  `.onion` peers remotely through Tor without local DNS leaks. `--socks5
  <host:port>` selects an explicit proxy; otherwise a local Tor proxy at
  `127.0.0.1:9050` or `127.0.0.1:9150` is auto-detected for `.onion` peers, and
  `.onion` peers are skipped with a clear hint if no proxy is running. When a
  SOCKS5 proxy is active, private and loopback IPv4 peers (`10.x`,
  `172.16-31.x`, `192.168.x`, `127.x`) are skipped so Tor is not asked to dial
  stale LAN peers. `.onion` peers use a 30s handshake timeout, while all
  inbound/outbound peers use a 300s idle timeout with 20s Ping keepalives
  flushed immediately to tolerate normal Tor circuit latency. The desktop wallet
  exposes the same option as a one-click Tor SOCKS5 toggle (Tor Browser 9150,
  Tor daemon 9050, or custom). No consensus rules change.
- Successfully connected outbound peers are persisted to `<data_dir>/peers.txt`
  (including `.onion` endpoints) and reloaded on later runs. `--no-seeds`
  disables both default seed peers and saved peer loading for isolated or
  private networks.

## 6. Wallet and Key Management

The `orvex-wallet` desktop application is a self-custodial wallet built with
Rust and `egui`.

### BIP-39 12-word recovery

- New wallets generate 128 bits of entropy from the operating system CSPRNG.
- The entropy is encoded as a 12-word recovery phrase using the standard
  2048-word English wordlist and a 4-bit SHA-256 checksum.
- The phrase can restore the wallet on any machine running `orvex-wallet`.
- Users can also restore from a 64-hex secp256k1 private key.
- The recovery phrase and private key are never transmitted over the network.

### Encrypted keystore

The private key is stored in `<data_dir>/wallet.keystore` using an
authenticated encryption format:

- A random 16-byte salt and 16-byte nonce are generated from the OS CSPRNG for
  every keystore.
- A 32-byte encryption key is derived with PBKDF2-HMAC-SHA256 using 100,000
  rounds.
- The 32-byte secret key is encrypted with a SHA-256 keystream.
- An HMAC-SHA256 authentication tag covers the magic, salt, nonce, and
  ciphertext, so wrong passwords and tampered files are rejected before
  decryption.
- Keystore files are written atomically through a temporary file and rename.

The wallet also includes a dashboard with balance and address display, a QR
code card, a send flow, and controls for running the local P2P node and CPU
miner. Keys remain encrypted on disk and are only held in memory while the
wallet is unlocked.

## 7. Roadmap

ORVEX v0.3.0 delivers the core consensus, node, P2P networking, mining, and
desktop wallet foundation together with native Tor SOCKS5 proxy and `.onion`
hidden-service peer support. Planned future work focuses on privacy,
connectivity, and observability without altering existing consensus rules:

1. **Stealth Addresses** — add reusable one-time payment addresses so senders
   can pay a static recipient identifier without exposing a public link between
   payments on-chain.
2. **Public Block Explorer** — provide an open-source web explorer for browsing
   blocks, transactions, addresses, and network statistics directly from an
   ORVEX node.

## 8. Conclusion

ORVEX is a complete, from-scratch Rust implementation of peer-to-peer
electronic cash with a fixed 21 million ORVX supply, zero premine, transparent
proof-of-work consensus, and a self-custodial desktop wallet. Its design
prioritizes verifiability, memory safety, and fair participation while leaving
room for privacy and ecosystem growth in future releases.

## License

MIT License, 2026. See [LICENSE](LICENSE).
