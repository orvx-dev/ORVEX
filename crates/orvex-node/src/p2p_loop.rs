use std::collections::{BTreeSet, HashMap, VecDeque};
use std::fs;
use std::net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use orvex_block::Block;
use orvex_genesis::ChainParams;
use orvex_primitives::{COIN, Height, NetworkId};

use crate::mining::{MiningError, mine_block_with_threads, resolve_thread_count};
use crate::network::{MessageCommand, NetworkMessage, ORVEX_PROTOCOL_VERSION, PeerVersion};
use crate::peer::{ONION_HANDSHAKE_TIMEOUT, PeerAddress};
use crate::peer_manager::{PeerManager, PeerManagerError, PeerServer};
use crate::recovery::RecoveryError;
use crate::socks5::{
    LOCAL_TOR_SOCKS5_ADDRESSES, connect_via_socks5, detect_local_tor_socks5,
};
use crate::runtime::{MiningWork, NodeRuntime};
use crate::sync::{
    GetHeadersPayload, HeadersPayload, MAX_HEADERS_PER_MESSAGE, SyncError, block_message,
    getheaders_message, headers_message,
};

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);
const PING_INTERVAL: Duration = Duration::from_secs(20);
const MAX_PEERS: usize = 64;
const DEFAULT_MINE_INTERVAL: Duration = Duration::from_secs(1);
const MESSAGES_PER_PEER_PER_POLL: usize = 512;
const LOOP_IDLE_SLEEP: Duration = Duration::from_millis(2);
const MAX_ACCEPTS_PER_POLL: usize = 16;
const MAX_IN_FLIGHT_OUTBOUND_CONNECTS: usize = 8;
const INITIAL_OUTBOUND_RETRY_BACKOFF: Duration = Duration::from_secs(1);
const MAX_OUTBOUND_RETRY_BACKOFF: Duration = Duration::from_secs(15);
const DISCONNECTED_PEER_RETRY_INTERVAL: Duration = Duration::from_secs(15);
const MINING_BATCH_ATTEMPTS: u64 = 1_000_000;
const INVALID_MESSAGE_SCORE: u32 = 100;
const PEER_DISCONNECT_SCORE: u32 = 100;
const PEER_BAN_SCORE: u32 = 300;
const PEER_BAN_DURATION: Duration = Duration::from_secs(10 * 60);
const PEER_SCORE_DECAY_AFTER: Duration = Duration::from_secs(10 * 60);
const PEERS_FILENAME: &str = "peers.txt";
const MAX_SAVED_PEERS: usize = 256;
const MAX_QUEUED_EVENTS: usize = 1024;

#[derive(Debug, Clone, Copy)]
struct PeerReputation {
    score: u32,
    banned_until: Option<Instant>,
    last_violation: Instant,
}

static NEXT_NONCE: AtomicU64 = AtomicU64::new(1);

type OutboundConnectResult = Result<(PeerAddress, TcpStream), (PeerAddress, String)>;
type MiningOutcome = Result<Block, String>;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum P2pEvent {
    Connected(PeerAddress),
    Disconnected { address: PeerAddress, reason: String },
    ConnectionError { address: PeerAddress, error: String },
    HandshakeError { address: PeerAddress, error: String },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OutboundState {
    Idle,
    Connecting,
    Handshaking,
    Connected,
}

#[derive(Debug)]
struct OutboundTarget {
    address: PeerAddress,
    proxy: Option<SocketAddr>,
    next_attempt_at: Instant,
    backoff: Duration,
    attempts: u32,
    state: OutboundState,
}

/// Built-in default seed peers for each network.
///
/// Mainnet uses a Tor hidden-service seed; raw `IP:port` and DNS hostnames are
/// also accepted by [`resolve_peer_targets`] / [`resolve_peer_addresses`].
/// `.onion` peers are never resolved locally and are dialed through a Tor
/// SOCKS5 proxy.
pub fn default_seed_peers(network: NetworkId) -> &'static [&'static str] {
    match network {
        NetworkId::Mainnet => &["beis362acmil3gnly77rjrb2duvcyblb6kgc2a5sd2piyirujlda2xyd.onion:9333"],
        NetworkId::Testnet => &[],
        NetworkId::Regtest => &[],
    }
}

/// Returns true when `host` is a Tor `.onion` hostname.
pub fn is_onion_host(host: &str) -> bool {
    let host = host.trim();
    host.len() > ".onion".len()
        && host
            .to_ascii_lowercase()
            .strip_suffix(".onion")
            .is_some_and(|name| !name.is_empty())
}

fn parse_onion_peer(peer: &str) -> Result<Option<PeerAddress>, String> {
    let trimmed = peer.trim();
    if trimmed.contains('[') {
        return Ok(None);
    }

    if !trimmed.contains(':') {
        if is_onion_host(trimmed) {
            return Err(format!(
                "invalid .onion peer address {trimmed}: expected host:port"
            ));
        }
        return Ok(None);
    }

    let Some((host, port)) = trimmed.rsplit_once(':') else {
        return Ok(None);
    };

    if !is_onion_host(host) {
        return Ok(None);
    }

    let host = host.to_ascii_lowercase();
    if host.len() > usize::from(u8::MAX)
        || host
            .bytes()
            .any(|byte| byte.is_ascii_whitespace() || byte == 0)
    {
        return Err(format!("invalid .onion peer address {trimmed}"));
    }

    let port = port
        .parse::<u16>()
        .map_err(|_| format!("invalid .onion peer port in {trimmed}"))?;
    if port == 0 {
        return Err(format!("invalid .onion peer port in {trimmed}: port 0"));
    }

    Ok(Some(PeerAddress::Onion { host, port }))
}

/// Resolves a `host:port` peer string with the system resolver.
///
/// Both DNS hostnames and raw `IP:port` strings are supported through
/// [`ToSocketAddrs`]. `.onion` hostnames are rejected here because they must
/// be resolved remotely through Tor via [`resolve_peer_targets`].
pub fn resolve_peer_addresses(peer: &str) -> Result<Vec<SocketAddr>, String> {
    let peer = peer.trim();
    if peer.is_empty() {
        return Err("peer address is empty".to_owned());
    }
    if peer.to_ascii_lowercase().contains(".onion") {
        return Err(format!(
            ".onion peer {peer} must be routed through Tor SOCKS5; use resolve_peer_targets"
        ));
    }

    let resolved = peer
        .to_socket_addrs()
        .map_err(|error| format!("failed to resolve peer address {peer}: {error}"))?;
    let mut addresses = Vec::new();

    for address in resolved {
        if !addresses.contains(&address) {
            addresses.push(address);
        }
    }

    if addresses.is_empty() {
        return Err(format!("peer address {peer} resolved to no addresses"));
    }

    Ok(addresses)
}

/// Resolves a peer string into one or more logical [`PeerAddress`] values.
///
/// `.onion` hostnames are kept as [`PeerAddress::Onion`] without performing
/// any local DNS lookup, so they can be passed to a SOCKS5 proxy using
/// DOMAINNAME CONNECT. All other hostnames use the system resolver.
pub fn resolve_peer_targets(peer: &str) -> Result<Vec<PeerAddress>, String> {
    let peer = peer.trim();
    if peer.is_empty() {
        return Err("peer address is empty".to_owned());
    }

    if let Some(onion) = parse_onion_peer(peer)? {
        return Ok(vec![onion]);
    }

    resolve_peer_addresses(peer)
        .map(|addresses| addresses.into_iter().map(PeerAddress::Socket).collect())
}

/// Chooses the outbound route for a peer.
///
/// An explicit SOCKS5 proxy (for example `--socks5`) routes every outbound
/// peer. Without an explicit proxy, only `.onion` peers use an auto-detected
/// local Tor proxy; if none is available the `.onion` peer is skipped.
fn route_outbound_target(
    address: &PeerAddress,
    explicit_proxy: Option<SocketAddr>,
    auto_proxy: Option<SocketAddr>,
) -> Option<Option<SocketAddr>> {
    match address {
        PeerAddress::Onion { .. } => explicit_proxy.or(auto_proxy).map(Some),
        PeerAddress::Socket(_) => Some(explicit_proxy),
    }
}

/// Returns true for private or loopback IPv4 peers that should not be dialed
/// through SOCKS5 (for example stale LAN peers saved in `peers.txt`).
fn is_private_or_loopback_ipv4(address: &PeerAddress) -> bool {
    let PeerAddress::Socket(socket) = address else {
        return false;
    };
    let IpAddr::V4(ip) = socket.ip() else {
        return false;
    };
    ip.is_private() || ip.is_loopback()
}

fn peer_target_key(address: &PeerAddress) -> String {
    match address {
        PeerAddress::Socket(socket) => format!("socket:{socket}"),
        PeerAddress::Onion { host, port } => format!(
            "onion:{}:{port}",
            host.trim_end_matches('.').to_ascii_lowercase()
        ),
    }
}

fn push_failed_peer(failed: &mut Vec<(usize, String)>, peer_index: usize, reason: String) {
    if !failed.iter().any(|(index, _)| *index == peer_index) {
        failed.push((peer_index, reason));
    }
}

#[derive(Debug, Clone)]
pub struct P2pConfig {
    pub listen: SocketAddr,
    pub connect: Vec<PeerAddress>,
    pub socks5_proxy: Option<SocketAddr>,
    pub mine_to: Option<Vec<u8>>,
    pub network: NetworkId,
    pub data_directory: PathBuf,
    pub mine_interval: Duration,
    pub threads: usize,
    pub load_saved_peers: bool,
}

impl P2pConfig {
    pub fn new(network: NetworkId, data_directory: impl Into<PathBuf>) -> Self {
        let params = ChainParams::for_network(network);

        Self {
            listen: SocketAddr::from(([0, 0, 0, 0], params.default_port)),
            connect: Vec::new(),
            socks5_proxy: None,
            mine_to: None,
            network,
            data_directory: data_directory.into(),
            mine_interval: DEFAULT_MINE_INTERVAL,
            threads: 1,
            load_saved_peers: true,
        }
    }

    pub fn with_listen(mut self, listen: SocketAddr) -> Self {
        self.listen = listen;
        self
    }

    pub fn with_connect(mut self, connect: Vec<SocketAddr>) -> Self {
        self.connect
            .extend(connect.into_iter().map(PeerAddress::Socket));
        self
    }

    pub fn with_peer_targets(mut self, connect: Vec<PeerAddress>) -> Self {
        self.connect = connect;
        self
    }

    pub fn with_socks5_proxy(mut self, proxy: Option<SocketAddr>) -> Self {
        self.socks5_proxy = proxy;
        self
    }

    pub fn with_mine_to(mut self, mine_to: Option<Vec<u8>>) -> Self {
        self.mine_to = mine_to;
        self
    }

    pub fn with_threads(mut self, threads: usize) -> Self {
        self.threads = threads;
        self
    }

    pub fn with_load_saved_peers(mut self, load_saved_peers: bool) -> Self {
        self.load_saved_peers = load_saved_peers;
        self
    }
}

#[derive(Debug)]
pub enum P2pError {
    PeerManager(PeerManagerError),
    Recovery(RecoveryError),
    Sync(SyncError),
    InvalidMineScript,
    TimestampOutOfRange,
}

impl std::fmt::Display for P2pError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::PeerManager(error) => write!(f, "peer manager error: {error}"),
            Self::Recovery(error) => write!(f, "runtime error: {error:?}"),
            Self::Sync(error) => write!(f, "sync error: {error}"),
            Self::InvalidMineScript => {
                write!(f, "mining reward script must be a 33-byte public key")
            }
            Self::TimestampOutOfRange => write!(f, "block timestamp exceeds the u32 range"),
        }
    }
}

impl std::error::Error for P2pError {}

impl From<PeerManagerError> for P2pError {
    fn from(error: PeerManagerError) -> Self {
        Self::PeerManager(error)
    }
}

impl From<RecoveryError> for P2pError {
    fn from(error: RecoveryError) -> Self {
        Self::Recovery(error)
    }
}

impl From<SyncError> for P2pError {
    fn from(error: SyncError) -> Self {
        Self::Sync(error)
    }
}

pub struct P2pNode {
    runtime: NodeRuntime,
    server: PeerServer,
    manager: PeerManager,
    outbound_targets: Vec<OutboundTarget>,
    outbound_sender: Sender<OutboundConnectResult>,
    outbound_receiver: Receiver<OutboundConnectResult>,
    in_flight_outbound: usize,
    mine_to: Option<Vec<u8>>,
    mine_interval: Duration,
    threads: usize,
    next_mine_at: Instant,
    local_nonce: u64,
    peer_reputation: HashMap<IpAddr, PeerReputation>,
    peer_last_ping_sent_at: Vec<Instant>,
    saved_peers_path: PathBuf,
    saved_peers: BTreeSet<PeerAddress>,
    persist_peers: bool,
    events: VecDeque<P2pEvent>,
    mining_sender: Sender<MiningOutcome>,
    mining_receiver: Receiver<MiningOutcome>,
    mining_in_flight: bool,
    mining_stop: Arc<AtomicBool>,
}

impl Drop for P2pNode {
    fn drop(&mut self) {
        self.mining_stop.store(true, Ordering::Relaxed);
    }
}

impl P2pNode {
    pub fn bind(config: &P2pConfig, current_time: u64) -> Result<Self, P2pError> {
        let runtime = NodeRuntime::start_network(
            &config.data_directory,
            config.network,
            current_time,
        )?;

        Self::from_runtime(config, runtime)
    }

    pub fn from_runtime(config: &P2pConfig, runtime: NodeRuntime) -> Result<Self, P2pError> {
        if let Some(mine_to) = &config.mine_to
            && mine_to.len() != 33
        {
            return Err(P2pError::InvalidMineScript);
        }

        let server = PeerServer::bind(config.listen)?;
        let manager = PeerManager::new(MAX_PEERS);
        let mine_interval = if config.mine_interval.is_zero() {
            DEFAULT_MINE_INTERVAL
        } else {
            config.mine_interval
        };
        let (outbound_sender, outbound_receiver) = mpsc::channel();
        let (mining_sender, mining_receiver) = mpsc::channel();
        let now = Instant::now();
        let mut candidate_targets: Vec<PeerAddress> = Vec::new();
        let mut candidate_keys = BTreeSet::new();
        let mut add_candidate = |address: PeerAddress| {
            if candidate_keys.insert(peer_target_key(&address)) {
                candidate_targets.push(address);
            }
        };

        for address in &config.connect {
            add_candidate(address.clone());
        }

        let saved_peers_path = config.data_directory.join(PEERS_FILENAME);
        let mut saved_peers = BTreeSet::new();

        if config.load_saved_peers {
            for address in load_saved_peer_targets(&saved_peers_path) {
                saved_peers.insert(address.clone());
                add_candidate(address);
            }
        }

        let explicit_proxy = config.socks5_proxy;
        let has_onion_target = candidate_targets.iter().any(PeerAddress::is_onion);
        let auto_proxy = if explicit_proxy.is_none() && has_onion_target {
            detect_local_tor_socks5()
        } else {
            None
        };
        let mut outbound_targets = Vec::new();

        for address in candidate_targets {
            match route_outbound_target(&address, explicit_proxy, auto_proxy) {
                Some(proxy) => {
                    if proxy.is_some() && is_private_or_loopback_ipv4(&address) {
                        eprintln!(
                            "warning: skipping private/loopback peer {address} while a SOCKS5 proxy is active"
                        );
                        continue;
                    }

                    outbound_targets.push(OutboundTarget {
                        address,
                        proxy,
                        next_attempt_at: now,
                        backoff: INITIAL_OUTBOUND_RETRY_BACKOFF,
                        attempts: 0,
                        state: OutboundState::Idle,
                    });
                }
                None => {
                    eprintln!(
                        "warning: skipping .onion peer {address}: no local Tor SOCKS5 proxy is running at {} or {}; start Tor or pass --socks5 <host:port>",
                        LOCAL_TOR_SOCKS5_ADDRESSES[0], LOCAL_TOR_SOCKS5_ADDRESSES[1]
                    );
                }
            }
        }

        Ok(Self {
            runtime,
            server,
            manager,
            outbound_targets,
            outbound_sender,
            outbound_receiver,
            in_flight_outbound: 0,
            mine_to: config.mine_to.clone(),
            mine_interval,
            threads: resolve_thread_count(config.threads),
            next_mine_at: Instant::now(),
            local_nonce: generate_nonce(),
            peer_reputation: HashMap::new(),
            peer_last_ping_sent_at: Vec::new(),
            saved_peers_path,
            saved_peers,
            persist_peers: config.load_saved_peers,
            events: VecDeque::new(),
            mining_sender,
            mining_receiver,
            mining_in_flight: false,
            mining_stop: Arc::new(AtomicBool::new(false)),
        })
    }

    pub fn local_address(&self) -> Result<SocketAddr, P2pError> {
        self.server.local_address().map_err(P2pError::from)
    }

    pub fn runtime(&self) -> &NodeRuntime {
        &self.runtime
    }

    pub fn runtime_mut(&mut self) -> &mut NodeRuntime {
        &mut self.runtime
    }

    pub fn peer_count(&self) -> usize {
        self.manager.peer_count()
    }

    pub fn peer_addresses(&self) -> Vec<PeerAddress> {
        self.manager.peer_addresses().unwrap_or_default()
    }

    pub fn drain_events(&mut self) -> Vec<P2pEvent> {
        self.events.drain(..).collect()
    }

    fn push_event(&mut self, event: P2pEvent) {
        if self.events.len() >= MAX_QUEUED_EVENTS {
            self.events.pop_front();
        }
        self.events.push_back(event);
    }

    pub fn pending_handshake_count(&self) -> usize {
        self.manager.pending_count()
    }

    pub fn active_threads(&self) -> usize {
        self.threads
    }

    pub fn poll_once(&mut self, current_time: u64) -> Result<(), P2pError> {
        self.prune_peer_reputation(Instant::now());
        self.dial_pending_peers();
        self.accept_incoming_peers();
        self.poll_handshakes();
        self.process_peer_messages(current_time);
        self.send_periodic_pings();
        self.flush_peer_writes();

        if let Err(error) = self.maybe_mine(current_time) {
            eprintln!("mining error: {error}");
            self.next_mine_at = Instant::now() + self.mine_interval;
        }

        self.flush_peer_writes();
        Ok(())
    }

    pub fn run_until(&mut self, shutdown: &AtomicBool) -> Result<(), P2pError> {
        while !shutdown.load(Ordering::Relaxed) {
            let now = unix_time();
            self.poll_once(now)?;
            self.print_events();
            thread::sleep(LOOP_IDLE_SLEEP);
        }

        self.manager.disconnect_all();
        Ok(())
    }

    fn print_events(&mut self) {
        for event in self.drain_events() {
            match event {
                P2pEvent::Connected(address) => println!("connected to {address}"),
                P2pEvent::Disconnected { address, reason } => {
                    println!("disconnected from {address}: {reason}");
                }
                P2pEvent::ConnectionError { address, error } => {
                    println!("connection error {address}: {error}");
                }
                P2pEvent::HandshakeError { address, error } => {
                    println!("handshake error {address}: {error}");
                }
            }
        }
    }

    fn prune_peer_reputation(&mut self, now: Instant) {
        self.peer_reputation.retain(|_, reputation| {
            if let Some(until) = reputation.banned_until {
                return until > now;
            }

            now.saturating_duration_since(reputation.last_violation) < PEER_SCORE_DECAY_AFTER
        });
    }

    fn peer_ban_until(&self, ip: IpAddr) -> Option<Instant> {
        self.peer_reputation
            .get(&ip)
            .and_then(|reputation| reputation.banned_until)
    }

    fn is_banned(&self, ip: IpAddr, now: Instant) -> bool {
        self.peer_ban_until(ip).is_some_and(|until| until > now)
    }

    /// Records an invalid message from `ip` and returns true when the peer
    /// should be disconnected. Repeated violations also ban the address.
    fn record_invalid_message(&mut self, ip: IpAddr, now: Instant) -> bool {
        let reputation = self
            .peer_reputation
            .entry(ip)
            .or_insert(PeerReputation {
                score: 0,
                banned_until: None,
                last_violation: now,
            });

        reputation.score = reputation.score.saturating_add(INVALID_MESSAGE_SCORE);
        reputation.last_violation = now;

        if reputation.score >= PEER_BAN_SCORE {
            reputation.banned_until = now.checked_add(PEER_BAN_DURATION);
        }

        reputation.score >= PEER_DISCONNECT_SCORE
    }

    fn local_version(&self) -> PeerVersion {
        PeerVersion {
            protocol_version: ORVEX_PROTOCOL_VERSION,
            services: 1,
            timestamp: unix_time() as i64,
            nonce: self.local_nonce,
            start_height: self.runtime.height(),
            user_agent: "/ORVEX:0.1.0/".to_owned(),
        }
    }

    fn initial_getheaders_message(&self) -> Result<NetworkMessage, P2pError> {
        let tip = self
            .runtime
            .headers()
            .header_at(self.runtime.height())
            .ok_or(SyncError::Runtime)?;

        let payload = GetHeadersPayload {
            protocol_version: ORVEX_PROTOCOL_VERSION,
            locator_hashes: vec![*tip.hash().as_bytes()],
            stop_hash: [0u8; 32],
        };

        Ok(getheaders_message(&payload)?)
    }

    fn send_initial_getheaders(&mut self, peer_index: usize) {
        if let Ok(message) = self.initial_getheaders_message() {
            let _ = self.manager.send_to(peer_index, &message);
        }
    }

    fn headers_announcement_message(&self) -> Result<NetworkMessage, P2pError> {
        let max_height = self
            .runtime
            .height()
            .min(MAX_HEADERS_PER_MESSAGE as u64);
        let mut headers = Vec::with_capacity(max_height as usize);

        for height in 1..=max_height {
            let header = self
                .runtime
                .headers()
                .header_at(height)
                .ok_or(SyncError::Runtime)?;
            let raw: [u8; 80] = header
                .serialize()
                .try_into()
                .map_err(|_| SyncError::Runtime)?;
            headers.push(raw);
        }

        Ok(headers_message(&HeadersPayload { headers })?)
    }

    fn send_sync_exchange(&mut self, peer_index: usize) {
        self.send_initial_getheaders(peer_index);

        let local_height = self.runtime.height();
        let remote_height = self.manager.peer_start_height(peer_index).unwrap_or(0);

        if local_height > remote_height
            && let Ok(message) = self.headers_announcement_message()
        {
            let _ = self.manager.send_to(peer_index, &message);
        }
    }

    fn schedule_outbound_retry(&mut self, address: PeerAddress, now: Instant) {
        if let Some(target) = self
            .outbound_targets
            .iter_mut()
            .find(|target| target.address == address)
        {
            target.state = OutboundState::Idle;
            target.attempts = target.attempts.saturating_add(1);
            let delay = target.backoff;
            target.next_attempt_at = now.checked_add(delay).unwrap_or(now);
            target.backoff = delay
                .checked_mul(2)
                .unwrap_or(MAX_OUTBOUND_RETRY_BACKOFF)
                .min(MAX_OUTBOUND_RETRY_BACKOFF);
        } else {
            let next_backoff = INITIAL_OUTBOUND_RETRY_BACKOFF
                .checked_mul(2)
                .unwrap_or(MAX_OUTBOUND_RETRY_BACKOFF)
                .min(MAX_OUTBOUND_RETRY_BACKOFF);

            self.outbound_targets.push(OutboundTarget {
                address,
                proxy: None,
                next_attempt_at: now
                    .checked_add(INITIAL_OUTBOUND_RETRY_BACKOFF)
                    .unwrap_or(now),
                backoff: next_backoff,
                attempts: 1,
                state: OutboundState::Idle,
            });
        }
    }

    fn dial_pending_peers(&mut self) {
        while let Ok(result) = self.outbound_receiver.try_recv() {
            self.in_flight_outbound = self.in_flight_outbound.saturating_sub(1);

            match result {
                Ok((address, stream)) => {
                    if let Some(ip) = address.ip()
                        && self.is_banned(ip, Instant::now())
                    {
                        drop(stream);
                        self.schedule_outbound_retry(address, Instant::now());
                        continue;
                    }

                    if let Some(target) = self
                        .outbound_targets
                        .iter_mut()
                        .find(|target| target.address == address)
                    {
                        target.state = OutboundState::Handshaking;
                    }

                    let version = self.local_version();

                    if let Err(error) =
                        self.manager
                            .add_outbound_stream(stream, version, Instant::now(), address.clone())
                    {
                        self.push_event(P2pEvent::HandshakeError {
                            address: address.clone(),
                            error: error.to_string(),
                        });
                        self.schedule_outbound_retry(address, Instant::now());
                    }
                }
                Err((address, error)) => {
                    self.push_event(P2pEvent::ConnectionError {
                        address: address.clone(),
                        error,
                    });
                    self.schedule_outbound_retry(address, Instant::now());
                }
            }
        }

        let now = Instant::now();
        let connected_addresses = self.manager.peer_addresses().unwrap_or_default();
        let pending_outbound_addresses = self.manager.pending_outbound_addresses();

        for target in &mut self.outbound_targets {
            if connected_addresses.contains(&target.address) {
                if target.state != OutboundState::Connected {
                    target.state = OutboundState::Connected;
                    target.attempts = 0;
                    target.backoff = INITIAL_OUTBOUND_RETRY_BACKOFF;
                }
            } else if target.state == OutboundState::Connected {
                target.state = OutboundState::Idle;
                target.attempts = 0;
                target.backoff = INITIAL_OUTBOUND_RETRY_BACKOFF;
                target.next_attempt_at = now
                    .checked_add(DISCONNECTED_PEER_RETRY_INTERVAL)
                    .unwrap_or(now);
            }
        }

        let banned_ips: HashMap<IpAddr, Instant> = self
            .peer_reputation
            .iter()
            .filter_map(|(ip, reputation)| {
                reputation
                    .banned_until
                    .filter(|until| *until > now)
                    .map(|until| (*ip, until))
            })
            .collect();
        let mut available_pending = self.manager.pending_capacity();
        let mut available_in_flight = MAX_IN_FLIGHT_OUTBOUND_CONNECTS
            .saturating_sub(self.in_flight_outbound);
        let mut addresses_to_connect = Vec::new();
        let mut batch_targets = BTreeSet::new();

        for target in &mut self.outbound_targets {
            if let Some(ip) = target.address.ip()
                && let Some(until) = banned_ips.get(&ip)
            {
                target.next_attempt_at = *until;
                continue;
            }

            if target.state != OutboundState::Idle || target.next_attempt_at > now {
                continue;
            }

            if connected_addresses.contains(&target.address)
                || pending_outbound_addresses.contains(&target.address)
                || !batch_targets.insert(peer_target_key(&target.address))
            {
                continue;
            }

            if available_pending == 0 || available_in_flight == 0 {
                break;
            }

            target.state = OutboundState::Connecting;
            available_pending -= 1;
            available_in_flight -= 1;
            addresses_to_connect.push((target.address.clone(), target.proxy));
        }

        for (address, proxy) in addresses_to_connect {
            self.in_flight_outbound += 1;
            let sender = self.outbound_sender.clone();

            thread::spawn(move || {
                let result = dial_outbound_peer(&address, proxy);
                let _ = sender.send(result);
            });
        }
    }

    fn accept_incoming_peers(&mut self) {
        let capacity = self
            .manager
            .pending_capacity()
            .min(MAX_ACCEPTS_PER_POLL);

        if capacity == 0 {
            return;
        }

        let accepted = match self.server.accept_ready_with_addresses(capacity) {
            Ok(accepted) => accepted,
            Err(_) => return,
        };
        let version = self.local_version();
        let now = Instant::now();

        for (stream, address) in accepted {
            if self.is_banned(address.ip(), now) {
                continue;
            }

            let _ = self
                .manager
                .add_inbound_stream(stream, version.clone(), now);
        }
    }

    fn poll_handshakes(&mut self) {
        let result = self.manager.poll_pending(Instant::now());

        for peer_index in result.newly_established {
            if let Ok(address) = self.manager.peer_address(peer_index) {
                self.push_event(P2pEvent::Connected(address));
            }
            self.send_sync_exchange(peer_index);
        }

        let now = Instant::now();

        for address in result.established_outbound {
            if let Some(target) = self
                .outbound_targets
                .iter_mut()
                .find(|target| target.address == address)
            {
                target.state = OutboundState::Connected;
                target.attempts = 0;
                target.backoff = INITIAL_OUTBOUND_RETRY_BACKOFF;
            }
            self.persist_connected_peer(address);
        }

        for address in result.failed_outbound {
            self.push_event(P2pEvent::HandshakeError {
                address: address.clone(),
                error: "handshake failed or timed out".to_owned(),
            });
            self.schedule_outbound_retry(address, now);
        }
    }

    fn send_periodic_pings(&mut self) {
        let now = Instant::now();
        let peer_count = self.manager.peer_count();

        if self.peer_last_ping_sent_at.len() < peer_count {
            self.peer_last_ping_sent_at.resize(peer_count, now);
        } else if self.peer_last_ping_sent_at.len() > peer_count {
            self.peer_last_ping_sent_at.truncate(peer_count);
        }

        let mut failed = Vec::new();

        for peer_index in 0..peer_count {
            let Some(last_ping) = self.peer_last_ping_sent_at.get(peer_index) else {
                continue;
            };

            if now.saturating_duration_since(*last_ping) < PING_INTERVAL {
                continue;
            }

            let payload = self.local_nonce.to_be_bytes().to_vec();
            let Ok(message) = NetworkMessage::new(MessageCommand::Ping, payload) else {
                continue;
            };

            if let Err(error) = self.manager.send_to(peer_index, &message) {
                push_failed_peer(
                    &mut failed,
                    peer_index,
                    format!("failed to queue Ping keepalive: {error}"),
                );
            } else {
                self.peer_last_ping_sent_at[peer_index] = now;
            }
        }

        self.remove_failed_peers(&mut failed);
        // Flush immediately so keepalive Pings do not sit in the write buffer
        // until the next poll iteration.
        self.flush_peer_writes();
    }

    fn persist_connected_peer(&mut self, address: PeerAddress) {
        if !self.persist_peers || !self.saved_peers.insert(address.clone()) {
            return;
        }

        while self.saved_peers.len() > MAX_SAVED_PEERS {
            let Some(oldest) = self.saved_peers.iter().next().cloned() else {
                break;
            };
            self.saved_peers.remove(&oldest);
        }

        if let Some(parent) = self.saved_peers_path.parent()
            && let Err(error) = fs::create_dir_all(parent)
        {
            eprintln!(
                "failed to create peer storage directory {}: {error}",
                parent.display()
            );
            return;
        }

        let mut contents = String::new();
        for peer in &self.saved_peers {
            contents.push_str(&peer.to_string());
            contents.push('\n');
        }

        if let Err(error) = fs::write(&self.saved_peers_path, contents) {
            eprintln!(
                "failed to persist peer {address} to {}: {error}",
                self.saved_peers_path.display()
            );
        }
    }

    fn process_peer_messages(&mut self, current_time: u64) {
        let peer_count = self.manager.peer_count();
        let mut failed: Vec<(usize, String)> = Vec::new();

        for peer_index in 0..peer_count {
            for _ in 0..MESSAGES_PER_PEER_PER_POLL {
                let message = match self.manager.try_receive_from(peer_index) {
                    Ok(Some(message)) => message,
                    Ok(None) => break,
                    Err(PeerManagerError::InvalidPeerIndex) => break,
                    Err(error) => {
                        push_failed_peer(
                            &mut failed,
                            peer_index,
                            format!("receive error: {error}"),
                        );
                        break;
                    }
                };
                let command = message.command;

                let is_block_message = command == MessageCommand::Block;
                let previous_height = self.runtime.height();
                let previous_tip = self.runtime.headers().hash_at(previous_height);
                let outcome = match self
                    .runtime
                    .handle_sync_message_with_relay(message, current_time)
                {
                    Ok(outcome) => outcome,
                    Err(error) => {
                        let now = Instant::now();
                        let reason = format!(
                            "invalid {} message: {error:?}",
                            command.as_str()
                        );
                        let Ok(address) = self.manager.peer_address(peer_index) else {
                            push_failed_peer(
                                &mut failed,
                                peer_index,
                                format!("{reason}; peer address unavailable"),
                            );
                            break;
                        };
                        let should_disconnect = match address.ip() {
                            Some(ip) => self.record_invalid_message(ip, now),
                            None => true,
                        };

                        if should_disconnect {
                            push_failed_peer(&mut failed, peer_index, reason);
                            break;
                        }

                        continue;
                    }
                };

                if is_block_message {
                    let new_height = self.runtime.height();
                    let new_tip = self.runtime.headers().hash_at(new_height);

                    if (new_height != previous_height || new_tip != previous_tip)
                        && let Ok(block) = self.runtime.block_store().read_block(new_height)
                    {
                        println!(
                            "{}",
                            format_block_status(new_height, &block, self.manager.peer_count())
                        );
                    }
                }

                let mut send_failed = false;

                for reply in &outcome.replies {
                    if let Err(error) = self.manager.send_to(peer_index, reply) {
                        push_failed_peer(
                            &mut failed,
                            peer_index,
                            format!(
                                "failed to queue {} reply: {error}",
                                reply.command.as_str()
                            ),
                        );
                        send_failed = true;
                        break;
                    }
                }

                if send_failed {
                    break;
                }

                for relay in &outcome.relay {
                    let other_count = self.manager.peer_count();

                    for other_index in 0..other_count {
                        if other_index == peer_index {
                            continue;
                        }

                        if let Err(error) = self.manager.send_to(other_index, relay) {
                            push_failed_peer(
                                &mut failed,
                                other_index,
                                format!(
                                    "failed to relay {} message: {error}",
                                    relay.command.as_str()
                                ),
                            );
                        }
                    }
                }
            }
        }

        self.remove_failed_peers(&mut failed);
    }

    fn flush_peer_writes(&mut self) {
        let mut failed = Vec::new();

        for (peer_index, error) in self.manager.flush_all() {
            push_failed_peer(
                &mut failed,
                peer_index,
                format!("write flush error: {error}"),
            );
        }

        self.remove_failed_peers(&mut failed);
    }

    fn remove_failed_peers(&mut self, failed: &mut Vec<(usize, String)>) {
        let now = Instant::now();
        let addresses = self.manager.peer_addresses().unwrap_or_default();

        for (peer_index, address) in addresses.iter().enumerate() {
            if let Some(ip) = address.ip()
                && self.is_banned(ip, now)
            {
                push_failed_peer(
                    failed,
                    peer_index,
                    format!("peer IP {ip} is banned"),
                );
            }
        }

        failed.sort_by_key(|(peer_index, _)| *peer_index);
        let mut deduped = Vec::with_capacity(failed.len());
        for (peer_index, reason) in failed.drain(..) {
            if deduped
                .last()
                .is_none_or(|(last_index, _)| *last_index != peer_index)
            {
                deduped.push((peer_index, reason));
            }
        }

        let mut removed = Vec::new();
        for (peer_index, reason) in deduped.into_iter().rev() {
            let Some(address) = addresses.get(peer_index).cloned() else {
                continue;
            };
            let _ = self.manager.remove_peer(peer_index);
            if peer_index < self.peer_last_ping_sent_at.len() {
                self.peer_last_ping_sent_at.swap_remove(peer_index);
            }
            removed.push((address, reason));
        }

        for (address, reason) in removed.into_iter().rev() {
            self.push_event(P2pEvent::Disconnected { address, reason });
        }
    }

    fn maybe_mine(&mut self, current_time: u64) -> Result<(), P2pError> {
        while let Ok(outcome) = self.mining_receiver.try_recv() {
            self.mining_in_flight = false;

            match outcome {
                Ok(block) => {
                    let height = match self.runtime.process_block(block.clone(), current_time) {
                        Ok(height) => height,
                        Err(_) => {
                            self.next_mine_at = Instant::now() + self.mine_interval;
                            continue;
                        }
                    };

                    let message = block_message(&block)?;
                    self.broadcast(&message);
                    println!(
                        "{}",
                        format_block_status(height, &block, self.peer_count())
                    );
                    self.next_mine_at = Instant::now() + self.mine_interval;
                }
                Err(error) => {
                    eprintln!("mining error: {error}");
                    self.next_mine_at = Instant::now() + self.mine_interval;
                }
            }
        }

        let Some(miner_script) = self.mine_to.clone() else {
            return Ok(());
        };

        if self.mining_in_flight || Instant::now() < self.next_mine_at {
            return Ok(());
        }

        let previous_header = self
            .runtime
            .headers()
            .header_at(self.runtime.height())
            .ok_or(SyncError::Runtime)?;

        let block_time = current_time.max(u64::from(previous_header.timestamp).saturating_add(1));
        let timestamp =
            u32::try_from(block_time).map_err(|_| P2pError::TimestampOutOfRange)?;
        let work = self.runtime.prepare_mining_work(timestamp, miner_script)?;

        self.mining_in_flight = true;
        let sender = self.mining_sender.clone();
        let stop = Arc::clone(&self.mining_stop);
        let threads = self.threads;

        thread::spawn(move || {
            let outcome = mine_work_in_batches(work, block_time, threads, &stop);
            let _ = sender.send(outcome);
        });

        Ok(())
    }

    fn broadcast(&mut self, message: &NetworkMessage) {
        let mut failed = Vec::new();

        for peer_index in 0..self.manager.peer_count() {
            if let Err(error) = self.manager.send_to(peer_index, message) {
                push_failed_peer(
                    &mut failed,
                    peer_index,
                    format!(
                        "failed to broadcast {} message: {error}",
                        message.command.as_str()
                    ),
                );
            }
        }

        self.remove_failed_peers(&mut failed);
    }
}

fn mine_work_in_batches(
    work: MiningWork,
    current_time: u64,
    threads: usize,
    stop: &AtomicBool,
) -> MiningOutcome {
    let mut block = work.block;
    let mut nonce_start = u64::from(block.header.nonce);

    loop {
        if stop.load(Ordering::Relaxed) {
            return Err("mining cancelled".to_owned());
        }

        if nonce_start > u64::from(u32::MAX) {
            return Err("nonce range exhausted".to_owned());
        }

        block.header.nonce = nonce_start as u32;

        match mine_block_with_threads(
            block.clone(),
            work.median_time_past,
            current_time,
            work.pow_limit_bits,
            MINING_BATCH_ATTEMPTS,
            threads,
        ) {
            Ok(mined) => return Ok(mined),
            Err(MiningError::NonceExhausted) => {
                let available = u64::from(u32::MAX) - nonce_start + 1;
                nonce_start += MINING_BATCH_ATTEMPTS.min(available);
            }
            Err(error) => return Err(format!("{error:?}")),
        }
    }
}

pub fn run_p2p_node(config: P2pConfig) -> Result<(), P2pError> {
    let shutdown = AtomicBool::new(false);
    run_p2p_node_with_shutdown(config, &shutdown)
}

pub fn run_p2p_node_with_shutdown(
    config: P2pConfig,
    shutdown: &AtomicBool,
) -> Result<(), P2pError> {
    let mut node = P2pNode::bind(&config, unix_time())?;

    println!("network: {}", network_name(config.network));
    println!("listen: {}", node.local_address()?);

    if config.mine_to.is_some() {
        println!("threads: {}", node.active_threads());
    }

    println!("peers: {}", node.peer_count());

    node.run_until(shutdown)
}

fn load_saved_peer_targets(path: &Path) -> Vec<PeerAddress> {
    let Ok(contents) = fs::read_to_string(path) else {
        return Vec::new();
    };
    let mut addresses = Vec::new();

    for line in contents.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }

        let resolved = resolve_peer_targets(line).unwrap_or_default();

        for address in resolved {
            if addresses.len() >= MAX_SAVED_PEERS {
                return addresses;
            }
            if !addresses.contains(&address) {
                addresses.push(address);
            }
        }
    }

    addresses
}

fn dial_outbound_peer(
    address: &PeerAddress,
    proxy: Option<SocketAddr>,
) -> OutboundConnectResult {
    match (address, proxy) {
        (PeerAddress::Onion { host, port }, Some(proxy)) => {
            connect_via_socks5(proxy, host, *port, ONION_HANDSHAKE_TIMEOUT)
                .map(|stream| (address.clone(), stream))
                .map_err(|error| (address.clone(), error.to_string()))
        }
        (PeerAddress::Socket(socket), Some(proxy)) => {
            let host = socket.ip().to_string();
            connect_via_socks5(proxy, &host, socket.port(), HANDSHAKE_TIMEOUT)
                .map(|stream| (address.clone(), stream))
                .map_err(|error| (address.clone(), error.to_string()))
        }
        (PeerAddress::Socket(socket), None) => {
            TcpStream::connect_timeout(socket, HANDSHAKE_TIMEOUT)
                .map(|stream| (address.clone(), stream))
                .map_err(|error| (address.clone(), error.to_string()))
        }
        (PeerAddress::Onion { .. }, None) => Err((
            address.clone(),
            "missing SOCKS5 proxy for .onion peer".to_owned(),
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

fn encode_hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;

    let mut output = String::with_capacity(bytes.len() * 2);

    for byte in bytes {
        write!(&mut output, "{byte:02x}").expect("writing to a String cannot fail");
    }

    output
}

fn format_orvx(amount: u64) -> String {
    format!("{}.{:08} ORVX", amount / COIN, amount % COIN)
}

fn format_block_status(height: Height, block: &Block, peers: usize) -> String {
    let reward = block
        .transactions
        .first()
        .and_then(|transaction| transaction.outputs.first())
        .map_or(0, |output| output.amount);
    let transaction_count = block.transactions.len();
    let transaction_label = if transaction_count == 1 { "tx" } else { "txs" };

    format!(
        "[{height}] {} | {} / {transaction_count} {transaction_label} | peers: {peers}",
        encode_hex(block.hash().as_bytes()),
        format_orvx(reward)
    )
}

fn unix_time() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0)
}

fn generate_nonce() -> u64 {
    let time = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_nanos() as u64)
        .unwrap_or(0);
    let counter = NEXT_NONCE.fetch_add(1, Ordering::Relaxed);
    let pid = u64::from(std::process::id());
    let mut nonce = time
        .rotate_left(17)
        .wrapping_add(pid.rotate_left(31))
        .wrapping_add(counter.wrapping_mul(0x9e37_79b9_7f4a_7c15));

    if nonce == 0 {
        nonce = 1;
    }

    nonce
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::peer::PeerConnection;
    use orvex_crypto::public_key_from_secret;
    use orvex_genesis::GENESIS_TIMESTAMP;
    use std::fs;
    use std::io::{Read, Write};
    use std::net::TcpListener;

    static NEXT_DIR: AtomicU64 = AtomicU64::new(0);

    fn test_directory(name: &str) -> PathBuf {
        let id = NEXT_DIR.fetch_add(1, Ordering::Relaxed);
        std::env::temp_dir().join(format!(
            "orvex-p2p-loop-{name}-{}-{id}",
            std::process::id()
        ))
    }

    fn test_node(name: &str, connect: Vec<SocketAddr>) -> (P2pNode, PathBuf) {
        let directory = test_directory(name);
        let config = P2pConfig::new(NetworkId::Regtest, &directory)
            .with_listen("127.0.0.1:0".parse().unwrap())
            .with_connect(connect);
        let node = P2pNode::bind(&config, u64::from(GENESIS_TIMESTAMP)).unwrap();
        (node, directory)
    }

    #[test]
    fn invalid_message_scoring_disconnects_then_bans() {
        let (mut node, directory) = test_node("invalid-score", Vec::new());
        let ip = IpAddr::from([127, 0, 0, 1]);
        let now = Instant::now();

        assert!(node.record_invalid_message(ip, now));
        assert!(!node.is_banned(ip, now));
        assert!(node.record_invalid_message(ip, now + Duration::from_secs(1)));
        assert!(!node.is_banned(ip, now + Duration::from_secs(1)));
        assert!(node.record_invalid_message(ip, now + Duration::from_secs(2)));
        assert!(node.is_banned(ip, now + Duration::from_secs(2)));
        assert!(!node.is_banned(ip, now + Duration::from_secs(2) + PEER_BAN_DURATION));

        node.prune_peer_reputation(now + Duration::from_secs(2) + PEER_BAN_DURATION + Duration::from_secs(1));
        assert!(!node.is_banned(ip, now + Duration::from_secs(2) + PEER_BAN_DURATION + Duration::from_secs(1)));

        drop(node);
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn stalled_inbound_handshake_does_not_block_poll() {
        let (mut node, directory) = test_node("stalled-inbound", Vec::new());
        let address = node.local_address().unwrap();
        let _stalled = TcpStream::connect(address).unwrap();

        let start = Instant::now();
        node.poll_once(u64::from(GENESIS_TIMESTAMP)).unwrap();
        assert!(start.elapsed() < Duration::from_millis(500));
        assert_eq!(node.pending_handshake_count(), 1);
        assert_eq!(node.peer_count(), 0);

        let start = Instant::now();
        node.poll_once(u64::from(GENESIS_TIMESTAMP)).unwrap();
        assert!(start.elapsed() < Duration::from_millis(500));
        assert_eq!(node.pending_handshake_count(), 1);

        drop(node);
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn stalled_outbound_handshake_does_not_block_poll() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let (mut node, directory) = test_node("stalled-outbound", vec![address]);

        let start = Instant::now();
        let deadline = Instant::now() + Duration::from_secs(2);
        let mut entered_handshake = false;

        while Instant::now() < deadline {
            node.poll_once(u64::from(GENESIS_TIMESTAMP)).unwrap();

            if node.pending_handshake_count() > 0 {
                entered_handshake = true;
                break;
            }

            thread::sleep(Duration::from_millis(5));
        }

        assert!(entered_handshake, "outbound peer did not enter handshake");
        assert!(start.elapsed() < Duration::from_secs(1));
        assert_eq!(node.pending_handshake_count(), 1);
        assert_eq!(node.peer_count(), 0);

        drop(node);
        drop(listener);
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn failed_outbound_connection_backs_off_between_retries() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        // Accept and immediately close the socket so the non-blocking
        // application handshake fails quickly and deterministically.
        thread::spawn(move || {
            if let Ok((stream, _)) = listener.accept() {
                drop(stream);
            }
        });
        let (mut node, directory) = test_node("outbound-backoff", vec![address]);

        let deadline = Instant::now() + Duration::from_secs(2);

        loop {
            node.poll_once(u64::from(GENESIS_TIMESTAMP)).unwrap();

            if node
                .outbound_targets
                .first()
                .is_some_and(|target| target.attempts >= 1)
            {
                break;
            }

            assert!(
                Instant::now() < deadline,
                "outbound failure was not observed"
            );
            thread::sleep(Duration::from_millis(5));
        }

        let target = node.outbound_targets.first().unwrap();
        assert_eq!(target.attempts, 1);
        assert_eq!(target.state, OutboundState::Idle);
        assert!(target.next_attempt_at > Instant::now());
        assert_eq!(node.in_flight_outbound, 0);

        let attempts = target.attempts;

        for _ in 0..5 {
            node.poll_once(u64::from(GENESIS_TIMESTAMP)).unwrap();
        }

        assert_eq!(node.outbound_targets.first().unwrap().attempts, attempts);
        assert_eq!(node.in_flight_outbound, 0);

        drop(node);
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn outbound_dial_syncs_blocks_from_nonzero_peer_over_tcp() {
        let miner_key = public_key_from_secret([7u8; 32]).unwrap();
        let low_directory = test_directory("sync-low");
        let low_config = P2pConfig::new(NetworkId::Regtest, &low_directory)
            .with_listen("127.0.0.1:0".parse().unwrap())
            .with_load_saved_peers(false);
        let mut low = P2pNode::bind(&low_config, u64::from(GENESIS_TIMESTAMP)).unwrap();
        let low_address = low.local_address().unwrap();
        assert_eq!(low.runtime().height(), 0);

        let high_directory = test_directory("sync-high");
        let high_config = P2pConfig::new(NetworkId::Regtest, &high_directory)
            .with_listen("127.0.0.1:0".parse().unwrap())
            .with_connect(vec![low_address])
            .with_load_saved_peers(false);
        let mut high_runtime = NodeRuntime::start_network(
            &high_directory,
            NetworkId::Regtest,
            u64::from(GENESIS_TIMESTAMP),
        )
        .unwrap();

        for height in 1..=3u32 {
            let timestamp = GENESIS_TIMESTAMP.saturating_add(height);
            high_runtime
                .build_mine_and_process_block_with_threads(
                    timestamp,
                    u64::from(timestamp),
                    miner_key.to_vec(),
                    1_000_000,
                    1,
                )
                .unwrap();
        }

        let expected_height = high_runtime.height();
        let expected_tip = high_runtime
            .headers()
            .header_at(expected_height)
            .unwrap()
            .hash();
        let mut high = P2pNode::from_runtime(&high_config, high_runtime).unwrap();

        let current_time = u64::from(GENESIS_TIMESTAMP).saturating_add(10);
        let deadline = Instant::now() + Duration::from_secs(10);
        let mut high_saw_connection = false;
        let mut low_saw_connection = false;

        while Instant::now() < deadline {
            high.poll_once(current_time).unwrap();
            low.poll_once(current_time).unwrap();

            for event in high.drain_events() {
                if let P2pEvent::Connected(address) = event {
                    assert_eq!(address, PeerAddress::Socket(low_address));
                    high_saw_connection = true;
                }
            }

            for event in low.drain_events() {
                if let P2pEvent::Connected(_) = event {
                    low_saw_connection = true;
                }
            }

            if low.runtime().height() == expected_height {
                break;
            }

            thread::sleep(Duration::from_millis(5));
        }

        assert!(high_saw_connection, "high node did not connect to low peer");
        assert!(low_saw_connection, "low node did not accept high peer");
        assert_eq!(low.runtime().height(), expected_height);
        assert_eq!(
            low.runtime()
                .headers()
                .header_at(expected_height)
                .unwrap()
                .hash(),
            expected_tip
        );
        assert_eq!(high.peer_count(), 1);
        assert_eq!(low.peer_count(), 1);

        drop(low);
        drop(high);
        fs::remove_dir_all(low_directory).unwrap();
        fs::remove_dir_all(high_directory).unwrap();
    }

    #[test]
    fn resolve_peer_addresses_supports_ip_and_dns_hostnames() {
        let raw = resolve_peer_addresses("127.0.0.1:9333").unwrap();
        assert_eq!(raw, vec!["127.0.0.1:9333".parse::<SocketAddr>().unwrap()]);

        let dns = resolve_peer_addresses("localhost:9333").unwrap();
        assert!(!dns.is_empty());
        assert!(dns.iter().all(|address| address.port() == 9333));
        assert!(resolve_peer_addresses("  ").is_err());
    }

    #[test]
    fn resolve_peer_targets_keeps_onion_without_local_dns() {
        let onion = "beis362acmil3gnly77rjrb2duvcyblb6kgc2a5sd2piyirujlda2xyd.onion";
        let targets = resolve_peer_targets(&format!("{onion}:9333")).unwrap();
        assert_eq!(
            targets,
            vec![PeerAddress::Onion {
                host: onion.to_owned(),
                port: 9333,
            }]
        );
        assert!(parse_onion_peer(&format!("{onion}:9333"))
            .unwrap()
            .unwrap()
            .is_onion());
        assert!(resolve_peer_addresses(&format!("{onion}:9333")).is_err());
        assert!(resolve_peer_targets(onion).is_err());
        assert!(resolve_peer_targets(&format!("{onion}:0")).is_err());
        assert!(resolve_peer_targets(&format!("{onion}:abc")).is_err());
    }

    #[test]
    fn onion_targets_route_only_through_explicit_or_auto_socks5() {
        let proxy: SocketAddr = "127.0.0.1:9050".parse().unwrap();
        let direct: SocketAddr = "127.0.0.1:9333".parse().unwrap();
        let onion = PeerAddress::Onion {
            host: "example.onion".to_owned(),
            port: 9333,
        };
        let socket = PeerAddress::Socket(direct);

        assert_eq!(route_outbound_target(&onion, Some(proxy), None), Some(Some(proxy)));
        assert_eq!(route_outbound_target(&onion, None, Some(proxy)), Some(Some(proxy)));
        assert_eq!(route_outbound_target(&onion, None, None), None);
        assert_eq!(route_outbound_target(&socket, Some(proxy), None), Some(Some(proxy)));
        assert_eq!(route_outbound_target(&socket, None, Some(proxy)), Some(None));
    }

    #[test]
    fn idle_connected_peer_receives_ping_keepalive_and_stays_connected() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let peer_address = listener.local_addr().unwrap();
        let (ready_tx, ready_rx) = mpsc::channel();
        let (ping_tx, ping_rx) = mpsc::channel();
        let (done_tx, done_rx) = mpsc::channel::<()>();

        let server = thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let remote_version = PeerVersion {
                protocol_version: ORVEX_PROTOCOL_VERSION,
                services: 1,
                timestamp: u64::from(GENESIS_TIMESTAMP) as i64,
                nonce: 2,
                start_height: 0,
                user_agent: "/ORVEX:test/".to_owned(),
            };
            let mut peer =
                PeerConnection::accept(stream, remote_version, Duration::from_secs(5)).unwrap();
            peer.set_read_timeout(Duration::from_millis(50)).unwrap();
            let _ = ready_tx.send(());

            loop {
                if done_rx.try_recv().is_ok() {
                    break;
                }

                match peer.receive_message() {
                    Ok(message) if message.command == MessageCommand::Ping => {
                        let pong = NetworkMessage::new(MessageCommand::Pong, message.payload)
                            .expect("pong message");
                        peer.send_message(&pong).expect("send pong");
                        let _ = ping_tx.send(());
                    }
                    Ok(_) => {}
                    Err(_) => {}
                }
            }
        });

        let directory = test_directory("idle-ping-keepalive");
        let config = P2pConfig::new(NetworkId::Regtest, &directory)
            .with_listen("127.0.0.1:0".parse().unwrap())
            .with_load_saved_peers(false)
            .with_connect(vec![peer_address]);
        let mut node = P2pNode::bind(&config, u64::from(GENESIS_TIMESTAMP)).unwrap();
        let deadline = Instant::now() + Duration::from_secs(3);

        while Instant::now() < deadline && node.peer_count() == 0 {
            node.poll_once(u64::from(GENESIS_TIMESTAMP)).unwrap();
            thread::sleep(Duration::from_millis(5));
        }

        assert_eq!(node.peer_count(), 1, "outbound peer did not connect");
        assert_eq!(node.peer_last_ping_sent_at.len(), 1);
        ready_rx.recv_timeout(Duration::from_secs(2)).unwrap();

        // Pretend the 20s ping interval elapsed without waiting in the test.
        node.peer_last_ping_sent_at[0] = Instant::now() - PING_INTERVAL - Duration::from_millis(1);
        // Invoke only the keepalive helper so the test proves it flushes the
        // Ping frame immediately instead of relying on a later poll flush.
        node.send_periodic_pings();

        ping_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("idle peer did not receive a Ping keepalive");
        assert!(
            node.peer_last_ping_sent_at[0] > Instant::now() - Duration::from_secs(2),
            "last_ping_sent_at was not updated after sending Ping"
        );

        // Let the Pong travel back and verify the peer remains connected.
        for _ in 0..10 {
            node.poll_once(u64::from(GENESIS_TIMESTAMP)).unwrap();
            thread::sleep(Duration::from_millis(5));
        }

        assert_eq!(node.peer_count(), 1, "idle peer disconnected after keepalive ping");
        assert_eq!(node.pending_handshake_count(), 0);

        let _ = done_tx.send(());
        drop(node);
        server.join().unwrap();
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn private_ipv4_peers_are_skipped_when_socks5_is_active() {
        for address in [
            "10.0.0.1:9333",
            "172.16.0.1:9333",
            "172.31.255.255:9333",
            "192.168.1.10:9333",
            "127.0.0.1:9333",
        ] {
            let peer = PeerAddress::Socket(address.parse().unwrap());
            assert!(is_private_or_loopback_ipv4(&peer), "{address}");
        }
        for address in ["172.32.0.1:9333", "8.8.8.8:9333", "[::1]:9333"] {
            let peer = PeerAddress::Socket(address.parse().unwrap());
            assert!(!is_private_or_loopback_ipv4(&peer), "{address}");
        }
        assert!(!is_private_or_loopback_ipv4(&PeerAddress::Onion {
            host: "example.onion".to_owned(),
            port: 9333,
        }));

        let directory = test_directory("socks5-private-filter");
        let config = P2pConfig::new(NetworkId::Regtest, &directory)
            .with_listen("127.0.0.1:0".parse().unwrap())
            .with_load_saved_peers(false)
            .with_connect(vec!["127.0.0.1:9333".parse().unwrap()])
            .with_socks5_proxy(Some("127.0.0.1:9050".parse().unwrap()));
        let node = P2pNode::bind(&config, u64::from(GENESIS_TIMESTAMP)).unwrap();
        assert!(node.outbound_targets.is_empty());
        drop(node);
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn onion_peer_routes_through_socks5_domain_connect() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let proxy_address = listener.local_addr().unwrap();
        let (request_tx, request_rx) = mpsc::channel();
        let onion_host = "beis362acmil3gnly77rjrb2duvcyblb6kgc2a5sd2piyirujlda2xyd.onion";
        let expected_host = onion_host.to_owned();

        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut greeting = [0u8; 3];
            stream.read_exact(&mut greeting).unwrap();
            assert_eq!(greeting, [0x05, 0x01, 0x00]);
            stream.write_all(&[0x05, 0x00]).unwrap();

            let mut header = [0u8; 5];
            stream.read_exact(&mut header).unwrap();
            assert_eq!(header[0], 0x05);
            assert_eq!(header[1], 0x01);
            assert_eq!(header[3], 0x03);
            let mut host = vec![0u8; usize::from(header[4])];
            stream.read_exact(&mut host).unwrap();
            let mut port = [0u8; 2];
            stream.read_exact(&mut port).unwrap();
            let _ = request_tx.send((
                String::from_utf8(host).unwrap(),
                u16::from_be_bytes(port),
            ));
            stream
                .write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .unwrap();
            thread::sleep(Duration::from_millis(100));
        });

        let directory = test_directory("onion-socks5");
        let onion = PeerAddress::Onion {
            host: onion_host.to_owned(),
            port: 9333,
        };
        let config = P2pConfig::new(NetworkId::Regtest, &directory)
            .with_listen("127.0.0.1:0".parse().unwrap())
            .with_load_saved_peers(false)
            .with_peer_targets(vec![onion])
            .with_socks5_proxy(Some(proxy_address));
        let mut node = P2pNode::bind(&config, u64::from(GENESIS_TIMESTAMP)).unwrap();
        let deadline = Instant::now() + Duration::from_secs(2);
        let mut observed = None;

        while Instant::now() < deadline {
            node.poll_once(u64::from(GENESIS_TIMESTAMP)).unwrap();
            if let Ok(request) = request_rx.try_recv() {
                observed = Some(request);
                break;
            }
            thread::sleep(Duration::from_millis(5));
        }

        assert_eq!(
            observed,
            Some((expected_host, 9333)),
            "onion peer was not routed through the SOCKS5 proxy"
        );
        drop(node);
        server.join().unwrap();
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn saved_peers_are_loaded_and_new_connections_are_persisted() {
        let directory = test_directory("saved-peers");
        fs::create_dir_all(&directory).unwrap();
        let loaded: SocketAddr = "127.0.0.1:19444".parse().unwrap();
        fs::write(directory.join(PEERS_FILENAME), format!("{loaded}\n")).unwrap();

        let config = P2pConfig::new(NetworkId::Regtest, &directory)
            .with_listen("127.0.0.1:0".parse().unwrap());
        let mut node = P2pNode::bind(&config, u64::from(GENESIS_TIMESTAMP)).unwrap();
        assert!(
            node.outbound_targets
                .iter()
                .any(|target| target.address == PeerAddress::Socket(loaded))
        );

        let connected: SocketAddr = "127.0.0.1:19445".parse().unwrap();
        node.persist_connected_peer(PeerAddress::Socket(connected));

        let contents = fs::read_to_string(directory.join(PEERS_FILENAME)).unwrap();
        assert!(contents.contains(&loaded.to_string()));
        assert!(contents.contains(&connected.to_string()));

        drop(node);
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn duplicate_seed_targets_are_deduped_across_connect_and_saved_peers() {
        let directory = test_directory("duplicate-seed-targets");
        fs::create_dir_all(&directory).unwrap();
        let seed = default_seed_peers(NetworkId::Mainnet)[0];
        fs::write(directory.join(PEERS_FILENAME), format!("{seed}\n{seed}\n")).unwrap();
        let onion = resolve_peer_targets(seed).unwrap().remove(0);

        let config = P2pConfig::new(NetworkId::Regtest, &directory)
            .with_listen("127.0.0.1:0".parse().unwrap())
            .with_peer_targets(vec![onion.clone(), onion.clone()])
            .with_socks5_proxy(Some("127.0.0.1:9050".parse().unwrap()));
        let node = P2pNode::bind(&config, u64::from(GENESIS_TIMESTAMP)).unwrap();

        assert_eq!(node.outbound_targets.len(), 1);
        assert_eq!(node.outbound_targets[0].address, onion);

        drop(node);
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn disconnected_event_includes_exact_reason() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let peer_address = listener.local_addr().unwrap();
        let (ready_tx, ready_rx) = mpsc::channel();

        let server = thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let remote_version = PeerVersion {
                protocol_version: ORVEX_PROTOCOL_VERSION,
                services: 1,
                timestamp: u64::from(GENESIS_TIMESTAMP) as i64,
                nonce: 2,
                start_height: 0,
                user_agent: "/ORVEX:test/".to_owned(),
            };
            let peer =
                PeerConnection::accept(stream, remote_version, Duration::from_secs(5)).unwrap();
            ready_rx.recv_timeout(Duration::from_secs(2)).unwrap();
            drop(peer);
            let _ = ready_tx;
        });

        let directory = test_directory("disconnect-reason");
        let config = P2pConfig::new(NetworkId::Regtest, &directory)
            .with_listen("127.0.0.1:0".parse().unwrap())
            .with_load_saved_peers(false)
            .with_connect(vec![peer_address]);
        let mut node = P2pNode::bind(&config, u64::from(GENESIS_TIMESTAMP)).unwrap();
        let deadline = Instant::now() + Duration::from_secs(3);

        while Instant::now() < deadline && node.peer_count() == 0 {
            node.poll_once(u64::from(GENESIS_TIMESTAMP)).unwrap();
            thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(node.peer_count(), 1, "outbound peer did not connect");
        let _ = ready_tx.send(());

        let mut disconnect = None;
        while Instant::now() < deadline && disconnect.is_none() {
            node.poll_once(u64::from(GENESIS_TIMESTAMP)).unwrap();
            for event in node.drain_events() {
                if let P2pEvent::Disconnected { address, reason } = event {
                    disconnect = Some((address, reason));
                }
            }
            thread::sleep(Duration::from_millis(5));
        }

        let (address, reason) = disconnect.expect("disconnect event was not emitted");
        assert_eq!(address, PeerAddress::Socket(peer_address));
        assert!(
            reason.contains("receive error: Transport(Io(") && reason.contains("closed"),
            "unexpected disconnect reason: {reason}"
        );

        drop(node);
        server.join().unwrap();
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn saved_peers_are_ignored_when_loading_is_disabled() {
        let directory = test_directory("saved-peers-disabled");
        fs::create_dir_all(&directory).unwrap();
        let loaded: SocketAddr = "127.0.0.1:19444".parse().unwrap();
        fs::write(directory.join(PEERS_FILENAME), format!("{loaded}\n")).unwrap();

        let config = P2pConfig::new(NetworkId::Regtest, &directory)
            .with_listen("127.0.0.1:0".parse().unwrap())
            .with_load_saved_peers(false);
        let mut node = P2pNode::bind(&config, u64::from(GENESIS_TIMESTAMP)).unwrap();

        assert!(node.outbound_targets.is_empty());
        let connected: SocketAddr = "127.0.0.1:19445".parse().unwrap();
        node.persist_connected_peer(PeerAddress::Socket(connected));
        let contents = fs::read_to_string(directory.join(PEERS_FILENAME)).unwrap();
        assert_eq!(contents, format!("{loaded}\n"));

        drop(node);
        fs::remove_dir_all(directory).unwrap();
    }
}
