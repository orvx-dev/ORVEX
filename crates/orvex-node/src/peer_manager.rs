use std::io;
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::time::{Duration, Instant};

use crate::network::{NetworkMessage, PeerVersion};
use crate::peer::{
    ONION_HANDSHAKE_TIMEOUT, PEER_IDLE_TIMEOUT, PeerAddress, PeerConnection, PeerTransportError,
};

pub const MAX_PENDING_HANDSHAKES: usize = 64;
const DEFAULT_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug)]
pub enum PeerManagerError {
    Io(String),
    Transport(PeerTransportError),
    PeerLimitReached,
    PendingLimitReached,
    InvalidPeerIndex,
}

impl std::fmt::Display for PeerManagerError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for PeerManagerError {}

impl From<io::Error> for PeerManagerError {
    fn from(error: io::Error) -> Self {
        Self::Io(error.to_string())
    }
}

impl From<PeerTransportError> for PeerManagerError {
    fn from(error: PeerTransportError) -> Self {
        Self::Transport(error)
    }
}

pub struct PeerServer {
    listener: TcpListener,
}

impl PeerServer {
    pub fn bind(address: SocketAddr) -> Result<Self, PeerManagerError> {
        let listener = TcpListener::bind(address)?;
        listener.set_nonblocking(true)?;
        Ok(Self { listener })
    }

    pub fn local_address(&self) -> Result<SocketAddr, PeerManagerError> {
        listener_address(&self.listener)
    }

    /// Accepts up to `limit` already-connected sockets without blocking.
    pub fn accept_ready(&self, limit: usize) -> Result<Vec<TcpStream>, PeerManagerError> {
        self.accept_ready_with_addresses(limit)
            .map(|accepted| accepted.into_iter().map(|(stream, _)| stream).collect())
    }

    /// Accepts up to `limit` already-connected sockets and returns the remote
    /// address alongside each stream so callers can apply ban checks.
    pub fn accept_ready_with_addresses(
        &self,
        limit: usize,
    ) -> Result<Vec<(TcpStream, SocketAddr)>, PeerManagerError> {
        let mut accepted = Vec::new();

        for _ in 0..limit {
            match self.listener.accept() {
                Ok((stream, address)) => accepted.push((stream, address)),
                Err(error)
                    if error.kind() == io::ErrorKind::WouldBlock
                        || error.kind() == io::ErrorKind::TimedOut =>
                {
                    break;
                }
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) => return Err(error.into()),
            }
        }

        Ok(accepted)
    }
}

fn listener_address(listener: &TcpListener) -> Result<SocketAddr, PeerManagerError> {
    listener.local_addr().map_err(Into::into)
}

#[derive(Debug, Clone)]
enum PendingOrigin {
    Inbound,
    Outbound(PeerAddress),
}

struct PendingHandshake {
    peer: PeerConnection,
    deadline: Instant,
    origin: PendingOrigin,
}

#[derive(Debug, Default)]
pub struct PendingPoll {
    pub newly_established: Vec<usize>,
    pub established_outbound: Vec<PeerAddress>,
    pub failed_outbound: Vec<PeerAddress>,
}

pub struct PeerManager {
    peers: Vec<PeerConnection>,
    pending: Vec<PendingHandshake>,
    max_peers: usize,
    max_pending: usize,
    handshake_timeout: Duration,
}

impl PeerManager {
    pub fn new(max_peers: usize) -> Self {
        Self::with_handshake_timeout(max_peers, DEFAULT_HANDSHAKE_TIMEOUT)
    }

    pub fn with_handshake_timeout(max_peers: usize, handshake_timeout: Duration) -> Self {
        Self {
            peers: Vec::new(),
            pending: Vec::new(),
            max_peers,
            max_pending: max_peers.min(MAX_PENDING_HANDSHAKES),
            handshake_timeout,
        }
    }

    pub fn peer_count(&self) -> usize {
        self.peers.len()
    }

    pub fn pending_count(&self) -> usize {
        self.pending.len()
    }

    pub fn max_peers(&self) -> usize {
        self.max_peers
    }

    pub fn is_full(&self) -> bool {
        self.peers.len() >= self.max_peers
    }

    /// Number of additional non-blocking handshakes that may be started now.
    pub fn pending_capacity(&self) -> usize {
        if self.is_full() {
            0
        } else {
            self.max_pending.saturating_sub(self.pending.len())
        }
    }

    /// Compatibility helper that connects and completes the handshake before
    /// adding the peer. The event loop uses non-blocking pending handshakes.
    pub fn connect(
        &mut self,
        address: SocketAddr,
        local_version: PeerVersion,
        timeout: Duration,
    ) -> Result<usize, PeerManagerError> {
        if self.is_full() {
            return Err(PeerManagerError::PeerLimitReached);
        }

        let peer = PeerConnection::connect(address, local_version, timeout)?;
        self.peers.push(peer);
        Ok(self.peers.len() - 1)
    }

    /// Compatibility helper that accepts and completes handshakes one at a
    /// time. The event loop uses `PeerServer::accept_ready` and
    /// `poll_pending` instead.
    pub fn accept_pending(
        &mut self,
        server: &PeerServer,
        local_version: PeerVersion,
        timeout: Duration,
    ) -> Result<usize, PeerManagerError> {
        let mut accepted = 0;

        while !self.is_full() {
            let streams = server.accept_ready(1)?;
            let Some(stream) = streams.into_iter().next() else {
                break;
            };

            let peer = PeerConnection::accept(stream, local_version.clone(), timeout)?;
            self.peers.push(peer);
            accepted += 1;
        }

        Ok(accepted)
    }

    pub fn add_inbound_stream(
        &mut self,
        stream: TcpStream,
        local_version: PeerVersion,
        now: Instant,
    ) -> Result<(), PeerManagerError> {
        self.add_stream(stream, local_version, now, PendingOrigin::Inbound, None)
    }

    pub fn add_outbound_stream(
        &mut self,
        stream: TcpStream,
        local_version: PeerVersion,
        now: Instant,
        address: PeerAddress,
    ) -> Result<(), PeerManagerError> {
        let logical_address = address.clone();
        self.add_stream(
            stream,
            local_version,
            now,
            PendingOrigin::Outbound(address),
            Some(logical_address),
        )
    }

    fn add_stream(
        &mut self,
        stream: TcpStream,
        local_version: PeerVersion,
        now: Instant,
        origin: PendingOrigin,
        address: Option<PeerAddress>,
    ) -> Result<(), PeerManagerError> {
        if self.is_full() {
            return Err(PeerManagerError::PeerLimitReached);
        }

        if self.pending.len() >= self.max_pending {
            return Err(PeerManagerError::PendingLimitReached);
        }

        let is_onion = address.as_ref().is_some_and(PeerAddress::is_onion);
        let mut peer = match address {
            Some(address) => {
                PeerConnection::from_stream_with_address(stream, local_version, address)?
            }
            None => PeerConnection::from_stream(stream, local_version)?,
        };
        // Apply the long idle timeout to every peer, inbound or outbound. An
        // inbound connection relayed through a Tor hidden service is seen as a
        // local socket and is indistinguishable from a direct connection here.
        peer.set_read_timeout(PEER_IDLE_TIMEOUT)?;
        let handshake_timeout = if is_onion {
            ONION_HANDSHAKE_TIMEOUT
        } else {
            self.handshake_timeout
        };
        let deadline = now.checked_add(handshake_timeout).unwrap_or(now);

        self.pending.push(PendingHandshake {
            peer,
            deadline,
            origin,
        });
        Ok(())
    }

    /// Drives every pending handshake without blocking. Expired, failed, or
    /// excess handshakes are dropped; completed ones move into `peers`.
    pub fn poll_pending(&mut self, now: Instant) -> PendingPoll {
        let pending = std::mem::take(&mut self.pending);
        let mut remaining = Vec::with_capacity(pending.len());
        let mut result = PendingPoll::default();

        for mut pending in pending {
            let outbound_address = match &pending.origin {
                PendingOrigin::Inbound => None,
                PendingOrigin::Outbound(address) => Some(address.clone()),
            };


            if now >= pending.deadline {
                if let Some(address) = outbound_address {
                    result.failed_outbound.push(address);
                }
                continue;
            }

            match pending.peer.poll_handshake() {
                Ok(true) => {
                    if self.peers.len() < self.max_peers {
                        let index = self.peers.len();
                        self.peers.push(pending.peer);
                        result.newly_established.push(index);

                        if let Some(address) = outbound_address {
                            result.established_outbound.push(address);
                        }
                    } else if let Some(address) = outbound_address {
                        result.failed_outbound.push(address);
                    }
                }
                Ok(false) => remaining.push(pending),
                Err(_) => {
                    if let Some(address) = outbound_address {
                        result.failed_outbound.push(address);
                    }
                }
            }
        }

        self.pending = remaining;
        result
    }

    pub fn send_to(
        &mut self,
        peer_index: usize,
        message: &NetworkMessage,
    ) -> Result<(), PeerManagerError> {
        let peer = self
            .peers
            .get_mut(peer_index)
            .ok_or(PeerManagerError::InvalidPeerIndex)?;

        peer.queue_message(message)?;
        Ok(())
    }

    pub fn broadcast(&mut self, message: &NetworkMessage) -> Result<usize, PeerManagerError> {
        let mut sent = 0;

        for peer in &mut self.peers {
            peer.queue_message(message)?;
            sent += 1;
        }

        Ok(sent)
    }

    pub fn try_receive_from(
        &mut self,
        peer_index: usize,
    ) -> Result<Option<NetworkMessage>, PeerManagerError> {
        let peer = self
            .peers
            .get_mut(peer_index)
            .ok_or(PeerManagerError::InvalidPeerIndex)?;

        peer.try_receive_message().map_err(Into::into)
    }

    /// Compatibility helper that waits for one message from a peer.
    pub fn receive_from(
        &mut self,
        peer_index: usize,
    ) -> Result<NetworkMessage, PeerManagerError> {
        let peer = self
            .peers
            .get_mut(peer_index)
            .ok_or(PeerManagerError::InvalidPeerIndex)?;

        peer.receive_message().map_err(Into::into)
    }

    pub fn set_read_timeout(
        &mut self,
        peer_index: usize,
        timeout: Duration,
    ) -> Result<(), PeerManagerError> {
        let peer = self
            .peers
            .get_mut(peer_index)
            .ok_or(PeerManagerError::InvalidPeerIndex)?;

        peer.set_read_timeout(timeout).map_err(Into::into)
    }

    /// Flushes all queued writes and returns the indices and exact errors of
    /// peers whose sockets failed. A WouldBlock is not an error and keeps the
    /// data buffered.
    pub fn flush_all(&mut self) -> Vec<(usize, PeerManagerError)> {
        let mut failed = Vec::new();

        for (index, peer) in self.peers.iter_mut().enumerate() {
            if let Err(error) = peer.flush_writes() {
                failed.push((index, error.into()));
            }
        }

        failed
    }

    pub fn pending_outbound_addresses(&self) -> Vec<PeerAddress> {
        self.pending
            .iter()
            .filter_map(|pending| match &pending.origin {
                PendingOrigin::Outbound(address) => Some(address.clone()),
                PendingOrigin::Inbound => None,
            })
            .collect()
    }

    pub fn peer_addresses(&self) -> Result<Vec<PeerAddress>, PeerManagerError> {
        self.peers
            .iter()
            .map(PeerConnection::peer_address)
            .collect::<Result<Vec<_>, _>>()
            .map_err(Into::into)
    }

    pub fn peer_address(&self, peer_index: usize) -> Result<PeerAddress, PeerManagerError> {
        self.peers
            .get(peer_index)
            .ok_or(PeerManagerError::InvalidPeerIndex)?
            .peer_address()
            .map_err(Into::into)
    }

    pub fn peer_start_height(&self, peer_index: usize) -> Option<u64> {
        self.peers
            .get(peer_index)
            .map(|peer| peer.remote_version().start_height)
    }

    pub fn remove_peer(&mut self, peer_index: usize) -> Result<(), PeerManagerError> {
        if peer_index >= self.peers.len() {
            return Err(PeerManagerError::InvalidPeerIndex);
        }

        let peer = self.peers.swap_remove(peer_index);
        peer.shutdown()?;
        Ok(())
    }

    pub fn disconnect_all(&mut self) {
        for peer in self.peers.drain(..) {
            let _ = peer.shutdown();
        }
        self.pending.clear();
    }
}

impl Drop for PeerManager {
    fn drop(&mut self) {
        self.disconnect_all();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::network::ORVEX_PROTOCOL_VERSION;

    fn version() -> PeerVersion {
        PeerVersion {
            protocol_version: ORVEX_PROTOCOL_VERSION,
            services: 1,
            timestamp: 1_800_000_000,
            nonce: 42,
            start_height: 0,
            user_agent: "/ORVEX:0.1.0/".to_owned(),
        }
    }

    fn stream_pair() -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let client = TcpStream::connect(address).unwrap();
        let (server, _) = listener.accept().unwrap();
        (server, client)
    }

    #[test]
    fn enforces_peer_limit() {
        let manager = PeerManager::new(0);
        assert!(manager.is_full());

        let manager = PeerManager::new(3);
        assert!(!manager.is_full());
        assert_eq!(manager.max_peers(), 3);
        assert_eq!(manager.peer_count(), 0);
    }

    #[test]
    fn binds_to_ephemeral_local_port() {
        let server = PeerServer::bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let address = server.local_address().unwrap();

        assert_eq!(address.ip().to_string(), "127.0.0.1");
        assert_ne!(address.port(), 0);
    }

    #[test]
    fn rejects_invalid_peer_index() {
        let mut manager = PeerManager::new(4);
        let message =
            NetworkMessage::new(crate::network::MessageCommand::Ping, Vec::new()).unwrap();

        assert!(matches!(
            manager.send_to(0, &message),
            Err(PeerManagerError::InvalidPeerIndex)
        ));
    }

    #[test]
    fn bounds_pending_handshakes() {
        let mut manager = PeerManager::new(2);
        let mut clients = Vec::new();

        for _ in 0..2 {
            let (server, client) = stream_pair();
            manager
                .add_inbound_stream(server, version(), Instant::now())
                .unwrap();
            clients.push(client);
        }

        let (server, client) = stream_pair();
        assert!(matches!(
            manager.add_inbound_stream(server, version(), Instant::now()),
            Err(PeerManagerError::PendingLimitReached)
        ));
        clients.push(client);

        assert_eq!(manager.pending_count(), 2);
        assert_eq!(manager.peer_count(), 0);
        assert_eq!(manager.pending_capacity(), 0);
    }

    #[test]
    fn expires_stalled_pending_handshakes() {
        let mut manager = PeerManager::with_handshake_timeout(2, Duration::from_millis(25));
        let (server, _client) = stream_pair();
        let started = Instant::now();

        manager
            .add_inbound_stream(server, version(), started)
            .unwrap();
        assert_eq!(manager.pending_count(), 1);

        let first = manager.poll_pending(started);
        assert!(first.newly_established.is_empty());
        assert_eq!(manager.pending_count(), 1);

        let expired = manager.poll_pending(started + Duration::from_millis(50));
        assert!(expired.newly_established.is_empty());
        assert_eq!(manager.pending_count(), 0);
        assert_eq!(manager.peer_count(), 0);
    }

    #[test]
    fn inbound_and_outbound_peers_use_extended_idle_timeout() {
        assert_eq!(PEER_IDLE_TIMEOUT, Duration::from_secs(300));

        let mut manager = PeerManager::new(4);
        let (inbound, _inbound_client) = stream_pair();
        manager
            .add_inbound_stream(inbound, version(), Instant::now())
            .unwrap();

        let (outbound, _outbound_client) = stream_pair();
        let onion = PeerAddress::Onion {
            host: "example.onion".to_owned(),
            port: 9333,
        };
        manager
            .add_outbound_stream(outbound, version(), Instant::now(), onion)
            .unwrap();

        assert_eq!(manager.pending.len(), 2);
        for pending in &manager.pending {
            assert_eq!(pending.peer.read_timeout(), PEER_IDLE_TIMEOUT);
        }
    }

    #[test]
    fn onion_handshake_uses_tor_timeout_instead_of_direct_timeout() {
        let mut manager = PeerManager::with_handshake_timeout(2, Duration::from_millis(25));
        let (server, _client) = stream_pair();
        let onion = PeerAddress::Onion {
            host: "example.onion".to_owned(),
            port: 9333,
        };
        let started = Instant::now();

        manager
            .add_outbound_stream(server, version(), started, onion.clone())
            .unwrap();

        let early = manager.poll_pending(started + Duration::from_secs(5));
        assert!(early.failed_outbound.is_empty());
        assert_eq!(manager.pending_count(), 1);

        let expired = manager.poll_pending(started + ONION_HANDSHAKE_TIMEOUT + Duration::from_secs(1));
        assert_eq!(expired.failed_outbound, vec![onion]);
        assert_eq!(manager.pending_count(), 0);
    }

    #[test]
    fn reports_failed_outbound_handshake() {
        let mut manager = PeerManager::with_handshake_timeout(2, Duration::from_secs(1));
        let (server, _client) = stream_pair();
        let address: SocketAddr = "127.0.0.1:12345".parse().unwrap();
        let logical_address = PeerAddress::Socket(address);
        let started = Instant::now();

        manager
            .add_outbound_stream(server, version(), started, logical_address.clone())
            .unwrap();

        // Closing the remote side makes the non-blocking handshake fail.
        drop(_client);
        let mut failed = Vec::new();

        for _ in 0..10 {
            let result = manager.poll_pending(started);
            failed.extend(result.failed_outbound);
            if !failed.is_empty() {
                break;
            }
            let _ = manager.poll_pending(started);
        }

        assert_eq!(failed, vec![logical_address]);
        assert_eq!(manager.pending_count(), 0);
        assert_eq!(manager.peer_count(), 0);
    }
}
