use std::collections::VecDeque;
use std::fmt;
use std::io::{self, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream};
use std::time::{Duration, Instant};

use crate::network::{
    HandshakeError, MAX_MESSAGE_SIZE, MESSAGE_HEADER_SIZE, MessageCommand, NetworkError,
    NetworkMessage, PeerHandshake, PeerVersion,
};

/// A peer may not buffer more than one maximum-sized frame while waiting for
/// the rest of that frame to arrive.
pub const MAX_READ_BUFFER_SIZE: usize = MAX_MESSAGE_SIZE + MESSAGE_HEADER_SIZE;
/// Bound memory held for a peer that is not reading its outgoing messages.
pub const MAX_WRITE_BUFFER_SIZE: usize = 16 * 1024 * 1024;
const READ_CHUNK_SIZE: usize = 16 * 1024;
const MAX_READ_PER_POLL: usize = 256 * 1024;
const WRITE_COMPACT_THRESHOLD: usize = 64 * 1024;
pub const PEER_IDLE_TIMEOUT: Duration = Duration::from_secs(300);
pub const ONION_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Debug)]
pub enum PeerTransportError {
    Io(String),
    Network(String),
    Handshake(String),
    UnexpectedCommand,
    UnexpectedPayload,
    HandshakeIncomplete,
}

impl std::fmt::Display for PeerTransportError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for PeerTransportError {}

impl From<io::Error> for PeerTransportError {
    fn from(error: io::Error) -> Self {
        Self::Io(error.to_string())
    }
}

impl From<HandshakeError> for PeerTransportError {
    fn from(error: HandshakeError) -> Self {
        Self::Handshake(format!("{error:?}"))
    }
}

impl From<NetworkError> for PeerTransportError {
    fn from(error: NetworkError) -> Self {
        Self::Network(format!("{error:?}"))
    }
}

/// Logical network address of a peer.
///
/// Direct peers use an IP socket address. Tor hidden-service peers keep their
/// `.onion` hostname so the SOCKS5 proxy can resolve it remotely.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum PeerAddress {
    Socket(SocketAddr),
    Onion { host: String, port: u16 },
}

impl PeerAddress {
    pub fn ip(&self) -> Option<IpAddr> {
        match self {
            Self::Socket(address) => Some(address.ip()),
            Self::Onion { .. } => None,
        }
    }

    pub fn port(&self) -> u16 {
        match self {
            Self::Socket(address) => address.port(),
            Self::Onion { port, .. } => *port,
        }
    }

    pub fn is_onion(&self) -> bool {
        matches!(self, Self::Onion { .. })
    }
}

impl From<SocketAddr> for PeerAddress {
    fn from(address: SocketAddr) -> Self {
        Self::Socket(address)
    }
}

impl From<PeerAddress> for String {
    fn from(address: PeerAddress) -> Self {
        address.to_string()
    }
}

impl fmt::Display for PeerAddress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Socket(address) => write!(f, "{address}"),
            Self::Onion { host, port } => write!(f, "{host}:{port}"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HandshakeState {
    AwaitVersion,
    AwaitVerack,
    Complete,
}

pub struct PeerConnection {
    stream: TcpStream,
    address: PeerAddress,
    handshake: PeerHandshake,
    handshake_state: HandshakeState,
    remote_version: Option<PeerVersion>,
    read_buffer: VecDeque<u8>,
    write_buffer: Vec<u8>,
    write_offset: usize,
    receive_timeout: Duration,
}

impl PeerConnection {
    /// Wraps an already-connected stream and starts a non-blocking version
    /// handshake. No blocking I/O is performed by this constructor.
    pub fn from_stream(
        stream: TcpStream,
        local_version: PeerVersion,
    ) -> Result<Self, PeerTransportError> {
        let address = PeerAddress::Socket(stream.peer_addr()?);
        Self::from_stream_with_address(stream, local_version, address)
    }

    /// Wraps an already-connected stream with an explicit logical peer
    /// address (for example an `.onion` endpoint dialed through SOCKS5).
    pub fn from_stream_with_address(
        stream: TcpStream,
        local_version: PeerVersion,
        address: PeerAddress,
    ) -> Result<Self, PeerTransportError> {
        stream.set_nonblocking(true)?;
        stream.set_nodelay(true)?;

        let mut handshake = PeerHandshake::new(local_version.clone());
        handshake.mark_version_sent()?;

        let version_payload = local_version.encode()?;
        let version_message = NetworkMessage::new(MessageCommand::Version, version_payload)?;

        let mut peer = Self {
            stream,
            address,
            handshake,
            handshake_state: HandshakeState::AwaitVersion,
            remote_version: None,
            read_buffer: VecDeque::new(),
            write_buffer: Vec::new(),
            write_offset: 0,
            receive_timeout: PEER_IDLE_TIMEOUT,
        };

        peer.queue_message(&version_message)?;
        Ok(peer)
    }

    /// Compatibility helper that connects and drives the non-blocking
    /// handshake to completion. The node event loop uses `from_stream` plus
    /// `poll_handshake` instead so it never waits.
    pub fn connect(
        address: SocketAddr,
        local_version: PeerVersion,
        timeout: Duration,
    ) -> Result<Self, PeerTransportError> {
        let stream = TcpStream::connect_timeout(&address, timeout)?;
        let peer = Self::from_stream(stream, local_version)?;
        Self::wait_for_handshake(peer, timeout)
    }

    /// Compatibility helper that adopts an accepted stream and drives the
    /// non-blocking handshake to completion.
    pub fn accept(
        stream: TcpStream,
        local_version: PeerVersion,
        timeout: Duration,
    ) -> Result<Self, PeerTransportError> {
        let peer = Self::from_stream(stream, local_version)?;
        Self::wait_for_handshake(peer, timeout)
    }

    fn wait_for_handshake(
        mut peer: Self,
        timeout: Duration,
    ) -> Result<Self, PeerTransportError> {
        let deadline = Instant::now().checked_add(timeout);

        loop {
            if peer.poll_handshake()? {
                return Ok(peer);
            }

            if deadline.is_some_and(|deadline| Instant::now() >= deadline) {
                return Err(PeerTransportError::Io(
                    "handshake timed out".to_string(),
                ));
            }

            std::thread::sleep(Duration::from_millis(1));
        }
    }

    pub fn remote_version(&self) -> &PeerVersion {
        self.remote_version
            .as_ref()
            .expect("remote version is unavailable before the version message arrives")
    }

    pub fn is_handshake_complete(&self) -> bool {
        self.handshake_state == HandshakeState::Complete
    }

    pub fn pending_write_bytes(&self) -> usize {
        self.write_buffer.len().saturating_sub(self.write_offset)
    }

    /// Advances the non-blocking handshake. Returns `Ok(true)` once both
    /// Version/Verack messages have been exchanged and all handshake bytes have
    /// been flushed.
    pub fn poll_handshake(&mut self) -> Result<bool, PeerTransportError> {
        if self.handshake_state == HandshakeState::Complete {
            return self.flush_writes();
        }

        // Best effort: a WouldBlock here is expected for a stalled peer.
        self.flush_writes()?;

        loop {
            let message = match self.parse_next_message()? {
                Some(message) => message,
                None => {
                    if !self.read_available()? {
                        break;
                    }
                    continue;
                }
            };

            match self.handshake_state {
                HandshakeState::AwaitVersion => {
                    if message.command != MessageCommand::Version {
                        return Err(PeerTransportError::UnexpectedCommand);
                    }

                    let remote_version = PeerVersion::decode(&message.payload)?;
                    self.handshake.receive_version(remote_version.clone())?;
                    self.remote_version = Some(remote_version);

                    self.handshake.mark_verack_sent()?;
                    let verack = NetworkMessage::new(MessageCommand::Verack, Vec::new())?;
                    self.queue_message(&verack)?;
                    self.handshake_state = HandshakeState::AwaitVerack;
                }
                HandshakeState::AwaitVerack => {
                    if message.command != MessageCommand::Verack {
                        return Err(PeerTransportError::UnexpectedCommand);
                    }

                    if !message.payload.is_empty() {
                        return Err(PeerTransportError::UnexpectedPayload);
                    }

                    self.handshake.receive_verack()?;
                    self.handshake_state = HandshakeState::Complete;
                    break;
                }
                HandshakeState::Complete => break,
            }
        }

        if self.handshake_state == HandshakeState::Complete {
            self.flush_writes()
        } else {
            self.flush_writes()?;
            Ok(false)
        }
    }

    /// Queues an encoded message for non-blocking transmission.
    pub fn queue_message(&mut self, message: &NetworkMessage) -> Result<(), PeerTransportError> {
        let encoded = message.encode()?;
        let pending = self.pending_write_bytes();
        let queued = pending
            .checked_add(encoded.len())
            .ok_or_else(|| PeerTransportError::Network("peer write buffer overflow".to_string()))?;

        if queued > MAX_WRITE_BUFFER_SIZE {
            return Err(PeerTransportError::Network(
                "peer write buffer limit exceeded".to_string(),
            ));
        }

        if self.write_offset > 0
            && (self.write_offset == self.write_buffer.len()
                || self.write_offset >= WRITE_COMPACT_THRESHOLD)
        {
            self.write_buffer.drain(..self.write_offset);
            self.write_offset = 0;
        }

        self.write_buffer.extend_from_slice(&encoded);
        Ok(())
    }

    /// Flushes queued outgoing bytes without blocking. Returns `Ok(false)` when
    /// the socket would block with data still queued.
    pub fn flush_writes(&mut self) -> Result<bool, PeerTransportError> {
        while self.write_offset < self.write_buffer.len() {
            match self.stream.write(&self.write_buffer[self.write_offset..]) {
                Ok(0) => {
                    return Err(PeerTransportError::Io(
                        "connection closed while writing".to_string(),
                    ));
                }
                Ok(written) => {
                    self.write_offset += written;
                }
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error)
                    if error.kind() == io::ErrorKind::WouldBlock
                        || error.kind() == io::ErrorKind::TimedOut =>
                {
                    return Ok(false);
                }
                Err(error) => return Err(error.into()),
            }
        }

        self.write_buffer.clear();
        self.write_offset = 0;
        Ok(true)
    }

    /// Reads one buffered message without blocking. Returns `Ok(None)` if no
    /// complete frame is available yet.
    pub fn try_receive_message(&mut self) -> Result<Option<NetworkMessage>, PeerTransportError> {
        if self.handshake_state != HandshakeState::Complete {
            return Err(PeerTransportError::HandshakeIncomplete);
        }

        if let Some(message) = self.parse_next_message()? {
            return Ok(Some(message));
        }

        self.read_available()?;
        self.parse_next_message()
    }

    /// Queues a message and makes a best-effort non-blocking flush.
    pub fn send_message(&mut self, message: &NetworkMessage) -> Result<(), PeerTransportError> {
        self.queue_message(message)?;
        self.flush_writes()?;
        Ok(())
    }

    /// Waits up to the configured receive timeout for one complete message.
    /// The event loop uses `try_receive_message` instead.
    pub fn receive_message(&mut self) -> Result<NetworkMessage, PeerTransportError> {
        let deadline = Instant::now().checked_add(self.receive_timeout);

        loop {
            if let Some(message) = self.try_receive_message()? {
                return Ok(message);
            }

            if deadline.is_some_and(|deadline| Instant::now() >= deadline) {
                return Err(PeerTransportError::Io("receive timed out".to_string()));
            }

            std::thread::sleep(Duration::from_millis(1));
        }
    }

    pub fn set_read_timeout(
        &mut self,
        timeout: Duration,
    ) -> Result<(), PeerTransportError> {
        self.receive_timeout = timeout;
        Ok(())
    }

    pub fn read_timeout(&self) -> Duration {
        self.receive_timeout
    }

    pub fn peer_address(&self) -> Result<PeerAddress, PeerTransportError> {
        Ok(self.address.clone())
    }

    pub fn local_address(&self) -> Result<SocketAddr, PeerTransportError> {
        self.stream.local_addr().map_err(Into::into)
    }

    pub fn shutdown(&self) -> Result<(), PeerTransportError> {
        self.stream
            .shutdown(std::net::Shutdown::Both)
            .map_err(Into::into)
    }

    fn parse_next_message(&mut self) -> Result<Option<NetworkMessage>, PeerTransportError> {
        let decoded = {
            let data = self.read_buffer.make_contiguous();
            NetworkMessage::decode_frame(data)?
        };

        match decoded {
            Some((message, consumed)) => {
                self.read_buffer.drain(..consumed);
                Ok(Some(message))
            }
            None => Ok(None),
        }
    }

    fn read_available(&mut self) -> Result<bool, PeerTransportError> {
        let mut remaining_buffer = MAX_READ_BUFFER_SIZE.saturating_sub(self.read_buffer.len());

        if remaining_buffer == 0 {
            return Ok(false);
        }

        let mut budget = MAX_READ_PER_POLL;
        let mut read_any = false;
        let mut scratch = [0u8; READ_CHUNK_SIZE];

        while remaining_buffer > 0 && budget > 0 {
            let limit = scratch.len().min(remaining_buffer).min(budget);

            match self.stream.read(&mut scratch[..limit]) {
                Ok(0) => {
                    return Err(PeerTransportError::Io(
                        "connection closed by peer".to_string(),
                    ));
                }
                Ok(read) => {
                    self.read_buffer
                        .extend(scratch[..read].iter().copied());
                    remaining_buffer -= read;
                    budget -= read;
                    read_any = true;
                }
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error)
                    if error.kind() == io::ErrorKind::WouldBlock
                        || error.kind() == io::ErrorKind::TimedOut =>
                {
                    break;
                }
                Err(error) => return Err(error.into()),
            }
        }

        Ok(read_any)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use std::time::{Duration, Instant};

    use crate::network::ORVEX_PROTOCOL_VERSION;

    fn version(nonce: u64) -> PeerVersion {
        PeerVersion {
            protocol_version: ORVEX_PROTOCOL_VERSION,
            services: 1,
            timestamp: 1_800_000_000,
            nonce,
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
    fn nonblocking_handshake_handles_partial_and_coalesced_frames() {
        let (server, mut client) = stream_pair();
        client
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();

        let mut peer = PeerConnection::from_stream(server, version(1)).unwrap();

        assert!(!peer.poll_handshake().unwrap());

        let received_version = NetworkMessage::decode(&mut client).unwrap();
        assert_eq!(received_version.command, MessageCommand::Version);

        let remote_version = NetworkMessage::new(
            MessageCommand::Version,
            version(2).encode().unwrap(),
        )
        .unwrap();
        let remote_verack = NetworkMessage::new(MessageCommand::Verack, Vec::new()).unwrap();
        let mut bytes = remote_version.encode().unwrap();
        bytes.extend_from_slice(&remote_verack.encode().unwrap());

        // Deliver only a partial frame header first.
        client.write_all(&bytes[..10]).unwrap();
        let start = Instant::now();
        assert!(!peer.poll_handshake().unwrap());
        assert!(start.elapsed() < Duration::from_millis(250));

        // Deliver the rest of both frames at once.
        client.write_all(&bytes[10..]).unwrap();
        assert!(peer.poll_handshake().unwrap());
        assert_eq!(peer.remote_version().nonce, 2);

        let received_verack = NetworkMessage::decode(&mut client).unwrap();
        assert_eq!(received_verack.command, MessageCommand::Verack);
        assert!(received_verack.payload.is_empty());
    }

    #[test]
    fn receive_buffers_partial_frames_and_handles_would_block() {
        let (server, mut client) = stream_pair();
        client
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();

        let mut peer = PeerConnection::from_stream(server, version(1)).unwrap();
        assert!(!peer.poll_handshake().unwrap());
        drop(NetworkMessage::decode(&mut client).unwrap());

        let remote_version = NetworkMessage::new(
            MessageCommand::Version,
            version(2).encode().unwrap(),
        )
        .unwrap();
        let remote_verack = NetworkMessage::new(MessageCommand::Verack, Vec::new()).unwrap();
        client.write_all(&remote_version.encode().unwrap()).unwrap();
        client.write_all(&remote_verack.encode().unwrap()).unwrap();
        assert!(peer.poll_handshake().unwrap());
        drop(NetworkMessage::decode(&mut client).unwrap());

        // No data available yet: WouldBlock must return Ok(None) immediately.
        let start = Instant::now();
        assert_eq!(peer.try_receive_message().unwrap(), None);
        assert!(start.elapsed() < Duration::from_millis(250));

        let ping = NetworkMessage::new(MessageCommand::Ping, b"buffered-ping".to_vec()).unwrap();
        let encoded = ping.encode().unwrap();

        client.write_all(&encoded[..7]).unwrap();
        assert_eq!(peer.try_receive_message().unwrap(), None);

        client.write_all(&encoded[7..]).unwrap();
        assert_eq!(peer.try_receive_message().unwrap(), Some(ping));
    }

    #[test]
    fn outgoing_messages_are_queued_and_flushed_without_blocking() {
        let (server, mut client) = stream_pair();
        client
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let mut peer = PeerConnection::from_stream(server, version(1)).unwrap();

        let pong = NetworkMessage::new(MessageCommand::Pong, vec![7u8; 1024]).unwrap();
        peer.queue_message(&pong).unwrap();
        assert!(peer.pending_write_bytes() >= 1024);

        let start = Instant::now();
        assert!(peer.flush_writes().unwrap());
        assert!(start.elapsed() < Duration::from_millis(250));

        let received = NetworkMessage::decode(&mut client).unwrap();
        assert_eq!(received.command, MessageCommand::Version);

        let received = NetworkMessage::decode(&mut client).unwrap();
        assert_eq!(received, pong);
    }
}
