use std::io::{self, Read, Write};

pub const NETWORK_MAGIC: [u8; 4] = *b"ORVX";
pub const MAX_MESSAGE_SIZE: usize = 4 * 1024 * 1024;
const COMMAND_SIZE: usize = 12;
const HEADER_SIZE: usize = 4 + COMMAND_SIZE + 4 + 4;
pub const MESSAGE_HEADER_SIZE: usize = HEADER_SIZE;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NetworkError {
    Io(String),
    InvalidMagic,
    InvalidCommand,
    InvalidPayloadLength,
    PayloadTooLarge,
    ChecksumMismatch,
}

impl From<io::Error> for NetworkError {
    fn from(error: io::Error) -> Self {
        Self::Io(error.to_string())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MessageCommand {
    Version,
    Verack,
    Ping,
    Pong,
    GetHeaders,
    Headers,
    GetData,
    Block,
    Transaction,
}

impl MessageCommand {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Version => "version",
            Self::Verack => "verack",
            Self::Ping => "ping",
            Self::Pong => "pong",
            Self::GetHeaders => "getheaders",
            Self::Headers => "headers",
            Self::GetData => "getdata",
            Self::Block => "block",
            Self::Transaction => "tx",
        }
    }

    pub fn parse(value: &str) -> Result<Self, NetworkError> {
        match value {
            "version" => Ok(Self::Version),
            "verack" => Ok(Self::Verack),
            "ping" => Ok(Self::Ping),
            "pong" => Ok(Self::Pong),
            "getheaders" => Ok(Self::GetHeaders),
            "headers" => Ok(Self::Headers),
            "getdata" => Ok(Self::GetData),
            "block" => Ok(Self::Block),
            "tx" => Ok(Self::Transaction),
            _ => Err(NetworkError::InvalidCommand),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetworkMessage {
    pub command: MessageCommand,
    pub payload: Vec<u8>,
}

impl NetworkMessage {
    pub fn new(command: MessageCommand, payload: Vec<u8>) -> Result<Self, NetworkError> {
        if payload.len() > MAX_MESSAGE_SIZE {
            return Err(NetworkError::PayloadTooLarge);
        }

        Ok(Self { command, payload })
    }

    pub fn encode(&self) -> Result<Vec<u8>, NetworkError> {
        if self.payload.len() > MAX_MESSAGE_SIZE {
            return Err(NetworkError::PayloadTooLarge);
        }

        let command = self.command.as_str().as_bytes();
        if command.is_empty() || command.len() > COMMAND_SIZE {
            return Err(NetworkError::InvalidCommand);
        }

        let mut frame = Vec::with_capacity(HEADER_SIZE + self.payload.len());

        frame.extend_from_slice(&NETWORK_MAGIC);

        let mut command_field = [0u8; COMMAND_SIZE];
        command_field[..command.len()].copy_from_slice(command);
        frame.extend_from_slice(&command_field);

        frame.extend_from_slice(&(self.payload.len() as u32).to_le_bytes());
        frame.extend_from_slice(&checksum(&self.payload).to_le_bytes());
        frame.extend_from_slice(&self.payload);

        Ok(frame)
    }

    pub fn decode<R: Read>(reader: &mut R) -> Result<Self, NetworkError> {
        let mut header = [0u8; HEADER_SIZE];
        reader.read_exact(&mut header)?;

        let (command, payload_length, expected_checksum) = parse_header(&header)?;

        let mut payload = vec![0u8; payload_length];
        reader.read_exact(&mut payload)?;

        if checksum(&payload) != expected_checksum {
            return Err(NetworkError::ChecksumMismatch);
        }

        Ok(Self { command, payload })
    }

    /// Parses one frame from `data` without consuming a partial frame.
    ///
    /// Returns `Ok(None)` when the complete frame has not arrived yet.
    pub fn decode_frame(data: &[u8]) -> Result<Option<(Self, usize)>, NetworkError> {
        if data.len() < HEADER_SIZE {
            return Ok(None);
        }

        let header: &[u8; HEADER_SIZE] = data[..HEADER_SIZE]
            .try_into()
            .map_err(|_| NetworkError::InvalidMagic)?;
        let (command, payload_length, expected_checksum) = parse_header(header)?;
        let frame_length = HEADER_SIZE
            .checked_add(payload_length)
            .ok_or(NetworkError::PayloadTooLarge)?;

        if data.len() < frame_length {
            return Ok(None);
        }

        let payload = data[HEADER_SIZE..frame_length].to_vec();

        if checksum(&payload) != expected_checksum {
            return Err(NetworkError::ChecksumMismatch);
        }

        Ok(Some((Self { command, payload }, frame_length)))
    }

    pub fn write_to<W: Write>(&self, writer: &mut W) -> Result<(), NetworkError> {
        writer.write_all(&self.encode()?)?;
        writer.flush()?;
        Ok(())
    }
}

fn parse_header(
    header: &[u8; HEADER_SIZE],
) -> Result<(MessageCommand, usize, u32), NetworkError> {
    if header[0..4] != NETWORK_MAGIC {
        return Err(NetworkError::InvalidMagic);
    }

    let command_bytes = &header[4..16];
    let command_end = command_bytes
        .iter()
        .position(|byte| *byte == 0)
        .unwrap_or(COMMAND_SIZE);

    if command_bytes[command_end..].iter().any(|byte| *byte != 0)
        || !command_bytes[..command_end]
            .iter()
            .all(|byte| byte.is_ascii_lowercase())
    {
        return Err(NetworkError::InvalidCommand);
    }

    let command_text = std::str::from_utf8(&command_bytes[..command_end])
        .map_err(|_| NetworkError::InvalidCommand)?;
    let command = MessageCommand::parse(command_text)?;

    let payload_length = u32::from_le_bytes(header[16..20].try_into().unwrap()) as usize;

    if payload_length > MAX_MESSAGE_SIZE {
        return Err(NetworkError::PayloadTooLarge);
    }

    let expected_checksum = u32::from_le_bytes(header[20..24].try_into().unwrap());
    Ok((command, payload_length, expected_checksum))
}

// FNV-1a detects accidental corruption; it is not a cryptographic
// authentication mechanism. Peer identity and message authentication
// require separate protocol mechanisms.
fn checksum(data: &[u8]) -> u32 {
    let mut hash = 0x811c9dc5u32;

    for byte in data {
        hash ^= *byte as u32;
        hash = hash.wrapping_mul(0x01000193);
    }

    hash
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn message_round_trip() {
        let message = NetworkMessage::new(MessageCommand::Ping, b"hello".to_vec()).unwrap();

        let encoded = message.encode().unwrap();
        let decoded = NetworkMessage::decode(&mut encoded.as_slice()).unwrap();

        assert_eq!(decoded, message);
    }

    #[test]
    fn rejects_wrong_network_magic() {
        let message = NetworkMessage::new(MessageCommand::Ping, vec![]).unwrap();
        let mut encoded = message.encode().unwrap();
        encoded[0] = b'X';

        assert_eq!(
            NetworkMessage::decode(&mut encoded.as_slice()),
            Err(NetworkError::InvalidMagic)
        );
    }

    #[test]
    fn rejects_unknown_command() {
        let mut encoded = NetworkMessage::new(MessageCommand::Ping, vec![])
            .unwrap()
            .encode()
            .unwrap();

        encoded[4..16].fill(0);
        encoded[4..8].copy_from_slice(b"fake");

        assert_eq!(
            NetworkMessage::decode(&mut encoded.as_slice()),
            Err(NetworkError::InvalidCommand)
        );
    }

    #[test]
    fn rejects_payload_checksum_mismatch() {
        let message = NetworkMessage::new(MessageCommand::Transaction, b"data".to_vec()).unwrap();

        let mut encoded = message.encode().unwrap();
        *encoded.last_mut().unwrap() ^= 0xff;

        assert_eq!(
            NetworkMessage::decode(&mut encoded.as_slice()),
            Err(NetworkError::ChecksumMismatch)
        );
    }

    #[test]
    fn rejects_oversized_payload_before_reading_it() {
        let mut header = Vec::new();
        header.extend_from_slice(&NETWORK_MAGIC);

        let mut command = [0u8; COMMAND_SIZE];
        command[..4].copy_from_slice(b"ping");
        header.extend_from_slice(&command);
        header.extend_from_slice(&((MAX_MESSAGE_SIZE as u32) + 1).to_le_bytes());
        header.extend_from_slice(&0u32.to_le_bytes());

        assert_eq!(
            NetworkMessage::decode(&mut header.as_slice()),
            Err(NetworkError::PayloadTooLarge)
        );
    }

    #[test]
    fn supports_all_declared_commands() {
        let commands = [
            MessageCommand::Version,
            MessageCommand::Verack,
            MessageCommand::Ping,
            MessageCommand::Pong,
            MessageCommand::GetHeaders,
            MessageCommand::Headers,
            MessageCommand::GetData,
            MessageCommand::Block,
            MessageCommand::Transaction,
        ];

        for command in commands {
            assert_eq!(MessageCommand::parse(command.as_str()).unwrap(), command);
        }
    }
}

pub const ORVEX_PROTOCOL_VERSION: u32 = 1;
pub const MIN_PEER_PROTOCOL_VERSION: u32 = 1;
pub const MAX_USER_AGENT_LENGTH: usize = 64;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerVersion {
    pub protocol_version: u32,
    pub services: u64,
    pub timestamp: i64,
    pub nonce: u64,
    pub start_height: u64,
    pub user_agent: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HandshakeError {
    InvalidPayload,
    InvalidUserAgent,
    IncompatibleVersion,
    SelfConnection,
    VersionNotSent,
    DuplicateVersion,
    VersionNotReceived,
    VerackNotSent,
    DuplicateVerack,
}

impl PeerVersion {
    pub fn encode(&self) -> Result<Vec<u8>, HandshakeError> {
        let agent = self.user_agent.as_bytes();

        if agent.len() > MAX_USER_AGENT_LENGTH || agent.contains(&0) {
            return Err(HandshakeError::InvalidUserAgent);
        }

        let mut payload = Vec::with_capacity(37 + agent.len());

        payload.extend_from_slice(&self.protocol_version.to_le_bytes());
        payload.extend_from_slice(&self.services.to_le_bytes());
        payload.extend_from_slice(&self.timestamp.to_le_bytes());
        payload.extend_from_slice(&self.nonce.to_le_bytes());
        payload.extend_from_slice(&self.start_height.to_le_bytes());
        payload.push(agent.len() as u8);
        payload.extend_from_slice(agent);

        Ok(payload)
    }

    pub fn decode(payload: &[u8]) -> Result<Self, HandshakeError> {
        if payload.len() < 37 {
            return Err(HandshakeError::InvalidPayload);
        }

        let protocol_version = u32::from_le_bytes(payload[0..4].try_into().unwrap());
        let services = u64::from_le_bytes(payload[4..12].try_into().unwrap());
        let timestamp = i64::from_le_bytes(payload[12..20].try_into().unwrap());
        let nonce = u64::from_le_bytes(payload[20..28].try_into().unwrap());
        let start_height = u64::from_le_bytes(payload[28..36].try_into().unwrap());

        let agent_length = payload[36] as usize;

        if agent_length > MAX_USER_AGENT_LENGTH || payload.len() != 37 + agent_length {
            return Err(HandshakeError::InvalidPayload);
        }

        let user_agent = std::str::from_utf8(&payload[37..])
            .map_err(|_| HandshakeError::InvalidUserAgent)?
            .to_owned();

        if user_agent.contains('\0') {
            return Err(HandshakeError::InvalidUserAgent);
        }

        Ok(Self {
            protocol_version,
            services,
            timestamp,
            nonce,
            start_height,
            user_agent,
        })
    }
}

#[derive(Debug, Clone)]
pub struct PeerHandshake {
    local: PeerVersion,
    remote: Option<PeerVersion>,
    version_sent: bool,
    verack_sent: bool,
    verack_received: bool,
}

impl PeerHandshake {
    pub fn new(local: PeerVersion) -> Self {
        Self {
            local,
            remote: None,
            version_sent: false,
            verack_sent: false,
            verack_received: false,
        }
    }

    pub fn mark_version_sent(&mut self) -> Result<(), HandshakeError> {
        if self.version_sent {
            return Err(HandshakeError::DuplicateVersion);
        }

        self.version_sent = true;
        Ok(())
    }

    pub fn receive_version(&mut self, remote: PeerVersion) -> Result<(), HandshakeError> {
        if !self.version_sent {
            return Err(HandshakeError::VersionNotSent);
        }

        if self.remote.is_some() {
            return Err(HandshakeError::DuplicateVersion);
        }

        if remote.protocol_version < MIN_PEER_PROTOCOL_VERSION {
            return Err(HandshakeError::IncompatibleVersion);
        }

        if remote.nonce == self.local.nonce {
            return Err(HandshakeError::SelfConnection);
        }

        if remote.user_agent.len() > MAX_USER_AGENT_LENGTH || remote.user_agent.contains('\0') {
            return Err(HandshakeError::InvalidUserAgent);
        }

        self.remote = Some(remote);
        Ok(())
    }

    pub fn mark_verack_sent(&mut self) -> Result<(), HandshakeError> {
        if self.remote.is_none() {
            return Err(HandshakeError::VersionNotReceived);
        }

        if self.verack_sent {
            return Err(HandshakeError::DuplicateVerack);
        }

        self.verack_sent = true;
        Ok(())
    }

    pub fn receive_verack(&mut self) -> Result<(), HandshakeError> {
        if self.remote.is_none() {
            return Err(HandshakeError::VersionNotReceived);
        }

        if !self.verack_sent {
            return Err(HandshakeError::VerackNotSent);
        }

        if self.verack_received {
            return Err(HandshakeError::DuplicateVerack);
        }

        self.verack_received = true;
        Ok(())
    }

    pub fn is_complete(&self) -> bool {
        self.version_sent && self.remote.is_some() && self.verack_sent && self.verack_received
    }

    pub fn remote_version(&self) -> Option<&PeerVersion> {
        self.remote.as_ref()
    }
}

#[cfg(test)]
mod handshake_tests {
    use super::*;

    fn version(nonce: u64) -> PeerVersion {
        PeerVersion {
            protocol_version: ORVEX_PROTOCOL_VERSION,
            services: 1,
            timestamp: 1_800_000_000,
            nonce,
            start_height: 100,
            user_agent: "/ORVEX:0.1.0/".to_owned(),
        }
    }

    #[test]
    fn peer_version_round_trip() {
        let original = version(12345);
        let decoded = PeerVersion::decode(&original.encode().unwrap()).unwrap();
        assert_eq!(decoded, original);
    }

    #[test]
    fn rejects_malformed_version_payload() {
        assert_eq!(
            PeerVersion::decode(&[1, 2, 3]),
            Err(HandshakeError::InvalidPayload)
        );
    }

    #[test]
    fn handshake_completes_in_correct_order() {
        let mut handshake = PeerHandshake::new(version(100));
        assert!(!handshake.is_complete());

        handshake.mark_version_sent().unwrap();
        handshake.receive_version(version(200)).unwrap();
        handshake.mark_verack_sent().unwrap();

        assert!(!handshake.is_complete());

        handshake.receive_verack().unwrap();
        assert!(handshake.is_complete());
    }

    #[test]
    fn rejects_self_connection() {
        let mut handshake = PeerHandshake::new(version(100));
        handshake.mark_version_sent().unwrap();

        assert_eq!(
            handshake.receive_version(version(100)),
            Err(HandshakeError::SelfConnection)
        );
    }

    #[test]
    fn rejects_old_protocol_version() {
        let mut handshake = PeerHandshake::new(version(100));
        handshake.mark_version_sent().unwrap();

        let mut remote = version(200);
        remote.protocol_version = 0;

        assert_eq!(
            handshake.receive_version(remote),
            Err(HandshakeError::IncompatibleVersion)
        );
    }

    #[test]
    fn rejects_verack_before_version() {
        let mut handshake = PeerHandshake::new(version(100));

        assert_eq!(
            handshake.mark_verack_sent(),
            Err(HandshakeError::VersionNotReceived)
        );
    }

    #[test]
    fn rejects_duplicate_version_message() {
        let mut handshake = PeerHandshake::new(version(100));
        handshake.mark_version_sent().unwrap();
        handshake.receive_version(version(200)).unwrap();

        assert_eq!(
            handshake.receive_version(version(300)),
            Err(HandshakeError::DuplicateVersion)
        );
    }
}
