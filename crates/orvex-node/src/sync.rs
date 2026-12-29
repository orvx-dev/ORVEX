use crate::network::{MessageCommand, NetworkMessage};
use orvex_block::Block;
use std::fmt;

pub const MAX_HEADERS_PER_MESSAGE: usize = 2_000;
pub const MAX_LOCATOR_HASHES: usize = 101;
pub const MAX_INVENTORY_ITEMS: usize = 50_000;
/// Strict per-request caps for GetData replies. Requesters should ask for at
/// most this many items so large syncs progress in bounded batches.
pub const MAX_GETDATA_BLOCK_RESPONSES: usize = 64;
pub const MAX_GETDATA_TRANSACTION_RESPONSES: usize = 500;

const MAX_SYNC_PAYLOAD: usize = 4 * 1024 * 1024;
const HEADER_SIZE: usize = 80;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SyncError {
    TruncatedPayload,
    TrailingBytes,
    NonCanonicalCount,
    TooManyItems,
    InvalidHeaderTransactionCount,
    InvalidInventoryType,
    PayloadTooLarge,
    Network,
    Block,
    Storage,
    Runtime,
    Transaction,
    UnexpectedCommand,
}

impl fmt::Display for SyncError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for SyncError {}

fn encode_compact_size(value: u64, output: &mut Vec<u8>) {
    match value {
        0..=252 => output.push(value as u8),
        253..=0xffff => {
            output.push(253);
            output.extend_from_slice(&(value as u16).to_le_bytes());
        }
        0x1_0000..=0xffff_ffff => {
            output.push(254);
            output.extend_from_slice(&(value as u32).to_le_bytes());
        }
        _ => {
            output.push(255);
            output.extend_from_slice(&value.to_le_bytes());
        }
    }
}

fn decode_compact_size(data: &[u8], position: &mut usize) -> Result<u64, SyncError> {
    let prefix = *data.get(*position).ok_or(SyncError::TruncatedPayload)?;
    *position += 1;

    let (value, minimum) = match prefix {
        0..=252 => (prefix as u64, 0),
        253 => {
            let bytes = take(data, position, 2)?;
            (u16::from_le_bytes(bytes.try_into().unwrap()) as u64, 253)
        }
        254 => {
            let bytes = take(data, position, 4)?;
            (
                u32::from_le_bytes(bytes.try_into().unwrap()) as u64,
                0x1_0000,
            )
        }
        255 => {
            let bytes = take(data, position, 8)?;
            (u64::from_le_bytes(bytes.try_into().unwrap()), 0x1_0000_0000)
        }
    };

    if value < minimum {
        return Err(SyncError::NonCanonicalCount);
    }

    Ok(value)
}

fn take<'a>(data: &'a [u8], position: &mut usize, length: usize) -> Result<&'a [u8], SyncError> {
    let end = position
        .checked_add(length)
        .ok_or(SyncError::TruncatedPayload)?;

    let result = data
        .get(*position..end)
        .ok_or(SyncError::TruncatedPayload)?;

    *position = end;
    Ok(result)
}

fn finish(data: &[u8], position: usize) -> Result<(), SyncError> {
    if position != data.len() {
        return Err(SyncError::TrailingBytes);
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GetHeadersPayload {
    pub protocol_version: u32,
    pub locator_hashes: Vec<[u8; 32]>,
    pub stop_hash: [u8; 32],
}

impl GetHeadersPayload {
    pub fn encode(&self) -> Result<Vec<u8>, SyncError> {
        if self.locator_hashes.len() > MAX_LOCATOR_HASHES {
            return Err(SyncError::TooManyItems);
        }

        let mut output = Vec::new();
        output.extend_from_slice(&self.protocol_version.to_le_bytes());

        encode_compact_size(self.locator_hashes.len() as u64, &mut output);

        for hash in &self.locator_hashes {
            output.extend_from_slice(hash);
        }

        output.extend_from_slice(&self.stop_hash);

        if output.len() > MAX_SYNC_PAYLOAD {
            return Err(SyncError::PayloadTooLarge);
        }

        Ok(output)
    }

    pub fn decode(data: &[u8]) -> Result<Self, SyncError> {
        if data.len() > MAX_SYNC_PAYLOAD {
            return Err(SyncError::PayloadTooLarge);
        }

        let mut position = 0;

        let version = take(data, &mut position, 4)?;
        let protocol_version = u32::from_le_bytes(version.try_into().unwrap());

        let count = decode_compact_size(data, &mut position)? as usize;
        if count > MAX_LOCATOR_HASHES {
            return Err(SyncError::TooManyItems);
        }

        let mut locator_hashes = Vec::with_capacity(count);

        for _ in 0..count {
            let bytes = take(data, &mut position, 32)?;
            locator_hashes.push(bytes.try_into().unwrap());
        }

        let stop_hash = take(data, &mut position, 32)?.try_into().unwrap();

        finish(data, position)?;

        Ok(Self {
            protocol_version,
            locator_hashes,
            stop_hash,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeadersPayload {
    pub headers: Vec<[u8; HEADER_SIZE]>,
}

impl HeadersPayload {
    pub fn encode(&self) -> Result<Vec<u8>, SyncError> {
        if self.headers.len() > MAX_HEADERS_PER_MESSAGE {
            return Err(SyncError::TooManyItems);
        }

        let mut output = Vec::with_capacity(9 + self.headers.len() * 81);
        encode_compact_size(self.headers.len() as u64, &mut output);

        for header in &self.headers {
            output.extend_from_slice(header);
            output.push(0);
        }

        if output.len() > MAX_SYNC_PAYLOAD {
            return Err(SyncError::PayloadTooLarge);
        }

        Ok(output)
    }

    pub fn decode(data: &[u8]) -> Result<Self, SyncError> {
        if data.len() > MAX_SYNC_PAYLOAD {
            return Err(SyncError::PayloadTooLarge);
        }

        let mut position = 0;
        let count = decode_compact_size(data, &mut position)? as usize;

        if count > MAX_HEADERS_PER_MESSAGE {
            return Err(SyncError::TooManyItems);
        }

        let mut headers = Vec::with_capacity(count);

        for _ in 0..count {
            let header = take(data, &mut position, HEADER_SIZE)?.try_into().unwrap();

            let transaction_count = decode_compact_size(data, &mut position)?;
            if transaction_count != 0 {
                return Err(SyncError::InvalidHeaderTransactionCount);
            }

            headers.push(header);
        }

        finish(data, position)?;

        Ok(Self { headers })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u32)]
pub enum InventoryType {
    Transaction = 1,
    Block = 2,
}

impl TryFrom<u32> for InventoryType {
    type Error = SyncError;

    fn try_from(value: u32) -> Result<Self, Self::Error> {
        match value {
            1 => Ok(Self::Transaction),
            2 => Ok(Self::Block),
            _ => Err(SyncError::InvalidInventoryType),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InventoryVector {
    pub item_type: InventoryType,
    pub hash: [u8; 32],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GetDataPayload {
    pub items: Vec<InventoryVector>,
}

impl GetDataPayload {
    pub fn encode(&self) -> Result<Vec<u8>, SyncError> {
        if self.items.len() > MAX_INVENTORY_ITEMS {
            return Err(SyncError::TooManyItems);
        }

        let mut output = Vec::with_capacity(9 + self.items.len() * 36);
        encode_compact_size(self.items.len() as u64, &mut output);

        for item in &self.items {
            output.extend_from_slice(&(item.item_type as u32).to_le_bytes());
            output.extend_from_slice(&item.hash);
        }

        if output.len() > MAX_SYNC_PAYLOAD {
            return Err(SyncError::PayloadTooLarge);
        }

        Ok(output)
    }

    pub fn decode(data: &[u8]) -> Result<Self, SyncError> {
        if data.len() > MAX_SYNC_PAYLOAD {
            return Err(SyncError::PayloadTooLarge);
        }

        let mut position = 0;
        let count = decode_compact_size(data, &mut position)? as usize;

        if count > MAX_INVENTORY_ITEMS {
            return Err(SyncError::TooManyItems);
        }

        let mut items = Vec::with_capacity(count);

        for _ in 0..count {
            let type_bytes = take(data, &mut position, 4)?;
            let raw_type = u32::from_le_bytes(type_bytes.try_into().unwrap());
            let item_type = InventoryType::try_from(raw_type)?;

            let hash = take(data, &mut position, 32)?.try_into().unwrap();

            items.push(InventoryVector { item_type, hash });
        }

        finish(data, position)?;

        Ok(Self { items })
    }
}

pub fn getheaders_message(payload: &GetHeadersPayload) -> Result<NetworkMessage, SyncError> {
    let bytes = payload.encode()?;
    NetworkMessage::new(MessageCommand::GetHeaders, bytes).map_err(|_| SyncError::Network)
}

pub fn decode_getheaders_message(message: &NetworkMessage) -> Result<GetHeadersPayload, SyncError> {
    if message.command != MessageCommand::GetHeaders {
        return Err(SyncError::UnexpectedCommand);
    }
    GetHeadersPayload::decode(&message.payload)
}

pub fn headers_message(payload: &HeadersPayload) -> Result<NetworkMessage, SyncError> {
    let bytes = payload.encode()?;
    NetworkMessage::new(MessageCommand::Headers, bytes).map_err(|_| SyncError::Network)
}

pub fn decode_headers_message(message: &NetworkMessage) -> Result<HeadersPayload, SyncError> {
    if message.command != MessageCommand::Headers {
        return Err(SyncError::UnexpectedCommand);
    }
    HeadersPayload::decode(&message.payload)
}

pub fn getdata_message(payload: &GetDataPayload) -> Result<NetworkMessage, SyncError> {
    let bytes = payload.encode()?;
    NetworkMessage::new(MessageCommand::GetData, bytes).map_err(|_| SyncError::Network)
}

pub fn decode_getdata_message(message: &NetworkMessage) -> Result<GetDataPayload, SyncError> {
    if message.command != MessageCommand::GetData {
        return Err(SyncError::UnexpectedCommand);
    }
    GetDataPayload::decode(&message.payload)
}

pub fn block_message(block: &Block) -> Result<NetworkMessage, SyncError> {
    let bytes = block.serialize().map_err(|_| SyncError::Block)?;

    NetworkMessage::new(MessageCommand::Block, bytes).map_err(|_| SyncError::Network)
}

pub fn decode_block_message(message: &NetworkMessage) -> Result<Block, SyncError> {
    if message.command != MessageCommand::Block {
        return Err(SyncError::UnexpectedCommand);
    }

    if message.payload.len() > MAX_SYNC_PAYLOAD {
        return Err(SyncError::PayloadTooLarge);
    }

    Block::deserialize(&message.payload).map_err(|_| SyncError::Block)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn getheaders_round_trip() {
        let payload = GetHeadersPayload {
            protocol_version: 1,
            locator_hashes: vec![[7; 32], [8; 32]],
            stop_hash: [9; 32],
        };

        assert_eq!(
            GetHeadersPayload::decode(&payload.encode().unwrap()).unwrap(),
            payload
        );
    }

    #[test]
    fn headers_round_trip() {
        let payload = HeadersPayload {
            headers: vec![[1; HEADER_SIZE], [2; HEADER_SIZE]],
        };

        assert_eq!(
            HeadersPayload::decode(&payload.encode().unwrap()).unwrap(),
            payload
        );
    }

    #[test]
    fn getdata_round_trip() {
        let payload = GetDataPayload {
            items: vec![
                InventoryVector {
                    item_type: InventoryType::Block,
                    hash: [3; 32],
                },
                InventoryVector {
                    item_type: InventoryType::Transaction,
                    hash: [4; 32],
                },
            ],
        };

        assert_eq!(
            GetDataPayload::decode(&payload.encode().unwrap()).unwrap(),
            payload
        );
    }

    #[test]
    fn rejects_noncanonical_count() {
        assert_eq!(
            GetDataPayload::decode(&[253, 1, 0]),
            Err(SyncError::NonCanonicalCount)
        );
    }

    #[test]
    fn rejects_unknown_inventory_type() {
        let mut bytes = vec![1];
        bytes.extend_from_slice(&99u32.to_le_bytes());
        bytes.extend_from_slice(&[0; 32]);

        assert_eq!(
            GetDataPayload::decode(&bytes),
            Err(SyncError::InvalidInventoryType)
        );
    }

    #[test]
    fn rejects_nonzero_header_transaction_count() {
        let mut bytes = vec![1];
        bytes.extend_from_slice(&[0; HEADER_SIZE]);
        bytes.push(1);

        assert_eq!(
            HeadersPayload::decode(&bytes),
            Err(SyncError::InvalidHeaderTransactionCount)
        );
    }

    #[test]
    fn rejects_trailing_bytes() {
        let mut bytes = GetDataPayload { items: Vec::new() }.encode().unwrap();

        bytes.push(0);

        assert_eq!(
            GetDataPayload::decode(&bytes),
            Err(SyncError::TrailingBytes)
        );
    }
}
