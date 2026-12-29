use std::collections::HashSet;

use orvex_primitives::Hash256;
use orvex_transaction::{DeserializationError, SerializationError, Transaction};
use sha2::{Digest, Sha256};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockHeader {
    pub version: u32,
    pub previous_block_hash: Hash256,
    pub merkle_root: Hash256,
    pub timestamp: u32,
    pub difficulty_bits: u32,
    pub nonce: u32,
}

impl BlockHeader {
    pub fn serialize(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(80);
        bytes.extend_from_slice(&self.version.to_le_bytes());
        bytes.extend_from_slice(self.previous_block_hash.as_bytes());
        bytes.extend_from_slice(self.merkle_root.as_bytes());
        bytes.extend_from_slice(&self.timestamp.to_le_bytes());
        bytes.extend_from_slice(&self.difficulty_bits.to_le_bytes());
        bytes.extend_from_slice(&self.nonce.to_le_bytes());
        bytes
    }

    pub fn hash(&self) -> Hash256 {
        double_sha256(&self.serialize())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Block {
    pub header: BlockHeader,
    pub transactions: Vec<Transaction>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BlockValidationError {
    EmptyBlock,
    MerkleRootMismatch,
    TransactionSerializationError,
    DuplicateTransaction,
}

impl Block {
    pub fn new(
        version: u32,
        previous_block_hash: Hash256,
        timestamp: u32,
        difficulty_bits: u32,
        nonce: u32,
        transactions: Vec<Transaction>,
    ) -> Result<Self, SerializationError> {
        let merkle_root = calculate_merkle_root(&transactions)?;

        Ok(Self {
            header: BlockHeader {
                version,
                previous_block_hash,
                merkle_root,
                timestamp,
                difficulty_bits,
                nonce,
            },
            transactions,
        })
    }

    pub fn hash(&self) -> Hash256 {
        self.header.hash()
    }

    pub fn validate(&self) -> Result<(), BlockValidationError> {
        if self.transactions.is_empty() {
            return Err(BlockValidationError::EmptyBlock);
        }

        // Reject duplicate transaction IDs to prevent Merkle-tree duplication
        // attacks (CVE-2012-2459-style odd-layer mutations).
        let mut seen_txids = HashSet::with_capacity(self.transactions.len());

        for transaction in &self.transactions {
            let txid = transaction
                .txid()
                .map_err(|_| BlockValidationError::TransactionSerializationError)?;

            if !seen_txids.insert(txid) {
                return Err(BlockValidationError::DuplicateTransaction);
            }
        }

        let calculated_root = calculate_merkle_root(&self.transactions)
            .map_err(|_| BlockValidationError::TransactionSerializationError)?;

        if calculated_root != self.header.merkle_root {
            return Err(BlockValidationError::MerkleRootMismatch);
        }

        Ok(())
    }

    pub fn serialize(&self) -> Result<Vec<u8>, SerializationError> {
        let mut bytes = self.header.serialize();

        write_compact_size(self.transactions.len() as u64, &mut bytes);

        for transaction in &self.transactions {
            bytes.extend_from_slice(&transaction.serialize()?);
        }

        Ok(bytes)
    }
}

pub fn calculate_merkle_root(transactions: &[Transaction]) -> Result<Hash256, SerializationError> {
    if transactions.is_empty() {
        return Ok(Hash256::ZERO);
    }

    let mut layer: Vec<Hash256> = transactions
        .iter()
        .map(Transaction::txid)
        .collect::<Result<Vec<_>, _>>()?;

    while layer.len() > 1 {
        if layer.len() % 2 == 1 {
            let last = *layer.last().expect("non-empty Merkle layer");
            layer.push(last);
        }

        let mut next_layer = Vec::with_capacity(layer.len() / 2);

        for pair in layer.as_chunks::<2>().0 {
            let mut combined = Vec::with_capacity(64);
            combined.extend_from_slice(pair[0].as_bytes());
            combined.extend_from_slice(pair[1].as_bytes());

            next_layer.push(double_sha256(&combined));
        }

        layer = next_layer;
    }

    Ok(layer[0])
}

fn double_sha256(data: &[u8]) -> Hash256 {
    let first = Sha256::digest(data);
    let second = Sha256::digest(first);

    let mut result = [0u8; 32];
    result.copy_from_slice(&second);

    Hash256::from_bytes(result)
}

fn write_compact_size(value: u64, output: &mut Vec<u8>) {
    match value {
        0..=252 => output.push(value as u8),
        253..=65535 => {
            output.push(253);
            output.extend_from_slice(&(value as u16).to_le_bytes());
        }
        65536..=4294967295 => {
            output.push(254);
            output.extend_from_slice(&(value as u32).to_le_bytes());
        }
        _ => {
            output.push(255);
            output.extend_from_slice(&value.to_le_bytes());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use orvex_transaction::{Transaction, TxInput, TxOutput};

    fn sample_transaction(version: u32) -> Transaction {
        Transaction {
            version,
            inputs: vec![TxInput {
                previous_txid: Hash256::ZERO,
                previous_output_index: 0,
                unlocking_script: vec![1, 2, 3],
                sequence: u32::MAX,
            }],
            outputs: vec![TxOutput {
                amount: 100_000_000,
                locking_script: vec![0x51],
            }],
            lock_time: 0,
        }
    }

    fn sample_block(transactions: Vec<Transaction>) -> Block {
        Block::new(1, Hash256::ZERO, 100, 0x1d00ffff, 0, transactions).unwrap()
    }

    #[test]
    fn header_serialization_is_80_bytes() {
        let header = BlockHeader {
            version: 1,
            previous_block_hash: Hash256::ZERO,
            merkle_root: Hash256::ZERO,
            timestamp: 100,
            difficulty_bits: 0x1d00ffff,
            nonce: 42,
        };

        assert_eq!(header.serialize().len(), 80);
    }

    #[test]
    fn header_hash_is_deterministic() {
        let header = BlockHeader {
            version: 1,
            previous_block_hash: Hash256::ZERO,
            merkle_root: Hash256::ZERO,
            timestamp: 100,
            difficulty_bits: 0x1d00ffff,
            nonce: 42,
        };

        assert_eq!(header.hash(), header.hash());
    }

    #[test]
    fn empty_merkle_tree_returns_zero() {
        assert_eq!(calculate_merkle_root(&[]).unwrap(), Hash256::ZERO);
    }

    #[test]
    fn single_transaction_is_merkle_root() {
        let transaction = sample_transaction(1);
        let expected = transaction.txid().unwrap();

        assert_eq!(calculate_merkle_root(&[transaction]).unwrap(), expected);
    }

    #[test]
    fn merkle_root_changes_when_transaction_changes() {
        let first = sample_transaction(1);
        let second = sample_transaction(2);

        assert_ne!(
            calculate_merkle_root(&[first]).unwrap(),
            calculate_merkle_root(&[second]).unwrap()
        );
    }

    #[test]
    fn block_validates_correct_merkle_root() {
        let block = sample_block(vec![sample_transaction(1)]);
        assert_eq!(block.validate(), Ok(()));
    }

    #[test]
    fn block_rejects_incorrect_merkle_root() {
        let mut block = sample_block(vec![sample_transaction(1)]);
        block.header.merkle_root = Hash256::ZERO;

        assert_eq!(
            block.validate(),
            Err(BlockValidationError::MerkleRootMismatch)
        );
    }

    #[test]
    fn block_rejects_empty_transaction_list() {
        let block = sample_block(vec![]);

        assert_eq!(block.validate(), Err(BlockValidationError::EmptyBlock));
    }

    #[test]
    fn block_rejects_duplicate_transaction_ids() {
        let transaction = sample_transaction(1);
        let block = sample_block(vec![transaction.clone(), transaction]);

        assert_eq!(
            block.validate(),
            Err(BlockValidationError::DuplicateTransaction)
        );

        let encoded = block.serialize().unwrap();
        assert_eq!(
            Block::deserialize(&encoded),
            Err(BlockDeserializationError::DuplicateTransaction)
        );
    }

    #[test]
    fn block_serialization_contains_header_and_transaction() {
        let block = sample_block(vec![sample_transaction(1)]);
        let serialized = block.serialize().unwrap();

        assert!(serialized.len() > 80);
        assert_eq!(serialized[80], 1);
    }

    #[test]
    fn changing_nonce_changes_block_hash() {
        let mut block = sample_block(vec![sample_transaction(1)]);
        let original_hash = block.hash();

        block.header.nonce = 1;

        assert_ne!(original_hash, block.hash());
    }
}

// Strict decoder for the current prototype block encoding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BlockDeserializationError {
    UnexpectedEnd,
    NonCanonicalLength,
    LengthTooLarge,
    InvalidTransactionCount,
    Transaction(DeserializationError),
    TrailingBytes,
    InvalidMerkleRoot,
    DuplicateTransaction,
}

struct BlockReader<'a> {
    data: &'a [u8],
    position: usize,
}

impl<'a> BlockReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, position: 0 }
    }

    fn take(&mut self, length: usize) -> Result<&'a [u8], BlockDeserializationError> {
        let end = self
            .position
            .checked_add(length)
            .ok_or(BlockDeserializationError::LengthTooLarge)?;

        if end > self.data.len() {
            return Err(BlockDeserializationError::UnexpectedEnd);
        }

        let result = &self.data[self.position..end];
        self.position = end;
        Ok(result)
    }

    fn u32(&mut self) -> Result<u32, BlockDeserializationError> {
        let bytes: [u8; 4] = self
            .take(4)?
            .try_into()
            .map_err(|_| BlockDeserializationError::UnexpectedEnd)?;
        Ok(u32::from_le_bytes(bytes))
    }

    fn compact_size(&mut self) -> Result<u64, BlockDeserializationError> {
        let prefix = self.take(1)?[0];

        match prefix {
            value @ 0..=252 => Ok(u64::from(value)),
            253 => {
                let bytes: [u8; 2] = self
                    .take(2)?
                    .try_into()
                    .map_err(|_| BlockDeserializationError::UnexpectedEnd)?;
                let value = u16::from_le_bytes(bytes);
                if value < 253 {
                    return Err(BlockDeserializationError::NonCanonicalLength);
                }
                Ok(u64::from(value))
            }
            254 => {
                let bytes: [u8; 4] = self
                    .take(4)?
                    .try_into()
                    .map_err(|_| BlockDeserializationError::UnexpectedEnd)?;
                let value = u32::from_le_bytes(bytes);
                if value <= 0xFFFF {
                    return Err(BlockDeserializationError::NonCanonicalLength);
                }
                Ok(u64::from(value))
            }
            255 => {
                let bytes: [u8; 8] = self
                    .take(8)?
                    .try_into()
                    .map_err(|_| BlockDeserializationError::UnexpectedEnd)?;
                let value = u64::from_le_bytes(bytes);
                if value <= 0xFFFF_FFFF {
                    return Err(BlockDeserializationError::NonCanonicalLength);
                }
                Ok(value)
            }
        }
    }
}

impl Block {
    pub fn deserialize(data: &[u8]) -> Result<Self, BlockDeserializationError> {
        const MAX_BLOCK_SIZE: usize = 4_000_000;
        const MAX_TRANSACTIONS: usize = 100_000;

        if data.len() > MAX_BLOCK_SIZE {
            return Err(BlockDeserializationError::LengthTooLarge);
        }

        let mut reader = BlockReader::new(data);

        let version = reader.u32()?;

        let mut previous_hash = [0u8; 32];
        previous_hash.copy_from_slice(reader.take(32)?);

        let mut merkle_root = [0u8; 32];
        merkle_root.copy_from_slice(reader.take(32)?);

        let timestamp = reader.u32()?;
        let difficulty_bits = reader.u32()?;
        let nonce = reader.u32()?;

        let transaction_count = usize::try_from(reader.compact_size()?)
            .map_err(|_| BlockDeserializationError::LengthTooLarge)?;

        if transaction_count == 0 {
            return Err(BlockDeserializationError::InvalidTransactionCount);
        }

        if transaction_count > MAX_TRANSACTIONS {
            return Err(BlockDeserializationError::LengthTooLarge);
        }

        // Every transaction needs at least 10 bytes in this encoding.
        if transaction_count > reader.data.len().saturating_sub(reader.position) / 10 {
            return Err(BlockDeserializationError::UnexpectedEnd);
        }

        let mut transactions = Vec::with_capacity(transaction_count);

        for _ in 0..transaction_count {
            let remaining = &reader.data[reader.position..];
            let (transaction, consumed) = Transaction::deserialize_prefix(remaining)
                .map_err(BlockDeserializationError::Transaction)?;

            if consumed == 0 {
                return Err(BlockDeserializationError::UnexpectedEnd);
            }

            reader.position += consumed;
            transactions.push(transaction);
        }

        if reader.position != data.len() {
            return Err(BlockDeserializationError::TrailingBytes);
        }

        let block = Block {
            header: BlockHeader {
                version,
                previous_block_hash: Hash256::from_bytes(previous_hash),
                merkle_root: Hash256::from_bytes(merkle_root),
                timestamp,
                difficulty_bits,
                nonce,
            },
            transactions,
        };

        match block.validate() {
            Ok(()) => {}
            Err(BlockValidationError::DuplicateTransaction) => {
                return Err(BlockDeserializationError::DuplicateTransaction);
            }
            Err(_) => {
                return Err(BlockDeserializationError::InvalidMerkleRoot);
            }
        }

        Ok(block)
    }
}
#[cfg(test)]
mod block_deserialization_tests {
    use super::*;
    use orvex_transaction::{TxInput, TxOutput};

    fn sample_transaction(version: u32) -> Transaction {
        Transaction {
            version,
            inputs: vec![TxInput {
                previous_txid: Hash256::ZERO,
                previous_output_index: 0,
                unlocking_script: vec![1, 2, 3],
                sequence: u32::MAX,
            }],
            outputs: vec![TxOutput {
                amount: 100_000,
                locking_script: vec![0x51],
            }],
            lock_time: 0,
        }
    }

    fn sample_block() -> Block {
        Block::new(
            1,
            Hash256::ZERO,
            100,
            0x1d00ffff,
            42,
            vec![sample_transaction(1), sample_transaction(2)],
        )
        .unwrap()
    }

    #[test]
    fn block_round_trip_with_multiple_transactions() {
        let original = sample_block();
        let encoded = original.serialize().unwrap();
        let decoded = Block::deserialize(&encoded).unwrap();

        assert_eq!(decoded, original);
    }

    #[test]
    fn rejects_truncated_block() {
        let encoded = sample_block().serialize().unwrap();

        assert!(matches!(
            Block::deserialize(&encoded[..encoded.len() - 1]),
            Err(BlockDeserializationError::Transaction(_))
                | Err(BlockDeserializationError::UnexpectedEnd)
        ));
    }

    #[test]
    fn rejects_trailing_block_bytes() {
        let mut encoded = sample_block().serialize().unwrap();
        encoded.push(0);

        assert_eq!(
            Block::deserialize(&encoded),
            Err(BlockDeserializationError::TrailingBytes)
        );
    }

    #[test]
    fn rejects_noncanonical_transaction_count() {
        let mut encoded = sample_block().serialize().unwrap();

        // Replace the one-byte transaction count at offset 80.
        encoded.splice(80..81, [253, 2, 0]);

        assert_eq!(
            Block::deserialize(&encoded),
            Err(BlockDeserializationError::NonCanonicalLength)
        );
    }

    #[test]
    fn rejects_invalid_merkle_root() {
        let mut encoded = sample_block().serialize().unwrap();

        // The Merkle root occupies bytes 36 through 67.
        encoded[36] ^= 1;

        assert_eq!(
            Block::deserialize(&encoded),
            Err(BlockDeserializationError::InvalidMerkleRoot)
        );
    }

    #[test]
    fn rejects_oversized_block() {
        let encoded = vec![0u8; 4_000_001];

        assert_eq!(
            Block::deserialize(&encoded),
            Err(BlockDeserializationError::LengthTooLarge)
        );
    }
}
