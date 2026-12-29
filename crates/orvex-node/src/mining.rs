use orvex_block::{Block, BlockHeader};
use orvex_consensus::{ConsensusError, decode_compact_target, validate_header};

const MAX_FUTURE_BLOCK_TIME: u64 = 2 * 60 * 60;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MiningError {
    InvalidBlock(String),
    InvalidDifficulty,
    DifficultyExceedsLimit,
    InvalidTimestamp,
    NonceExhausted,
    Consensus(ConsensusError),
}

fn hash_meets_target(header: &BlockHeader, target: &[u8; 32]) -> bool {
    let hash = header.hash();

    for (target_byte, hash_byte) in target.iter().zip(hash.as_bytes().iter().rev()) {
        if *hash_byte < *target_byte {
            return true;
        }

        if *hash_byte > *target_byte {
            return false;
        }
    }

    true
}

/// Search for a valid proof of work.
///
/// `max_attempts` limits the number of nonce values tested.
/// The candidate block must already contain its transactions and Merkle root.
pub fn mine_block(
    mut block: Block,
    median_time_past: u32,
    current_time: u64,
    pow_limit_bits: u32,
    max_attempts: u64,
) -> Result<Block, MiningError> {
    block
        .validate()
        .map_err(|error| MiningError::InvalidBlock(format!("{error:?}")))?;

    let target = decode_compact_target(block.header.difficulty_bits)
        .ok_or(MiningError::InvalidDifficulty)?;

    let pow_limit = decode_compact_target(pow_limit_bits).ok_or(MiningError::InvalidDifficulty)?;

    if target > pow_limit {
        return Err(MiningError::DifficultyExceedsLimit);
    }

    if block.header.timestamp <= median_time_past
        || u64::from(block.header.timestamp) > current_time.saturating_add(MAX_FUTURE_BLOCK_TIME)
    {
        return Err(MiningError::InvalidTimestamp);
    }

    let first_nonce = block.header.nonce;
    let available = u64::from(u32::MAX) - u64::from(first_nonce) + 1;
    let attempts = max_attempts.min(available);

    for offset in 0..attempts {
        let nonce = u64::from(first_nonce) + offset;
        block.header.nonce = nonce as u32;

        if hash_meets_target(&block.header, &target) {
            validate_header(
                &block.header,
                block.header.previous_block_hash,
                block.header.difficulty_bits,
                median_time_past,
                current_time,
                pow_limit_bits,
            )
            .map_err(MiningError::Consensus)?;

            return Ok(block);
        }
    }

    Err(MiningError::NonceExhausted)
}

#[cfg(test)]
mod tests {
    use super::*;
    use orvex_primitives::Hash256;
    use orvex_transaction::{Transaction, TxInput, TxOutput};

    fn sample_block(bits: u32) -> Block {
        let transaction = Transaction {
            version: 1,
            inputs: vec![TxInput {
                previous_txid: Hash256::ZERO,
                previous_output_index: u32::MAX,
                unlocking_script: vec![1],
                sequence: u32::MAX,
            }],
            outputs: vec![TxOutput {
                amount: 1,
                locking_script: vec![0x51],
            }],
            lock_time: 0,
        };

        Block::new(1, Hash256::ZERO, 1_000, bits, 0, vec![transaction]).unwrap()
    }

    #[test]
    fn mines_a_valid_block() {
        let block = mine_block(sample_block(0x207fffff), 999, 1_000, 0x207fffff, 10_000).unwrap();

        assert!(hash_meets_target(
            &block.header,
            &decode_compact_target(0x207fffff).unwrap()
        ));

        assert_eq!(
            validate_header(
                &block.header,
                Hash256::ZERO,
                0x207fffff,
                999,
                1_000,
                0x207fffff,
            ),
            Ok(())
        );
    }

    #[test]
    fn rejects_target_above_network_limit() {
        let result = mine_block(sample_block(0x207fffff), 999, 1_000, 0x1f00ffff, 100);

        assert_eq!(result, Err(MiningError::DifficultyExceedsLimit));
    }

    #[test]
    fn rejects_invalid_timestamp() {
        let result = mine_block(sample_block(0x207fffff), 1_000, 1_000, 0x207fffff, 100);

        assert_eq!(result, Err(MiningError::InvalidTimestamp));
    }

    #[test]
    fn reports_exhausted_nonce_attempts() {
        let result = mine_block(sample_block(0x207fffff), 999, 1_000, 0x207fffff, 0);

        assert_eq!(result, Err(MiningError::NonceExhausted));
    }
}
