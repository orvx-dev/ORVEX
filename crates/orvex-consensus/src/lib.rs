use num_bigint::BigUint;
use num_traits::Zero;
use orvex_block::{Block, BlockHeader};
use orvex_primitives::{Amount, Hash256, Height, subsidy_at_height};

const MAX_FUTURE_BLOCK_TIME: u64 = 2 * 60 * 60;

#[derive(Debug, Clone, Copy)]
pub struct ConsensusContext {
    pub height: Height,
    pub expected_previous_hash: Hash256,
    pub expected_difficulty_bits: u32,
    pub median_time_past: u32,
    pub current_time: u64,
    pub pow_limit_bits: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConsensusError {
    EmptyOrInvalidBlock,
    PreviousHashMismatch,
    TimestampNotAfterMedian,
    TimestampTooFarInFuture,
    InvalidDifficulty,
    DifficultyExceedsLimit,
    InvalidProofOfWork,
    DifficultyBitsMismatch,
}

pub fn block_subsidy(height: Height) -> Amount {
    subsidy_at_height(height)
}

// Validate a header against the expected chain state.
pub fn validate_header(
    header: &BlockHeader,
    expected_previous_hash: Hash256,
    expected_difficulty_bits: u32,
    median_time_past: u32,
    current_time: u64,
    pow_limit_bits: u32,
) -> Result<(), ConsensusError> {
    if header.previous_block_hash != expected_previous_hash {
        return Err(ConsensusError::PreviousHashMismatch);
    }

    if header.difficulty_bits != expected_difficulty_bits {
        return Err(ConsensusError::DifficultyBitsMismatch);
    }

    if header.timestamp <= median_time_past {
        return Err(ConsensusError::TimestampNotAfterMedian);
    }

    if u64::from(header.timestamp) > current_time.saturating_add(MAX_FUTURE_BLOCK_TIME) {
        return Err(ConsensusError::TimestampTooFarInFuture);
    }

    let target =
        decode_compact_target(header.difficulty_bits).ok_or(ConsensusError::InvalidDifficulty)?;

    let pow_limit =
        decode_compact_target(pow_limit_bits).ok_or(ConsensusError::InvalidDifficulty)?;

    if target > pow_limit {
        return Err(ConsensusError::DifficultyExceedsLimit);
    }

    if !hash_meets_target(&header.hash(), &target) {
        return Err(ConsensusError::InvalidProofOfWork);
    }

    Ok(())
}

pub fn validate_block(block: &Block, context: &ConsensusContext) -> Result<(), ConsensusError> {
    block
        .validate()
        .map_err(|_| ConsensusError::EmptyOrInvalidBlock)?;

    if block.header.previous_block_hash != context.expected_previous_hash {
        return Err(ConsensusError::PreviousHashMismatch);
    }

    if block.header.difficulty_bits != context.expected_difficulty_bits {
        return Err(ConsensusError::DifficultyBitsMismatch);
    }

    if block.header.timestamp <= context.median_time_past {
        return Err(ConsensusError::TimestampNotAfterMedian);
    }

    if block.header.timestamp as u64 > context.current_time.saturating_add(MAX_FUTURE_BLOCK_TIME) {
        return Err(ConsensusError::TimestampTooFarInFuture);
    }

    let target = decode_compact_target(block.header.difficulty_bits)
        .ok_or(ConsensusError::InvalidDifficulty)?;

    let pow_limit =
        decode_compact_target(context.pow_limit_bits).ok_or(ConsensusError::InvalidDifficulty)?;

    if target > pow_limit {
        return Err(ConsensusError::DifficultyExceedsLimit);
    }

    if !hash_meets_target(&block.hash(), &target) {
        return Err(ConsensusError::InvalidProofOfWork);
    }

    Ok(())
}

// Compact target decoding. The returned target is a big-endian 256-bit integer.
pub fn decode_compact_target(bits: u32) -> Option<[u8; 32]> {
    let size = (bits >> 24) as usize;
    let word = bits & 0x007fffff;

    let negative = (bits & 0x00800000) != 0 && word != 0;

    let overflow =
        word != 0 && (size > 34 || (word > 0xff && size > 33) || (word > 0xffff && size > 32));

    if negative || overflow || word == 0 {
        return None;
    }

    let mut target = [0u8; 32];

    if size <= 3 {
        let value = word >> (8 * (3 - size));
        let bytes = value.to_be_bytes();
        target[28..32].copy_from_slice(&bytes);
    } else {
        let start = 32usize.checked_sub(size)?;
        if start + 3 > 32 {
            return None;
        }

        let bytes = word.to_be_bytes();
        target[start..start + 3].copy_from_slice(&bytes[1..4]);
    }

    if target.iter().all(|byte| *byte == 0) {
        return None;
    }

    Some(target)
}

fn hash_meets_target(hash: &Hash256, target: &[u8; 32]) -> bool {
    // Hash256 stores SHA-256 digest bytes; PoW interprets them as little-endian.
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn genesis_has_no_subsidy() {
        assert_eq!(block_subsidy(0), 0);
    }

    #[test]
    fn first_mined_block_gets_fifty_coins() {
        assert_eq!(block_subsidy(1), 50 * 100_000_000);
    }

    #[test]
    fn halving_occurs_at_block_210000() {
        assert_eq!(block_subsidy(209_999), 50 * 100_000_000);
        assert_eq!(block_subsidy(210_000), 50 * 100_000_000);
        assert_eq!(block_subsidy(210_001), 25 * 100_000_000);
    }

    #[test]
    fn decodes_bitcoin_style_pow_limit() {
        let target = decode_compact_target(0x1d00ffff).unwrap();

        assert_eq!(target[0], 0);
        assert_eq!(target[3], 0);
        assert_eq!(target[4], 0xff);
        assert_eq!(target[5], 0xff);
    }

    #[test]
    fn rejects_negative_compact_target() {
        assert_eq!(decode_compact_target(0x1d80ffff), None);
    }

    #[test]
    fn rejects_zero_compact_target() {
        assert_eq!(decode_compact_target(0), None);
    }

    #[test]
    fn rejects_compact_target_that_decodes_to_zero() {
        assert_eq!(decode_compact_target(0x01000001), None);
    }

    #[test]
    fn rejects_overflowing_compact_target() {
        assert_eq!(decode_compact_target(0x23010000), None);
    }

    #[test]
    fn hash_comparison_accepts_zero_hash() {
        let target = [0xff; 32];
        assert!(hash_meets_target(&Hash256::ZERO, &target));
    }

    #[test]
    fn hash_comparison_rejects_hash_above_target() {
        let mut hash = [0xff; 32];
        hash[31] = 1;

        let target = [0u8; 32];

        assert!(!hash_meets_target(&Hash256::from_bytes(hash), &target));
    }

    fn sample_block_with_expected_bits(bits: u32) -> Block {
        use orvex_transaction::{Transaction, TxInput, TxOutput};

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
                locking_script: vec![2; 33],
            }],
            lock_time: 0,
        };

        let mut block =
            Block::new(1, Hash256::ZERO, 1_000, bits, 0, vec![transaction]).unwrap();

        loop {
            if validate_header(
                &block.header,
                Hash256::ZERO,
                bits,
                999,
                1_000,
                0x207fffff,
            )
            .is_ok()
            {
                return block;
            }

            block.header.nonce = block.header.nonce.wrapping_add(1);
        }
    }

    #[test]
    fn validate_block_enforces_expected_difficulty_bits() {
        const BITS: u32 = 0x207fffff;
        let block = sample_block_with_expected_bits(BITS);

        let valid_context = ConsensusContext {
            height: 1,
            expected_previous_hash: Hash256::ZERO,
            expected_difficulty_bits: BITS,
            median_time_past: 999,
            current_time: 1_000,
            pow_limit_bits: BITS,
        };
        assert_eq!(validate_block(&block, &valid_context), Ok(()));

        let mismatched_context = ConsensusContext {
            expected_difficulty_bits: 0x1f00ffff,
            ..valid_context
        };
        assert_eq!(
            validate_block(&block, &mismatched_context),
            Err(ConsensusError::DifficultyBitsMismatch)
        );
    }
}

// ORVEX difficulty adjustment parameters.
pub const TARGET_BLOCK_TIME: u64 = 600;
pub const DIFFICULTY_INTERVAL: u64 = 2_016;
pub const TARGET_TIMESPAN: u64 = TARGET_BLOCK_TIME * DIFFICULTY_INTERVAL;
pub const MIN_TIMESPAN: u64 = TARGET_TIMESPAN / 4;
pub const MAX_TIMESPAN: u64 = TARGET_TIMESPAN * 4;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DifficultyError {
    InvalidPreviousTarget,
    InvalidPowLimit,
}

/// Calculate the difficulty bits for the next retarget boundary.
///
/// Call at heights divisible by 2,016.
/// `first_timestamp` is from the block 2,016 blocks before the new block.
/// `last_timestamp` is from the immediately preceding block.
pub fn calculate_next_work_required(
    previous_bits: u32,
    first_timestamp: u64,
    last_timestamp: u64,
    pow_limit_bits: u32,
) -> Result<u32, DifficultyError> {
    let previous_target =
        decode_compact_target(previous_bits).ok_or(DifficultyError::InvalidPreviousTarget)?;

    let pow_limit =
        decode_compact_target(pow_limit_bits).ok_or(DifficultyError::InvalidPowLimit)?;

    let previous_target = BigUint::from_bytes_be(&previous_target);
    let pow_limit = BigUint::from_bytes_be(&pow_limit);

    if previous_target.is_zero() || pow_limit.is_zero() {
        return Err(DifficultyError::InvalidPreviousTarget);
    }

    let elapsed = last_timestamp.saturating_sub(first_timestamp);
    let elapsed = elapsed.clamp(MIN_TIMESPAN, MAX_TIMESPAN);

    let mut new_target = previous_target * BigUint::from(elapsed) / BigUint::from(TARGET_TIMESPAN);

    if new_target.is_zero() {
        new_target = BigUint::from(1u8);
    }

    if new_target > pow_limit {
        new_target = pow_limit;
    }

    Ok(encode_compact_target(&new_target))
}

/// Encode a positive 256-bit target in compact representation.
fn encode_compact_target(target: &BigUint) -> u32 {
    if target.is_zero() {
        return 0;
    }

    let bytes = target.to_bytes_be();
    let mut size = bytes.len();
    let mut mantissa: u32;

    if size <= 3 {
        mantissa = 0;
        for byte in &bytes {
            mantissa = (mantissa << 8) | u32::from(*byte);
        }
        mantissa <<= 8 * (3 - size);
    } else {
        mantissa = (u32::from(bytes[0]) << 16) | (u32::from(bytes[1]) << 8) | u32::from(bytes[2]);
    }

    if mantissa & 0x00800000 != 0 {
        mantissa >>= 8;
        size += 1;
    }

    ((size as u32) << 24) | (mantissa & 0x007fffff)
}

#[cfg(test)]
mod difficulty_tests {
    use super::*;

    const PREVIOUS_BITS: u32 = 0x1d00ffff;
    const HIGHER_LIMIT: u32 = 0x1e00ffff;

    fn target(bits: u32) -> BigUint {
        BigUint::from_bytes_be(&decode_compact_target(bits).unwrap())
    }

    #[test]
    fn normal_timespan_keeps_target_unchanged() {
        let result =
            calculate_next_work_required(PREVIOUS_BITS, 0, TARGET_TIMESPAN, HIGHER_LIMIT).unwrap();

        assert_eq!(result, PREVIOUS_BITS);
    }

    #[test]
    fn faster_blocks_reduce_target() {
        let result =
            calculate_next_work_required(PREVIOUS_BITS, 0, TARGET_TIMESPAN / 2, HIGHER_LIMIT)
                .unwrap();

        assert!(target(result) < target(PREVIOUS_BITS));
    }

    #[test]
    fn slower_blocks_increase_target() {
        let result =
            calculate_next_work_required(PREVIOUS_BITS, 0, TARGET_TIMESPAN * 2, HIGHER_LIMIT)
                .unwrap();

        assert!(target(result) > target(PREVIOUS_BITS));
    }

    #[test]
    fn slower_blocks_never_exceed_pow_limit() {
        let result =
            calculate_next_work_required(PREVIOUS_BITS, 0, TARGET_TIMESPAN * 100, PREVIOUS_BITS)
                .unwrap();

        assert_eq!(result, PREVIOUS_BITS);
    }
}
