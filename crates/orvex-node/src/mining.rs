use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;

use orvex_block::{Block, BlockHeader};
use orvex_consensus::{ConsensusError, decode_compact_target, validate_header};

const MAX_FUTURE_BLOCK_TIME: u64 = 2 * 60 * 60;
const STOP_CHECK_INTERVAL: u64 = 16_384;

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

/// Resolves a requested thread count: `0` auto-detects all available CPU cores.
pub fn resolve_thread_count(threads: usize) -> usize {
    if threads == 0 {
        std::thread::available_parallelism()
            .map(std::num::NonZeroUsize::get)
            .unwrap_or(1)
    } else {
        threads
    }
}

fn validate_mining_inputs(
    block: &Block,
    median_time_past: u32,
    current_time: u64,
    pow_limit_bits: u32,
) -> Result<([u8; 32], u64), MiningError> {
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
    Ok((target, available))
}

fn search_single(
    mut block: Block,
    target: &[u8; 32],
    attempts: u64,
    median_time_past: u32,
    current_time: u64,
    pow_limit_bits: u32,
) -> Result<Block, MiningError> {
    let first_nonce = block.header.nonce;

    for offset in 0..attempts {
        let nonce = u64::from(first_nonce) + offset;
        block.header.nonce = nonce as u32;

        if hash_meets_target(&block.header, target) {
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

/// Search for a valid proof of work starting at the block's current nonce.
///
/// `max_attempts` limits the number of nonce values tested.
/// The candidate block must already contain its transactions and Merkle root.
pub fn mine_block_with_start_nonce(
    block: Block,
    median_time_past: u32,
    current_time: u64,
    pow_limit_bits: u32,
    max_attempts: u64,
) -> Result<Block, MiningError> {
    let (target, available) = validate_mining_inputs(
        &block,
        median_time_past,
        current_time,
        pow_limit_bits,
    )?;
    let attempts = max_attempts.min(available);

    search_single(
        block,
        &target,
        attempts,
        median_time_past,
        current_time,
        pow_limit_bits,
    )
}

/// Single-threaded proof-of-work search.
pub fn mine_block(
    block: Block,
    median_time_past: u32,
    current_time: u64,
    pow_limit_bits: u32,
    max_attempts: u64,
) -> Result<Block, MiningError> {
    mine_block_with_start_nonce(
        block,
        median_time_past,
        current_time,
        pow_limit_bits,
        max_attempts,
    )
}

/// Multi-threaded proof-of-work search.
///
/// `threads` of `1` preserves single-threaded behavior, while `0` uses all
/// available CPU cores. Work is split into disjoint nonce ranges across
/// workers that share an atomic stop flag checked every 16,384 hashes.
pub fn mine_block_with_threads(
    block: Block,
    median_time_past: u32,
    current_time: u64,
    pow_limit_bits: u32,
    max_attempts: u64,
    threads: usize,
) -> Result<Block, MiningError> {
    let (target, available) = validate_mining_inputs(
        &block,
        median_time_past,
        current_time,
        pow_limit_bits,
    )?;
    let attempts = max_attempts.min(available);

    if attempts == 0 {
        return Err(MiningError::NonceExhausted);
    }

    let resolved_threads = resolve_thread_count(threads);
    let worker_count = resolved_threads.min(
        usize::try_from(attempts)
            .unwrap_or(usize::MAX),
    );

    if worker_count <= 1 {
        return search_single(
            block,
            &target,
            attempts,
            median_time_past,
            current_time,
            pow_limit_bits,
        );
    }

    let first_nonce = u64::from(block.header.nonce);
    let base_header = block.header.clone();
    let stop = AtomicBool::new(false);
    let (sender, receiver) = mpsc::channel::<u32>();
    let chunk = attempts.div_ceil(worker_count as u64);

    std::thread::scope(|scope| {
        for worker in 0..worker_count {
            let start = worker as u64 * chunk;

            if start >= attempts {
                break;
            }

            let end = start.saturating_add(chunk).min(attempts);
            let stop = &stop;
            let sender = sender.clone();
            let mut header = base_header.clone();

            scope.spawn(move || {
                let mut offset = start;

                while offset < end {
                    if offset.is_multiple_of(STOP_CHECK_INTERVAL)
                        && stop.load(Ordering::Relaxed)
                    {
                        return;
                    }

                    let nonce = first_nonce + offset;
                    header.nonce = nonce as u32;

                    if hash_meets_target(&header, &target) {
                        stop.store(true, Ordering::Relaxed);
                        let _ = sender.send(nonce as u32);
                        return;
                    }

                    offset += 1;
                }
            });
        }
    });

    let Some(nonce) = receiver.try_recv().ok() else {
        return Err(MiningError::NonceExhausted);
    };

    let mut block = block;
    block.header.nonce = nonce;
    validate_header(
        &block.header,
        block.header.previous_block_hash,
        block.header.difficulty_bits,
        median_time_past,
        current_time,
        pow_limit_bits,
    )
    .map_err(MiningError::Consensus)?;

    Ok(block)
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

    #[test]
    fn multi_threaded_mining_finds_valid_blocks() {
        for threads in [0usize, 1, 2, 4] {
            let block = mine_block_with_threads(
                sample_block(0x207fffff),
                999,
                1_000,
                0x207fffff,
                10_000,
                threads,
            )
            .unwrap();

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
    }

    #[test]
    fn multi_threaded_mining_reports_exhausted_attempts() {
        let result = mine_block_with_threads(
            sample_block(0x207fffff),
            999,
            1_000,
            0x207fffff,
            0,
            4,
        );

        assert_eq!(result, Err(MiningError::NonceExhausted));
    }

    #[test]
    fn thread_count_zero_auto_detects_at_least_one_core() {
        assert!(resolve_thread_count(0) >= 1);
        assert_eq!(resolve_thread_count(3), 3);
    }
}
