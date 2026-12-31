use std::collections::HashMap;

use num_bigint::BigUint;
use orvex_block::BlockHeader;
use orvex_consensus::{
    ConsensusError, DIFFICULTY_INTERVAL, DifficultyError, calculate_next_work_required,
    decode_compact_target, validate_header,
};
use orvex_primitives::{Hash256, Height};

pub const MAX_SIDE_BRANCH_HEADERS: usize = 2_000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NodeError {
    UnexpectedHeight { expected: Height, actual: Height },
    PreviousHashMismatch,
    NoPreviousHeader,
    MissingHistory,
    DuplicateHeader,
    HeightOverflow,
    Difficulty(DifficultyError),
    DifficultyBitsMismatch { expected: u32, actual: u32 },
    Consensus(ConsensusError),
    SideBranchLimitReached,
}

#[derive(Debug, Clone)]
struct HeaderNode {
    header: BlockHeader,
    height: Height,
    cumulative_work: BigUint,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeaderInsert {
    pub hash: Hash256,
    pub height: Height,
    pub extended_active_tip: bool,
    pub reorged: bool,
}

/// Returns the proof-of-work contribution of a block with `difficulty_bits`.
/// This is the standard `2^256 / (target + 1)` measure.
pub fn block_work(difficulty_bits: u32) -> Option<BigUint> {
    let target = decode_compact_target(difficulty_bits)?;
    let target = BigUint::from_bytes_be(&target);
    Some((BigUint::from(1u8) << 256usize) / (target + BigUint::from(1u8)))
}

#[derive(Debug, Clone)]
pub struct HeaderIndex {
    nodes: HashMap<Hash256, HeaderNode>,
    active_chain: Vec<Hash256>,
    genesis_hash: Hash256,
    pow_limit_bits: u32,
}

impl HeaderIndex {
    pub fn new(genesis: BlockHeader, pow_limit_bits: u32) -> Self {
        let genesis_hash = genesis.hash();
        let cumulative_work = block_work(genesis.difficulty_bits)
            .expect("genesis difficulty bits must encode a valid target");

        let mut nodes = HashMap::new();
        nodes.insert(
            genesis_hash,
            HeaderNode {
                header: genesis,
                height: 0,
                cumulative_work,
            },
        );

        Self {
            nodes,
            active_chain: vec![genesis_hash],
            genesis_hash,
            pow_limit_bits,
        }
    }

    pub fn height(&self) -> Height {
        self.active_chain.len() as Height - 1
    }

    pub fn header_at(&self, height: Height) -> Option<&BlockHeader> {
        self.hash_at(height)
            .and_then(|hash| self.nodes.get(&hash))
            .map(|node| &node.header)
    }

    pub fn hash_at(&self, height: Height) -> Option<Hash256> {
        self.active_chain.get(height as usize).copied()
    }

    pub fn tip_hash(&self) -> Hash256 {
        *self
            .active_chain
            .last()
            .expect("header index always contains genesis")
    }

    pub fn contains_header(&self, hash: &Hash256) -> bool {
        self.nodes.contains_key(hash)
    }

    pub fn header_by_hash(&self, hash: &Hash256) -> Option<&BlockHeader> {
        self.nodes.get(hash).map(|node| &node.header)
    }

    pub fn height_of(&self, hash: &Hash256) -> Option<Height> {
        self.nodes.get(hash).map(|node| node.height)
    }

    pub fn cumulative_work(&self) -> &BigUint {
        &self
            .nodes
            .get(&self.tip_hash())
            .expect("tip exists")
            .cumulative_work
    }

    pub fn cumulative_work_for_hash(&self, hash: &Hash256) -> Option<&BigUint> {
        self.nodes.get(hash).map(|node| &node.cumulative_work)
    }

    /// Returns the hash path from genesis through `hash`, inclusive.
    pub fn path_to_hash(&self, hash: &Hash256) -> Option<Vec<Hash256>> {
        let mut path = Vec::new();
        let mut current_hash = *hash;

        loop {
            let node = self.nodes.get(&current_hash)?;
            path.push(current_hash);

            if current_hash == self.genesis_hash {
                break;
            }

            current_hash = node.header.previous_block_hash;
        }

        path.reverse();
        Some(path)
    }

    /// Validates a header against the current header tree without mutating it.
    pub fn validate_insert_header(
        &self,
        header: &BlockHeader,
        current_time: u64,
    ) -> Result<HeaderInsert, NodeError> {
        let hash = header.hash();

        if self.nodes.contains_key(&hash) {
            return Err(NodeError::DuplicateHeader);
        }

        let parent_hash = header.previous_block_hash;
        let parent = self
            .nodes
            .get(&parent_hash)
            .ok_or(NodeError::PreviousHashMismatch)?;
        let candidate_height = parent
            .height
            .checked_add(1)
            .ok_or(NodeError::HeightOverflow)?;
        let parent_work = parent.cumulative_work.clone();

        let expected_bits =
            self.expected_difficulty_bits_for_parent(&parent_hash, candidate_height)?;

        if header.difficulty_bits != expected_bits {
            return Err(NodeError::DifficultyBitsMismatch {
                expected: expected_bits,
                actual: header.difficulty_bits,
            });
        }

        let median_time_past = self.median_time_past_at(&parent_hash)?;

        validate_header(
            header,
            parent_hash,
            expected_bits,
            median_time_past,
            current_time,
            self.pow_limit_bits,
        )
        .map_err(NodeError::Consensus)?;

        let work = block_work(header.difficulty_bits)
            .ok_or(NodeError::Consensus(ConsensusError::InvalidDifficulty))?;
        let cumulative_work = parent_work + work;
        let old_tip = self.tip_hash();
        let old_tip_work = self
            .nodes
            .get(&old_tip)
            .expect("active tip exists")
            .cumulative_work
            .clone();

        let extended_active_tip = parent_hash == old_tip;
        let reorged = !extended_active_tip && cumulative_work > old_tip_work;

        let side_headers_after = if extended_active_tip {
            self.nodes.len() - self.active_chain.len()
        } else if reorged {
            (self.nodes.len() + 1).saturating_sub(candidate_height as usize + 1)
        } else {
            self.nodes.len() - self.active_chain.len() + 1
        };

        if side_headers_after > MAX_SIDE_BRANCH_HEADERS {
            return Err(NodeError::SideBranchLimitReached);
        }

        Ok(HeaderInsert {
            hash,
            height: candidate_height,
            extended_active_tip,
            reorged,
        })
    }

    /// Commits a header that has already passed `validate_insert_header`.
    pub(crate) fn commit_insert_header(
        &mut self,
        header: BlockHeader,
        insertion: HeaderInsert,
    ) -> Result<(), NodeError> {
        if self.nodes.contains_key(&insertion.hash) {
            return Err(NodeError::DuplicateHeader);
        }

        let parent_work = self
            .nodes
            .get(&header.previous_block_hash)
            .ok_or(NodeError::PreviousHashMismatch)?
            .cumulative_work
            .clone();
        let work = block_work(header.difficulty_bits)
            .ok_or(NodeError::Consensus(ConsensusError::InvalidDifficulty))?;

        self.nodes.insert(
            insertion.hash,
            HeaderNode {
                header,
                height: insertion.height,
                cumulative_work: parent_work + work,
            },
        );

        if insertion.extended_active_tip {
            self.active_chain.push(insertion.hash);
        } else if insertion.reorged {
            self.active_chain = self
                .path_to_hash(&insertion.hash)
                .ok_or(NodeError::PreviousHashMismatch)?;
        }

        Ok(())
    }

    /// Validates and inserts a header anywhere in the known header tree. The
    /// active chain switches automatically only when the new branch has
    /// strictly greater cumulative proof-of-work.
    pub fn insert_header(
        &mut self,
        header: BlockHeader,
        current_time: u64,
    ) -> Result<HeaderInsert, NodeError> {
        let insertion = self.validate_insert_header(&header, current_time)?;
        self.commit_insert_header(header, insertion.clone())?;
        Ok(insertion)
    }

    pub fn append(&mut self, header: BlockHeader, current_time: u64) -> Result<Height, NodeError> {
        self.insert_header(header, current_time)
            .map(|inserted| inserted.height)
    }

    pub fn median_time_past(&self) -> Result<u32, NodeError> {
        self.median_time_past_at(&self.tip_hash())
    }

    fn median_time_past_at(&self, tip_hash: &Hash256) -> Result<u32, NodeError> {
        let mut current = self
            .nodes
            .get(tip_hash)
            .ok_or(NodeError::NoPreviousHeader)?;
        let mut timestamps = Vec::with_capacity(11);

        for _ in 0..11 {
            timestamps.push(current.header.timestamp);

            if current.height == 0 {
                break;
            }

            current = self
                .nodes
                .get(&current.header.previous_block_hash)
                .ok_or(NodeError::MissingHistory)?;
        }

        timestamps.sort_unstable();
        Ok(timestamps[timestamps.len() / 2])
    }

    pub fn expected_difficulty_bits(
        &self,
        next_height: Height,
        pow_limit_bits: u32,
    ) -> Result<u32, NodeError> {
        let expected_height = self.active_chain.len() as Height;

        if next_height != expected_height {
            return Err(NodeError::UnexpectedHeight {
                expected: expected_height,
                actual: next_height,
            });
        }

        if next_height == 0 {
            return Err(NodeError::NoPreviousHeader);
        }

        let parent_hash = self.tip_hash();

        if pow_limit_bits == self.pow_limit_bits {
            self.expected_difficulty_bits_for_parent(&parent_hash, next_height)
        } else {
            let parent = self
                .nodes
                .get(&parent_hash)
                .ok_or(NodeError::NoPreviousHeader)?;

            if !next_height.is_multiple_of(DIFFICULTY_INTERVAL) {
                return Ok(parent.header.difficulty_bits);
            }

            let first_height = next_height - DIFFICULTY_INTERVAL;
            let first = self
                .ancestor_at_height(&parent_hash, first_height)
                .ok_or(NodeError::MissingHistory)?;

            calculate_next_work_required(
                parent.header.difficulty_bits,
                u64::from(first.header.timestamp),
                u64::from(parent.header.timestamp),
                pow_limit_bits,
            )
            .map_err(NodeError::Difficulty)
        }
    }

    fn expected_difficulty_bits_for_parent(
        &self,
        parent_hash: &Hash256,
        next_height: Height,
    ) -> Result<u32, NodeError> {
        let parent = self
            .nodes
            .get(parent_hash)
            .ok_or(NodeError::PreviousHashMismatch)?;

        if !next_height.is_multiple_of(DIFFICULTY_INTERVAL) {
            return Ok(parent.header.difficulty_bits);
        }

        let first_height = next_height
            .checked_sub(DIFFICULTY_INTERVAL)
            .ok_or(NodeError::MissingHistory)?;
        let first = self
            .ancestor_at_height(parent_hash, first_height)
            .ok_or(NodeError::MissingHistory)?;

        calculate_next_work_required(
            parent.header.difficulty_bits,
            u64::from(first.header.timestamp),
            u64::from(parent.header.timestamp),
            self.pow_limit_bits,
        )
        .map_err(NodeError::Difficulty)
    }

    fn ancestor_at_height(&self, hash: &Hash256, target: Height) -> Option<&HeaderNode> {
        let mut current = self.nodes.get(hash)?;

        while current.height > target {
            current = self.nodes.get(&current.header.previous_block_hash)?;
        }

        (current.height == target).then_some(current)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use orvex_primitives::Hash256;

    const POW_LIMIT: u32 = 0x207fffff;

    fn make_header(previous: Hash256, timestamp: u32, bits: u32) -> BlockHeader {
        BlockHeader {
            version: 1,
            previous_block_hash: previous,
            merkle_root: Hash256::ZERO,
            timestamp,
            difficulty_bits: bits,
            nonce: 0,
        }
    }

    fn mine_header(mut header: BlockHeader, median_time: u32) -> BlockHeader {
        loop {
            match validate_header(
                &header,
                header.previous_block_hash,
                header.difficulty_bits,
                median_time,
                u64::from(header.timestamp),
                POW_LIMIT,
            ) {
                Ok(()) => return header,
                Err(ConsensusError::InvalidProofOfWork) => {
                    header.nonce = header.nonce.wrapping_add(1);
                }
                Err(error) => panic!("Unexpected mining validation error: {error:?}"),
            }
        }
    }

    fn build_index(step: u32) -> HeaderIndex {
        let genesis = make_header(Hash256::ZERO, 1_000, POW_LIMIT);
        let mut index = HeaderIndex::new(genesis, POW_LIMIT);

        for height in 1..DIFFICULTY_INTERVAL {
            let previous_hash = index.tip_hash();
            let timestamp = 1_000 + height as u32 * step;

            let header = mine_header(
                make_header(previous_hash, timestamp, POW_LIMIT),
                timestamp.saturating_sub(step),
            );

            index.append(header, u64::from(timestamp)).unwrap();
        }

        index
    }

    #[test]
    fn normal_height_keeps_previous_difficulty() {
        let index = HeaderIndex::new(make_header(Hash256::ZERO, 1_000, POW_LIMIT), POW_LIMIT);

        assert_eq!(
            index.expected_difficulty_bits(1, POW_LIMIT).unwrap(),
            POW_LIMIT
        );
    }

    #[test]
    fn rejects_header_with_wrong_previous_hash() {
        let mut index = HeaderIndex::new(make_header(Hash256::ZERO, 1_000, POW_LIMIT), POW_LIMIT);

        let wrong = make_header(Hash256::ZERO, 1_600, POW_LIMIT);

        assert_eq!(
            index.append(wrong, 1_600),
            Err(NodeError::PreviousHashMismatch)
        );
    }

    #[test]
    fn rejects_incorrect_difficulty() {
        let mut index = HeaderIndex::new(make_header(Hash256::ZERO, 1_000, POW_LIMIT), POW_LIMIT);

        let wrong_bits = 0x1f00ffff;
        let header = make_header(index.tip_hash(), 1_600, wrong_bits);

        assert!(matches!(
            index.append(header, 1_600),
            Err(NodeError::DifficultyBitsMismatch { .. })
        ));
    }

    #[test]
    fn accepts_correct_difficulty_and_valid_pow() {
        let mut index = HeaderIndex::new(make_header(Hash256::ZERO, 1_000, POW_LIMIT), POW_LIMIT);

        let header = mine_header(
            make_header(index.tip_hash(), 1_600, POW_LIMIT),
            1_000,
        );

        assert_eq!(index.append(header, 1_600), Ok(1));
    }

    #[test]
    fn rejects_timestamp_not_after_median() {
        let mut index = HeaderIndex::new(make_header(Hash256::ZERO, 1_000, POW_LIMIT), POW_LIMIT);

        let header = mine_header(make_header(index.tip_hash(), 1_000, POW_LIMIT), 999);

        assert!(matches!(
            index.append(header, 1_000),
            Err(NodeError::Consensus(
                ConsensusError::TimestampNotAfterMedian
            ))
        ));
    }

    #[test]
    fn rejects_timestamp_too_far_in_future() {
        let mut index = HeaderIndex::new(make_header(Hash256::ZERO, 1_000, POW_LIMIT), POW_LIMIT);

        let timestamp = 1_000 + 3 * 60 * 60;
        let header = mine_header(
            make_header(index.tip_hash(), timestamp, POW_LIMIT),
            1_000,
        );

        assert!(matches!(
            index.append(header, 1_000),
            Err(NodeError::Consensus(
                ConsensusError::TimestampTooFarInFuture
            ))
        ));
    }

    #[test]
    fn validate_insert_header_does_not_mutate_the_index() {
        let mut index = HeaderIndex::new(make_header(Hash256::ZERO, 1_000, POW_LIMIT), POW_LIMIT);
        let header = mine_header(make_header(index.tip_hash(), 1_600, POW_LIMIT), 1_000);

        let insertion = index.validate_insert_header(&header, 1_600).unwrap();
        assert_eq!(insertion.height, 1);
        assert_eq!(index.height(), 0);
        assert!(!index.contains_header(&insertion.hash));

        index
            .commit_insert_header(header, insertion.clone())
            .unwrap();
        assert_eq!(index.height(), 1);
        assert!(index.contains_header(&insertion.hash));
    }

    #[test]
    fn caps_retained_side_branch_headers() {
        let genesis = make_header(Hash256::ZERO, 1_000, POW_LIMIT);
        let genesis_hash = genesis.hash();
        let mut index = HeaderIndex::new(genesis, POW_LIMIT);

        let active = mine_header(make_header(genesis_hash, 1_001, POW_LIMIT), 1_000);
        index.append(active, 1_000_000).unwrap();

        for offset in 0..MAX_SIDE_BRANCH_HEADERS {
            let timestamp = 2_000 + u32::try_from(offset).unwrap();
            let side = mine_header(
                make_header(genesis_hash, timestamp, POW_LIMIT),
                1_000,
            );
            index.insert_header(side, 1_000_000).unwrap();
        }

        let extra = mine_header(
            make_header(
                genesis_hash,
                2_000 + u32::try_from(MAX_SIDE_BRANCH_HEADERS).unwrap(),
                POW_LIMIT,
            ),
            1_000,
        );
        assert_eq!(
            index.insert_header(extra, 1_000_000),
            Err(NodeError::SideBranchLimitReached)
        );
    }

    #[test]
    fn median_time_past_uses_previous_eleven_headers() {
        let mut index = HeaderIndex::new(make_header(Hash256::ZERO, 1_000, POW_LIMIT), POW_LIMIT);

        for height in 1..11 {
            let timestamp = 1_000 + height * 600;
            let previous_hash = index.tip_hash();

            let header = mine_header(
                make_header(previous_hash, timestamp, POW_LIMIT),
                timestamp - 600,
            );

            index.append(header, u64::from(timestamp)).unwrap();
        }

        assert_eq!(index.median_time_past().unwrap(), 4_000);
    }

    #[test]
    fn retarget_uses_historical_timestamps() {
        let index = build_index(600);

        let result = index
            .expected_difficulty_bits(DIFFICULTY_INTERVAL, POW_LIMIT)
            .unwrap();

        let first = index.header_at(0).unwrap();
        let last = index.header_at(DIFFICULTY_INTERVAL - 1).unwrap();

        let expected = calculate_next_work_required(
            last.difficulty_bits,
            u64::from(first.timestamp),
            u64::from(last.timestamp),
            POW_LIMIT,
        )
        .unwrap();

        assert_eq!(result, expected);
    }

    #[test]
    fn faster_blocks_produce_harder_next_difficulty() {
        let index = build_index(300);

        let result = index
            .expected_difficulty_bits(DIFFICULTY_INTERVAL, POW_LIMIT)
            .unwrap();

        let old_target = orvex_consensus::decode_compact_target(POW_LIMIT).unwrap();
        let new_target = orvex_consensus::decode_compact_target(result).unwrap();

        assert!(new_target < old_target);
    }
}

pub mod utxo;

pub mod storage;

pub mod block_store;

pub mod recovery;

pub mod runtime;

pub mod mining;

pub mod template;

pub mod mempool;

pub mod network;

pub mod peer;

pub mod peer_manager;

pub mod sync;

pub mod p2p_loop;

pub mod socks5;

pub use peer::PeerAddress;
pub use p2p_loop::{
    P2pEvent, default_seed_peers, is_onion_host, resolve_peer_addresses, resolve_peer_targets,
};
pub use socks5::{
    LOCAL_TOR_SOCKS5_ADDRESSES, detect_local_tor_socks5, parse_socks5_proxy_address,
};
