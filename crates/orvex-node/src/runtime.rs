use std::collections::{HashMap, HashSet};
use std::path::Path;

use orvex_block::{Block, BlockHeader};
use orvex_genesis::ChainParams;
use orvex_primitives::{Amount, Hash256, Height, MAX_SUPPLY, NetworkId};
use orvex_transaction::Transaction;

use crate::HeaderIndex;
use crate::block_store::BlockStore;
use crate::mempool::{Mempool, MempoolError};
use crate::mining::mine_block_with_threads;
use crate::network::{MessageCommand, NetworkMessage, ORVEX_PROTOCOL_VERSION};
use crate::recovery::{RecoveryError, RecoveryState, recover_chain};
use crate::sync::{
    GetDataPayload, GetHeadersPayload, HeadersPayload, InventoryType, InventoryVector,
    MAX_GETDATA_BLOCK_RESPONSES, MAX_GETDATA_TRANSACTION_RESPONSES, SyncError, block_message,
    decode_block_message, decode_getdata_message, decode_getheaders_message,
    decode_headers_message, getdata_message, getheaders_message, headers_message,
};
use crate::utxo::{Balance, UtxoError, UtxoSet};

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SyncOutcome {
    /// Messages intended for the peer that sent the request.
    pub replies: Vec<NetworkMessage>,
    /// Newly accepted blocks/transactions that should be relayed to other peers.
    pub relay: Vec<NetworkMessage>,
}

/// A validated block template ready for proof-of-work search.
#[derive(Debug, Clone)]
pub struct MiningWork {
    pub block: Block,
    pub median_time_past: u32,
    pub pow_limit_bits: u32,
}

pub const MAX_REORG_DEPTH: Height = 100;
pub const MAX_SIDE_BRANCH_BLOCKS: usize = 256;
pub const MAX_PENDING_ADVERTISED_HEADERS: usize = 2_000;
pub const MAX_REQUESTED_BLOCKS: usize = 2_000;

pub struct NodeRuntime {
    store: BlockStore,
    headers: HeaderIndex,
    utxos: UtxoSet,
    mempool: Mempool,
    height: Height,
    processed_tip: Hash256,
    pow_limit_bits: u32,
    pending_advertised: HashMap<Hash256, BlockHeader>,
    requested_blocks: HashSet<Hash256>,
    blocks: HashMap<Hash256, Block>,
    side_blocks: HashSet<Hash256>,
}

fn common_prefix_len(left: &[Hash256], right: &[Hash256]) -> usize {
    left.iter()
        .zip(right.iter())
        .take_while(|(a, b)| a == b)
        .count()
}

fn decode_advertised_header(raw: &[u8; 80]) -> BlockHeader {
    BlockHeader {
        version: u32::from_le_bytes(raw[0..4].try_into().unwrap()),
        previous_block_hash: Hash256::from_bytes(raw[4..36].try_into().unwrap()),
        merkle_root: Hash256::from_bytes(raw[36..68].try_into().unwrap()),
        timestamp: u32::from_le_bytes(raw[68..72].try_into().unwrap()),
        difficulty_bits: u32::from_le_bytes(raw[72..76].try_into().unwrap()),
        nonce: u32::from_le_bytes(raw[76..80].try_into().unwrap()),
    }
}

impl NodeRuntime {
    pub fn start_network(
        data_directory: impl AsRef<Path>,
        network: NetworkId,
        current_time: u64,
    ) -> Result<Self, RecoveryError> {
        let params = ChainParams::for_network(network);
        let genesis = params.genesis_block();
        let store = BlockStore::new(data_directory.as_ref())?;

        if !store.contains(0) {
            store.write_block(0, &genesis)?;
        }

        Self::start(
            data_directory,
            &genesis,
            params.genesis_hash(),
            params.pow_limit_bits,
            current_time,
        )
    }

    pub fn start(
        data_directory: impl AsRef<Path>,
        trusted_genesis: &Block,
        expected_genesis_hash: Hash256,
        pow_limit_bits: u32,
        current_time: u64,
    ) -> Result<Self, RecoveryError> {
        let store = BlockStore::new(data_directory)?;

        let RecoveryState {
            headers,
            utxos,
            recovered_height,
        } = recover_chain(
            &store,
            trusted_genesis,
            expected_genesis_hash,
            pow_limit_bits,
            current_time,
        )?;

        let mut blocks = HashMap::new();

        for height in 0..=recovered_height {
            let expected_hash = headers.hash_at(height).ok_or_else(|| {
                RecoveryError::BlockHeightMismatch {
                    expected: height,
                    actual: headers.height(),
                }
            })?;
            let expected_header = headers.header_at(height).ok_or_else(|| {
                RecoveryError::BlockHeightMismatch {
                    expected: height,
                    actual: headers.height(),
                }
            })?;
            let block = store.read_block_checked(height, expected_hash)?;
            let block_hash = block.hash();

            if block_hash != expected_hash || block.header != *expected_header {
                return Err(RecoveryError::BlockHashMismatch {
                    height,
                    expected: expected_hash,
                    actual: block_hash,
                });
            }

            if headers.height_of(&block_hash) != Some(height) {
                return Err(RecoveryError::BlockHeightMismatch {
                    expected: height,
                    actual: headers.height_of(&block_hash).unwrap_or(u64::MAX),
                });
            }

            blocks.insert(block_hash, block);
        }

        let processed_tip = headers.tip_hash();

        Ok(Self {
            store,
            headers,
            utxos,
            mempool: Mempool::new(),
            height: recovered_height,
            processed_tip,
            pow_limit_bits,
            pending_advertised: HashMap::new(),
            requested_blocks: HashSet::new(),
            blocks,
            side_blocks: HashSet::new(),
        })
    }

    fn utxos_for_path(&self, path: &[Hash256]) -> Result<UtxoSet, RecoveryError> {
        let mut utxos = UtxoSet::new();

        for (index, hash) in path.iter().enumerate().skip(1) {
            let height = index as Height;
            let block = self.blocks.get(hash).ok_or_else(|| {
                RecoveryError::InvalidBlock(format!(
                    "missing block {hash:?} while replaying height {height}"
                ))
            })?;

            utxos
                .validate_and_apply_block(block, height)
                .map_err(|error| RecoveryError::UtxoValidation(format!("{error:?}")))?;
        }

        Ok(utxos)
    }

    /// Validates and connects a block. Blocks may extend either the active tip
    /// or a valid side branch; the active chain reorgs when a branch overtakes
    /// the current tip in cumulative proof-of-work. Side branches deeper than
    /// `MAX_REORG_DEPTH` are rejected to bound replay work.
    pub fn process_block(
        &mut self,
        block: Block,
        current_time: u64,
    ) -> Result<Height, RecoveryError> {
        block
            .validate()
            .map_err(|error| RecoveryError::InvalidBlock(format!("{error:?}")))?;

        let block_hash = block.hash();

        if let Some(existing_height) = self.headers.height_of(&block_hash)
            && self.blocks.contains_key(&block_hash)
        {
            return Ok(existing_height);
        }

        let processed_tip = self.processed_tip;
        let old_path = self
            .headers
            .path_to_hash(&processed_tip)
            .ok_or_else(|| RecoveryError::HeaderValidation("missing active tip".to_string()))?;
        let parent_hash = block.header.previous_block_hash;
        let parent_path = self
            .headers
            .path_to_hash(&parent_hash)
            .ok_or_else(|| {
                RecoveryError::HeaderValidation("missing parent header path".to_string())
            })?;

        let extends_processed_tip = parent_hash == processed_tip;
        let common = common_prefix_len(&old_path, &parent_path);

        if !extends_processed_tip {
            let fork_height = common.saturating_sub(1) as Height;
            let reorg_depth = self.height.saturating_sub(fork_height);

            if reorg_depth > MAX_REORG_DEPTH {
                return Err(RecoveryError::HeaderValidation(format!(
                    "side branch exceeds maximum reorg depth of {MAX_REORG_DEPTH} blocks"
                )));
            }
        }

        let existing_header_height = self.headers.height_of(&block_hash);
        let pending_insertion = if existing_header_height.is_some() {
            None
        } else {
            Some(
                self.headers
                    .validate_insert_header(&block.header, current_time)
                    .map_err(|error| {
                        RecoveryError::HeaderValidation(format!("{error:?}"))
                    })?,
            )
        };
        let block_height = match (existing_header_height, &pending_insertion) {
            (Some(height), _) => height,
            (None, Some(insertion)) => insertion.height,
            (None, None) => {
                return Err(RecoveryError::HeaderValidation(
                    "missing header validation result".to_string(),
                ));
            }
        };

        if block_height as usize != parent_path.len() {
            return Err(RecoveryError::HeaderValidation(
                "block height does not match parent path".to_string(),
            ));
        }

        let candidate_work = {
            let parent_work = self
                .headers
                .cumulative_work_for_hash(&parent_hash)
                .ok_or_else(|| {
                    RecoveryError::HeaderValidation("missing parent work".to_string())
                })?;
            let own_work = crate::block_work(block.header.difficulty_bits).ok_or_else(|| {
                RecoveryError::HeaderValidation("invalid block difficulty".to_string())
            })?;
            parent_work + own_work
        };
        let processed_tip_work = self
            .headers
            .cumulative_work_for_hash(&processed_tip)
            .cloned()
            .ok_or_else(|| {
                RecoveryError::HeaderValidation("missing processed tip work".to_string())
            })?;
        let reorgs_processed_chain = !extends_processed_tip && candidate_work > processed_tip_work;
        let active_changed = extends_processed_tip || reorgs_processed_chain;

        let mut new_active_path = None;
        if active_changed {
            let mut path = parent_path.clone();
            path.push(block_hash);
            new_active_path = Some(path);
        }

        let prospective_side_blocks = {
            let mut side = self.side_blocks.clone();
            if let Some(new_path) = &new_active_path {
                for hash in &old_path {
                    if !new_path.contains(hash) && self.blocks.contains_key(hash) {
                        side.insert(*hash);
                    }
                }
                for hash in new_path {
                    side.remove(hash);
                }
            } else {
                side.insert(block_hash);
            }
            side
        };
        if prospective_side_blocks.len() > MAX_SIDE_BRANCH_BLOCKS {
            return Err(RecoveryError::HeaderValidation(
                "side branch block limit reached".to_string(),
            ));
        }

        let mut parent_utxos = if extends_processed_tip {
            self.utxos.clone()
        } else {
            self.utxos_for_path(&parent_path)?
        };

        parent_utxos
            .validate_and_apply_block(&block, block_height)
            .map_err(|error| RecoveryError::UtxoValidation(format!("{error:?}")))?;

        // Persist the block object before touching the canonical chain files.
        self.store.write_block_object(&block)?;

        if extends_processed_tip {
            self.store.write_block(block_height, &block)?;
        } else if reorgs_processed_chain {
            let new_path = new_active_path.as_ref().ok_or_else(|| {
                RecoveryError::HeaderValidation("missing reorganization path".to_string())
            })?;
            let old_len = old_path.len();
            let new_len = new_path.len();
            let common = common_prefix_len(&old_path, new_path);

            // Ensure every winning-branch block exists in the content-addressed
            // object store before mutating any canonical height files.
            let mut replacements: Vec<(Height, &Block)> = Vec::new();

            for (index, hash) in new_path.iter().enumerate().take(new_len).skip(common) {
                let height = index as Height;
                let block_for_height = if index + 1 == new_len {
                    &block
                } else {
                    self.blocks.get(hash).ok_or_else(|| {
                        RecoveryError::InvalidBlock(format!(
                            "missing side-chain block at height {height}"
                        ))
                    })?
                };

                self.store.write_block_object(block_for_height)?;
                replacements.push((height, block_for_height));
            }

            // Snapshot every affected canonical height so that a failed write
            // can roll the directory back to the previous consistent chain.
            let affected_end = old_len.max(new_len);
            let mut snapshots: Vec<(Height, Option<Block>)> =
                Vec::with_capacity(affected_end.saturating_sub(common));

            for index in common..affected_end {
                let height = index as Height;
                let existing = if self.store.contains(height) {
                    Some(self.store.read_block(height)?)
                } else {
                    None
                };
                snapshots.push((height, existing));
            }

            let apply_result = (|| -> Result<(), RecoveryError> {
                for (height, block_for_height) in &replacements {
                    if self.store.contains(*height) {
                        self.store.replace_block(*height, block_for_height)?;
                    } else {
                        self.store.write_block(*height, block_for_height)?;
                    }
                }

                for index in new_len..old_len {
                    self.store.remove_block(index as Height)?;
                }

                Ok(())
            })();

            if let Err(error) = apply_result {
                // Best-effort rollback; each swap is itself atomic.
                for (height, snapshot) in snapshots {
                    match snapshot {
                        Some(old_block) => {
                            if self.store.contains(height) {
                                let _ = self.store.replace_block(height, &old_block);
                            } else {
                                let _ = self.store.write_block(height, &old_block);
                            }
                        }
                        None => {
                            let _ = self.store.remove_block(height);
                        }
                    }
                }

                return Err(error);
            }
        }

        if let Some(insertion) = pending_insertion {
            self.headers
                .commit_insert_header(block.header.clone(), insertion)
                .map_err(|error| {
                    RecoveryError::HeaderValidation(format!("{error:?}"))
                })?;
        }

        let confirmed_transactions = block.transactions.clone();
        self.blocks.insert(block_hash, block);
        self.side_blocks = prospective_side_blocks;

        if active_changed {
            self.processed_tip = block_hash;
            self.height = block_height;
            self.utxos = parent_utxos;
        }

        let next_height = self.height.saturating_add(1);

        if reorgs_processed_chain {
            let new_path = new_active_path.as_ref().ok_or_else(|| {
                RecoveryError::HeaderValidation("missing reorganization path".to_string())
            })?;
            let common = common_prefix_len(&old_path, new_path);
            let mut candidates = Vec::new();

            for hash in &old_path[common..] {
                if let Some(disconnected) = self.blocks.get(hash) {
                    candidates.extend(disconnected.transactions.iter().skip(1).cloned());
                }
            }

            candidates.extend(self.mempool.transactions());

            let mut rebuilt = Mempool::new();

            for transaction in candidates {
                let _ = rebuilt.submit(transaction, &self.utxos, next_height);
            }

            self.mempool = rebuilt;
        } else if extends_processed_tip {
            self.mempool.remove_confirmed(
                &confirmed_transactions,
                &self.utxos,
                next_height,
            );
        }

        Ok(block_height)
    }

    pub fn mine_and_process_block(
        &mut self,
        candidate: Block,
        current_time: u64,
        max_attempts: u64,
    ) -> Result<Height, RecoveryError> {
        self.mine_and_process_block_with_threads(candidate, current_time, max_attempts, 1)
    }

    pub fn mine_and_process_block_with_threads(
        &mut self,
        mut candidate: Block,
        current_time: u64,
        max_attempts: u64,
        threads: usize,
    ) -> Result<Height, RecoveryError> {
        let next_height = self
            .height
            .checked_add(1)
            .ok_or(RecoveryError::HeightOverflow)?;

        let previous = self.headers.header_at(self.height).ok_or_else(|| {
            RecoveryError::HeaderValidation("Previous header is unavailable".to_string())
        })?;

        let median_time_past = self
            .headers
            .median_time_past()
            .map_err(|error| RecoveryError::HeaderValidation(format!("{error:?}")))?;

        let expected_bits = self
            .headers
            .expected_difficulty_bits(next_height, self.pow_limit_bits)
            .map_err(|error| RecoveryError::HeaderValidation(format!("{error:?}")))?;

        candidate.header.previous_block_hash = previous.hash();
        candidate.header.difficulty_bits = expected_bits;

        let mined = mine_block_with_threads(
            candidate,
            median_time_past,
            current_time,
            self.pow_limit_bits,
            max_attempts,
            threads,
        )
        .map_err(|error| RecoveryError::Mining(format!("{error:?}")))?;

        self.process_block(mined, current_time)
    }

    pub fn build_mine_and_process_block(
        &mut self,
        timestamp: u32,
        current_time: u64,
        miner_locking_script: Vec<u8>,
        max_attempts: u64,
    ) -> Result<Height, RecoveryError> {
        self.build_mine_and_process_block_with_threads(
            timestamp,
            current_time,
            miner_locking_script,
            max_attempts,
            1,
        )
    }

    pub fn prepare_mining_work(
        &self,
        timestamp: u32,
        miner_locking_script: Vec<u8>,
    ) -> Result<MiningWork, RecoveryError> {
        let next_height = self
            .height
            .checked_add(1)
            .ok_or(RecoveryError::HeightOverflow)?;

        let candidate =
            crate::template::build_block_template(next_height, timestamp, miner_locking_script)
                .map_err(|error| RecoveryError::Template(format!("{error:?}")))?;

        let (pending_transactions, fees) = self
            .mempool
            .select_for_block(&self.utxos, next_height)
            .map_err(|error| RecoveryError::Template(format!("{error:?}")))?;

        let mut transactions = candidate.transactions;

        let coinbase_output = transactions
            .first_mut()
            .and_then(|coinbase| coinbase.outputs.first_mut())
            .ok_or_else(|| {
                RecoveryError::Template("Block template has no coinbase output".to_string())
            })?;

        // Cap the reward so newly issued coins (coinbase minus fees) can never
        // push the total supply past `MAX_SUPPLY`. Fees are recycled existing
        // coins and may still be claimed in full.
        let remaining_supply = MAX_SUPPLY.saturating_sub(self.utxos.total_minted());
        let max_reward = remaining_supply
            .checked_add(fees)
            .ok_or_else(|| RecoveryError::Template("Coinbase reward overflow".to_string()))?
            .min(MAX_SUPPLY);

        coinbase_output.amount = coinbase_output
            .amount
            .checked_add(fees)
            .ok_or_else(|| RecoveryError::Template("Coinbase reward overflow".to_string()))?
            .min(max_reward);

        transactions.extend(pending_transactions);

        let mut candidate = Block::new(
            candidate.header.version,
            candidate.header.previous_block_hash,
            candidate.header.timestamp,
            candidate.header.difficulty_bits,
            candidate.header.nonce,
            transactions,
        )
        .map_err(|error| RecoveryError::Template(format!("{error:?}")))?;

        let previous = self.headers.header_at(self.height).ok_or_else(|| {
            RecoveryError::HeaderValidation("Previous header is unavailable".to_string())
        })?;

        let median_time_past = self
            .headers
            .median_time_past()
            .map_err(|error| RecoveryError::HeaderValidation(format!("{error:?}")))?;

        let expected_bits = self
            .headers
            .expected_difficulty_bits(next_height, self.pow_limit_bits)
            .map_err(|error| RecoveryError::HeaderValidation(format!("{error:?}")))?;

        candidate.header.previous_block_hash = previous.hash();
        candidate.header.difficulty_bits = expected_bits;

        Ok(MiningWork {
            block: candidate,
            median_time_past,
            pow_limit_bits: self.pow_limit_bits,
        })
    }

    pub fn build_mine_and_process_block_with_threads(
        &mut self,
        timestamp: u32,
        current_time: u64,
        miner_locking_script: Vec<u8>,
        max_attempts: u64,
        threads: usize,
    ) -> Result<Height, RecoveryError> {
        let work = self.prepare_mining_work(timestamp, miner_locking_script)?;
        let mined = crate::mining::mine_block_with_threads(
            work.block,
            work.median_time_past,
            current_time,
            work.pow_limit_bits,
            max_attempts,
            threads,
        )
        .map_err(|error| RecoveryError::Mining(format!("{error:?}")))?;

        self.process_block(mined, current_time)
    }

    pub fn handle_sync_message(
        &mut self,
        message: NetworkMessage,
        current_time: u64,
    ) -> Result<Vec<NetworkMessage>, SyncError> {
        let outcome = self.handle_sync_message_with_relay(message, current_time)?;
        let mut messages = outcome.replies;
        messages.extend(outcome.relay);
        Ok(messages)
    }

    pub fn handle_sync_message_with_relay(
        &mut self,
        message: NetworkMessage,
        current_time: u64,
    ) -> Result<SyncOutcome, SyncError> {
        match message.command {
            MessageCommand::GetHeaders => {
                let request = decode_getheaders_message(&message)?;

                // Locator hashes are indexed by HeaderIndex, so matching is a
                // constant-time hash-table lookup that only accepts headers on
                // the active chain at or below the processed tip.
                let matched_start = request.locator_hashes.iter().find_map(|locator| {
                    let hash = Hash256::from_bytes(*locator);
                    self.headers
                        .height_of(&hash)
                        .filter(|height| {
                            *height <= self.height
                                && self.headers.hash_at(*height) == Some(hash)
                        })
                        .map(|height| height.saturating_add(1))
                });

                // An unknown locator (including an empty one) falls back to the
                // genesis block so a fresh peer can discover the whole chain.
                let mut height = matched_start.unwrap_or(0);
                let mut response_headers = Vec::new();

                while height <= self.height
                    && response_headers.len() < crate::sync::MAX_HEADERS_PER_MESSAGE
                {
                    let header = self.headers.header_at(height).ok_or(SyncError::Runtime)?;
                    let header_hash = self.headers.hash_at(height).ok_or(SyncError::Runtime)?;

                    let raw: [u8; 80] = header
                        .serialize()
                        .try_into()
                        .map_err(|_| SyncError::Runtime)?;

                    response_headers.push(raw);

                    if header_hash.as_bytes() == &request.stop_hash {
                        break;
                    }

                    height = height.saturating_add(1);
                }

                Ok(SyncOutcome {
                    replies: vec![headers_message(&HeadersPayload {
                        headers: response_headers,
                    })?],
                    relay: Vec::new(),
                })
            }

            MessageCommand::Headers => {
                let payload = decode_headers_message(&message)?;
                let mut validation = self.headers.clone();
                let mut staged_pending = Vec::new();
                let mut staged_requests = Vec::new();
                let mut items = Vec::new();

                for raw in &payload.headers {
                    let header = decode_advertised_header(raw);
                    let hash = header.hash();

                    if validation.contains_header(&hash) {
                        continue;
                    }

                    if let Some(existing) = self.pending_advertised.get(&hash).cloned() {
                        let _ = validation.append(existing, current_time);
                        continue;
                    }

                    if self.pending_advertised.len() + staged_pending.len()
                        >= MAX_PENDING_ADVERTISED_HEADERS
                    {
                        return Err(SyncError::Runtime);
                    }

                    validation
                        .append(header.clone(), current_time)
                        .map_err(|_| SyncError::Runtime)?;

                    staged_pending.push((hash, header));

                    if !self.requested_blocks.contains(&hash)
                        && !staged_requests.contains(&hash)
                    {
                        if self.requested_blocks.len() + staged_requests.len()
                            >= MAX_REQUESTED_BLOCKS
                        {
                            return Err(SyncError::Runtime);
                        }

                        staged_requests.push(hash);
                        items.push(InventoryVector {
                            item_type: InventoryType::Block,
                            hash: *hash.as_bytes(),
                        });

                        // Keep GetData requests within the peer response cap so
                        // large header batches sync in bounded rounds.
                        if items.len() >= MAX_GETDATA_BLOCK_RESPONSES {
                            break;
                        }
                    }
                }

                // Only commit the working header index and deferred bookkeeping
                // after the whole batch has validated successfully.
                self.headers = validation;

                for (hash, header) in staged_pending {
                    self.pending_advertised.insert(hash, header);
                }

                for hash in staged_requests {
                    self.requested_blocks.insert(hash);
                }

                let mut replies = Vec::new();

                if !items.is_empty() {
                    replies.push(getdata_message(&GetDataPayload { items })?);
                }

                Ok(SyncOutcome {
                    replies,
                    relay: Vec::new(),
                })
            }

            MessageCommand::GetData => {
                let request = decode_getdata_message(&message)?;
                let mut responses = Vec::new();
                let mut seen_items = HashSet::new();
                let mut block_responses = 0usize;
                let mut transaction_responses = 0usize;

                for item in request.items {
                    if block_responses >= MAX_GETDATA_BLOCK_RESPONSES
                        && transaction_responses >= MAX_GETDATA_TRANSACTION_RESPONSES
                    {
                        break;
                    }

                    if !seen_items.insert((item.item_type, item.hash)) {
                        continue;
                    }

                    match item.item_type {
                        InventoryType::Block => {
                            if block_responses >= MAX_GETDATA_BLOCK_RESPONSES {
                                continue;
                            }

                            let block_hash = Hash256::from_bytes(item.hash);

                            if let Some(block) = self.blocks.get(&block_hash) {
                                responses.push(block_message(block)?);
                                block_responses += 1;
                            }
                        }

                        InventoryType::Transaction => {
                            if transaction_responses >= MAX_GETDATA_TRANSACTION_RESPONSES {
                                continue;
                            }

                            let txid = Hash256::from_bytes(item.hash);

                            if let Some(transaction) = self.mempool.transaction_by_txid(&txid) {
                                let payload = transaction
                                    .serialize()
                                    .map_err(|_| SyncError::Transaction)?;

                                responses.push(
                                    NetworkMessage::new(MessageCommand::Transaction, payload)
                                        .map_err(|_| SyncError::Network)?,
                                );
                                transaction_responses += 1;
                            }
                        }
                    }
                }

                Ok(SyncOutcome {
                    replies: responses,
                    relay: Vec::new(),
                })
            }

            MessageCommand::Block => {
                let block = decode_block_message(&message)?;
                let block_hash = block.hash();

                if self.blocks.contains_key(&block_hash) {
                    self.pending_advertised.remove(&block_hash);
                    self.requested_blocks.remove(&block_hash);
                    return Ok(SyncOutcome::default());
                }

                block.validate().map_err(|_| SyncError::Block)?;

                let parent_hash = block.header.previous_block_hash;
                if !self.blocks.contains_key(&parent_hash)
                    || self.headers.height_of(&parent_hash).is_none()
                {
                    // The block is an orphan because its parent has not arrived
                    // yet, which can happen when blocks are mined in quick
                    // succession over high-latency links such as Tor. Treat it
                    // as an out-of-order delivery rather than misbehavior and
                    // ask the peer for headers from our current active tip so
                    // the missing ancestors can be fetched cleanly.
                    self.pending_advertised.remove(&block_hash);
                    self.requested_blocks.remove(&block_hash);
                    let replies = vec![self.sync_getheaders_message()?];

                    return Ok(SyncOutcome {
                        replies,
                        relay: Vec::new(),
                    });
                }

                self.process_block(block.clone(), current_time)
                    .map_err(|_| SyncError::Runtime)?;

                self.pending_advertised.remove(&block_hash);
                self.requested_blocks.remove(&block_hash);

                // The peer may know about blocks beyond the one just accepted,
                // so ask for any follow-up headers from our new tip.
                let replies = vec![self.sync_getheaders_message()?];

                Ok(SyncOutcome {
                    replies,
                    relay: vec![block_message(&block)?],
                })
            }

            MessageCommand::Transaction => {
                let transaction =
                    Transaction::deserialize(&message.payload).map_err(|_| SyncError::Transaction)?;
                transaction.txid().map_err(|_| SyncError::Transaction)?;

                match self.submit_transaction(transaction) {
                    Ok(_fee) => {
                        let relay =
                            NetworkMessage::new(MessageCommand::Transaction, message.payload)
                                .map_err(|_| SyncError::Network)?;

                        Ok(SyncOutcome {
                            replies: Vec::new(),
                            relay: vec![relay],
                        })
                    }
                    Err(MempoolError::DuplicateTransaction) => Ok(SyncOutcome::default()),
                    Err(_) => Err(SyncError::Transaction),
                }
            }

            MessageCommand::Ping => {
                let reply = NetworkMessage::new(MessageCommand::Pong, message.payload)
                    .map_err(|_| SyncError::Network)?;

                Ok(SyncOutcome {
                    replies: vec![reply],
                    relay: Vec::new(),
                })
            }

            MessageCommand::Pong => Ok(SyncOutcome::default()),

            MessageCommand::Version | MessageCommand::Verack => {
                Err(SyncError::UnexpectedCommand)
            }
        }
    }

    fn sync_getheaders_message(&self) -> Result<NetworkMessage, SyncError> {
        let tip = self
            .headers
            .header_at(self.height)
            .ok_or(SyncError::Runtime)?;

        getheaders_message(&GetHeadersPayload {
            protocol_version: ORVEX_PROTOCOL_VERSION,
            locator_hashes: vec![*tip.hash().as_bytes()],
            stop_hash: [0u8; 32],
        })
    }
    pub fn submit_transaction(&mut self, transaction: Transaction) -> Result<Amount, MempoolError> {
        let next_height = self.height.saturating_add(1);

        self.mempool.submit(transaction, &self.utxos, next_height)
    }

    pub fn submit_serialized_transaction(
        &mut self,
        serialized: &[u8],
    ) -> Result<Amount, MempoolError> {
        let transaction = Transaction::deserialize(serialized)
            .map_err(|error| MempoolError::Serialization(format!("{error:?}")))?;

        self.submit_transaction(transaction)
    }

    pub fn serialized_mempool(&self) -> Result<Vec<Vec<u8>>, MempoolError> {
        self.mempool
            .transactions()
            .into_iter()
            .map(|transaction| {
                transaction
                    .serialize()
                    .map_err(|error| MempoolError::Serialization(format!("{error:?}")))
            })
            .collect()
    }

    pub fn mempool_len(&self) -> usize {
        self.mempool.len()
    }

    pub fn mempool_transactions(&self) -> Vec<Transaction> {
        self.mempool.transactions()
    }

    pub fn height(&self) -> Height {
        self.height
    }

    pub fn block_count(&self) -> u64 {
        self.height.saturating_add(1)
    }

    pub fn utxo_count(&self) -> usize {
        self.utxos.len()
    }

    pub fn balance_for_pubkey(&self, public_key: &[u8]) -> Balance {
        self.utxos.balance_for_script(public_key, self.height)
    }

    pub fn build_signed_transaction(
        &self,
        secret_key: [u8; 32],
        recipient_locking_script: &[u8],
        amount: Amount,
        fee: Amount,
    ) -> Result<Transaction, UtxoError> {
        self.utxos.build_signed_transaction(
            secret_key,
            recipient_locking_script,
            amount,
            fee,
            self.height,
        )
    }

    pub fn total_minted(&self) -> Amount {
        self.utxos.total_minted()
    }

    pub fn headers(&self) -> &HeaderIndex {
        &self.headers
    }

    pub fn utxos(&self) -> &UtxoSet {
        &self.utxos
    }

    pub fn block_store(&self) -> &BlockStore {
        &self.store
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::utxo::OutPoint;
    use orvex_crypto::{public_key_from_secret, sign_digest};
    use orvex_genesis::GENESIS_TIMESTAMP;
    use orvex_primitives::{COIN, subsidy_at_height};
    use orvex_transaction::{TxInput, TxOutput};
    use sha2::{Digest, Sha256};
    use std::fs;
    use std::sync::atomic::{AtomicU64, Ordering};

    static NEXT_DIR: AtomicU64 = AtomicU64::new(0);

    fn test_directory(name: &str) -> std::path::PathBuf {
        let id = NEXT_DIR.fetch_add(1, Ordering::Relaxed);
        std::env::temp_dir().join(format!(
            "orvex-runtime-{name}-{}-{id}",
            std::process::id()
        ))
    }

    #[test]
    fn start_network_initializes_fresh_directories_with_genesis_blocks() {
        for network in [NetworkId::Mainnet, NetworkId::Testnet, NetworkId::Regtest] {
            let directory = test_directory(&format!("{network:?}"));
            let params = ChainParams::for_network(network);

            let runtime = NodeRuntime::start_network(
                &directory,
                network,
                u64::from(GENESIS_TIMESTAMP),
            )
            .unwrap();

            assert_eq!(runtime.height(), 0);
            assert_eq!(runtime.block_count(), 1);
            assert_eq!(runtime.mempool_len(), 0);
            assert_eq!(runtime.utxo_count(), 0);
            assert!(runtime.block_store().contains(0));

            let stored_genesis = runtime.block_store().read_block(0).unwrap();
            assert_eq!(stored_genesis, params.genesis_block());
            assert_eq!(stored_genesis.hash(), params.genesis_hash());
            drop(runtime);

            // Starting again on the initialized directory must reuse block 0.
            let reopened = NodeRuntime::start_network(
                &directory,
                network,
                u64::from(GENESIS_TIMESTAMP),
            )
            .unwrap();
            assert_eq!(reopened.height(), 0);
            drop(reopened);

            fs::remove_dir_all(directory).unwrap();
        }
    }

    #[test]
    fn getdata_deduplicates_and_uses_in_memory_indexes() {
        let directory = test_directory("getdata-dedup");
        let timestamp = GENESIS_TIMESTAMP;
        let current_time = u64::from(timestamp);
        let mut runtime =
            NodeRuntime::start_network(&directory, NetworkId::Regtest, current_time).unwrap();
        let genesis = runtime.block_store().read_block(0).unwrap();
        let mut in_memory_block = genesis.clone();
        in_memory_block.header.timestamp = in_memory_block.header.timestamp.wrapping_add(7);
        let in_memory_hash = in_memory_block.hash();
        assert!(runtime.block_store().read_block_by_hash(&in_memory_hash).is_err());
        runtime
            .blocks
            .insert(in_memory_hash, in_memory_block.clone());

        let public_key = public_key_from_secret([1u8; 32]).unwrap();
        let previous_txid = Hash256([8u8; 32]);
        let previous_output = TxOutput {
            amount: 1_000,
            locking_script: public_key.to_vec(),
        };
        runtime
            .utxos
            .insert(
                OutPoint {
                    txid: previous_txid,
                    output_index: 0,
                },
                previous_output.clone(),
            )
            .unwrap();
        let transaction = signed_spend(previous_txid, &previous_output, 900);
        let transaction_txid = transaction.txid().unwrap();
        let serialized_transaction = transaction.serialize().unwrap();
        assert_eq!(runtime.submit_transaction(transaction).unwrap(), 100);

        let request = GetDataPayload {
            items: vec![
                InventoryVector {
                    item_type: InventoryType::Block,
                    hash: *in_memory_hash.as_bytes(),
                },
                InventoryVector {
                    item_type: InventoryType::Block,
                    hash: *in_memory_hash.as_bytes(),
                },
                InventoryVector {
                    item_type: InventoryType::Transaction,
                    hash: *transaction_txid.as_bytes(),
                },
                InventoryVector {
                    item_type: InventoryType::Block,
                    hash: *genesis.hash().as_bytes(),
                },
                InventoryVector {
                    item_type: InventoryType::Transaction,
                    hash: *transaction_txid.as_bytes(),
                },
            ],
        };
        let outcome = runtime
            .handle_sync_message_with_relay(getdata_message(&request).unwrap(), current_time)
            .unwrap();

        assert_eq!(outcome.replies.len(), 3);
        assert_eq!(outcome.replies[0].command, MessageCommand::Block);
        assert_eq!(
            decode_block_message(&outcome.replies[0]).unwrap(),
            in_memory_block
        );
        assert_eq!(outcome.replies[1].command, MessageCommand::Transaction);
        assert_eq!(outcome.replies[1].payload, serialized_transaction);
        assert_eq!(outcome.replies[2].command, MessageCommand::Block);
        assert_eq!(decode_block_message(&outcome.replies[2]).unwrap(), genesis);

        drop(runtime);
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn getdata_caps_block_responses() {
        let directory = test_directory("getdata-block-cap");
        let timestamp = GENESIS_TIMESTAMP;
        let current_time = u64::from(timestamp);
        let mut runtime =
            NodeRuntime::start_network(&directory, NetworkId::Regtest, current_time).unwrap();
        let genesis = runtime.block_store().read_block(0).unwrap();
        let total = MAX_GETDATA_BLOCK_RESPONSES + 6;
        let mut items = Vec::with_capacity(total);
        let mut expected = Vec::new();

        for index in 0..total {
            let mut block = genesis.clone();
            block.header.timestamp = genesis
                .header
                .timestamp
                .wrapping_add(1 + u32::try_from(index).unwrap());
            let hash = block.hash();
            runtime.blocks.insert(hash, block.clone());
            items.push(InventoryVector {
                item_type: InventoryType::Block,
                hash: *hash.as_bytes(),
            });

            if index < MAX_GETDATA_BLOCK_RESPONSES {
                expected.push(block);
            }
        }

        let outcome = runtime
            .handle_sync_message_with_relay(
                getdata_message(&GetDataPayload { items }).unwrap(),
                current_time,
            )
            .unwrap();

        assert_eq!(outcome.replies.len(), MAX_GETDATA_BLOCK_RESPONSES);

        for (reply, expected_block) in outcome.replies.iter().zip(&expected) {
            assert_eq!(reply.command, MessageCommand::Block);
            assert_eq!(
                &decode_block_message(reply).unwrap(),
                expected_block
            );
        }

        drop(runtime);
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn getdata_caps_transaction_responses() {
        let directory = test_directory("getdata-transaction-cap");
        let timestamp = GENESIS_TIMESTAMP;
        let current_time = u64::from(timestamp);
        let mut runtime =
            NodeRuntime::start_network(&directory, NetworkId::Regtest, current_time).unwrap();
        let public_key = public_key_from_secret([1u8; 32]).unwrap();
        let total = MAX_GETDATA_TRANSACTION_RESPONSES + 1;
        let mut items = Vec::with_capacity(total);
        let mut expected = Vec::new();

        for index in 0..total {
            let mut txid_bytes = [0u8; 32];
            txid_bytes[..4].copy_from_slice(&u32::try_from(index + 1).unwrap().to_le_bytes());
            let previous_txid = Hash256::from_bytes(txid_bytes);
            let previous_output = TxOutput {
                amount: 1_000,
                locking_script: public_key.to_vec(),
            };
            runtime
                .utxos
                .insert(
                    OutPoint {
                        txid: previous_txid,
                        output_index: 0,
                    },
                    previous_output.clone(),
                )
                .unwrap();
            let transaction = signed_spend(previous_txid, &previous_output, 900);
            let txid = transaction.txid().unwrap();
            assert_eq!(runtime.submit_transaction(transaction).unwrap(), 100);
            items.push(InventoryVector {
                item_type: InventoryType::Transaction,
                hash: *txid.as_bytes(),
            });

            if index < MAX_GETDATA_TRANSACTION_RESPONSES {
                expected.push(txid);
            }
        }

        let outcome = runtime
            .handle_sync_message_with_relay(
                getdata_message(&GetDataPayload { items }).unwrap(),
                current_time,
            )
            .unwrap();

        assert_eq!(outcome.replies.len(), MAX_GETDATA_TRANSACTION_RESPONSES);

        for (reply, expected_txid) in outcome.replies.iter().zip(&expected) {
            assert_eq!(reply.command, MessageCommand::Transaction);
            let transaction =
                Transaction::deserialize(&reply.payload).unwrap();
            assert_eq!(&transaction.txid().unwrap(), expected_txid);
        }

        drop(runtime);
        fs::remove_dir_all(directory).unwrap();
    }

    fn signed_spend(
        previous_txid: Hash256,
        previous_output: &TxOutput,
        output_amount: Amount,
    ) -> Transaction {
        let secret = [1u8; 32];
        let public_key = public_key_from_secret(secret).unwrap();

        let mut transaction = Transaction {
            version: 1,
            inputs: vec![TxInput {
                previous_txid,
                previous_output_index: 0,
                unlocking_script: Vec::new(),
                sequence: u32::MAX,
            }],
            outputs: vec![TxOutput {
                amount: output_amount,
                locking_script: public_key.to_vec(),
            }],
            lock_time: 0,
        };

        let mut signing_transaction = transaction.clone();
        for input in &mut signing_transaction.inputs {
            input.unlocking_script.clear();
        }

        let mut data = signing_transaction.serialize().unwrap();
        data.extend_from_slice(&0u64.to_le_bytes());
        data.extend_from_slice(&previous_output.amount.to_le_bytes());
        data.extend_from_slice(&(previous_output.locking_script.len() as u64).to_le_bytes());
        data.extend_from_slice(&previous_output.locking_script);

        let first = Sha256::digest(&data);
        let second = Sha256::digest(first);
        let mut digest = [0u8; 32];
        digest.copy_from_slice(&second);

        let signature = sign_digest(secret, digest).unwrap();
        let mut unlocking_script = public_key.to_vec();
        unlocking_script.extend_from_slice(&signature);
        transaction.inputs[0].unlocking_script = unlocking_script;

        transaction
    }

    #[test]
    fn process_block_evicts_confirmed_transactions_from_mempool() {
        let directory = test_directory("mempool-eviction");
        let timestamp = GENESIS_TIMESTAMP + 600;
        let current_time = u64::from(timestamp);
        let mut runtime =
            NodeRuntime::start_network(&directory, NetworkId::Regtest, current_time).unwrap();

        let secret = [1u8; 32];
        let public_key = public_key_from_secret(secret).unwrap();
        let previous_txid = Hash256([9u8; 32]);
        let previous_output = TxOutput {
            amount: 1_000,
            locking_script: public_key.to_vec(),
        };

        runtime
            .utxos
            .insert(
                OutPoint {
                    txid: previous_txid,
                    output_index: 0,
                },
                previous_output.clone(),
            )
            .unwrap();

        let spend = signed_spend(previous_txid, &previous_output, 900);
        assert_eq!(runtime.submit_transaction(spend.clone()).unwrap(), 100);
        assert_eq!(runtime.mempool_len(), 1);

        let height = runtime
            .build_mine_and_process_block(timestamp, current_time, vec![0x02; 33], 100_000)
            .unwrap();

        assert_eq!(height, 1);
        assert_eq!(runtime.height(), 1);
        assert_eq!(runtime.mempool_len(), 0);
        assert!(runtime.mempool_transactions().is_empty());

        let block = runtime.block_store().read_block(1).unwrap();
        assert!(
            block
                .transactions
                .iter()
                .any(|tx| tx.txid().unwrap() == spend.txid().unwrap())
        );
        assert_eq!(
            block.transactions[0].outputs[0].amount,
            subsidy_at_height(1) + 100
        );

        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn wallet_send_flow_updates_balances_after_confirmation() {
        let directory = test_directory("wallet-send");
        let wallet_a_secret = [2u8; 32];
        let wallet_b_secret = [3u8; 32];
        let wallet_a_public_key = public_key_from_secret(wallet_a_secret).unwrap();
        let wallet_b_public_key = public_key_from_secret(wallet_b_secret).unwrap();
        let mut runtime = NodeRuntime::start_network(
            &directory,
            NetworkId::Regtest,
            u64::from(GENESIS_TIMESTAMP),
        )
        .unwrap();

        for height in 1..=101u32 {
            let timestamp = GENESIS_TIMESTAMP.saturating_add(height);
            let current_time = u64::from(timestamp);
            let mined_height = runtime
                .build_mine_and_process_block(
                    timestamp,
                    current_time,
                    wallet_a_public_key.to_vec(),
                    1_000_000,
                )
                .unwrap();

            assert_eq!(mined_height, u64::from(height));
        }

        let balance_before = runtime.balance_for_pubkey(&wallet_a_public_key);
        assert_eq!(balance_before.total, 101 * 50 * COIN);
        assert_eq!(balance_before.spendable, 2 * 50 * COIN);
        assert_eq!(balance_before.immature, 99 * 50 * COIN);

        let amount = 12_345_678;
        let fee = 10_000;
        let transaction = runtime
            .build_signed_transaction(wallet_a_secret, &wallet_b_public_key, amount, fee)
            .unwrap();

        assert_eq!(transaction.inputs.len(), 1);
        assert_eq!(transaction.outputs.len(), 2);
        assert_eq!(transaction.outputs[0].amount, amount);
        assert_eq!(
            transaction.outputs[0].locking_script,
            wallet_b_public_key.to_vec()
        );
        assert_eq!(
            transaction.outputs[1].amount,
            50 * COIN - amount - fee
        );
        assert_eq!(
            transaction.outputs[1].locking_script,
            wallet_a_public_key.to_vec()
        );

        let txid = transaction.txid().unwrap();
        assert_eq!(runtime.submit_transaction(transaction).unwrap(), fee);
        assert_eq!(runtime.mempool_len(), 1);

        let timestamp = GENESIS_TIMESTAMP.saturating_add(102);
        let current_time = u64::from(timestamp);
        let mined_height = runtime
            .build_mine_and_process_block(
                timestamp,
                current_time,
                wallet_a_public_key.to_vec(),
                1_000_000,
            )
            .unwrap();

        assert_eq!(mined_height, 102);
        assert_eq!(runtime.mempool_len(), 0);

        let balance_a = runtime.balance_for_pubkey(&wallet_a_public_key);
        let balance_b = runtime.balance_for_pubkey(&wallet_b_public_key);

        assert_eq!(balance_a.total, 102 * 50 * COIN - amount);
        assert_eq!(balance_a.spendable, 3 * 50 * COIN - amount - fee);
        assert_eq!(balance_a.immature, 99 * 50 * COIN + fee);
        assert_eq!(balance_b.total, amount);
        assert_eq!(balance_b.spendable, amount);
        assert_eq!(balance_b.immature, 0);

        let block = runtime.block_store().read_block(102).unwrap();
        assert!(
            block
                .transactions
                .iter()
                .any(|tx| tx.txid().unwrap() == txid)
        );

        fs::remove_dir_all(directory).unwrap();
    }

    fn mine_competing_block(
        height: Height,
        timestamp: u32,
        previous_hash: Hash256,
        miner_script: &[u8],
        difficulty_bits: u32,
    ) -> Block {
        let mut candidate =
            crate::template::build_block_template(height, timestamp, miner_script.to_vec())
                .unwrap();
        candidate.header.previous_block_hash = previous_hash;
        candidate.header.difficulty_bits = difficulty_bits;

        crate::mining::mine_block(
            candidate,
            timestamp.saturating_sub(1),
            u64::from(timestamp),
            difficulty_bits,
            u64::MAX,
        )
        .unwrap()
    }

    #[test]
    fn two_block_competing_fork_reorgs_and_updates_balances() {
        let directory = test_directory("two-block-reorg");
        let wallet_a = public_key_from_secret([2u8; 32]).unwrap();
        let wallet_b = public_key_from_secret([3u8; 32]).unwrap();
        let params = ChainParams::for_network(NetworkId::Regtest);
        let genesis_hash = params.genesis_hash();
        let pow_limit = params.pow_limit_bits;
        let base_time = GENESIS_TIMESTAMP;

        let mut runtime =
            NodeRuntime::start_network(&directory, NetworkId::Regtest, u64::from(base_time))
                .unwrap();

        // Main chain: one block paying wallet A.
        let active_timestamp = base_time + 1;
        runtime
            .build_mine_and_process_block(
                active_timestamp,
                u64::from(active_timestamp),
                wallet_a.to_vec(),
                1_000_000,
            )
            .unwrap();
        let old_tip_hash = runtime.headers().tip_hash();
        assert_eq!(runtime.height(), 1);

        // Competing branch: two blocks from genesis paying wallet B.
        let side1_timestamp = base_time + 2;
        let side1 = mine_competing_block(
            1,
            side1_timestamp,
            genesis_hash,
            &wallet_b,
            pow_limit,
        );

        assert_eq!(
            runtime
                .process_block(side1.clone(), u64::from(side1_timestamp))
                .unwrap(),
            1
        );
        assert_eq!(runtime.height(), 1);
        assert_eq!(runtime.headers().tip_hash(), old_tip_hash);
        assert_eq!(
            runtime.headers().header_at(1).unwrap().hash(),
            old_tip_hash
        );
        assert!(runtime.blocks.contains_key(&side1.hash()));

        let side2_timestamp = base_time + 3;
        let side2 = mine_competing_block(
            2,
            side2_timestamp,
            side1.hash(),
            &wallet_b,
            pow_limit,
        );

        assert_eq!(
            runtime
                .process_block(side2.clone(), u64::from(side2_timestamp))
                .unwrap(),
            2
        );

        // The two-block branch overtook the one-block main chain.
        assert_eq!(runtime.height(), 2);
        assert_eq!(runtime.headers().tip_hash(), side2.hash());
        assert_eq!(runtime.headers().header_at(1).unwrap().hash(), side1.hash());
        assert_eq!(runtime.headers().header_at(2).unwrap().hash(), side2.hash());

        // UTXO state was rebuilt for the new branch: A's reward vanished and B
        // owns both coinbase rewards.
        assert_eq!(runtime.balance_for_pubkey(&wallet_a).total, 0);
        assert_eq!(
            runtime.balance_for_pubkey(&wallet_b).total,
            2 * 50 * COIN
        );
        assert_eq!(
            runtime.balance_for_pubkey(&wallet_b).immature,
            2 * 50 * COIN
        );
        assert_eq!(runtime.total_minted(), 2 * 50 * COIN);

        // Canonical height files were replaced with the heavier branch.
        assert_eq!(
            runtime.block_store().stored_heights().unwrap(),
            vec![0, 1, 2]
        );
        assert_eq!(
            runtime.block_store().read_block(1).unwrap().hash(),
            side1.hash()
        );
        assert_eq!(
            runtime.block_store().read_block(2).unwrap().hash(),
            side2.hash()
        );
        assert!(runtime.block_store().read_block_by_hash(&old_tip_hash).is_ok());

        // Reopening the data directory recovers the reorganized active chain.
        drop(runtime);
        let reopened = NodeRuntime::start_network(
            &directory,
            NetworkId::Regtest,
            u64::from(side2_timestamp),
        )
        .unwrap();
        assert_eq!(reopened.height(), 2);
        assert_eq!(reopened.headers().tip_hash(), side2.hash());
        assert_eq!(reopened.balance_for_pubkey(&wallet_a).total, 0);
        assert_eq!(
            reopened.balance_for_pubkey(&wallet_b).total,
            2 * 50 * COIN
        );

        drop(reopened);
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn reorg_returns_disconnected_transactions_to_mempool() {
        let directory = test_directory("reorg-mempool");
        let wallet_a_secret = [4u8; 32];
        let wallet_a = public_key_from_secret(wallet_a_secret).unwrap();
        let wallet_b = public_key_from_secret([5u8; 32]).unwrap();
        let wallet_c = public_key_from_secret([6u8; 32]).unwrap();
        let params = ChainParams::for_network(NetworkId::Regtest);
        let pow_limit = params.pow_limit_bits;
        let base_time = GENESIS_TIMESTAMP;

        let mut runtime =
            NodeRuntime::start_network(&directory, NetworkId::Regtest, u64::from(base_time))
                .unwrap();

        for height in 1..=101u32 {
            let timestamp = base_time + height;
            runtime
                .build_mine_and_process_block(
                    timestamp,
                    u64::from(timestamp),
                    wallet_a.to_vec(),
                    1_000_000,
                )
                .unwrap();
        }

        let amount = 1_234_567;
        let fee = 10_000;
        let transaction = runtime
            .build_signed_transaction(wallet_a_secret, &wallet_b, amount, fee)
            .unwrap();
        let txid = transaction.txid().unwrap();
        runtime.submit_transaction(transaction).unwrap();

        let payment_timestamp = base_time + 102;
        runtime
            .build_mine_and_process_block(
                payment_timestamp,
                u64::from(payment_timestamp),
                wallet_a.to_vec(),
                1_000_000,
            )
            .unwrap();
        assert_eq!(runtime.height(), 102);
        assert_eq!(runtime.balance_for_pubkey(&wallet_b).total, amount);

        let fork_parent = runtime.headers().hash_at(101).unwrap();
        let side1 = mine_competing_block(
            102,
            base_time + 200,
            fork_parent,
            &wallet_c,
            pow_limit,
        );

        runtime
            .process_block(side1.clone(), u64::from(base_time + 200))
            .unwrap();
        assert_eq!(runtime.height(), 102);

        let side2 = mine_competing_block(
            103,
            base_time + 201,
            side1.hash(),
            &wallet_c,
            pow_limit,
        );
        runtime
            .process_block(side2.clone(), u64::from(base_time + 201))
            .unwrap();

        assert_eq!(runtime.height(), 103);
        assert_eq!(runtime.headers().tip_hash(), side2.hash());
        assert_eq!(runtime.balance_for_pubkey(&wallet_b).total, 0);
        assert_eq!(runtime.mempool_len(), 1);
        assert_eq!(
            runtime.mempool_transactions()[0].txid().unwrap(),
            txid
        );

        // The returned transaction can be confirmed again on the new branch.
        let confirm_timestamp = base_time + 202;
        runtime
            .build_mine_and_process_block(
                confirm_timestamp,
                u64::from(confirm_timestamp),
                wallet_c.to_vec(),
                1_000_000,
            )
            .unwrap();
        assert_eq!(runtime.height(), 104);
        assert_eq!(runtime.mempool_len(), 0);
        assert_eq!(runtime.balance_for_pubkey(&wallet_b).total, amount);

        drop(runtime);
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn start_rejects_tampered_canonical_block_files() {
        let directory = test_directory("tampered-recovery");
        let base_time = GENESIS_TIMESTAMP;
        let mut runtime = NodeRuntime::start_network(
            &directory,
            NetworkId::Regtest,
            u64::from(base_time + 10),
        )
        .unwrap();
        let miner = [2u8; 33];

        for height in 1..=2u32 {
            let timestamp = base_time + height;
            runtime
                .build_mine_and_process_block(
                    timestamp,
                    u64::from(base_time + 10),
                    miner.to_vec(),
                    1_000_000,
                )
                .unwrap();
        }

        let height_two = runtime.block_store().read_block(2).unwrap();
        drop(runtime);

        // Copy the height-2 block over the height-1 canonical file. Recovery
        // must reject it because its parent is not the active chain tip.
        let encoded = height_two.serialize().unwrap();
        fs::write(directory.join("00000000000000000001.blk"), encoded).unwrap();

        assert!(matches!(
            NodeRuntime::start_network(&directory, NetworkId::Regtest, u64::from(base_time + 10)),
            Err(RecoveryError::HeaderValidation(_))
        ));

        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn headers_batch_commits_atomically_and_processes_known_headers() {
        let directory = test_directory("headers-atomic-commit");
        let base_time = GENESIS_TIMESTAMP;
        let current_time = u64::from(base_time + 2);
        let mut runtime =
            NodeRuntime::start_network(&directory, NetworkId::Regtest, current_time).unwrap();
        let params = ChainParams::for_network(NetworkId::Regtest);
        let genesis_hash = runtime.headers().tip_hash();
        let miner = [2u8; 33];
        let valid_block = mine_competing_block(
            1,
            base_time + 1,
            genesis_hash,
            &miner,
            params.pow_limit_bits,
        );
        let valid_raw: [u8; 80] = valid_block.header.serialize().try_into().unwrap();

        let invalid_header = BlockHeader {
            previous_block_hash: Hash256([9u8; 32]),
            timestamp: base_time + 2,
            ..valid_block.header.clone()
        };
        let invalid_raw: [u8; 80] = invalid_header.serialize().try_into().unwrap();

        let invalid_batch = headers_message(&HeadersPayload {
            headers: vec![valid_raw, invalid_raw],
        })
        .unwrap();
        assert!(runtime
            .handle_sync_message_with_relay(invalid_batch, current_time)
            .is_err());
        assert_eq!(runtime.height(), 0);
        assert_eq!(runtime.headers().height(), 0);
        assert!(!runtime.headers().contains_header(&valid_block.hash()));
        assert!(runtime.pending_advertised.is_empty());
        assert!(runtime.requested_blocks.is_empty());

        let valid_batch = headers_message(&HeadersPayload {
            headers: vec![valid_raw],
        })
        .unwrap();
        let outcome = runtime
            .handle_sync_message_with_relay(valid_batch, current_time)
            .unwrap();
        assert_eq!(outcome.replies.len(), 1);
        assert_eq!(outcome.replies[0].command, MessageCommand::GetData);
        assert_eq!(runtime.headers().height(), 1);
        assert!(runtime.headers().contains_header(&valid_block.hash()));
        assert_eq!(runtime.pending_advertised.len(), 1);
        assert_eq!(runtime.requested_blocks.len(), 1);

        runtime
            .handle_sync_message_with_relay(
                block_message(&valid_block).unwrap(),
                current_time,
            )
            .unwrap();
        assert_eq!(runtime.height(), 1);
        assert_eq!(runtime.processed_tip, valid_block.hash());
        assert!(runtime.pending_advertised.is_empty());
        assert!(runtime.requested_blocks.is_empty());
        assert!(runtime.blocks.contains_key(&valid_block.hash()));

        drop(runtime);
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn headers_enforces_pending_and_requested_block_caps() {
        let directory = test_directory("headers-caps");
        let base_time = GENESIS_TIMESTAMP;
        let current_time = u64::from(base_time + 2);
        let mut runtime =
            NodeRuntime::start_network(&directory, NetworkId::Regtest, current_time).unwrap();
        let params = ChainParams::for_network(NetworkId::Regtest);
        let genesis_hash = runtime.headers().tip_hash();
        let miner = [2u8; 33];
        let block = mine_competing_block(
            1,
            base_time + 1,
            genesis_hash,
            &miner,
            params.pow_limit_bits,
        );
        let raw: [u8; 80] = block.header.serialize().try_into().unwrap();
        let message = headers_message(&HeadersPayload { headers: vec![raw] }).unwrap();

        let genesis_header = runtime.headers().header_at(0).unwrap().clone();
        for index in 0..MAX_PENDING_ADVERTISED_HEADERS {
            let mut bytes = [0u8; 32];
            bytes[..8].copy_from_slice(&(index as u64).to_le_bytes());
            bytes[8] = 0xAA;
            runtime
                .pending_advertised
                .insert(Hash256::from_bytes(bytes), genesis_header.clone());
        }
        assert!(runtime
            .handle_sync_message_with_relay(message.clone(), current_time)
            .is_err());
        assert_eq!(runtime.pending_advertised.len(), MAX_PENDING_ADVERTISED_HEADERS);
        assert_eq!(runtime.headers().height(), 0);
        assert!(runtime.requested_blocks.is_empty());

        runtime.pending_advertised.clear();
        for index in 0..MAX_REQUESTED_BLOCKS {
            let mut bytes = [0u8; 32];
            bytes[..8].copy_from_slice(&(index as u64).to_le_bytes());
            bytes[8] = 0xBB;
            runtime
                .requested_blocks
                .insert(Hash256::from_bytes(bytes));
        }
        assert!(runtime
            .handle_sync_message_with_relay(message, current_time)
            .is_err());
        assert_eq!(runtime.requested_blocks.len(), MAX_REQUESTED_BLOCKS);
        assert!(runtime.pending_advertised.is_empty());
        assert_eq!(runtime.headers().height(), 0);

        drop(runtime);
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn getheaders_matches_active_locator_without_scanning_chain() {
        let directory = test_directory("getheaders-locator");
        let base_time = GENESIS_TIMESTAMP;
        let mut runtime = NodeRuntime::start_network(
            &directory,
            NetworkId::Regtest,
            u64::from(base_time),
        )
        .unwrap();
        let miner = [2u8; 33];

        for height in 1..=4u32 {
            let timestamp = base_time + height;
            runtime
                .build_mine_and_process_block(
                    timestamp,
                    u64::from(timestamp),
                    miner.to_vec(),
                    1_000_000,
                )
                .unwrap();
        }

        let locator = runtime.headers().hash_at(2).unwrap();
        let stop_hash = runtime.headers().hash_at(4).unwrap();
        let request = GetHeadersPayload {
            protocol_version: ORVEX_PROTOCOL_VERSION,
            locator_hashes: vec![[0xAAu8; 32], *locator.as_bytes()],
            stop_hash: *stop_hash.as_bytes(),
        };
        let outcome = runtime
            .handle_sync_message_with_relay(
                getheaders_message(&request).unwrap(),
                u64::from(base_time + 5),
            )
            .unwrap();
        let payload = decode_headers_message(&outcome.replies[0]).unwrap();
        assert_eq!(payload.headers.len(), 2);
        assert_eq!(
            decode_advertised_header(&payload.headers[0]).hash(),
            runtime.headers().hash_at(3).unwrap()
        );
        assert_eq!(
            decode_advertised_header(&payload.headers[1]).hash(),
            runtime.headers().hash_at(4).unwrap()
        );

        let fallback = GetHeadersPayload {
            protocol_version: ORVEX_PROTOCOL_VERSION,
            locator_hashes: vec![[0xBBu8; 32]],
            stop_hash: [0u8; 32],
        };
        let outcome = runtime
            .handle_sync_message_with_relay(
                getheaders_message(&fallback).unwrap(),
                u64::from(base_time + 5),
            )
            .unwrap();
        let payload = decode_headers_message(&outcome.replies[0]).unwrap();
        assert_eq!(payload.headers.len(), 5);

        drop(runtime);
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn orphan_block_requests_headers_instead_of_failing() {
        let directory = test_directory("orphan-block");
        let base_time = GENESIS_TIMESTAMP;
        let current_time = u64::from(base_time + 10);
        let mut runtime =
            NodeRuntime::start_network(&directory, NetworkId::Regtest, current_time).unwrap();
        let params = ChainParams::for_network(NetworkId::Regtest);
        let miner = [2u8; 33];
        let genesis_hash = runtime.headers().hash_at(0).unwrap();

        let block_one = mine_competing_block(
            1,
            base_time + 1,
            genesis_hash,
            &miner,
            params.pow_limit_bits,
        );
        let block_two = mine_competing_block(
            2,
            base_time + 2,
            block_one.hash(),
            &miner,
            params.pow_limit_bits,
        );

        let outcome = runtime
            .handle_sync_message_with_relay(
                block_message(&block_two).unwrap(),
                current_time,
            )
            .unwrap();

        assert_eq!(outcome.replies.len(), 1);
        assert_eq!(outcome.replies[0].command, MessageCommand::GetHeaders);
        assert!(outcome.relay.is_empty());
        assert_eq!(runtime.height(), 0);
        assert_eq!(runtime.headers().height(), 0);
        assert!(!runtime.blocks.contains_key(&block_two.hash()));
        assert!(runtime.requested_blocks.is_empty());
        assert!(runtime.pending_advertised.is_empty());

        runtime
            .handle_sync_message_with_relay(block_message(&block_one).unwrap(), current_time)
            .unwrap();
        assert_eq!(runtime.height(), 1);

        drop(runtime);
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn rejects_side_branch_beyond_max_reorg_depth() {
        let directory = test_directory("max-reorg-depth");
        let base_time = GENESIS_TIMESTAMP;
        let mut runtime = NodeRuntime::start_network(
            &directory,
            NetworkId::Regtest,
            u64::from(base_time),
        )
        .unwrap();
        let params = ChainParams::for_network(NetworkId::Regtest);
        let miner = [2u8; 33];

        for height in 1..=MAX_REORG_DEPTH + 1 {
            let timestamp = base_time + u32::try_from(height).unwrap();
            runtime
                .build_mine_and_process_block(
                    timestamp,
                    u64::from(timestamp),
                    miner.to_vec(),
                    1_000_000,
                )
                .unwrap();
        }

        let genesis_hash = runtime.headers().hash_at(0).unwrap();
        let side_timestamp = base_time + 1_000;
        let side = mine_competing_block(
            1,
            side_timestamp,
            genesis_hash,
            &[3u8; 33],
            params.pow_limit_bits,
        );
        let side_hash = side.hash();
        let result = runtime.process_block(side, u64::from(side_timestamp));

        assert!(matches!(result, Err(RecoveryError::HeaderValidation(_))));
        assert_eq!(runtime.height(), MAX_REORG_DEPTH + 1);
        assert!(!runtime.headers().contains_header(&side_hash));
        assert!(!runtime.blocks.contains_key(&side_hash));

        drop(runtime);
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn caps_retained_side_branch_blocks() {
        let directory = test_directory("side-block-cap");
        let base_time = GENESIS_TIMESTAMP;
        let mut runtime = NodeRuntime::start_network(
            &directory,
            NetworkId::Regtest,
            u64::from(base_time + 10_000),
        )
        .unwrap();
        let params = ChainParams::for_network(NetworkId::Regtest);
        let miner = [2u8; 33];
        let genesis_hash = runtime.headers().hash_at(0).unwrap();

        let active_timestamp = base_time + 1;
        let active = mine_competing_block(
            1,
            active_timestamp,
            genesis_hash,
            &miner,
            params.pow_limit_bits,
        );
        runtime
            .process_block(active, u64::from(base_time + 10_000))
            .unwrap();

        for index in 0..MAX_SIDE_BRANCH_BLOCKS - 1 {
            let mut bytes = [0u8; 32];
            bytes[..8].copy_from_slice(&(index as u64).to_le_bytes());
            bytes[8] = 0xCC;
            runtime.side_blocks.insert(Hash256::from_bytes(bytes));
        }

        let first_timestamp = base_time + 100;
        let first_side = mine_competing_block(
            1,
            first_timestamp,
            genesis_hash,
            &miner,
            params.pow_limit_bits,
        );
        runtime
            .process_block(first_side, u64::from(base_time + 10_000))
            .unwrap();
        assert_eq!(runtime.side_blocks.len(), MAX_SIDE_BRANCH_BLOCKS);

        let second_timestamp = base_time + 101;
        let second_side = mine_competing_block(
            1,
            second_timestamp,
            genesis_hash,
            &miner,
            params.pow_limit_bits,
        );
        let second_hash = second_side.hash();
        let result = runtime.process_block(second_side, u64::from(base_time + 10_000));

        assert!(matches!(result, Err(RecoveryError::HeaderValidation(_))));
        assert_eq!(runtime.side_blocks.len(), MAX_SIDE_BRANCH_BLOCKS);
        assert!(!runtime.blocks.contains_key(&second_hash));

        drop(runtime);
        fs::remove_dir_all(directory).unwrap();
    }
}
