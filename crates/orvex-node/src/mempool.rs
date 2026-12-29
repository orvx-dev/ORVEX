use std::collections::{HashMap, HashSet};

use orvex_primitives::{Amount, Hash256, Height};
use orvex_transaction::Transaction;

use crate::template::TEMPLATE_COINBASE_SIZE;
use crate::utxo::{UtxoOverlay, UtxoSet, ValidatedTransaction};

pub const MAX_BLOCK_SIZE: usize = 4_000_000;
pub const MAX_MEMPOOL_BYTES: usize = 64 * 1024 * 1024;
const BLOCK_HEADER_SIZE: usize = 80;
const MAX_MEMPOOL_TRANSACTIONS: usize = 5_000;
const MAX_TRANSACTION_SIZE: usize = 100_000;

fn compact_size_len(value: usize) -> usize {
    if value < 253 {
        1
    } else if value <= 0xffff {
        3
    } else if value <= 0xffff_ffff {
        5
    } else {
        9
    }
}

/// Size of a serialized block containing `transaction_count` transactions whose
/// serialized bodies total `transaction_bytes` (including the coinbase).
fn serialized_block_size(transaction_count: usize, transaction_bytes: usize) -> usize {
    BLOCK_HEADER_SIZE + compact_size_len(transaction_count) + transaction_bytes
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MempoolError {
    DuplicateTransaction,
    MempoolFull,
    TransactionTooLarge,
    InvalidTransaction(String),
    Serialization(String),
    FeeOverflow,
}

#[derive(Clone)]
struct MempoolEntry {
    transaction: Transaction,
    txid: Hash256,
    size: usize,
    fee: Amount,
}

#[derive(Default, Clone)]
pub struct Mempool {
    entries: Vec<MempoolEntry>,
    txid_index: HashMap<Hash256, usize>,
    overlay: UtxoOverlay,
    total_bytes: usize,
}

fn fee_rate_is_lower(
    left_fee: Amount,
    left_size: usize,
    right_fee: Amount,
    right_size: usize,
) -> bool {
    (left_fee as u128) * (right_size as u128) < (right_fee as u128) * (left_size as u128)
}

impl Mempool {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn total_bytes(&self) -> usize {
        self.total_bytes
    }

    pub fn transactions(&self) -> Vec<Transaction> {
        self.entries
            .iter()
            .map(|entry| entry.transaction.clone())
            .collect()
    }

    pub fn transaction_by_txid(&self, txid: &Hash256) -> Option<&Transaction> {
        let index = *self.txid_index.get(txid)?;
        self.entries.get(index).map(|entry| &entry.transaction)
    }

    pub fn submit(
        &mut self,
        transaction: Transaction,
        confirmed: &UtxoSet,
        next_height: Height,
    ) -> Result<Amount, MempoolError> {
        let txid = transaction
            .txid()
            .map_err(|error| MempoolError::Serialization(format!("{error:?}")))?;

        if self.txid_index.contains_key(&txid) {
            return Err(MempoolError::DuplicateTransaction);
        }

        if self.entries.len() >= MAX_MEMPOOL_TRANSACTIONS {
            return Err(MempoolError::MempoolFull);
        }

        let size = transaction
            .serialize()
            .map_err(|error| MempoolError::Serialization(format!("{error:?}")))?
            .len();

        if size > MAX_TRANSACTION_SIZE {
            return Err(MempoolError::TransactionTooLarge);
        }

        // Validate only the incoming transaction against the confirmed UTXO
        // set plus the existing unconfirmed overlay. Existing mempool entries
        // were validated when admitted and are revalidated after block changes.
        let validated = confirmed
            .validate_transaction_with_overlay(&transaction, txid, next_height, &self.overlay)
            .map_err(|error| MempoolError::InvalidTransaction(format!("{error:?}")))?;
        let fee = validated.fee;

        let new_total_bytes = self
            .total_bytes
            .checked_add(size)
            .ok_or(MempoolError::MempoolFull)?;

        if new_total_bytes <= MAX_MEMPOOL_BYTES {
            let index = self.entries.len();
            self.overlay
                .apply(validated.spent, validated.created, next_height);
            self.total_bytes = new_total_bytes;
            self.entries.push(MempoolEntry {
                transaction,
                txid,
                size,
                fee,
            });
            self.txid_index.insert(txid, index);

            return Ok(fee);
        }

        // The pool is over its byte budget: evict the lowest fee-rate
        // transactions on a scratch copy, then rebuild the overlay before
        // admitting the new transaction. Nothing is mutated if eviction cannot
        // make enough room or the incoming transaction becomes invalid.
        let required_bytes = new_total_bytes - MAX_MEMPOOL_BYTES;
        let mut rebuilt = self.clone();

        rebuilt.evict_lowest_fee_rate(
            &transaction,
            fee,
            size,
            required_bytes,
            confirmed,
            next_height,
        )?;

        if rebuilt.total_bytes + size > MAX_MEMPOOL_BYTES {
            return Err(MempoolError::MempoolFull);
        }

        let rebuilt_validation = confirmed
            .validate_transaction_with_overlay(
                &transaction,
                txid,
                next_height,
                &rebuilt.overlay,
            )
            .map_err(|error| MempoolError::InvalidTransaction(format!("{error:?}")))?;

        let index = rebuilt.entries.len();
        rebuilt.overlay.apply(
            rebuilt_validation.spent,
            rebuilt_validation.created,
            next_height,
        );
        rebuilt.total_bytes += size;
        rebuilt.entries.push(MempoolEntry {
            transaction,
            txid,
            size,
            fee,
        });
        rebuilt.txid_index.insert(txid, index);
        *self = rebuilt;

        Ok(fee)
    }

    fn evict_lowest_fee_rate(
        &mut self,
        incoming: &Transaction,
        incoming_fee: Amount,
        incoming_size: usize,
        required_bytes: usize,
        confirmed: &UtxoSet,
        next_height: Height,
    ) -> Result<(), MempoolError> {
        let mut ancestors = HashSet::new();
        let mut stack: Vec<Hash256> = incoming
            .inputs
            .iter()
            .map(|input| input.previous_txid)
            .collect();

        while let Some(txid) = stack.pop() {
            if !ancestors.insert(txid) {
                continue;
            }

            if let Some(&index) = self.txid_index.get(&txid)
                && let Some(entry) = self.entries.get(index)
            {
                stack.extend(entry.transaction.inputs.iter().map(|input| input.previous_txid));
            }
        }

        let mut candidates: Vec<usize> = (0..self.entries.len()).collect();
        candidates.sort_by(|&left, &right| {
            let left_entry = &self.entries[left];
            let right_entry = &self.entries[right];

            (left_entry.fee as u128)
                .saturating_mul(right_entry.size as u128)
                .cmp(
                    &(right_entry.fee as u128)
                        .saturating_mul(left_entry.size as u128),
                )
                .then_with(|| left_entry.txid.as_bytes().cmp(right_entry.txid.as_bytes()))
        });

        let mut freed_bytes = 0usize;
        let mut evicted = HashSet::new();

        for index in candidates {
            if freed_bytes >= required_bytes {
                break;
            }

            let entry = &self.entries[index];

            // Never evict a transaction that the incoming transaction (directly
            // or transitively) depends on.
            if ancestors.contains(&entry.txid) {
                continue;
            }

            // Only displace strictly lower fee-rate transactions.
            if !fee_rate_is_lower(entry.fee, entry.size, incoming_fee, incoming_size) {
                return Err(MempoolError::MempoolFull);
            }

            evicted.insert(entry.txid);
            freed_bytes = freed_bytes.saturating_add(entry.size);
        }

        if freed_bytes < required_bytes {
            return Err(MempoolError::MempoolFull);
        }

        self.entries
            .retain(|entry| !evicted.contains(&entry.txid));
        self.revalidate(confirmed, next_height);
        Ok(())
    }

    pub fn remove_confirmed(
        &mut self,
        confirmed_transactions: &[Transaction],
        confirmed_utxos: &UtxoSet,
        next_height: Height,
    ) {
        let confirmed_txids: HashSet<Hash256> = confirmed_transactions
            .iter()
            .filter_map(|tx| tx.txid().ok())
            .collect();

        self.entries
            .retain(|entry| !confirmed_txids.contains(&entry.txid));

        self.revalidate(confirmed_utxos, next_height);
    }

    pub fn revalidate(&mut self, confirmed: &UtxoSet, next_height: Height) {
        let old_entries = std::mem::take(&mut self.entries);
        self.txid_index.clear();
        self.overlay = UtxoOverlay::default();
        self.total_bytes = 0;

        for mut entry in old_entries {
            let Ok(validated) = confirmed.validate_transaction_with_overlay(
                &entry.transaction,
                entry.txid,
                next_height,
                &self.overlay,
            ) else {
                continue;
            };

            let Some(new_total_bytes) = self.total_bytes.checked_add(entry.size) else {
                continue;
            };

            if new_total_bytes > MAX_MEMPOOL_BYTES {
                continue;
            }

            self.overlay
                .apply(validated.spent, validated.created, next_height);
            let index = self.entries.len();
            self.txid_index.insert(entry.txid, index);
            entry.fee = validated.fee;
            self.entries.push(entry);
            self.total_bytes = new_total_bytes;
        }
    }

    /// Selects transactions in dependency-safe fee-rate order.
    /// A child transaction becomes eligible after its parent is selected.
    pub fn select_for_block(
        &self,
        confirmed: &UtxoSet,
        next_height: Height,
    ) -> Result<(Vec<Transaction>, Amount), MempoolError> {
        let mut remaining: Vec<&MempoolEntry> = self.entries.iter().collect();
        let mut selected_overlay = UtxoOverlay::default();
        let mut selected = Vec::new();
        let mut selected_bytes: usize = 0;
        let mut total_fees: Amount = 0;

        loop {
            let mut best: Option<(usize, ValidatedTransaction)> = None;

            for (index, entry) in remaining.iter().enumerate() {
                let Some(candidate_transaction_bytes) = TEMPLATE_COINBASE_SIZE
                    .checked_add(selected_bytes)
                    .and_then(|bytes| bytes.checked_add(entry.size))
                else {
                    continue;
                };

                // Account for the block header, transaction-count prefix, coinbase,
                // and every already selected transaction before validating a candidate.
                let projected_block_size = serialized_block_size(
                    selected.len().saturating_add(2),
                    candidate_transaction_bytes,
                );

                if projected_block_size > MAX_BLOCK_SIZE {
                    continue;
                }

                let Ok(validated) = confirmed.validate_transaction_with_overlay(
                    &entry.transaction,
                    entry.txid,
                    next_height,
                    &selected_overlay,
                ) else {
                    continue;
                };

                let fee = validated.fee;
                let is_better = match &best {
                    None => true,
                    Some((best_index, best_validated)) => {
                        let best_size = remaining[*best_index].size as u128;
                        let candidate_size = entry.size as u128;

                        (fee as u128) * best_size
                            > (best_validated.fee as u128) * candidate_size
                    }
                };

                if is_better {
                    best = Some((index, validated));
                }
            }

            let Some((best_index, validated)) = best else {
                break;
            };

            let entry = remaining.remove(best_index);
            selected_bytes = selected_bytes
                .checked_add(entry.size)
                .ok_or(MempoolError::FeeOverflow)?;
            total_fees = total_fees
                .checked_add(validated.fee)
                .ok_or(MempoolError::FeeOverflow)?;

            selected_overlay.apply(validated.spent, validated.created, next_height);
            selected.push(entry.transaction.clone());
        }

        Ok((selected, total_fees))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::utxo::OutPoint;
    use orvex_crypto::{public_key_from_secret, sign_digest};
    use orvex_primitives::Hash256;
    use orvex_transaction::{TxInput, TxOutput};
    use sha2::{Digest, Sha256};

    const SECRET: [u8; 32] = [7; 32];

    fn signed_spend(
        previous_txid: Hash256,
        previous_output: &TxOutput,
        output_amount: Amount,
    ) -> Transaction {
        let public_key = public_key_from_secret(SECRET).unwrap();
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

        let mut data = transaction.serialize().unwrap();
        data.extend_from_slice(&0u64.to_le_bytes());
        data.extend_from_slice(&previous_output.amount.to_le_bytes());
        data.extend_from_slice(&(previous_output.locking_script.len() as u64).to_le_bytes());
        data.extend_from_slice(&previous_output.locking_script);

        let first = Sha256::digest(&data);
        let second = Sha256::digest(first);
        let mut digest = [0u8; 32];
        digest.copy_from_slice(&second);

        let signature = sign_digest(SECRET, digest).unwrap();
        let mut unlocking_script = public_key.to_vec();
        unlocking_script.extend_from_slice(&signature);
        transaction.inputs[0].unlocking_script = unlocking_script;

        transaction
    }

    #[test]
    fn submit_validates_against_confirmed_and_mempool_overlay() {
        let public_key = public_key_from_secret(SECRET).unwrap();
        let mut confirmed = UtxoSet::new();
        let previous_txid = Hash256([1u8; 32]);
        let previous_output = TxOutput {
            amount: 1_000,
            locking_script: public_key.to_vec(),
        };

        confirmed
            .insert(
                OutPoint {
                    txid: previous_txid,
                    output_index: 0,
                },
                previous_output.clone(),
            )
            .unwrap();

        let first = signed_spend(previous_txid, &previous_output, 900);
        let first_txid = first.txid().unwrap();
        let second = signed_spend(first_txid, &first.outputs[0], 800);
        let second_txid = second.txid().unwrap();

        let mut mempool = Mempool::new();
        assert_eq!(mempool.submit(first.clone(), &confirmed, 1).unwrap(), 100);
        assert_eq!(mempool.submit(second.clone(), &confirmed, 1).unwrap(), 100);
        assert_eq!(mempool.len(), 2);
        assert_eq!(mempool.transaction_by_txid(&first_txid), Some(&first));
        assert_eq!(mempool.transaction_by_txid(&second_txid), Some(&second));

        // Spending an output already spent by the mempool overlay is rejected.
        let double_spend = signed_spend(previous_txid, &previous_output, 890);
        assert!(matches!(
            mempool.submit(double_spend, &confirmed, 1),
            Err(MempoolError::InvalidTransaction(_))
        ));
        assert_eq!(mempool.len(), 2);

        // An unknown input is rejected without disturbing existing entries.
        let unknown_input = signed_spend(Hash256([9u8; 32]), &previous_output, 500);
        assert!(matches!(
            mempool.submit(unknown_input, &confirmed, 1),
            Err(MempoolError::InvalidTransaction(_))
        ));
        assert_eq!(mempool.len(), 2);
        assert_eq!(mempool.transaction_by_txid(&first_txid), Some(&first));
        assert_eq!(mempool.transaction_by_txid(&second_txid), Some(&second));

        // Failed submissions must leave the overlay usable for future children.
        let third = signed_spend(second_txid, &second.outputs[0], 700);
        let third_txid = third.txid().unwrap();
        assert_eq!(mempool.submit(third.clone(), &confirmed, 1).unwrap(), 100);
        assert_eq!(mempool.len(), 3);
        assert_eq!(mempool.transaction_by_txid(&third_txid), Some(&third));
    }

    #[test]
    fn remove_confirmed_rebuilds_overlay_and_txid_index() {
        let public_key = public_key_from_secret(SECRET).unwrap();
        let mut confirmed = UtxoSet::new();
        let previous_txid = Hash256([2u8; 32]);
        let previous_output = TxOutput {
            amount: 1_000,
            locking_script: public_key.to_vec(),
        };

        confirmed
            .insert(
                OutPoint {
                    txid: previous_txid,
                    output_index: 0,
                },
                previous_output.clone(),
            )
            .unwrap();

        let first = signed_spend(previous_txid, &previous_output, 900);
        let first_txid = first.txid().unwrap();
        let second = signed_spend(first_txid, &first.outputs[0], 800);
        let second_txid = second.txid().unwrap();

        let mut mempool = Mempool::new();
        mempool.submit(first.clone(), &confirmed, 1).unwrap();
        mempool.submit(second.clone(), &confirmed, 1).unwrap();

        let mut after_block = confirmed.clone();
        after_block.validate_and_apply_at(&first, 2).unwrap();
        mempool.remove_confirmed(&[first], &after_block, 3);

        assert_eq!(mempool.len(), 1);
        assert_eq!(mempool.transaction_by_txid(&first_txid), None);
        assert_eq!(mempool.transaction_by_txid(&second_txid), Some(&second));
    }

    #[test]
    fn selection_builds_incremental_overlay_for_chained_transactions() {
        let public_key = public_key_from_secret(SECRET).unwrap();
        let mut confirmed = UtxoSet::new();
        let first_funding = Hash256([3u8; 32]);
        let second_funding = Hash256([4u8; 32]);

        for txid in [first_funding, second_funding] {
            confirmed
                .insert(
                    OutPoint {
                        txid,
                        output_index: 0,
                    },
                    TxOutput {
                        amount: 1_000,
                        locking_script: public_key.to_vec(),
                    },
                )
                .unwrap();
        }

        let parent_output = confirmed
            .get(&OutPoint {
                txid: first_funding,
                output_index: 0,
            })
            .unwrap()
            .clone();
        let sibling_output = confirmed
            .get(&OutPoint {
                txid: second_funding,
                output_index: 0,
            })
            .unwrap()
            .clone();

        let parent = signed_spend(first_funding, &parent_output, 900);
        let parent_txid = parent.txid().unwrap();
        let child = signed_spend(parent_txid, &parent.outputs[0], 300);
        let sibling = signed_spend(second_funding, &sibling_output, 950);

        let mut mempool = Mempool::new();
        assert_eq!(mempool.submit(parent.clone(), &confirmed, 1).unwrap(), 100);
        assert_eq!(mempool.submit(child.clone(), &confirmed, 1).unwrap(), 600);
        assert_eq!(
            mempool.submit(sibling.clone(), &confirmed, 1).unwrap(),
            50
        );

        let (selected, total_fees) = mempool.select_for_block(&confirmed, 1).unwrap();

        assert_eq!(total_fees, 750);
        assert_eq!(
            selected
                .iter()
                .map(|transaction| transaction.txid().unwrap())
                .collect::<Vec<_>>(),
            vec![
                parent.txid().unwrap(),
                child.txid().unwrap(),
                sibling.txid().unwrap()
            ]
        );
        assert_eq!(confirmed.len(), 2);
    }

    #[test]
    fn byte_cap_evicts_lowest_fee_rate_transactions() {
        let public_key = public_key_from_secret(SECRET).unwrap();
        let mut confirmed = UtxoSet::new();
        let mut funding = Vec::new();

        for index in 1..=4u8 {
            let previous_txid = Hash256([index; 32]);
            let previous_output = TxOutput {
                amount: 1_000,
                locking_script: public_key.to_vec(),
            };
            confirmed
                .insert(
                    OutPoint {
                        txid: previous_txid,
                        output_index: 0,
                    },
                    previous_output.clone(),
                )
                .unwrap();
            funding.push((previous_txid, previous_output));
        }

        let low = signed_spend(funding[0].0, &funding[0].1, 990);
        let medium = signed_spend(funding[1].0, &funding[1].1, 900);
        let high = signed_spend(funding[2].0, &funding[2].1, 800);
        let incoming = signed_spend(funding[3].0, &funding[3].1, 850);
        let low_txid = low.txid().unwrap();
        let medium_txid = medium.txid().unwrap();
        let high_txid = high.txid().unwrap();
        let incoming_txid = incoming.txid().unwrap();

        let mut mempool = Mempool::new();
        mempool.submit(low.clone(), &confirmed, 1).unwrap();
        mempool.submit(medium.clone(), &confirmed, 1).unwrap();
        mempool.submit(high.clone(), &confirmed, 1).unwrap();

        let expected_bytes: usize = [&low, &medium, &high]
            .iter()
            .map(|tx| tx.serialize().unwrap().len())
            .sum();
        assert_eq!(mempool.total_bytes(), expected_bytes);

        // Force the byte accounting just over the cap so submitting the new
        // transaction must evict the lowest fee-rate entry.
        let incoming_size = incoming.serialize().unwrap().len();
        mempool.total_bytes = MAX_MEMPOOL_BYTES - incoming_size + 1;
        assert_eq!(mempool.submit(incoming.clone(), &confirmed, 1).unwrap(), 150);

        assert_eq!(mempool.len(), 3);
        assert_eq!(mempool.transaction_by_txid(&low_txid), None);
        assert!(mempool.transaction_by_txid(&medium_txid).is_some());
        assert!(mempool.transaction_by_txid(&high_txid).is_some());
        assert!(mempool.transaction_by_txid(&incoming_txid).is_some());

        let actual_bytes: usize = [&medium, &high, &incoming]
            .iter()
            .map(|tx| tx.serialize().unwrap().len())
            .sum();
        assert_eq!(mempool.total_bytes(), actual_bytes);
    }

    #[test]
    fn oversized_selection_is_capped_by_serialized_block_size() {
        let public_key = public_key_from_secret(SECRET).unwrap();
        let mut confirmed = UtxoSet::new();
        let mut mempool = Mempool::new();
        let declared_size = MAX_TRANSACTION_SIZE;

        for index in 0..45u8 {
            let previous_txid = Hash256([index + 1; 32]);
            let previous_output = TxOutput {
                amount: 1_000_000,
                locking_script: public_key.to_vec(),
            };

            confirmed
                .insert(
                    OutPoint {
                        txid: previous_txid,
                        output_index: 0,
                    },
                    previous_output.clone(),
                )
                .unwrap();

            let transaction = signed_spend(previous_txid, &previous_output, 999_000);
            let txid = transaction.txid().unwrap();
            mempool.entries.push(MempoolEntry {
                transaction,
                txid,
                size: declared_size,
                fee: 1_000,
            });
        }

        let (selected, total_fees) = mempool.select_for_block(&confirmed, 1).unwrap();
        let expected_count = 39;

        assert_eq!(selected.len(), expected_count);
        assert_eq!(
            total_fees,
            (expected_count as Amount) * (1_000_000 - 999_000)
        );

        let selected_block_size = serialized_block_size(
            selected.len() + 1,
            TEMPLATE_COINBASE_SIZE + selected.len() * declared_size,
        );
        assert!(selected_block_size <= MAX_BLOCK_SIZE);

        let oversized_block_size = serialized_block_size(
            selected.len() + 2,
            TEMPLATE_COINBASE_SIZE + (selected.len() + 1) * declared_size,
        );
        assert!(oversized_block_size > MAX_BLOCK_SIZE);
    }
}
