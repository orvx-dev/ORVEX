use std::collections::{HashMap, HashSet};

use orvex_block::Block;

use orvex_crypto::{public_key_from_secret, sign_digest, verify_digest};
use orvex_primitives::{Amount, Hash256, Height, MAX_SUPPLY, subsidy_at_height};
use orvex_transaction::{Transaction, TxInput, TxOutput};
use sha2::{Digest, Sha256};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct OutPoint {
    pub txid: Hash256,
    pub output_index: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UtxoError {
    UnknownInput,
    InputTotalOverflow,
    OutputTotalOverflow,
    InsufficientInputValue,
    DuplicateOutput,
    InvalidOutputAmount,
    InvalidLockingScript,
    InvalidSignature,
    InvalidTransaction,
    InvalidBlock,
    MissingCoinbase,
    MultipleCoinbase,
    InvalidCoinbase,
    CoinbaseRewardTooHigh,
    AmountOverflow,
    NullOutpointInRegularTransaction,
    ImmatureCoinbase,
    SupplyCapExceeded,
    InvalidSecretKey,
    InvalidSpendAmount,
    InsufficientSpendableFunds,
}

const COINBASE_MATURITY: Height = 100;

#[derive(Debug, Clone)]
pub(crate) struct UtxoEntry {
    pub(crate) output: TxOutput,
    pub(crate) created_height: Height,
    pub(crate) is_coinbase: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Balance {
    pub total: Amount,
    pub spendable: Amount,
    pub immature: Amount,
}

#[derive(Debug, Clone, Default)]
pub struct UtxoSet {
    pub(crate) outputs: HashMap<OutPoint, UtxoEntry>,
    pub(crate) total_minted: Amount,
}

/// A lightweight unconfirmed-transaction overlay on top of a confirmed UTXO
/// set. It lets mempool admission validate a new transaction without cloning
/// or replaying the whole mempool.
#[derive(Debug, Clone, Default)]
pub(crate) struct UtxoOverlay {
    spent: HashSet<OutPoint>,
    created: HashMap<OutPoint, UtxoEntry>,
}

pub(crate) struct ValidatedTransaction {
    pub(crate) fee: Amount,
    pub(crate) spent: Vec<OutPoint>,
    pub(crate) created: Vec<(OutPoint, TxOutput)>,
}

impl UtxoOverlay {
    fn previous_entry(&self, confirmed: &UtxoSet, outpoint: &OutPoint) -> Option<UtxoEntry> {
        if self.spent.contains(outpoint) {
            return None;
        }

        self.created
            .get(outpoint)
            .cloned()
            .or_else(|| confirmed.outputs.get(outpoint).cloned())
    }

    fn contains_output(&self, confirmed: &UtxoSet, outpoint: &OutPoint) -> bool {
        self.created.contains_key(outpoint) || confirmed.outputs.contains_key(outpoint)
    }

    pub(crate) fn apply(
        &mut self,
        spent: Vec<OutPoint>,
        created: Vec<(OutPoint, TxOutput)>,
        height: Height,
    ) {
        for outpoint in spent {
            self.created.remove(&outpoint);
            self.spent.insert(outpoint);
        }

        for (outpoint, output) in created {
            self.created.insert(
                outpoint,
                UtxoEntry {
                    output,
                    created_height: height,
                    is_coinbase: false,
                },
            );
        }
    }
}

impl UtxoSet {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn len(&self) -> usize {
        self.outputs.len()
    }

    pub fn is_empty(&self) -> bool {
        self.outputs.is_empty()
    }

    pub fn get(&self, outpoint: &OutPoint) -> Option<&TxOutput> {
        self.outputs.get(outpoint).map(|entry| &entry.output)
    }

    pub fn total_minted(&self) -> Amount {
        self.total_minted
    }

    /// Sums unspent outputs paying `locking_script`. Coinbase outputs are
    /// considered spendable once they can be included in the next block.
    pub fn balance_for_script(&self, locking_script: &[u8], tip_height: Height) -> Balance {
        let next_height = tip_height.saturating_add(1);
        let mut balance = Balance::default();

        for entry in self.outputs.values() {
            if entry.output.locking_script.as_slice() != locking_script {
                continue;
            }

            let amount = entry.output.amount;
            balance.total = balance.total.saturating_add(amount);

            let spendable = !entry.is_coinbase
                || next_height
                    >= entry
                        .created_height
                        .saturating_add(COINBASE_MATURITY);

            if spendable {
                balance.spendable = balance.spendable.saturating_add(amount);
            } else {
                balance.immature = balance.immature.saturating_add(amount);
            }
        }

        balance
    }

    /// Selects mature unspent outputs paying `locking_script` until their sum
    /// covers `required_amount`. Selection order is deterministic.
    pub fn select_spendable_for_script(
        &self,
        locking_script: &[u8],
        tip_height: Height,
        required_amount: Amount,
    ) -> Result<Vec<(OutPoint, TxOutput)>, UtxoError> {
        if required_amount == 0 {
            return Ok(Vec::new());
        }

        let next_height = tip_height.saturating_add(1);
        let mut candidates: Vec<(OutPoint, TxOutput)> = self
            .outputs
            .iter()
            .filter_map(|(outpoint, entry)| {
                if entry.output.locking_script.as_slice() != locking_script {
                    return None;
                }

                let spendable = !entry.is_coinbase
                    || next_height
                        >= entry
                            .created_height
                            .saturating_add(COINBASE_MATURITY);

                spendable.then(|| (*outpoint, entry.output.clone()))
            })
            .collect();

        candidates.sort_by(|(left, _), (right, _)| {
            left.txid
                .as_bytes()
                .cmp(right.txid.as_bytes())
                .then(left.output_index.cmp(&right.output_index))
        });

        let mut selected = Vec::new();
        let mut total: Amount = 0;

        for (outpoint, output) in candidates {
            total = total
                .checked_add(output.amount)
                .ok_or(UtxoError::AmountOverflow)?;
            selected.push((outpoint, output));

            if total >= required_amount {
                return Ok(selected);
            }
        }

        Err(UtxoError::InsufficientSpendableFunds)
    }

    /// Builds and signs a transaction spending mature outputs owned by
    /// `secret_key`. Any value left after `amount` and `fee` is returned to the
    /// sender as a change output.
    pub fn build_signed_transaction(
        &self,
        secret_key: [u8; 32],
        recipient_locking_script: &[u8],
        amount: Amount,
        fee: Amount,
        tip_height: Height,
    ) -> Result<Transaction, UtxoError> {
        if recipient_locking_script.len() != 33 {
            return Err(UtxoError::InvalidLockingScript);
        }

        if amount == 0 {
            return Err(UtxoError::InvalidSpendAmount);
        }

        let public_key =
            public_key_from_secret(secret_key).map_err(|_| UtxoError::InvalidSecretKey)?;
        let required_amount = amount.checked_add(fee).ok_or(UtxoError::AmountOverflow)?;
        let selected = self.select_spendable_for_script(
            &public_key,
            tip_height,
            required_amount,
        )?;

        let input_total = selected.iter().try_fold(0u64, |total, (_, output)| {
            total
                .checked_add(output.amount)
                .ok_or(UtxoError::InputTotalOverflow)
        })?;
        let change = input_total
            .checked_sub(required_amount)
            .ok_or(UtxoError::InsufficientInputValue)?;

        let mut outputs = vec![TxOutput {
            amount,
            locking_script: recipient_locking_script.to_vec(),
        }];

        if change > 0 {
            outputs.push(TxOutput {
                amount: change,
                locking_script: public_key.to_vec(),
            });
        }

        let mut transaction = Transaction {
            version: 1,
            inputs: selected
                .iter()
                .map(|(outpoint, _)| TxInput {
                    previous_txid: outpoint.txid,
                    previous_output_index: outpoint.output_index,
                    unlocking_script: Vec::new(),
                    sequence: u32::MAX,
                })
                .collect(),
            outputs,
            lock_time: 0,
        };

        for (index, (_, previous_output)) in selected.iter().enumerate() {
            let digest = Self::signature_digest(&transaction, index, previous_output)?;
            let signature =
                sign_digest(secret_key, digest).map_err(|_| UtxoError::InvalidSignature)?;

            let mut unlocking_script = Vec::with_capacity(97);
            unlocking_script.extend_from_slice(&public_key);
            unlocking_script.extend_from_slice(&signature);
            transaction.inputs[index].unlocking_script = unlocking_script;
        }

        Ok(transaction)
    }

    pub fn insert(&mut self, outpoint: OutPoint, output: TxOutput) -> Result<(), UtxoError> {
        self.insert_entry(outpoint, output, 0, false)
    }

    fn insert_coinbase(
        &mut self,
        outpoint: OutPoint,
        output: TxOutput,
        height: Height,
    ) -> Result<(), UtxoError> {
        self.insert_entry(outpoint, output, height, true)
    }

    fn insert_entry(
        &mut self,
        outpoint: OutPoint,
        output: TxOutput,
        height: Height,
        is_coinbase: bool,
    ) -> Result<(), UtxoError> {
        if output.amount == 0 || output.amount > MAX_SUPPLY {
            return Err(UtxoError::InvalidOutputAmount);
        }

        if output.locking_script.len() != 33 {
            return Err(UtxoError::InvalidLockingScript);
        }

        if self.outputs.contains_key(&outpoint) {
            return Err(UtxoError::DuplicateOutput);
        }

        self.outputs.insert(
            outpoint,
            UtxoEntry {
                output,
                created_height: height,
                is_coinbase,
            },
        );

        Ok(())
    }

    fn signature_digest(
        tx: &Transaction,
        input_index: usize,
        previous_output: &TxOutput,
    ) -> Result<[u8; 32], UtxoError> {
        let mut signing_tx = tx.clone();

        for input in &mut signing_tx.inputs {
            input.unlocking_script.clear();
        }

        let mut data = signing_tx
            .serialize()
            .map_err(|_| UtxoError::InvalidTransaction)?;

        data.extend_from_slice(&(input_index as u64).to_le_bytes());
        data.extend_from_slice(&previous_output.amount.to_le_bytes());
        data.extend_from_slice(&(previous_output.locking_script.len() as u64).to_le_bytes());
        data.extend_from_slice(&previous_output.locking_script);

        let first = Sha256::digest(&data);
        let second = Sha256::digest(first);

        let mut digest = [0u8; 32];
        digest.copy_from_slice(&second);
        Ok(digest)
    }

    /// Compatibility entry point for standalone transaction tests.
    pub fn validate_and_apply(&mut self, tx: &Transaction) -> Result<Amount, UtxoError> {
        self.validate_and_apply_at(tx, 0)
    }

    /// Validates a transaction at its containing block height.
    pub(crate) fn validate_and_apply_at(
        &mut self,
        tx: &Transaction,
        height: Height,
    ) -> Result<Amount, UtxoError> {
        let txid = tx.txid().map_err(|_| UtxoError::InvalidTransaction)?;
        let overlay = UtxoOverlay::default();
        let validated = self.validate_transaction_with_overlay(tx, txid, height, &overlay)?;

        // Apply state changes only after every check succeeds.
        for outpoint in validated.spent {
            self.outputs.remove(&outpoint);
        }

        for (outpoint, output) in validated.created {
            self.outputs.insert(
                outpoint,
                UtxoEntry {
                    output,
                    created_height: height,
                    is_coinbase: false,
                },
            );
        }

        Ok(validated.fee)
    }

    /// Validates a transaction against this confirmed UTXO set plus an
    /// unconfirmed overlay, without mutating either one. The caller supplies
    /// the already-computed `txid` so validation does not repeat serialization
    /// or hashing work.
    pub(crate) fn validate_transaction_with_overlay(
        &self,
        tx: &Transaction,
        txid: Hash256,
        height: Height,
        overlay: &UtxoOverlay,
    ) -> Result<ValidatedTransaction, UtxoError> {
        tx.validate_basic()
            .map_err(|_| UtxoError::InvalidTransaction)?;

        let mut input_total: Amount = 0;
        let mut spent_outputs = Vec::with_capacity(tx.inputs.len());

        for (index, input) in tx.inputs.iter().enumerate() {
            let outpoint = OutPoint {
                txid: input.previous_txid,
                output_index: input.previous_output_index,
            };

            let previous_entry = overlay
                .previous_entry(self, &outpoint)
                .ok_or(UtxoError::UnknownInput)?;

            if previous_entry.is_coinbase {
                let spendable_height = previous_entry
                    .created_height
                    .checked_add(COINBASE_MATURITY)
                    .ok_or(UtxoError::ImmatureCoinbase)?;

                if height < spendable_height {
                    return Err(UtxoError::ImmatureCoinbase);
                }
            }

            let previous_output = previous_entry.output;

            if previous_output.locking_script.len() != 33 || input.unlocking_script.len() != 97 {
                return Err(UtxoError::InvalidSignature);
            }

            let public_key = &input.unlocking_script[..33];
            let signature = &input.unlocking_script[33..];

            if public_key != previous_output.locking_script.as_slice() {
                return Err(UtxoError::InvalidSignature);
            }

            let digest = Self::signature_digest(tx, index, &previous_output)?;

            let valid = verify_digest(public_key, digest, signature)
                .map_err(|_| UtxoError::InvalidSignature)?;

            if !valid {
                return Err(UtxoError::InvalidSignature);
            }

            input_total = input_total
                .checked_add(previous_output.amount)
                .ok_or(UtxoError::InputTotalOverflow)?;

            spent_outputs.push(outpoint);
        }

        let mut output_total: Amount = 0;

        for output in &tx.outputs {
            if output.locking_script.len() != 33 {
                return Err(UtxoError::InvalidLockingScript);
            }

            output_total = output_total
                .checked_add(output.amount)
                .ok_or(UtxoError::OutputTotalOverflow)?;
        }

        if input_total < output_total {
            return Err(UtxoError::InsufficientInputValue);
        }

        let fee = input_total - output_total;

        let mut new_outputs = Vec::with_capacity(tx.outputs.len());

        for (index, output) in tx.outputs.iter().enumerate() {
            let outpoint = OutPoint {
                txid,
                output_index: u32::try_from(index).map_err(|_| UtxoError::InvalidTransaction)?,
            };

            if overlay.contains_output(self, &outpoint) {
                return Err(UtxoError::DuplicateOutput);
            }

            new_outputs.push((outpoint, output.clone()));
        }

        Ok(ValidatedTransaction {
            fee,
            spent: spent_outputs,
            created: new_outputs,
        })
    }

    fn is_coinbase(tx: &Transaction) -> bool {
        tx.inputs.len() == 1
            && tx.inputs[0].previous_txid == Hash256::ZERO
            && tx.inputs[0].previous_output_index == u32::MAX
    }

    /// Validates an entire block against a temporary UTXO copy.
    /// The original state changes only if every check succeeds.
    pub fn validate_and_apply_block(
        &mut self,
        block: &Block,
        height: Height,
    ) -> Result<Amount, UtxoError> {
        block.validate().map_err(|_| UtxoError::InvalidBlock)?;

        let coinbase = block
            .transactions
            .first()
            .ok_or(UtxoError::MissingCoinbase)?;

        if !Self::is_coinbase(coinbase) {
            return Err(UtxoError::MissingCoinbase);
        }

        if block.transactions.iter().skip(1).any(Self::is_coinbase) {
            return Err(UtxoError::MultipleCoinbase);
        }

        if coinbase.outputs.is_empty() {
            return Err(UtxoError::InvalidCoinbase);
        }

        let mut staged = self.clone();
        let mut total_fees: Amount = 0;

        // Validate ordinary transactions in block order.
        // Coinbase outputs are deliberately unavailable until the end.
        for tx in block.transactions.iter().skip(1) {
            if tx.inputs.iter().any(|input| {
                input.previous_txid == Hash256::ZERO && input.previous_output_index == u32::MAX
            }) {
                return Err(UtxoError::NullOutpointInRegularTransaction);
            }

            let fee = staged.validate_and_apply_at(tx, height)?;

            total_fees = total_fees
                .checked_add(fee)
                .ok_or(UtxoError::AmountOverflow)?;
        }

        let allowed_reward = subsidy_at_height(height)
            .checked_add(total_fees)
            .ok_or(UtxoError::AmountOverflow)?;

        let mut coinbase_total: Amount = 0;

        for output in &coinbase.outputs {
            if output.amount == 0 || output.amount > MAX_SUPPLY || output.locking_script.len() != 33
            {
                return Err(UtxoError::InvalidCoinbase);
            }

            coinbase_total = coinbase_total
                .checked_add(output.amount)
                .ok_or(UtxoError::AmountOverflow)?;
        }

        if coinbase_total > allowed_reward {
            return Err(UtxoError::CoinbaseRewardTooHigh);
        }

        // Fees are recycled existing coins, not newly issued supply.
        let newly_minted = coinbase_total.saturating_sub(total_fees);
        let updated_supply = staged
            .total_minted
            .checked_add(newly_minted)
            .ok_or(UtxoError::AmountOverflow)?;

        if updated_supply > MAX_SUPPLY {
            return Err(UtxoError::SupplyCapExceeded);
        }

        staged.total_minted = updated_supply;

        // Add coinbase outputs only after all normal transactions pass.
        let coinbase_txid = coinbase.txid().map_err(|_| UtxoError::InvalidTransaction)?;

        for (index, output) in coinbase.outputs.iter().enumerate() {
            let outpoint = OutPoint {
                txid: coinbase_txid,
                output_index: u32::try_from(index).map_err(|_| UtxoError::InvalidTransaction)?,
            };

            staged.insert_coinbase(outpoint, output.clone(), height)?;
        }

        // Atomic commit.
        *self = staged;

        Ok(total_fees)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use orvex_crypto::{public_key_from_secret, sign_digest};
    use orvex_transaction::TxInput;

    const SECRET: [u8; 32] = [1; 32];

    fn public_key() -> [u8; 33] {
        public_key_from_secret(SECRET).unwrap()
    }

    fn sample_output(amount: Amount) -> TxOutput {
        TxOutput {
            amount,
            locking_script: public_key().to_vec(),
        }
    }

    fn signed_transaction(
        previous_txid: Hash256,
        input_amount: Amount,
        output_amount: Amount,
    ) -> Transaction {
        let previous_output = sample_output(input_amount);

        let mut tx = Transaction {
            version: 1,
            inputs: vec![TxInput {
                previous_txid,
                previous_output_index: 0,
                unlocking_script: vec![],
                sequence: u32::MAX,
            }],
            outputs: vec![sample_output(output_amount)],
            lock_time: 0,
        };

        let digest = UtxoSet::signature_digest(&tx, 0, &previous_output).unwrap();
        let signature = sign_digest(SECRET, digest).unwrap();

        let mut unlocking_script = public_key().to_vec();
        unlocking_script.extend_from_slice(&signature);
        tx.inputs[0].unlocking_script = unlocking_script;

        tx
    }

    fn populated_set(txid: Hash256, amount: Amount) -> UtxoSet {
        let mut set = UtxoSet::new();

        set.insert(
            OutPoint {
                txid,
                output_index: 0,
            },
            sample_output(amount),
        )
        .unwrap();

        set
    }

    #[test]
    fn accepts_valid_signed_spend_and_calculates_fee() {
        let previous_txid = Hash256([1; 32]);
        let mut set = populated_set(previous_txid, 100);
        let tx = signed_transaction(previous_txid, 100, 80);

        assert_eq!(set.validate_and_apply(&tx), Ok(20));
        assert_eq!(set.len(), 1);
    }

    #[test]
    fn rejects_unknown_input() {
        let mut set = UtxoSet::new();
        let tx = signed_transaction(Hash256([2; 32]), 100, 80);

        assert_eq!(set.validate_and_apply(&tx), Err(UtxoError::UnknownInput));
    }

    #[test]
    fn rejects_spending_more_than_input_value() {
        let previous_txid = Hash256([3; 32]);
        let mut set = populated_set(previous_txid, 50);
        let tx = signed_transaction(previous_txid, 50, 80);

        assert_eq!(
            set.validate_and_apply(&tx),
            Err(UtxoError::InsufficientInputValue)
        );

        assert_eq!(set.len(), 1);
    }

    #[test]
    fn rejects_spending_the_same_output_twice() {
        let previous_txid = Hash256([4; 32]);
        let mut set = populated_set(previous_txid, 100);
        let tx = signed_transaction(previous_txid, 100, 80);

        assert_eq!(set.validate_and_apply(&tx), Ok(20));

        assert_eq!(set.validate_and_apply(&tx), Err(UtxoError::UnknownInput));
    }

    #[test]
    fn rejects_wrong_signature() {
        let previous_txid = Hash256([5; 32]);
        let mut set = populated_set(previous_txid, 100);
        let mut tx = signed_transaction(previous_txid, 100, 80);

        tx.inputs[0].unlocking_script[40] ^= 1;

        assert_eq!(
            set.validate_and_apply(&tx),
            Err(UtxoError::InvalidSignature)
        );

        assert_eq!(set.len(), 1);
    }
}

#[cfg(test)]
mod block_tests {
    use super::*;
    use orvex_crypto::{public_key_from_secret, sign_digest};
    use orvex_transaction::TxInput;

    const SECRET: [u8; 32] = [1; 32];

    fn public_key() -> Vec<u8> {
        public_key_from_secret(SECRET).unwrap().to_vec()
    }

    fn output(amount: Amount) -> TxOutput {
        TxOutput {
            amount,
            locking_script: public_key(),
        }
    }

    fn coinbase(reward: Amount) -> Transaction {
        Transaction {
            version: 1,
            inputs: vec![TxInput {
                previous_txid: Hash256::ZERO,
                previous_output_index: u32::MAX,
                unlocking_script: vec![1],
                sequence: u32::MAX,
            }],
            outputs: vec![output(reward)],
            lock_time: 0,
        }
    }

    fn signed_spend(previous_txid: Hash256) -> Transaction {
        let previous_output = output(100);

        let mut tx = Transaction {
            version: 1,
            inputs: vec![TxInput {
                previous_txid,
                previous_output_index: 0,
                unlocking_script: vec![],
                sequence: u32::MAX,
            }],
            outputs: vec![output(80)],
            lock_time: 0,
        };

        let digest = UtxoSet::signature_digest(&tx, 0, &previous_output).unwrap();

        let signature = sign_digest(SECRET, digest).unwrap();

        let mut unlocking = public_key();
        unlocking.extend_from_slice(&signature);
        tx.inputs[0].unlocking_script = unlocking;

        tx
    }

    fn make_block(transactions: Vec<Transaction>) -> Block {
        Block::new(1, Hash256::ZERO, 1_700_000_000, 0x1d00ffff, 0, transactions).unwrap()
    }

    fn funded_set(txid: Hash256) -> UtxoSet {
        let mut set = UtxoSet::new();

        set.insert(
            OutPoint {
                txid,
                output_index: 0,
            },
            output(100),
        )
        .unwrap();

        set
    }

    #[test]
    fn accepts_block_with_valid_coinbase_and_fee() {
        let previous = Hash256([9; 32]);
        let mut set = funded_set(previous);

        let normal_tx = signed_spend(previous);
        let reward = subsidy_at_height(1) + 20;

        let block = make_block(vec![coinbase(reward), normal_tx]);

        assert_eq!(set.validate_and_apply_block(&block, 1), Ok(20));
    }

    #[test]
    fn rejects_excessive_coinbase_reward() {
        let previous = Hash256([10; 32]);
        let mut set = funded_set(previous);

        let normal_tx = signed_spend(previous);
        let excessive_reward = subsidy_at_height(1) + 21;

        let block = make_block(vec![coinbase(excessive_reward), normal_tx]);

        assert_eq!(
            set.validate_and_apply_block(&block, 1),
            Err(UtxoError::CoinbaseRewardTooHigh)
        );

        assert!(
            set.get(&OutPoint {
                txid: previous,
                output_index: 0,
            })
            .is_some()
        );
    }

    #[test]
    fn failed_block_does_not_modify_original_utxo_set() {
        let previous = Hash256([11; 32]);
        let unknown = Hash256([12; 32]);
        let mut set = funded_set(previous);

        let valid_tx = signed_spend(previous);
        let invalid_tx = signed_spend(unknown);

        let block = make_block(vec![coinbase(subsidy_at_height(1)), valid_tx, invalid_tx]);

        assert_eq!(
            set.validate_and_apply_block(&block, 1),
            Err(UtxoError::UnknownInput)
        );

        assert_eq!(set.len(), 1);

        assert!(
            set.get(&OutPoint {
                txid: previous,
                output_index: 0,
            })
            .is_some()
        );
    }

    #[test]
    fn rejects_block_without_coinbase() {
        let previous = Hash256([13; 32]);
        let mut set = funded_set(previous);

        let block = make_block(vec![signed_spend(previous)]);

        assert_eq!(
            set.validate_and_apply_block(&block, 1),
            Err(UtxoError::MissingCoinbase)
        );
    }

    #[test]
    fn coinbase_cannot_be_spent_before_100_blocks() {
        let mut set = UtxoSet::new();
        let reward_tx = coinbase(100);
        let reward_id = reward_tx.txid().unwrap();

        let first_block = make_block(vec![reward_tx]);
        assert_eq!(set.validate_and_apply_block(&first_block, 1), Ok(0));
        assert_eq!(set.total_minted(), 100);

        let spend = signed_spend(reward_id);
        let early_block = make_block(vec![coinbase(subsidy_at_height(100) + 20), spend]);

        assert_eq!(
            set.validate_and_apply_block(&early_block, 100),
            Err(UtxoError::ImmatureCoinbase)
        );

        assert_eq!(set.len(), 1);
    }

    #[test]
    fn coinbase_can_be_spent_at_creation_height_plus_100() {
        let mut set = UtxoSet::new();
        let reward_tx = coinbase(100);
        let reward_id = reward_tx.txid().unwrap();

        let first_block = make_block(vec![reward_tx]);
        assert_eq!(set.validate_and_apply_block(&first_block, 1), Ok(0));

        let spend = signed_spend(reward_id);
        let mature_block = make_block(vec![coinbase(subsidy_at_height(101) + 20), spend]);

        assert_eq!(set.validate_and_apply_block(&mature_block, 101), Ok(20));
        assert_eq!(set.len(), 2);
    }

    #[test]
    fn rejects_coinbase_that_exceeds_cumulative_supply_cap() {
        let mut set = UtxoSet::new();
        set.total_minted = MAX_SUPPLY;

        let block = make_block(vec![coinbase(1)]);

        assert_eq!(
            set.validate_and_apply_block(&block, 1),
            Err(UtxoError::SupplyCapExceeded)
        );

        assert_eq!(set.total_minted(), MAX_SUPPLY);
        assert!(set.is_empty());
    }
}
