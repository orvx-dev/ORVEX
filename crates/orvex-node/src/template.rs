use orvex_block::Block;
use orvex_primitives::{Hash256, Height, MAX_SUPPLY, subsidy_at_height};
use orvex_transaction::{Transaction, TxInput, TxOutput};

/// Serialized size of the standard coinbase transaction built by `build_block_template`.
pub(crate) const TEMPLATE_COINBASE_SIZE: usize = 101;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TemplateError {
    InvalidMinerScriptLength,
    ZeroSubsidy,
    InvalidReward,
    Serialization(String),
}

pub fn build_block_template(
    height: Height,
    timestamp: u32,
    miner_locking_script: Vec<u8>,
) -> Result<Block, TemplateError> {
    if miner_locking_script.len() != 33 {
        return Err(TemplateError::InvalidMinerScriptLength);
    }

    let reward = subsidy_at_height(height);

    if reward == 0 {
        return Err(TemplateError::ZeroSubsidy);
    }

    if reward > MAX_SUPPLY {
        return Err(TemplateError::InvalidReward);
    }

    let coinbase = Transaction {
        version: 1,
        inputs: vec![TxInput {
            previous_txid: Hash256::ZERO,
            previous_output_index: u32::MAX,
            unlocking_script: height.to_le_bytes().to_vec(),
            sequence: u32::MAX,
        }],
        outputs: vec![TxOutput {
            amount: reward,
            locking_script: miner_locking_script,
        }],
        lock_time: 0,
    };

    Block::new(1, Hash256::ZERO, timestamp, 0, 0, vec![coinbase])
        .map_err(|error| TemplateError::Serialization(format!("{error:?}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_first_mined_block_with_fifty_orvx() {
        let block = build_block_template(1, 1_000, vec![0x02; 33]).unwrap();

        assert_eq!(block.transactions.len(), 1);
        assert_eq!(
            block.transactions[0].serialize().unwrap().len(),
            TEMPLATE_COINBASE_SIZE
        );
        assert_eq!(block.transactions[0].outputs[0].amount, 5_000_000_000);
        assert_eq!(
            block.transactions[0].inputs[0].previous_output_index,
            u32::MAX
        );
        assert!(block.validate().is_ok());
    }

    #[test]
    fn rejects_invalid_miner_script_length() {
        assert_eq!(
            build_block_template(1, 1_000, vec![0x02; 32]),
            Err(TemplateError::InvalidMinerScriptLength)
        );
    }

    #[test]
    fn rejects_zero_subsidy() {
        assert_eq!(
            build_block_template(10_000_000, 1_000, vec![0x02; 33]),
            Err(TemplateError::ZeroSubsidy)
        );
    }
}
