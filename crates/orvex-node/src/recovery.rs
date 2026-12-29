use orvex_block::Block;
use orvex_primitives::{Hash256, Height};

use crate::HeaderIndex;
use crate::block_store::{BlockStore, BlockStoreError};
use crate::utxo::UtxoSet;

#[derive(Debug)]
pub enum RecoveryError {
    Store(BlockStoreError),
    InvalidGenesis,
    GenesisHashMismatch,
    MissingGenesis,
    HeightOverflow,
    Mining(String),
    Template(String),
    NonContiguousHeights,
    InvalidBlock(String),
    HeaderValidation(String),
    UtxoValidation(String),
    BlockHashMismatch {
        height: Height,
        expected: Hash256,
        actual: Hash256,
    },
    BlockHeightMismatch {
        expected: Height,
        actual: Height,
    },
}

impl From<BlockStoreError> for RecoveryError {
    fn from(error: BlockStoreError) -> Self {
        Self::Store(error)
    }
}

pub struct RecoveryState {
    pub headers: HeaderIndex,
    pub utxos: UtxoSet,
    pub recovered_height: Height,
}

pub fn recover_chain(
    store: &BlockStore,
    trusted_genesis: &Block,
    expected_genesis_hash: Hash256,
    pow_limit_bits: u32,
    current_time: u64,
) -> Result<RecoveryState, RecoveryError> {
    trusted_genesis
        .validate()
        .map_err(|error| RecoveryError::InvalidBlock(format!("{error:?}")))?;

    if trusted_genesis.hash() != expected_genesis_hash {
        return Err(RecoveryError::GenesisHashMismatch);
    }

    let heights = store.stored_heights()?;

    if heights.is_empty() || heights[0] != 0 {
        return Err(RecoveryError::MissingGenesis);
    }

    for (expected, actual) in heights.iter().enumerate() {
        if *actual != expected as Height {
            return Err(RecoveryError::NonContiguousHeights);
        }
    }

    let stored_genesis = store.read_block(0)?;
    if stored_genesis.hash() != expected_genesis_hash {
        return Err(RecoveryError::GenesisHashMismatch);
    }

    let mut headers = HeaderIndex::new(trusted_genesis.header.clone(), pow_limit_bits);
    let mut utxos = UtxoSet::new();

    for height in heights.iter().copied().skip(1) {
        let block = store.read_block(height)?;

        block
            .validate()
            .map_err(|error| RecoveryError::InvalidBlock(format!("{error:?}")))?;

        let inserted_height = headers
            .append(block.header.clone(), current_time)
            .map_err(|error| RecoveryError::HeaderValidation(format!("{error:?}")))?;

        if inserted_height != height || headers.height() != height {
            return Err(RecoveryError::BlockHeightMismatch {
                expected: height,
                actual: inserted_height,
            });
        }

        let expected_hash = headers
            .hash_at(height)
            .ok_or(RecoveryError::MissingGenesis)?;
        let actual_hash = block.hash();

        if actual_hash != expected_hash {
            return Err(RecoveryError::BlockHashMismatch {
                height,
                expected: expected_hash,
                actual: actual_hash,
            });
        }

        utxos
            .validate_and_apply_block(&block, height)
            .map_err(|error| RecoveryError::UtxoValidation(format!("{error:?}")))?;
    }

    let recovered_height = *heights.last().ok_or(RecoveryError::MissingGenesis)?;

    Ok(RecoveryState {
        headers,
        utxos,
        recovered_height,
    })
}
