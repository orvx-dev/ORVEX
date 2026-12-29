use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{self, Write};
use std::path::Path;

use orvex_primitives::{Hash256, Height, MAX_SUPPLY};
use orvex_transaction::TxOutput;
use sha2::{Digest, Sha256};

use crate::utxo::{OutPoint, UtxoEntry, UtxoSet};

const MAGIC: &[u8; 6] = b"ORVXCS";
const FORMAT_VERSION: u32 = 1;
const CHECKSUM_LENGTH: usize = 32;
const MAX_ENTRIES: u64 = 10_000_000;
const MAX_SNAPSHOT_BYTES: u64 = 512 * 1024 * 1024;

#[derive(Debug)]
pub enum StorageError {
    Io(io::Error),
    InvalidFormat,
    UnsupportedVersion,
    ChecksumMismatch,
    LimitExceeded,
    DuplicateOutpoint,
    InvalidUtxo,
}

impl From<io::Error> for StorageError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

#[derive(Debug, Clone)]
pub struct UtxoSnapshot {
    pub height: Height,
    pub block_hash: Hash256,
    pub utxo_set: UtxoSet,
}

fn checksum(data: &[u8]) -> [u8; 32] {
    let first = Sha256::digest(data);
    let second = Sha256::digest(first);
    let mut result = [0u8; 32];
    result.copy_from_slice(&second);
    result
}

fn encode_snapshot(snapshot: &UtxoSnapshot) -> Result<Vec<u8>, StorageError> {
    if snapshot.utxo_set.total_minted > MAX_SUPPLY {
        return Err(StorageError::InvalidUtxo);
    }

    let count = snapshot.utxo_set.outputs.len() as u64;

    if count > MAX_ENTRIES {
        return Err(StorageError::LimitExceeded);
    }

    let mut entries: Vec<_> = snapshot.utxo_set.outputs.iter().collect();

    entries.sort_by(|(a, _), (b, _)| {
        a.txid
            .as_bytes()
            .cmp(b.txid.as_bytes())
            .then(a.output_index.cmp(&b.output_index))
    });

    let mut data = Vec::new();

    data.extend_from_slice(MAGIC);
    data.extend_from_slice(&FORMAT_VERSION.to_le_bytes());
    data.extend_from_slice(&snapshot.height.to_le_bytes());
    data.extend_from_slice(snapshot.block_hash.as_bytes());
    data.extend_from_slice(&snapshot.utxo_set.total_minted.to_le_bytes());
    data.extend_from_slice(&count.to_le_bytes());

    for (outpoint, entry) in entries {
        if entry.output.amount == 0
            || entry.output.amount > MAX_SUPPLY
            || entry.output.locking_script.len() != 33
            || entry.created_height > snapshot.height
        {
            return Err(StorageError::InvalidUtxo);
        }

        data.extend_from_slice(outpoint.txid.as_bytes());
        data.extend_from_slice(&outpoint.output_index.to_le_bytes());
        data.extend_from_slice(&entry.output.amount.to_le_bytes());
        data.extend_from_slice(&entry.created_height.to_le_bytes());
        data.push(u8::from(entry.is_coinbase));
        data.extend_from_slice(&(entry.output.locking_script.len() as u32).to_le_bytes());
        data.extend_from_slice(&entry.output.locking_script);

        if data.len() as u64 > MAX_SNAPSHOT_BYTES {
            return Err(StorageError::LimitExceeded);
        }
    }

    let digest = checksum(&data);
    data.extend_from_slice(&digest);

    Ok(data)
}

struct Reader<'a> {
    data: &'a [u8],
    position: usize,
}

impl<'a> Reader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, position: 0 }
    }

    fn take(&mut self, length: usize) -> Result<&'a [u8], StorageError> {
        let end = self
            .position
            .checked_add(length)
            .ok_or(StorageError::InvalidFormat)?;

        if end > self.data.len() {
            return Err(StorageError::InvalidFormat);
        }

        let result = &self.data[self.position..end];
        self.position = end;
        Ok(result)
    }

    fn u8(&mut self) -> Result<u8, StorageError> {
        Ok(self.take(1)?[0])
    }

    fn u32(&mut self) -> Result<u32, StorageError> {
        let bytes: [u8; 4] = self
            .take(4)?
            .try_into()
            .map_err(|_| StorageError::InvalidFormat)?;
        Ok(u32::from_le_bytes(bytes))
    }

    fn u64(&mut self) -> Result<u64, StorageError> {
        let bytes: [u8; 8] = self
            .take(8)?
            .try_into()
            .map_err(|_| StorageError::InvalidFormat)?;
        Ok(u64::from_le_bytes(bytes))
    }
}

fn decode_snapshot(data: &[u8]) -> Result<UtxoSnapshot, StorageError> {
    if data.len() < 6 + 4 + 8 + 32 + 8 + 8 + CHECKSUM_LENGTH {
        return Err(StorageError::InvalidFormat);
    }

    let payload_length = data.len() - CHECKSUM_LENGTH;
    let (payload, stored_checksum) = data.split_at(payload_length);

    if checksum(payload).as_slice() != stored_checksum {
        return Err(StorageError::ChecksumMismatch);
    }

    let mut reader = Reader::new(payload);

    if reader.take(6)? != MAGIC {
        return Err(StorageError::InvalidFormat);
    }

    let version = reader.u32()?;

    if version != FORMAT_VERSION {
        return Err(StorageError::UnsupportedVersion);
    }

    let height = reader.u64()?;

    let mut block_hash = [0u8; 32];
    block_hash.copy_from_slice(reader.take(32)?);

    let total_minted = reader.u64()?;
    if total_minted > MAX_SUPPLY {
        return Err(StorageError::InvalidUtxo);
    }

    let count = reader.u64()?;
    if count > MAX_ENTRIES {
        return Err(StorageError::LimitExceeded);
    }

    // Every serialized entry requires at least 90 bytes.
    // Bound allocation by the actual remaining payload.
    const MIN_ENTRY_BYTES: usize = 90;

    let remaining = payload
        .len()
        .checked_sub(reader.position)
        .ok_or(StorageError::InvalidFormat)?;

    if count > (remaining / MIN_ENTRY_BYTES) as u64 {
        return Err(StorageError::InvalidFormat);
    }

    let capacity = usize::try_from(count).map_err(|_| StorageError::LimitExceeded)?;

    let mut outputs = HashMap::with_capacity(capacity);

    for _ in 0..count {
        let mut txid = [0u8; 32];
        txid.copy_from_slice(reader.take(32)?);

        let output_index = reader.u32()?;
        let amount = reader.u64()?;
        let created_height = reader.u64()?;

        let is_coinbase = match reader.u8()? {
            0 => false,
            1 => true,
            _ => return Err(StorageError::InvalidFormat),
        };

        let script_length = reader.u32()? as usize;

        if script_length != 33 {
            return Err(StorageError::InvalidUtxo);
        }

        let locking_script = reader.take(script_length)?.to_vec();

        if amount == 0 || amount > MAX_SUPPLY || created_height > height {
            return Err(StorageError::InvalidUtxo);
        }

        let outpoint = OutPoint {
            txid: Hash256::from_bytes(txid),
            output_index,
        };

        let entry = UtxoEntry {
            output: TxOutput {
                amount,
                locking_script,
            },
            created_height,
            is_coinbase,
        };

        if outputs.insert(outpoint, entry).is_some() {
            return Err(StorageError::DuplicateOutpoint);
        }
    }

    if reader.position != payload.len() {
        return Err(StorageError::InvalidFormat);
    }

    Ok(UtxoSnapshot {
        height,
        block_hash: Hash256::from_bytes(block_hash),
        utxo_set: UtxoSet {
            outputs,
            total_minted,
        },
    })
}

pub fn save_snapshot(path: impl AsRef<Path>, snapshot: &UtxoSnapshot) -> Result<(), StorageError> {
    let path = path.as_ref();
    let temporary = path.with_extension("tmp");
    let backup = path.with_extension("bak");

    let data = encode_snapshot(snapshot)?;

    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }

    if temporary.exists() {
        fs::remove_file(&temporary)?;
    }

    let mut file = File::create(&temporary)?;
    file.write_all(&data)?;
    file.sync_all()?;
    drop(file);

    let had_previous = path.exists();

    if had_previous {
        if backup.exists() {
            fs::remove_file(&backup)?;
        }

        fs::rename(path, &backup)?;
    }

    if let Err(error) = fs::rename(&temporary, path) {
        if had_previous {
            let _ = fs::rename(&backup, path);
        }
        return Err(StorageError::Io(error));
    }

    if had_previous && backup.exists() {
        fs::remove_file(backup)?;
    }

    Ok(())
}

pub fn load_snapshot(path: impl AsRef<Path>) -> Result<UtxoSnapshot, StorageError> {
    let path = path.as_ref();

    let metadata = fs::metadata(path)?;

    if metadata.len() > MAX_SNAPSHOT_BYTES {
        return Err(StorageError::LimitExceeded);
    }

    let data = fs::read(path)?;
    decode_snapshot(&data)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static NEXT_FILE: AtomicU64 = AtomicU64::new(0);

    fn test_path(name: &str) -> std::path::PathBuf {
        let id = NEXT_FILE.fetch_add(1, Ordering::Relaxed);
        std::env::temp_dir().join(format!("orvex-{name}-{}-{id}.dat", std::process::id()))
    }

    fn sample_snapshot() -> UtxoSnapshot {
        let mut set = UtxoSet::new();

        set.outputs.insert(
            OutPoint {
                txid: Hash256([7; 32]),
                output_index: 1,
            },
            UtxoEntry {
                output: TxOutput {
                    amount: 500,
                    locking_script: vec![3; 33],
                },
                created_height: 5,
                is_coinbase: true,
            },
        );

        set.total_minted = 500;

        UtxoSnapshot {
            height: 10,
            block_hash: Hash256([9; 32]),
            utxo_set: set,
        }
    }

    #[test]
    fn snapshot_round_trip_preserves_state() {
        let path = test_path("roundtrip");
        let original = sample_snapshot();

        save_snapshot(&path, &original).unwrap();
        let loaded = load_snapshot(&path).unwrap();

        assert_eq!(loaded.height, original.height);
        assert_eq!(loaded.block_hash, original.block_hash);
        assert_eq!(loaded.utxo_set.total_minted(), 500);
        assert_eq!(loaded.utxo_set.len(), 1);

        let _ = fs::remove_file(path);
    }

    #[test]
    fn checksum_detects_corruption() {
        let mut data = encode_snapshot(&sample_snapshot()).unwrap();
        data[20] ^= 1;

        assert!(matches!(
            decode_snapshot(&data),
            Err(StorageError::ChecksumMismatch)
        ));
    }

    #[test]
    fn rejects_truncated_snapshot() {
        let data = encode_snapshot(&sample_snapshot()).unwrap();
        assert!(matches!(
            decode_snapshot(&data[..20]),
            Err(StorageError::InvalidFormat)
        ));
    }

    #[test]
    fn snapshot_encoding_is_deterministic() {
        let first = sample_snapshot();
        let mut second = UtxoSet::new();

        second.outputs.insert(
            OutPoint {
                txid: Hash256([2; 32]),
                output_index: 0,
            },
            UtxoEntry {
                output: TxOutput {
                    amount: 100,
                    locking_script: vec![4; 33],
                },
                created_height: 3,
                is_coinbase: false,
            },
        );

        second.outputs.insert(
            OutPoint {
                txid: Hash256([1; 32]),
                output_index: 0,
            },
            UtxoEntry {
                output: TxOutput {
                    amount: 200,
                    locking_script: vec![5; 33],
                },
                created_height: 4,
                is_coinbase: true,
            },
        );

        let mut third = UtxoSet::new();

        third.outputs.insert(
            OutPoint {
                txid: Hash256([1; 32]),
                output_index: 0,
            },
            UtxoEntry {
                output: TxOutput {
                    amount: 200,
                    locking_script: vec![5; 33],
                },
                created_height: 4,
                is_coinbase: true,
            },
        );

        third.outputs.insert(
            OutPoint {
                txid: Hash256([2; 32]),
                output_index: 0,
            },
            UtxoEntry {
                output: TxOutput {
                    amount: 100,
                    locking_script: vec![4; 33],
                },
                created_height: 3,
                is_coinbase: false,
            },
        );

        let a = UtxoSnapshot {
            height: 10,
            block_hash: Hash256([8; 32]),
            utxo_set: second,
        };

        let b = UtxoSnapshot {
            height: 10,
            block_hash: Hash256([8; 32]),
            utxo_set: third,
        };

        assert_eq!(encode_snapshot(&a).unwrap(), encode_snapshot(&b).unwrap());

        assert_eq!(first.height, 10);
    }

    #[test]
    fn save_and_load_replace_an_existing_snapshot() {
        let path = test_path("replace");

        let mut first = sample_snapshot();
        save_snapshot(&path, &first).unwrap();

        first.height = 11;
        first.block_hash = Hash256([4; 32]);

        save_snapshot(&path, &first).unwrap();

        let loaded = load_snapshot(&path).unwrap();

        assert_eq!(loaded.height, 11);
        assert_eq!(loaded.block_hash, Hash256([4; 32]));

        let _ = fs::remove_file(path);
    }
}
