use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use orvex_block::{Block, BlockDeserializationError};
use orvex_primitives::{Hash256, Height};

const MAX_BLOCK_SIZE: u64 = 4_000_000;

#[cfg(windows)]
#[link(name = "kernel32")]
unsafe extern "system" {
    fn MoveFileExW(
        existing_file_name: *const u16,
        new_file_name: *const u16,
        flags: u32,
    ) -> i32;
}

/// Atomically replaces `destination` with `source`.
///
/// On Unix `rename(2)` replaces the destination in place. On Windows
/// `std::fs::rename` refuses to overwrite an existing file, so use
/// `MoveFileExW` with `MOVEFILE_REPLACE_EXISTING` instead of deleting the
/// destination first (which would leave a window where the canonical file is
/// missing or stale).
fn replace_file_atomically(source: &Path, destination: &Path) -> io::Result<()> {
    #[cfg(not(windows))]
    {
        fs::rename(source, destination)
    }

    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;

        const MOVEFILE_REPLACE_EXISTING: u32 = 0x0000_0001;
        const MOVEFILE_WRITE_THROUGH: u32 = 0x0000_0008;

        let source_wide: Vec<u16> = source
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        let destination_wide: Vec<u16> = destination
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();

        // SAFETY: both pointers are valid, NUL-terminated UTF-16 buffers that
        // outlive the call.
        let result = unsafe {
            MoveFileExW(
                source_wide.as_ptr(),
                destination_wide.as_ptr(),
                MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
            )
        };

        if result == 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    }
}

#[derive(Debug)]
pub enum BlockStoreError {
    Io(io::Error),
    BlockDecode(BlockDeserializationError),
    BlockTooLarge,
    HashMismatch,
    AlreadyExists,
    MissingBlock,
    InvalidBlockFilename,
}

impl From<io::Error> for BlockStoreError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

impl From<BlockDeserializationError> for BlockStoreError {
    fn from(error: BlockDeserializationError) -> Self {
        Self::BlockDecode(error)
    }
}

#[derive(Debug, Clone)]
pub struct BlockStore {
    directory: PathBuf,
}

impl BlockStore {
    pub fn new(directory: impl AsRef<Path>) -> Result<Self, BlockStoreError> {
        let directory = directory.as_ref().to_path_buf();
        fs::create_dir_all(&directory)?;

        Ok(Self { directory })
    }

    fn block_path(&self, height: Height) -> PathBuf {
        self.directory.join(format!("{height:020}.blk"))
    }

    fn object_path(&self, hash: &Hash256) -> PathBuf {
        let mut name = String::with_capacity(64 + 4);

        for byte in hash.as_bytes() {
            use std::fmt::Write as _;
            let _ = write!(name, "{byte:02x}");
        }

        name.push_str(".blk");
        self.directory.join("objects").join(name)
    }

    fn encode_validated_block(block: &Block) -> Result<(Vec<u8>, Hash256), BlockStoreError> {
        let data = block.serialize().map_err(|_| {
            BlockStoreError::BlockDecode(BlockDeserializationError::InvalidTransactionCount)
        })?;

        if data.len() as u64 > MAX_BLOCK_SIZE {
            return Err(BlockStoreError::BlockTooLarge);
        }

        let decoded = Block::deserialize(&data)?;
        let expected_hash = block.hash();

        if decoded.hash() != expected_hash {
            return Err(BlockStoreError::HashMismatch);
        }

        Ok((data, expected_hash))
    }

    fn write_data_file(path: &Path, data: &[u8]) -> Result<(), BlockStoreError> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }

        let temporary = path.with_extension("blk.tmp");

        if temporary.exists() {
            fs::remove_file(&temporary)?;
        }

        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temporary)?;

        file.write_all(data)?;
        file.sync_all()?;
        drop(file);

        if let Err(error) = replace_file_atomically(&temporary, path) {
            let _ = fs::remove_file(&temporary);
            return Err(BlockStoreError::Io(error));
        }

        Ok(())
    }

    /// Stores a block in the content-addressed object directory. Writing the
    /// same block twice is idempotent.
    pub fn write_block_object(&self, block: &Block) -> Result<Hash256, BlockStoreError> {
        let (data, hash) = Self::encode_validated_block(block)?;
        let path = self.object_path(&hash);

        if path.exists() {
            return Ok(hash);
        }

        Self::write_data_file(&path, &data)?;
        Ok(hash)
    }

    pub fn read_block_by_hash(&self, hash: &Hash256) -> Result<Block, BlockStoreError> {
        let path = self.object_path(hash);
        let metadata = fs::metadata(&path).map_err(|error| {
            if error.kind() == io::ErrorKind::NotFound {
                BlockStoreError::MissingBlock
            } else {
                BlockStoreError::Io(error)
            }
        })?;

        if metadata.len() > MAX_BLOCK_SIZE {
            return Err(BlockStoreError::BlockTooLarge);
        }

        let data = fs::read(path)?;
        let block = Block::deserialize(&data)?;

        if block.hash() != *hash {
            return Err(BlockStoreError::HashMismatch);
        }

        Ok(block)
    }

    pub fn write_block(&self, height: Height, block: &Block) -> Result<Hash256, BlockStoreError> {
        let path = self.block_path(height);

        if path.exists() {
            return Err(BlockStoreError::AlreadyExists);
        }

        let (data, expected_hash) = Self::encode_validated_block(block)?;
        self.write_block_object(block)?;

        Self::write_data_file(&path, &data)?;
        Ok(expected_hash)
    }

    /// Atomically replaces the canonical block stored at `height`.
    pub fn replace_block(&self, height: Height, block: &Block) -> Result<Hash256, BlockStoreError> {
        let (data, expected_hash) = Self::encode_validated_block(block)?;
        self.write_block_object(block)?;

        let path = self.block_path(height);
        Self::write_data_file(&path, &data)?;
        Ok(expected_hash)
    }

    pub fn remove_block(&self, height: Height) -> Result<(), BlockStoreError> {
        let path = self.block_path(height);

        match fs::remove_file(path) {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                Err(BlockStoreError::MissingBlock)
            }
            Err(error) => Err(BlockStoreError::Io(error)),
        }
    }

    pub fn read_block(&self, height: Height) -> Result<Block, BlockStoreError> {
        let path = self.block_path(height);

        let metadata = fs::metadata(&path).map_err(|error| {
            if error.kind() == io::ErrorKind::NotFound {
                BlockStoreError::MissingBlock
            } else {
                BlockStoreError::Io(error)
            }
        })?;

        if metadata.len() > MAX_BLOCK_SIZE {
            return Err(BlockStoreError::BlockTooLarge);
        }

        let data = fs::read(path)?;
        let block = Block::deserialize(&data)?;

        Ok(block)
    }

    pub fn read_block_checked(
        &self,
        height: Height,
        expected_hash: Hash256,
    ) -> Result<Block, BlockStoreError> {
        let block = self.read_block(height)?;

        if block.hash() != expected_hash {
            return Err(BlockStoreError::HashMismatch);
        }

        Ok(block)
    }

    pub fn stored_heights(&self) -> Result<Vec<Height>, BlockStoreError> {
        let mut heights = Vec::new();

        for entry in fs::read_dir(&self.directory)? {
            let entry = entry?;
            let path = entry.path();

            if path.extension().and_then(|value| value.to_str()) != Some("blk") {
                continue;
            }

            let stem = path
                .file_stem()
                .and_then(|value| value.to_str())
                .ok_or(BlockStoreError::InvalidBlockFilename)?;

            if stem.len() != 20 || !stem.bytes().all(|byte| byte.is_ascii_digit()) {
                return Err(BlockStoreError::InvalidBlockFilename);
            }

            let height = stem
                .parse::<Height>()
                .map_err(|_| BlockStoreError::InvalidBlockFilename)?;

            if format!("{height:020}") != stem {
                return Err(BlockStoreError::InvalidBlockFilename);
            }

            heights.push(height);
        }

        heights.sort_unstable();
        Ok(heights)
    }

    pub fn contains(&self, height: Height) -> bool {
        self.block_path(height).is_file()
    }

    pub fn directory(&self) -> &Path {
        &self.directory
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use orvex_primitives::Hash256;
    use orvex_transaction::{Transaction, TxInput, TxOutput};
    use std::sync::atomic::{AtomicU64, Ordering};

    static NEXT_DIR: AtomicU64 = AtomicU64::new(0);

    fn test_directory() -> PathBuf {
        let id = NEXT_DIR.fetch_add(1, Ordering::Relaxed);
        std::env::temp_dir().join(format!("orvex-block-store-{}-{id}", std::process::id()))
    }

    fn sample_block() -> Block {
        let transaction = Transaction {
            version: 1,
            inputs: vec![TxInput {
                previous_txid: Hash256::ZERO,
                previous_output_index: u32::MAX,
                unlocking_script: vec![1],
                sequence: u32::MAX,
            }],
            outputs: vec![TxOutput {
                amount: 50,
                locking_script: vec![2; 33],
            }],
            lock_time: 0,
        };

        Block::new(1, Hash256::ZERO, 1_000, 0x207fffff, 0, vec![transaction]).unwrap()
    }

    #[test]
    fn stores_and_reads_block() {
        let directory = test_directory();
        let store = BlockStore::new(&directory).unwrap();
        let block = sample_block();

        let hash = store.write_block(1, &block).unwrap();
        let loaded = store.read_block_checked(1, hash).unwrap();

        assert_eq!(loaded, block);
        assert!(store.contains(1));

        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn refuses_to_overwrite_existing_block() {
        let directory = test_directory();
        let store = BlockStore::new(&directory).unwrap();
        let block = sample_block();

        store.write_block(1, &block).unwrap();

        assert!(matches!(
            store.write_block(1, &block),
            Err(BlockStoreError::AlreadyExists)
        ));

        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn detects_wrong_expected_hash() {
        let directory = test_directory();
        let store = BlockStore::new(&directory).unwrap();
        let block = sample_block();

        store.write_block(1, &block).unwrap();

        assert!(matches!(
            store.read_block_checked(1, Hash256([9; 32])),
            Err(BlockStoreError::HashMismatch)
        ));

        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn replace_block_atomically_swaps_existing_block() {
        let directory = test_directory();
        let store = BlockStore::new(&directory).unwrap();
        let block = sample_block();
        let replace_hash = block.hash();
        let replacement = Block::new(
            1,
            Hash256::ZERO,
            1_001,
            0x207fffff,
            1,
            block.transactions.clone(),
        )
        .unwrap();

        store.write_block(1, &block).unwrap();
        let replaced_hash = store.replace_block(1, &replacement).unwrap();
        let loaded = store.read_block_checked(1, replaced_hash).unwrap();

        assert_ne!(replace_hash, replaced_hash);
        assert_eq!(loaded, replacement);
        assert_eq!(store.stored_heights().unwrap(), vec![1]);
        assert!(store.read_block_by_hash(&replace_hash).is_ok());

        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn reports_missing_block() {
        let directory = test_directory();
        let store = BlockStore::new(&directory).unwrap();

        assert!(matches!(
            store.read_block(1),
            Err(BlockStoreError::MissingBlock)
        ));

        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn stored_heights_are_sorted() {
        let directory = test_directory();
        let store = BlockStore::new(&directory).unwrap();
        let block = sample_block();

        store.write_block(5, &block).unwrap();
        store.write_block(1, &block).unwrap();

        assert_eq!(store.stored_heights().unwrap(), vec![1, 5]);

        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn rejects_invalid_block_filename() {
        let directory = test_directory();
        let store = BlockStore::new(&directory).unwrap();

        fs::write(directory.join("invalid.blk"), b"bad").unwrap();

        assert!(matches!(
            store.stored_heights(),
            Err(BlockStoreError::InvalidBlockFilename)
        ));

        fs::remove_dir_all(directory).unwrap();
    }
}
