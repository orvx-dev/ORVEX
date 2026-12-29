// ORVEX transaction prototype.
// This encoding is under development and is not yet a frozen consensus format.

use orvex_primitives::{Amount, Hash256};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TxInput {
    pub previous_txid: Hash256,
    pub previous_output_index: u32,
    pub unlocking_script: Vec<u8>,
    pub sequence: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TxOutput {
    pub amount: Amount,
    pub locking_script: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Transaction {
    pub version: u32,
    pub inputs: Vec<TxInput>,
    pub outputs: Vec<TxOutput>,
    pub lock_time: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SerializationError {
    LengthTooLarge,
}

fn write_compact_size(value: u64, out: &mut Vec<u8>) {
    if value < 253 {
        out.push(value as u8);
    } else if value <= 0xFFFF {
        out.push(253);
        out.extend_from_slice(&(value as u16).to_le_bytes());
    } else if value <= 0xFFFF_FFFF {
        out.push(254);
        out.extend_from_slice(&(value as u32).to_le_bytes());
    } else {
        out.push(255);
        out.extend_from_slice(&value.to_le_bytes());
    }
}

fn write_bytes(bytes: &[u8], out: &mut Vec<u8>) {
    write_compact_size(bytes.len() as u64, out);
    out.extend_from_slice(bytes);
}

impl Transaction {
    pub fn serialize(&self) -> Result<Vec<u8>, SerializationError> {
        let mut out = Vec::new();

        out.extend_from_slice(&self.version.to_le_bytes());

        write_compact_size(self.inputs.len() as u64, &mut out);
        for input in &self.inputs {
            out.extend_from_slice(input.previous_txid.as_bytes());
            out.extend_from_slice(&input.previous_output_index.to_le_bytes());
            write_bytes(&input.unlocking_script, &mut out);
            out.extend_from_slice(&input.sequence.to_le_bytes());
        }

        write_compact_size(self.outputs.len() as u64, &mut out);
        for output in &self.outputs {
            out.extend_from_slice(&output.amount.to_le_bytes());
            write_bytes(&output.locking_script, &mut out);
        }

        out.extend_from_slice(&self.lock_time.to_le_bytes());

        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn serializes_empty_transaction_deterministically() {
        let tx = Transaction {
            version: 1,
            inputs: vec![],
            outputs: vec![],
            lock_time: 0,
        };

        let expected = vec![
            1, 0, 0, 0, // version
            0, // input count
            0, // output count
            0, 0, 0, 0, // lock time
        ];

        assert_eq!(tx.serialize().unwrap(), expected);
        assert_eq!(tx.serialize().unwrap(), tx.serialize().unwrap());
    }

    #[test]
    fn compact_size_boundaries_are_encoded() {
        let mut out = Vec::new();
        write_compact_size(252, &mut out);
        assert_eq!(out, vec![252]);

        out.clear();
        write_compact_size(253, &mut out);
        assert_eq!(out, vec![253, 253, 0]);

        out.clear();
        write_compact_size(65_536, &mut out);
        assert_eq!(out, vec![254, 0, 0, 1, 0]);
    }
}

// Basic structural and amount checks. Consensus rules are still under development.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TransactionValidationError {
    NoInputs,
    NoOutputs,
    InvalidOutputAmount,
    OutputTotalOverflow,
    DuplicateInput,
}

impl Transaction {
    pub fn validate_basic(&self) -> Result<(), TransactionValidationError> {
        use orvex_primitives::MAX_SUPPLY;
        use std::collections::HashSet;

        if self.inputs.is_empty() {
            return Err(TransactionValidationError::NoInputs);
        }

        if self.outputs.is_empty() {
            return Err(TransactionValidationError::NoOutputs);
        }

        let mut total: Amount = 0;

        for output in &self.outputs {
            if output.amount == 0 || output.amount > MAX_SUPPLY {
                return Err(TransactionValidationError::InvalidOutputAmount);
            }

            total = total
                .checked_add(output.amount)
                .ok_or(TransactionValidationError::OutputTotalOverflow)?;

            if total > MAX_SUPPLY {
                return Err(TransactionValidationError::InvalidOutputAmount);
            }
        }

        let mut seen = HashSet::new();

        for input in &self.inputs {
            let outpoint = (input.previous_txid, input.previous_output_index);

            if !seen.insert(outpoint) {
                return Err(TransactionValidationError::DuplicateInput);
            }
        }

        Ok(())
    }
}

#[cfg(test)]
mod validation_tests {
    use super::*;

    fn sample_input(index: u32) -> TxInput {
        TxInput {
            previous_txid: Hash256([1u8; 32]),
            previous_output_index: index,
            unlocking_script: vec![],
            sequence: u32::MAX,
        }
    }

    fn sample_output() -> TxOutput {
        TxOutput {
            amount: 1,
            locking_script: vec![],
        }
    }

    #[test]
    fn accepts_basic_valid_transaction() {
        let tx = Transaction {
            version: 1,
            inputs: vec![sample_input(0)],
            outputs: vec![sample_output()],
            lock_time: 0,
        };

        assert_eq!(tx.validate_basic(), Ok(()));
    }

    #[test]
    fn rejects_transaction_without_inputs() {
        let tx = Transaction {
            version: 1,
            inputs: vec![],
            outputs: vec![sample_output()],
            lock_time: 0,
        };

        assert_eq!(
            tx.validate_basic(),
            Err(TransactionValidationError::NoInputs)
        );
    }

    #[test]
    fn rejects_duplicate_inputs() {
        let tx = Transaction {
            version: 1,
            inputs: vec![sample_input(0), sample_input(0)],
            outputs: vec![sample_output()],
            lock_time: 0,
        };

        assert_eq!(
            tx.validate_basic(),
            Err(TransactionValidationError::DuplicateInput)
        );
    }
}

impl Transaction {
    /// Prototype transaction ID: SHA-256(SHA-256(serialized transaction)).
    pub fn txid(&self) -> Result<Hash256, SerializationError> {
        use sha2::{Digest, Sha256};

        let serialized = self.serialize()?;
        let first = Sha256::digest(&serialized);
        let second = Sha256::digest(first);

        let mut bytes = [0u8; 32];
        bytes.copy_from_slice(&second);
        Ok(Hash256(bytes))
    }
}

#[cfg(test)]
mod txid_tests {
    use super::*;

    #[test]
    fn transaction_id_is_deterministic() {
        let tx = Transaction {
            version: 1,
            inputs: vec![],
            outputs: vec![],
            lock_time: 0,
        };

        assert_eq!(tx.txid().unwrap(), tx.txid().unwrap());
    }

    #[test]
    fn changing_transaction_changes_id() {
        let a = Transaction {
            version: 1,
            inputs: vec![],
            outputs: vec![],
            lock_time: 0,
        };

        let b = Transaction {
            version: 2,
            inputs: vec![],
            outputs: vec![],
            lock_time: 0,
        };

        assert_ne!(a.txid().unwrap(), b.txid().unwrap());
    }
}

// Strict decoder for the current prototype transaction encoding.
// This encoding is not yet frozen as a mainnet consensus format.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeserializationError {
    UnexpectedEnd,
    NonCanonicalLength,
    LengthTooLarge,
    InvalidFormat,
    TrailingBytes,
}

struct TxReader<'a> {
    data: &'a [u8],
    position: usize,
}

impl<'a> TxReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, position: 0 }
    }

    fn take(&mut self, length: usize) -> Result<&'a [u8], DeserializationError> {
        let end = self
            .position
            .checked_add(length)
            .ok_or(DeserializationError::LengthTooLarge)?;

        if end > self.data.len() {
            return Err(DeserializationError::UnexpectedEnd);
        }

        let result = &self.data[self.position..end];
        self.position = end;
        Ok(result)
    }

    fn u8(&mut self) -> Result<u8, DeserializationError> {
        Ok(self.take(1)?[0])
    }

    fn u32(&mut self) -> Result<u32, DeserializationError> {
        let bytes: [u8; 4] = self
            .take(4)?
            .try_into()
            .map_err(|_| DeserializationError::UnexpectedEnd)?;
        Ok(u32::from_le_bytes(bytes))
    }

    fn u64(&mut self) -> Result<u64, DeserializationError> {
        let bytes: [u8; 8] = self
            .take(8)?
            .try_into()
            .map_err(|_| DeserializationError::UnexpectedEnd)?;
        Ok(u64::from_le_bytes(bytes))
    }

    fn compact_size(&mut self) -> Result<u64, DeserializationError> {
        match self.u8()? {
            value @ 0..=252 => Ok(u64::from(value)),
            253 => {
                let bytes: [u8; 2] = self
                    .take(2)?
                    .try_into()
                    .map_err(|_| DeserializationError::UnexpectedEnd)?;
                let value = u16::from_le_bytes(bytes);
                if value < 253 {
                    return Err(DeserializationError::NonCanonicalLength);
                }
                Ok(u64::from(value))
            }
            254 => {
                let bytes: [u8; 4] = self
                    .take(4)?
                    .try_into()
                    .map_err(|_| DeserializationError::UnexpectedEnd)?;
                let value = u32::from_le_bytes(bytes);
                if value <= 0xFFFF {
                    return Err(DeserializationError::NonCanonicalLength);
                }
                Ok(u64::from(value))
            }
            255 => {
                let value = self.u64()?;
                if value <= 0xFFFF_FFFF {
                    return Err(DeserializationError::NonCanonicalLength);
                }
                Ok(value)
            }
        }
    }

    fn read_bytes(&mut self, maximum: usize) -> Result<Vec<u8>, DeserializationError> {
        let length = usize::try_from(self.compact_size()?)
            .map_err(|_| DeserializationError::LengthTooLarge)?;

        if length > maximum {
            return Err(DeserializationError::LengthTooLarge);
        }

        Ok(self.take(length)?.to_vec())
    }
}

impl Transaction {
    pub fn deserialize(data: &[u8]) -> Result<Self, DeserializationError> {
        let (transaction, consumed) = Self::deserialize_prefix(data)?;

        if consumed != data.len() {
            return Err(DeserializationError::TrailingBytes);
        }

        Ok(transaction)
    }
    pub fn deserialize_prefix(data: &[u8]) -> Result<(Self, usize), DeserializationError> {
        const MAX_INPUTS: usize = 100_000;
        const MAX_OUTPUTS: usize = 100_000;
        const MAX_SCRIPT_SIZE: usize = 10_000;
        const MAX_TRANSACTION_SIZE: usize = 4_000_000;

        if data.len() > MAX_TRANSACTION_SIZE {
            return Err(DeserializationError::LengthTooLarge);
        }

        let mut reader = TxReader::new(data);

        let version = reader.u32()?;

        let input_count = usize::try_from(reader.compact_size()?)
            .map_err(|_| DeserializationError::LengthTooLarge)?;

        if input_count > MAX_INPUTS {
            return Err(DeserializationError::LengthTooLarge);
        }

        // Each input requires at least 41 bytes.
        if input_count > reader.data.len().saturating_sub(reader.position) / 41 {
            return Err(DeserializationError::UnexpectedEnd);
        }

        let mut inputs = Vec::with_capacity(input_count);

        for _ in 0..input_count {
            let mut txid = [0u8; 32];
            txid.copy_from_slice(reader.take(32)?);

            let previous_output_index = reader.u32()?;
            let unlocking_script = reader.read_bytes(MAX_SCRIPT_SIZE)?;
            let sequence = reader.u32()?;

            inputs.push(TxInput {
                previous_txid: Hash256::from_bytes(txid),
                previous_output_index,
                unlocking_script,
                sequence,
            });
        }

        let output_count = usize::try_from(reader.compact_size()?)
            .map_err(|_| DeserializationError::LengthTooLarge)?;

        if output_count > MAX_OUTPUTS {
            return Err(DeserializationError::LengthTooLarge);
        }

        // Each output requires at least 9 bytes.
        if output_count > reader.data.len().saturating_sub(reader.position) / 9 {
            return Err(DeserializationError::UnexpectedEnd);
        }

        let mut outputs = Vec::with_capacity(output_count);

        for _ in 0..output_count {
            let amount = reader.u64()?;
            let locking_script = reader.read_bytes(MAX_SCRIPT_SIZE)?;

            outputs.push(TxOutput {
                amount,
                locking_script,
            });
        }

        let lock_time = reader.u32()?;

        Ok((
            Transaction {
                version,
                inputs,
                outputs,
                lock_time,
            },
            reader.position,
        ))
    }
}

#[cfg(test)]
mod deserialization_tests {
    use super::*;

    fn sample_transaction() -> Transaction {
        Transaction {
            version: 2,
            inputs: vec![TxInput {
                previous_txid: Hash256([7; 32]),
                previous_output_index: 3,
                unlocking_script: vec![1, 2, 3, 4],
                sequence: 123,
            }],
            outputs: vec![TxOutput {
                amount: 500_000,
                locking_script: vec![5, 6, 7],
            }],
            lock_time: 99,
        }
    }

    #[test]
    fn transaction_round_trip() {
        let original = sample_transaction();
        let encoded = original.serialize().unwrap();
        let decoded = Transaction::deserialize(&encoded).unwrap();
        assert_eq!(decoded, original);
    }

    #[test]
    fn rejects_truncated_transaction() {
        let encoded = sample_transaction().serialize().unwrap();
        assert!(matches!(
            Transaction::deserialize(&encoded[..encoded.len() - 1]),
            Err(DeserializationError::UnexpectedEnd)
        ));
    }

    #[test]
    fn rejects_trailing_bytes() {
        let mut encoded = sample_transaction().serialize().unwrap();
        encoded.push(0);
        assert_eq!(
            Transaction::deserialize(&encoded),
            Err(DeserializationError::TrailingBytes)
        );
    }

    #[test]
    fn rejects_noncanonical_compact_size() {
        let encoded = vec![
            1, 0, 0, 0, // version
            253, 1, 0, // noncanonical input count
        ];

        assert_eq!(
            Transaction::deserialize(&encoded),
            Err(DeserializationError::NonCanonicalLength)
        );
    }

    #[test]
    fn rejects_oversized_transaction() {
        let encoded = vec![0u8; 4_000_001];
        assert_eq!(
            Transaction::deserialize(&encoded),
            Err(DeserializationError::LengthTooLarge)
        );
    }
}
