use orvex_block::Block;
use orvex_primitives::{Hash256, NetworkId, subsidy_at_height};
use orvex_transaction::{Transaction, TxInput, TxOutput};

pub const GENESIS_TIMESTAMP: u32 = 1_798_416_000;
pub const GENESIS_COINBASE_MESSAGE: &[u8] =
    b"ORVEX 28/Dec/2026 - Peer-to-peer electronic cash built from scratch";
pub const GENESIS_LOCKING_SCRIPT: [u8; 33] = [0x02; 33];

const MAINNET_POW_LIMIT_BITS: u32 = 0x1e00ffff;
const TESTNET_POW_LIMIT_BITS: u32 = 0x1f00ffff;
const REGTEST_POW_LIMIT_BITS: u32 = 0x207fffff;

const MAINNET_DEFAULT_PORT: u16 = 9333;
const TESTNET_DEFAULT_PORT: u16 = 19333;
const REGTEST_DEFAULT_PORT: u16 = 19444;

const MAINNET_GENESIS_NONCE: u32 = 5_236_120;
const TESTNET_GENESIS_NONCE: u32 = 41_609;
const REGTEST_GENESIS_NONCE: u32 = 0;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChainParams {
    pub network: NetworkId,
    pub pow_limit_bits: u32,
    pub default_port: u16,
}

impl ChainParams {
    pub const fn for_network(network: NetworkId) -> Self {
        let (pow_limit_bits, default_port) = match network {
            NetworkId::Mainnet => (MAINNET_POW_LIMIT_BITS, MAINNET_DEFAULT_PORT),
            NetworkId::Testnet => (TESTNET_POW_LIMIT_BITS, TESTNET_DEFAULT_PORT),
            NetworkId::Regtest => (REGTEST_POW_LIMIT_BITS, REGTEST_DEFAULT_PORT),
        };

        Self {
            network,
            pow_limit_bits,
            default_port,
        }
    }

    pub fn genesis_block(&self) -> Block {
        let mut unlocking_script = Vec::with_capacity(8 + GENESIS_COINBASE_MESSAGE.len());
        unlocking_script.extend_from_slice(&0u64.to_le_bytes());
        unlocking_script.extend_from_slice(GENESIS_COINBASE_MESSAGE);

        let coinbase = Transaction {
            version: 1,
            inputs: vec![TxInput {
                previous_txid: Hash256::ZERO,
                previous_output_index: u32::MAX,
                unlocking_script,
                sequence: u32::MAX,
            }],
            outputs: vec![TxOutput {
                amount: subsidy_at_height(0),
                locking_script: GENESIS_LOCKING_SCRIPT.to_vec(),
            }],
            lock_time: 0,
        };

        let nonce = match self.network {
            NetworkId::Mainnet => MAINNET_GENESIS_NONCE,
            NetworkId::Testnet => TESTNET_GENESIS_NONCE,
            NetworkId::Regtest => REGTEST_GENESIS_NONCE,
        };

        let block = Block::new(
            1,
            Hash256::ZERO,
            GENESIS_TIMESTAMP,
            self.pow_limit_bits,
            nonce,
            vec![coinbase],
        )
        .expect("genesis coinbase serialization cannot fail");

        orvex_consensus::validate_header(
            &block.header,
            Hash256::ZERO,
            self.pow_limit_bits,
            0,
            u64::from(GENESIS_TIMESTAMP),
            self.pow_limit_bits,
        )
        .expect("genesis block must satisfy consensus rules");

        block
    }

    pub fn genesis_hash(&self) -> Hash256 {
        self.genesis_block().hash()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use orvex_consensus::validate_header;

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    #[test]
    fn network_parameters_match_spec() {
        let cases = [
            (NetworkId::Mainnet, 0x1e00ffff, 9333),
            (NetworkId::Testnet, 0x1f00ffff, 19333),
            (NetworkId::Regtest, 0x207fffff, 19444),
        ];

        for (network, pow_limit_bits, default_port) in cases {
            let params = ChainParams::for_network(network);

            assert_eq!(params.network, network);
            assert_eq!(params.pow_limit_bits, pow_limit_bits);
            assert_eq!(params.default_port, default_port);
        }
    }

    #[test]
    fn genesis_blocks_and_hashes_match_expected_values() {
        let cases = [
            (
                NetworkId::Mainnet,
                5_236_120,
                "bf976bb86aabdf86a4261068bc3c66f080efb9c757fc9b8403329559e0000000",
            ),
            (
                NetworkId::Testnet,
                41_609,
                "855e73aa139595d7e151abbb615c67d43373d852af4552ed32e3791e624e0000",
            ),
            (
                NetworkId::Regtest,
                0,
                "08c2afede58c86b470290fce7279d3482830d4cc981a3892c0dc282a5471e10f",
            ),
        ];

        for (network, expected_nonce, expected_hash) in cases {
            let params = ChainParams::for_network(network);
            let block = params.genesis_block();
            let coinbase = &block.transactions[0];

            assert_eq!(block.validate(), Ok(()));
            assert_eq!(block.header.version, 1);
            assert_eq!(block.header.previous_block_hash, Hash256::ZERO);
            assert_eq!(block.header.timestamp, GENESIS_TIMESTAMP);
            assert_eq!(block.header.difficulty_bits, params.pow_limit_bits);
            assert_eq!(block.header.nonce, expected_nonce);
            assert_eq!(block.transactions.len(), 1);

            assert_eq!(coinbase.inputs.len(), 1);
            assert_eq!(coinbase.inputs[0].previous_txid, Hash256::ZERO);
            assert_eq!(coinbase.inputs[0].previous_output_index, u32::MAX);
            assert_eq!(coinbase.inputs[0].sequence, u32::MAX);

            let mut expected_unlocking_script = 0u64.to_le_bytes().to_vec();
            expected_unlocking_script.extend_from_slice(GENESIS_COINBASE_MESSAGE);
            assert_eq!(coinbase.inputs[0].unlocking_script, expected_unlocking_script);

            assert_eq!(coinbase.outputs.len(), 1);
            assert_eq!(coinbase.outputs[0].amount, 0);
            assert_eq!(
                coinbase.outputs[0].locking_script,
                GENESIS_LOCKING_SCRIPT.to_vec()
            );

            assert_eq!(
                validate_header(
                    &block.header,
                    Hash256::ZERO,
                    params.pow_limit_bits,
                    0,
                    u64::from(GENESIS_TIMESTAMP),
                    params.pow_limit_bits,
                ),
                Ok(())
            );

            assert_eq!(params.genesis_hash(), block.hash());
            assert_eq!(hex(params.genesis_hash().as_bytes()), expected_hash);
        }
    }
}
