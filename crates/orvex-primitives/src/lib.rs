// ORVEX Core Primitives
// Monetary units, hashes, network identifiers and block heights.

pub type Amount = u64;
pub type Height = u64;

pub const COIN: Amount = 100_000_000;
pub const MAX_SUPPLY: Amount = 21_000_000 * COIN;
pub const INITIAL_REWARD: Amount = 50 * COIN;
pub const HALVING_INTERVAL: Height = 210_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Hash256(pub [u8; 32]);

impl Hash256 {
    pub const ZERO: Self = Self([0u8; 32]);

    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NetworkId {
    Mainnet,
    Testnet,
    Regtest,
}

pub fn subsidy_at_height(height: Height) -> Amount {
    if height == 0 {
        return 0;
    }

    let halvings = (height - 1) / HALVING_INTERVAL;

    if halvings >= 64 {
        return 0;
    }

    INITIAL_REWARD >> halvings
}

pub fn checked_add_amount(a: Amount, b: Amount) -> Option<Amount> {
    a.checked_add(b)
}

pub fn is_valid_amount(amount: Amount) -> bool {
    amount <= MAX_SUPPLY
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn monetary_constants_are_correct() {
        assert_eq!(COIN, 100_000_000);
        assert_eq!(MAX_SUPPLY, 2_100_000_000_000_000);
        assert_eq!(INITIAL_REWARD, 5_000_000_000);
    }

    #[test]
    fn genesis_has_no_subsidy_and_first_block_has_50_coins() {
        assert_eq!(subsidy_at_height(0), 0);
        assert_eq!(subsidy_at_height(1), 50 * COIN);
    }

    #[test]
    fn halving_schedule_is_correct() {
        assert_eq!(subsidy_at_height(209_999), 50 * COIN);
        assert_eq!(subsidy_at_height(210_000), 50 * COIN);
        assert_eq!(subsidy_at_height(210_001), 25 * COIN);
        assert_eq!(subsidy_at_height(420_001), 12 * COIN + 50_000_000);
        assert_eq!(subsidy_at_height(630_001), 6 * COIN + 25_000_000);
    }

    #[test]
    fn subsidy_eventually_becomes_zero() {
        assert_eq!(subsidy_at_height(210_000 * 64), 0);
    }

    #[test]
    fn hash256_has_zero_constant() {
        assert_eq!(Hash256::ZERO.as_bytes(), &[0u8; 32]);
    }

    #[test]
    fn amount_validation_rejects_values_above_supply() {
        assert!(is_valid_amount(MAX_SUPPLY));
        assert!(!is_valid_amount(MAX_SUPPLY + 1));
    }

    #[test]
    fn checked_arithmetic_detects_overflow() {
        assert_eq!(checked_add_amount(100, 200), Some(300));
        assert_eq!(checked_add_amount(u64::MAX, 1), None);
    }
}
