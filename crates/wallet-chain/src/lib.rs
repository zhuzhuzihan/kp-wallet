//! KP Wallet EVM chain core (Phase 0 Increment 2).
#![forbid(unsafe_code)]

pub mod address;
pub mod bip32;
pub mod mnemonic;
pub mod rlp;
pub mod tx;

use std::fmt;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChainError {
    InvalidMnemonic,
    InvalidSeed,
    InvalidPath,
    InvalidChildKey,
    InvalidAddress,
    InvalidTransaction,
    SigningFailed,
    RecoveryFailed,
}

impl fmt::Display for ChainError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for ChainError {}
