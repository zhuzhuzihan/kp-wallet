//! 24-word BIP39 mnemonic generation, validation, and seed derivation.

use bip39::{Language, Mnemonic};
use zeroize::{Zeroize, Zeroizing};

use crate::ChainError;

/// Entropy size for a 24-word BIP39 mnemonic.
pub const ENTROPY_BYTES: usize = 32;
/// Word count enforced by the wallet mnemonic policy.
pub const WORD_COUNT: usize = 24;

/// Count whitespace-separated words in a phrase.
pub fn word_count(phrase: &str) -> usize {
    phrase.split_whitespace().count()
}

/// Whether `count` is a word count defined by BIP39 (12, 15, 18, 21, 24).
pub fn is_bip39_word_count(count: usize) -> bool {
    matches!(count, 12 | 15 | 18 | 21 | 24)
}

/// Alias for [`is_bip39_word_count`].
pub fn is_valid_word_count(count: usize) -> bool {
    is_bip39_word_count(count)
}

/// Whether the phrase has exactly the wallet's 24-word count.
pub fn is_24_words(phrase: &str) -> bool {
    word_count(phrase) == WORD_COUNT
}

/// Parse a valid English BIP39 phrase with checksum verification.
///
/// Accepts any BIP39-defined word count; callers enforcing the wallet's
/// 24-word policy must use [`validate_mnemonic`] first.
fn parse_bip39(phrase: &str) -> Result<Mnemonic, ChainError> {
    let count = word_count(phrase);
    if !is_bip39_word_count(count) {
        return Err(ChainError::InvalidMnemonic);
    }
    Mnemonic::parse_in(Language::English, phrase).map_err(|_| ChainError::InvalidMnemonic)
}

/// Generate a fresh 24-word English BIP39 mnemonic from 256 bits of OS entropy.
pub fn generate_mnemonic() -> Result<String, ChainError> {
    let mut entropy = Zeroizing::new([0u8; ENTROPY_BYTES]);
    getrandom::getrandom(&mut entropy[..]).map_err(|_| ChainError::InvalidMnemonic)?;
    let mnemonic = Mnemonic::from_entropy(&entropy[..]).map_err(|_| ChainError::InvalidMnemonic)?;
    Ok(mnemonic.to_string())
}

/// Build a 24-word mnemonic from 32 bytes of entropy (vector/test helper).
pub fn mnemonic_from_entropy(entropy: &[u8; ENTROPY_BYTES]) -> Result<String, ChainError> {
    let mnemonic = Mnemonic::from_entropy(entropy).map_err(|_| ChainError::InvalidMnemonic)?;
    Ok(mnemonic.to_string())
}

/// Validate an English phrase as a 24-word BIP39 mnemonic with valid checksum.
pub fn validate_mnemonic(phrase: &str) -> Result<(), ChainError> {
    if word_count(phrase) != WORD_COUNT {
        return Err(ChainError::InvalidMnemonic);
    }
    let mnemonic = parse_bip39(phrase)?;
    if mnemonic.word_count() != WORD_COUNT {
        return Err(ChainError::InvalidMnemonic);
    }
    Ok(())
}

/// Derive the 64-byte BIP39 seed (PBKDF2-HMAC-SHA512, 2048 rounds) from a
/// valid English BIP39 phrase and passphrase.
///
/// The phrase checksum and word count (12/15/18/21/24) are validated. The
/// wallet's 24-word policy is enforced separately by [`validate_mnemonic`];
/// this function also supports standard 12-word vectors such as Hardhat's.
pub fn mnemonic_to_seed(phrase: &str, passphrase: &str) -> Result<Zeroizing<[u8; 64]>, ChainError> {
    validate_mnemonic(phrase)?;
    let mnemonic = parse_bip39(phrase)?;
    Ok(seed_from_mnemonic(&mnemonic, passphrase))
}

/// BIP39-standard seed helper for test vectors only (accepts 12/15/18/21/24
/// words with a valid checksum, e.g. Hardhat's 12-word mnemonic). Production
/// wallet paths MUST use [`mnemonic_to_seed`] or [`mnemonic_to_seed_24`].
pub fn mnemonic_to_seed_for_vectors(
    phrase: &str,
    passphrase: &str,
) -> Result<Zeroizing<[u8; 64]>, ChainError> {
    let mnemonic = parse_bip39(phrase)?;
    Ok(seed_from_mnemonic(&mnemonic, passphrase))
}

fn seed_from_mnemonic(mnemonic: &Mnemonic, passphrase: &str) -> Zeroizing<[u8; 64]> {
    let mut seed = mnemonic.to_seed(passphrase);
    let zeroizing = Zeroizing::new(seed);
    seed.zeroize();
    zeroizing
}

/// Like [`mnemonic_to_seed`], but requires a 24-word wallet mnemonic.
pub fn mnemonic_to_seed_24(
    phrase: &str,
    passphrase: &str,
) -> Result<Zeroizing<[u8; 64]>, ChainError> {
    mnemonic_to_seed(phrase, passphrase)
}

/// Alias of [`validate_mnemonic`] returning a boolean.
pub fn is_valid_mnemonic(phrase: &str) -> bool {
    validate_mnemonic(phrase).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    const ABANDON_24: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art";

    #[test]
    fn bip39_official_zero_entropy_vector() {
        let entropy = [0u8; 32];
        let phrase = mnemonic_from_entropy(&entropy).unwrap();
        assert_eq!(phrase, ABANDON_24);
        assert_eq!(word_count(&phrase), 24);
        assert!(is_24_words(&phrase));
        assert_eq!(validate_mnemonic(&phrase), Ok(()));
        assert!(is_valid_mnemonic(&phrase));
    }

    #[test]
    fn bip39_official_trezor_seed_vector() {
        let phrase = mnemonic_from_entropy(&[0u8; 32]).unwrap();
        let seed = mnemonic_to_seed(&phrase, "TREZOR").unwrap();
        assert_eq!(
            hex::encode(&seed[..]),
            "bda85446c68413707090a52022edd26a1c9462295029f2e60cd7c4f2bbd3097170af7a4d73245cafa9c3cca8d561a7c3de6f5d4a10be8ed2a5e608d68f92fcc8"
        );
        let seed24 = mnemonic_to_seed_24(&phrase, "TREZOR").unwrap();
        assert_eq!(&seed[..], &seed24[..]);
    }

    #[test]
    fn hardhat_twelve_word_seed_is_accepted_for_vectors_but_not_wallet_validation() {
        let phrase = "test test test test test test test test test test test junk";
        let seed = mnemonic_to_seed_for_vectors(phrase, "").unwrap();
        // BIP39 seed for Hardhat mnemonic, passphrase "".
        assert_eq!(
            hex::encode(&seed[..]),
            "9dfc3c64c2f8bede1533b6a79f8570e5943e0b8fd1cf77107adf7b72cef42185d564a3aee24cab43f80e3c4538087d70fc824eabbad596a23c97b6ee8322ccc0"
        );
        assert!(validate_mnemonic(phrase).is_err());
        assert!(mnemonic_to_seed_24(phrase, "").is_err());
    }

    #[test]
    fn rejects_invalid_checksum_word_count_and_words() {
        // Last word changed breaks the 8-bit checksum.
        let bad_checksum = ABANDON_24.replacen(" art", " abandon", 1);
        assert_eq!(
            validate_mnemonic(&bad_checksum),
            Err(ChainError::InvalidMnemonic)
        );
        assert_eq!(
            mnemonic_to_seed(&bad_checksum, "").unwrap_err(),
            ChainError::InvalidMnemonic
        );

        // Valid 12-word BIP39 phrase is rejected by the wallet's 24-word policy.
        let twelve = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
        assert_eq!(validate_mnemonic(twelve), Err(ChainError::InvalidMnemonic));
        assert!(mnemonic_to_seed_24(twelve, "").is_err());
        // ...and is rejected by the strict wallet seed helper; only the
        // explicitly named vector helper accepts 12-word phrases.
        assert_eq!(
            mnemonic_to_seed(twelve, "").unwrap_err(),
            ChainError::InvalidMnemonic
        );
        assert!(mnemonic_to_seed_for_vectors(twelve, "").is_ok());

        // Unknown word.
        let unknown = ABANDON_24.replacen(" art", " zzzz", 1);
        assert_eq!(
            validate_mnemonic(&unknown),
            Err(ChainError::InvalidMnemonic)
        );

        // Too few / too many words.
        let short = ABANDON_24.replacen(" art", "", 1);
        assert_eq!(validate_mnemonic(&short), Err(ChainError::InvalidMnemonic));
        assert_eq!(validate_mnemonic(""), Err(ChainError::InvalidMnemonic));
        let long = format!("{ABANDON_24} abandon");
        assert_eq!(validate_mnemonic(&long), Err(ChainError::InvalidMnemonic));
    }

    #[test]
    fn generate_mnemonic_produces_valid_24_words_and_varies() {
        let a = generate_mnemonic().unwrap();
        let b = generate_mnemonic().unwrap();
        assert_eq!(word_count(&a), 24);
        assert_eq!(validate_mnemonic(&a), Ok(()));
        assert_eq!(word_count(&b), 24);
        assert_eq!(validate_mnemonic(&b), Ok(()));
        assert_ne!(a, b);
    }

    #[test]
    fn word_count_helpers() {
        assert_eq!(word_count("  one   two\tthree\nfour "), 4);
        assert_eq!(word_count(""), 0);
        assert!(is_valid_word_count(24));
        assert!(is_bip39_word_count(12));
        assert!(!is_bip39_word_count(13));
        assert!(is_24_words(ABANDON_24));
        assert!(!is_24_words("abandon art"));
    }
}
