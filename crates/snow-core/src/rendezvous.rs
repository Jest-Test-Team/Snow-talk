//! Long-term passphrase ("連線暗號") rendezvous.
//!
//! Two people who type the same passphrase are matched only with each other, in
//! a room the relay holds for 24 h. The relay never sees the passphrase: it gets
//! a 16-byte Argon2id hash of it, which picks a matchmaker shard of its own.
//! The slow KDF makes guessing passphrases from that hash expensive, but a short
//! or common passphrase can still be guessed (or typed by a stranger), hence the
//! minimum length.
use argon2::{Algorithm, Argon2, Params, Version};

/// Minimum passphrase length in characters, after normalization.
pub const MIN_CHARS: usize = 6;
const SALT: &[u8] = b"snowtalk-rendezvous-v1";

/// Trim, lowercase and collapse whitespace, so both phones get the same bytes
/// for "Blue Moon " and "blue  moon". `None` if too short.
pub fn normalize(p: &str) -> Option<String> {
    let n = p
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_lowercase();
    (n.chars().count() >= MIN_CHARS).then_some(n)
}

/// The rendezvous ID the relay sees (Argon2id, 19 MiB, 2 passes).
pub fn id(passphrase: &str) -> Option<[u8; 16]> {
    let n = normalize(passphrase)?;
    let params = Params::new(19 * 1024, 2, 1, Some(16)).expect("valid params");
    let mut out = [0u8; 16];
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into(n.as_bytes(), SALT, &mut out)
        .expect("argon2");
    Some(out)
}

/// Whether `passphrase` is long enough to be used (for the UI).
#[uniffi::export]
pub fn passphrase_ok(passphrase: String) -> bool {
    normalize(&passphrase).is_some()
}

/// Minimum passphrase length in characters (for the UI).
#[uniffi::export]
pub fn min_passphrase_chars() -> u32 {
    MIN_CHARS as u32
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn same_passphrase_same_id() {
        assert_eq!(id("Blue Moon 42"), id("  blue   moon 42 "));
        assert_ne!(id("blue moon 42"), id("blue moon 43"));
        assert_eq!(id("短暗號"), None);
        assert!(id("雪夜的長期暗號").is_some());
    }
}
