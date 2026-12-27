//! Listing state checksum shared by the server data trailer and the client scanner.

use sha1::{Digest, Sha1};
use uuid::Uuid;

use crate::paths::parse_channel_dir;

/// Raw checksum length appended after each framed chunk in channel streams.
pub const CHECKSUM_LEN: usize = 20;

/// Canonical key of a root listing entry relevant to the scanner; None for client dirs and other names.
pub fn entry_key(name: &str) -> Option<String> {
    let trimmed = name.trim_matches('/');
    if let Some(hex) = trimmed.strip_prefix("info-").and_then(|r| r.strip_suffix(".bin")) {
        return Uuid::parse_str(hex).ok().map(|u| format!("id:{}", u.as_simple()));
    }
    parse_channel_dir(trimmed).map(|(svc, tfr, dir)| format!("ch:{}-{}{}", svc, dir.flag(), tfr))
}

/// sha1 checksum over the sorted set of entry keys; stable regardless of listing order.
pub fn listing_checksum(keys: &[String]) -> [u8; CHECKSUM_LEN] {
    let mut sorted = keys.to_vec();
    sorted.sort();
    let mut hasher = Sha1::new();
    for key in &sorted {
        hasher.update(key.as_bytes());
    }
    let digest = hasher.finalize();
    let mut out = [0u8; CHECKSUM_LEN];
    out.copy_from_slice(&digest);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_entry_key_kinds() {
        // Server id file: hyphenated and simple uuid forms map to the same key.
        let k1 = entry_key("info-550e8400-e29b-41d4-a716-446655440000.bin");
        let k2 = entry_key("/info-550e8400e29b41d4a716446655440000.bin");
        assert_eq!(k1, k2);
        // Channel dirs keep service part, direction flag and transfer part.
        assert_eq!(entry_key("deadbeef-a12345678"), Some("ch:deadbeef-a12345678".to_string()));
        assert_eq!(entry_key("/deadbeef-b12345678/"), Some("ch:deadbeef-b12345678".to_string()));
        // Client dirs and other names are excluded.
        assert_eq!(entry_key("550e8400e29b41d4a716446655440000"), None);
        assert_eq!(entry_key("index.bin"), None);
    }

    #[test]
    fn test_checksum_stable_and_sensitive() {
        let a = vec!["ch:deadbeef-a12345678".to_string(), "id:550e8400".to_string()];
        let mut b = a.clone();
        b.reverse();
        assert_eq!(listing_checksum(&a), listing_checksum(&b)); // order independent
        b.push("ch:cafe0000-b12345678".to_string());
        assert_ne!(listing_checksum(&a), listing_checksum(&b)); // add changes it
        let c = vec!["id:550e8400".to_string()];
        assert_ne!(listing_checksum(&a), listing_checksum(&c)); // remove changes it
        assert_eq!(listing_checksum(&[]).len(), CHECKSUM_LEN);
    }
}