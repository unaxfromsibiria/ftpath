//! Channel path helpers: /<part_service>-<flag><part_transfer>/<name>

use uuid::Uuid;

/// Direction flag encoded as a single hex character in the channel directory name.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ChannelDirection {
    /// Read channel (target → initiator): initiator reads, target writes.
    Read,
    /// Write channel (initiator → target): initiator writes, target reads.
    Write,
}

impl ChannelDirection {
    pub fn flag(&self) -> char {
        match self {
            Self::Read => 'a',
            Self::Write => 'b',
        }
    }

    pub fn from_flag(c: char) -> Option<Self> {
        match c {
            'a' => Some(Self::Read),
            'b' => Some(Self::Write),
            _ => None,
        }
    }
}

/// Extract the first `n` hex characters from a UUID string (no dashes).
pub fn uuid_part(value: &Uuid, n: usize) -> String {
    let hex = value.as_simple().to_string();
    hex.chars().take(n).collect()
}

const PART_LEN: usize = 8;

/// Build the channel directory path: /<part_service>-<flag><part_transfer>
pub fn channel_dir(service: &Uuid, transfer: &Uuid, direction: ChannelDirection) -> String {
    let svc = uuid_part(service, PART_LEN);
    let tfr = uuid_part(transfer, PART_LEN);
    format!("/{}-{}{}/", svc, direction.flag(), tfr)
}

/// Build a pooled data path inside a channel dir: /<channel dir>/<idx2>/<name>.
/// The two-hex-digit index level keeps parse_channel_dir and prefix logic untouched.
pub fn channel_data_path(dir: &str, idx: u8, name: &str) -> String {
    format!("{}{:02x}/{}", dir, idx, name)
}

/// Parse a channel dir path into (service part, transfer part, direction); None on format mismatch.
pub fn parse_channel_dir(path: &str) -> Option<(String, String, ChannelDirection)> {
    let trimmed = path.trim_matches('/');
    // Expected: <8hex>-<flag><8hex>
    let mut parts = trimmed.splitn(2, '-');
    let svc = parts.next()?;
    let rest = parts.next()?;
    if svc.len() != PART_LEN || !svc.chars().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    let mut chars = rest.chars();
    let flag_char = chars.next()?;
    let direction = ChannelDirection::from_flag(flag_char)?;
    let tfr: String = chars.collect();
    if tfr.len() != PART_LEN || !tfr.chars().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    Some((svc.to_string(), tfr, direction))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_uuid_part_length() {
        let u = Uuid::parse_str("550e8400-e29b-41d4-a716-446655440000").unwrap();
        assert_eq!(uuid_part(&u, 8).len(), 8);
        assert_eq!(uuid_part(&u, 4), "550e8400"[..4]);
    }

    #[test]
    fn test_channel_dir_format() {
        let svc = Uuid::parse_str("aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee").unwrap();
        let tfr = Uuid::parse_str("11111111-2222-3333-4444-555555555555").unwrap();
        let dir = channel_dir(&svc, &tfr, ChannelDirection::Read);
        assert_eq!(dir, "/aaaaaaaa-a11111111/");
        let dir_w = channel_dir(&svc, &tfr, ChannelDirection::Write);
        assert_eq!(dir_w, "/aaaaaaaa-b11111111/");
    }

    #[test]
    fn test_channel_data_path_format() {
        let svc = Uuid::parse_str("aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee").unwrap();
        let tfr = Uuid::parse_str("11111111-2222-3333-4444-555555555555").unwrap();
        let dir = channel_dir(&svc, &tfr, ChannelDirection::Write);
        assert_eq!(channel_data_path(&dir, 0, "stream.dat"), "/aaaaaaaa-b11111111/00/stream.dat");
        assert_eq!(channel_data_path(&dir, 255, "x"), "/aaaaaaaa-b11111111/ff/x");
    }

    #[test]
    fn test_parse_channel_dir_roundtrip() {
        let svc = Uuid::parse_str("deadbeef-0000-0000-0000-000000000001").unwrap();
        let tfr = Uuid::parse_str("cafe0000-0000-0000-0000-000000000002").unwrap();
        let dir = channel_dir(&svc, &tfr, ChannelDirection::Write);
        let (svc, tfr, direction) = parse_channel_dir(&dir).expect("valid channel dir");
        assert_eq!(svc, "deadbeef");
        assert_eq!(tfr, "cafe0000");
        assert_eq!(direction, ChannelDirection::Write);
    }

    #[test]
    fn test_parse_channel_dir_invalid() {
        assert!(parse_channel_dir("/short-a1234567/").is_none());
        assert!(parse_channel_dir("/deadbeef-x1234567/").is_none());
        assert!(parse_channel_dir("/deadbeef-a12345/").is_none()); // too short transfer part
    }

    #[test]
    fn test_direction_flag_roundtrip() {
        for direction in [ChannelDirection::Read, ChannelDirection::Write] {
            let flag = direction.flag();
            assert_eq!(ChannelDirection::from_flag(flag), Some(direction));
        }
        assert!(ChannelDirection::from_flag('z').is_none());
    }
}