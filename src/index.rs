//! index.bin payload layout: [u32_le count][16B client id][16B server id][N x 16B service codes][random padding].

use rand::Rng;
use uuid::Uuid;

/// Padded payload size for up to `MAX_SERVICES_SMALL` services.
pub const SIZE_SMALL: usize = 512;
/// Padded payload size when small padding is not enough.
pub const SIZE_LARGE: usize = 1024;
/// Header bytes before the service sectors: count + client id + server id.
const HEADER_LEN: usize = 4 + 16 + 16;

/// Build the raw index.bin payload for the given ids and published services.
pub fn build_payload(client_id: &Uuid, server_id: &Uuid, services: &[Uuid]) -> Result<Vec<u8>, String> {
    let body_len = HEADER_LEN + services.len() * 16;
    let total = if body_len <= SIZE_SMALL { SIZE_SMALL } else { SIZE_LARGE };
    if body_len > total {
        return Err(format!("too many services: {} (max {})", services.len(), (SIZE_LARGE - HEADER_LEN) / 16));
    }
    let mut buf = Vec::with_capacity(total);
    buf.extend_from_slice(&(services.len() as u32).to_le_bytes());
    buf.extend_from_slice(client_id.as_bytes());
    buf.extend_from_slice(server_id.as_bytes());
    for svc in services {
        buf.extend_from_slice(svc.as_bytes());
    }
    let mut rng = rand::rng();
    let mut pad = vec![0u8; total - body_len];
    rng.fill_bytes(&mut pad);
    buf.extend_from_slice(&pad);
    Ok(buf)
}

/// Parse a raw index.bin payload back into (client id, server id, services).
pub fn parse_payload(data: &[u8]) -> Result<(Uuid, Uuid, Vec<Uuid>), String> {
    if data.len() < HEADER_LEN {
        return Err("payload too short for header".to_string());
    }
    let count = u32::from_le_bytes([data[0], data[1], data[2], data[3]]) as usize;
    let body_len = HEADER_LEN + count * 16;
    if data.len() < body_len {
        return Err(format!("payload shorter than declared {} services", count));
    }
    let client_id = Uuid::from_slice(&data[4..20]).map_err(|err| format!("bad client id: {}", err))?;
    let server_id = Uuid::from_slice(&data[20..36]).map_err(|err| format!("bad server id: {}", err))?;
    let mut services = Vec::with_capacity(count);
    for i in 0..count {
        let off = HEADER_LEN + i * 16;
        services.push(Uuid::from_slice(&data[off..off + 16]).map_err(|err| format!("bad service {}: {}", i, err))?);
    }
    Ok((client_id, server_id, services))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn uuids(n: u8) -> Vec<Uuid> {
        (0..n).map(|i| Uuid::from_bytes([i; 16])).collect()
    }

    #[test]
    fn test_roundtrip_small() {
        let client = Uuid::new_v4();
        let server = Uuid::new_v4();
        let services = uuids(3);
        let payload = build_payload(&client, &server, &services).unwrap();
        assert_eq!(payload.len(), SIZE_SMALL);
        let (c, s, svc) = parse_payload(&payload).unwrap();
        assert_eq!(c, client);
        assert_eq!(s, server);
        assert_eq!(svc, services);
    }

    #[test]
    fn test_roundtrip_empty_and_large() {
        let payload = build_payload(&Uuid::new_v4(), &Uuid::new_v4(), &[]).unwrap();
        assert_eq!(payload.len(), SIZE_SMALL);
        // 29 services still fit into 512; 30 spill over to 1024.
        let p29 = build_payload(&Uuid::new_v4(), &Uuid::new_v4(), &uuids(29)).unwrap();
        assert_eq!(p29.len(), SIZE_SMALL);
        let p30 = build_payload(&Uuid::new_v4(), &Uuid::new_v4(), &uuids(30)).unwrap();
        assert_eq!(p30.len(), SIZE_LARGE);
        let (_, _, svc) = parse_payload(&p30).unwrap();
        assert_eq!(svc.len(), 30);
    }

    #[test]
    fn test_too_many_services_rejected() {
        assert!(build_payload(&Uuid::new_v4(), &Uuid::new_v4(), &uuids(62)).is_err());
    }

    #[test]
    fn test_parse_garbage() {
        assert!(parse_payload(&[]).is_err());
        assert!(parse_payload(&[1, 2, 3]).is_err());
        // count claims more services than present
        let mut bad = Vec::new();
        bad.extend_from_slice(&100u32.to_le_bytes());
        bad.extend_from_slice(&[0u8; 40]);
        assert!(parse_payload(&bad).is_err());
    }

    #[test]
    fn test_padding_is_random() {
        let a = build_payload(&Uuid::new_v4(), &Uuid::new_v4(), &uuids(1)).unwrap();
        let b = build_payload(&Uuid::new_v4(), &Uuid::new_v4(), &uuids(1)).unwrap();
        assert_ne!(a, b); // random padding differs between builds
    }
}