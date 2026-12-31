use aes_gcm::{aead::{Aead, Generate, Key, KeyInit}, Aes256Gcm, Nonce};
use bytes::{Bytes, BytesMut, BufMut};
use hex::decode;
use log::{error, info};
use rand::Rng;
use std::fmt;
use std::sync::atomic::{AtomicBool, Ordering};
use uuid::Uuid;

use crate::settings::{
    EncryptionData, HANDSHAKE_PAYLOAD_LEN, HANDSHAKE_SERVICE_TAIL_LEN, SESSION_KEY_HALF_LEN, SESSION_KEY_LEN
};

/// Handlers are created per connection/publish; announce the encryption mode only once.
static ENCRYPT_LOGGED: AtomicBool = AtomicBool::new(false);

/// True when the hex key decodes to exactly one AES-256-GCM key length.
pub fn cipher_key_valid(key: &str) -> bool {
    decode(key).is_ok_and(|b| b.len() == SESSION_KEY_LEN)
}

#[derive(Debug, PartialEq)]
pub enum DataMessageError {
    Malformed(String),
    BadPayload,
    Cipher(String),
}

impl fmt::Display for DataMessageError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Malformed(reason) => write!(f, "invalid message structure: {}", reason),
            Self::BadPayload => write!(f, "valid message structure but content cannot be decrypted"),
            Self::Cipher(reason) => write!(f, "cipher operation failed: {}", reason),
        }
    }
}

impl std::error::Error for DataMessageError {}

#[derive(Debug, Clone)]
pub struct DataMsg {
    pub service: Uuid,
    pub nonce: Vec<u8>,
    pub data: Bytes,
}

impl DataMsg {
    pub fn new_quit(service: &Uuid) -> Self {
        DataMsg {
            service: service.clone(),
            nonce: Vec::new(),
            data: Bytes::new(),
        }
    }

    pub fn dump(&self) -> Bytes {
        let mut buf = BytesMut::new();
        // [1 byte size of nonce]
        buf.put_u8(self.nonce.len() as u8);
        // [2 byte size of data]
        buf.put_u16_le(self.data.len() as u16);
        // [service as 16 byte uuid]
        buf.extend_from_slice(self.service.as_bytes());
        // [nonce]
        buf.extend_from_slice(&self.nonce);
        // [data]
        buf.extend_from_slice(&self.data);
        // random padding 8..=32 bytes for encryption hiding
        let pad_len = (Uuid::new_v4().as_u128() % 25 + 8) as usize;
        let mut pad = Vec::with_capacity(pad_len);
        while pad.len() < pad_len {
            let u = Uuid::new_v4();
            pad.extend_from_slice(u.as_bytes());
        }
        pad.truncate(pad_len);
        buf.extend_from_slice(&pad);
        buf.freeze()
    }

    pub fn is_quit(&self) -> bool {
        self.nonce.is_empty() && self.data.is_empty()
    }

    pub fn load(data: &Bytes) -> Result<Self, Box<dyn std::error::Error>> {
        if data.len() < 3 + 16 {
            return Err("Invalid data length".into());
        }
        let mut offset = 0;
        // [1 byte size of nonce]
        let nonce_len = data[offset] as usize;
        offset += 1;
        // [2 byte size of data]
        let data_len = u16::from_le_bytes([data[offset], data[offset + 1]]) as usize;
        offset += 2;
        // [service as 16 byte uuid]
        let service_bytes: [u8; 16] = data[offset..offset + 16].try_into()?;
        let service = Uuid::from_bytes(service_bytes);
        offset += 16;
        // [nonce]
        if offset + nonce_len > data.len() {
            return Err("Invalid nonce length".into());
        }
        let nonce: Vec<u8> = data[offset..offset + nonce_len].to_vec();
        offset += nonce_len;
        // [data]
        if offset + data_len > data.len() {
            return Err("Invalid data length".into());
        }
        let data_bytes: Vec<u8> = data[offset..offset + data_len].to_vec();
        Ok(DataMsg {
            service,
            nonce,
            data: Bytes::from(data_bytes),
        })
    }
}

#[derive(Clone)]
pub struct DataHandlerSettings {
    cipher: Option<Aes256Gcm>,
    encryption: bool,
}

impl DataHandlerSettings {
    pub fn encryption_enabled(&self) -> bool {
        self.encryption
    }

    pub fn with_session_key(&self, session_key: &[u8; SESSION_KEY_LEN]) -> Self {
        let key = Key::<Aes256Gcm>::try_from(session_key.as_slice()).expect(
            "session key has valid AES-256 length"
        );
        let mut handler = self.clone();
        handler.cipher = Some(Aes256Gcm::new(&key));
        handler.encryption = true;
        handler
    }

    pub fn random_key_half() -> [u8; SESSION_KEY_HALF_LEN] {
        let mut half = [0u8; SESSION_KEY_HALF_LEN];
        let mut rng = rand::rng();
        rng.fill_bytes(&mut half);
        half
    }

    pub fn make_session_key_message(
        &self,
        key_half: &[u8; SESSION_KEY_HALF_LEN],
        service: &Uuid,
        pool_size: u8,
    ) -> Result<Bytes, DataMessageError> {
        let mut payload = Vec::with_capacity(HANDSHAKE_PAYLOAD_LEN);
        payload.extend_from_slice(key_half);
        let mut padding = vec![0u8; HANDSHAKE_PAYLOAD_LEN - SESSION_KEY_HALF_LEN];
        let mut rng = rand::rng();
        rng.fill_bytes(&mut padding);
        payload.extend_from_slice(&padding);
        // Carry the peer's UDP channel pool size in the first padding byte so both sides agree on N.
        payload[SESSION_KEY_HALF_LEN] = pool_size;
        // Bind the payload to the message service field to reject forged handshake plaintexts.
        let service_bytes = service.as_bytes();
        payload[HANDSHAKE_PAYLOAD_LEN - HANDSHAKE_SERVICE_TAIL_LEN..].copy_from_slice(
            &service_bytes[16 - HANDSHAKE_SERVICE_TAIL_LEN..]
        );
        self.make_data_message(&payload, service)
    }

    /// Extract the peer's key half and its advertised UDP channel pool size (0 when unset).
    pub fn extract_session_key_half(msg: &DataMsg) -> Option<([u8; SESSION_KEY_HALF_LEN], u8)> {
        if msg.data.len() != HANDSHAKE_PAYLOAD_LEN {
            return None;
        }
        let service_bytes = msg.service.as_bytes();
        let expected_tail = &service_bytes[16 - HANDSHAKE_SERVICE_TAIL_LEN..];
        let actual_tail = &msg.data[HANDSHAKE_PAYLOAD_LEN - HANDSHAKE_SERVICE_TAIL_LEN..];
        if actual_tail != expected_tail {
            return None;
        }
        let mut half = [0u8; SESSION_KEY_HALF_LEN];
        half.copy_from_slice(&msg.data[..SESSION_KEY_HALF_LEN]);
        Some((half, msg.data[SESSION_KEY_HALF_LEN]))
    }
}

pub trait DataHandler: Sized {
    fn new<T: EncryptionData>(settings: &T) -> Self;
    fn make_data_message(&self, data: &[u8], service: &Uuid) -> Result<Bytes, DataMessageError>;
    fn make_quit_message(&self, service: &Uuid) -> Bytes;
    fn load_data_message(&self, data: &[u8]) -> Result<DataMsg, DataMessageError>;
}

impl DataHandler for DataHandlerSettings {
    fn new<T: EncryptionData>(settings: &T) -> Self {
        let mut handler = DataHandlerSettings {
            cipher: None,
            encryption: false,
        };
        let cipher_key = settings.main_cipher_key();
        if !cipher_key.is_empty() {
            let key_bytes = match decode(cipher_key) {
                Ok(bytes) => bytes,
                Err(_) => {
                    error!("Incorrect Aes256Gcm key value");
                    return handler;
                }
            };
            if key_bytes.is_empty() {
                return handler;
            }
            let key = match Key::<Aes256Gcm>::try_from(&key_bytes[..]) {
                Ok(k) => k,
                Err(_) => {
                    error!("Incorrect Aes256Gcm key length");
                    return handler;
                }
            };
            let cipher = Aes256Gcm::new(&key);
            handler.cipher = Some(cipher);
            handler.encryption = true;
            if !ENCRYPT_LOGGED.swap(true, Ordering::Relaxed) {
                info!("Using Aes-256-Gcm encryption");
            }
        }
        handler
    }

    fn make_data_message(&self, data: &[u8], service: &Uuid) -> Result<Bytes, DataMessageError> {
        let (nonce_bytes, msg_data) = if self.encryption {
            if let Some(cipher) = &self.cipher {
                let nonce = Nonce::generate();
                let nonce_bytes = nonce.to_vec();
                match cipher.encrypt(&nonce, data) {
                    Ok(res) => (nonce_bytes, res),
                    Err(err) => {
                        error!("Message creation: Unexpected cipher using error: {}", err);
                        return Err(DataMessageError::Cipher(err.to_string()));
                    },
                }
            } else {
                error!("Encryption enabled but cipher not initialized");
                return Err(DataMessageError::Malformed("cipher not initialized".to_string()));
            }
        } else {
            (Vec::new(), data.to_vec())
        };

        let msg = DataMsg {
            service: service.clone(),
            nonce: nonce_bytes,
            data: Bytes::from(msg_data),
        };
        Ok(msg.dump())
    }

    fn make_quit_message(&self, service: &Uuid) -> Bytes {
        let msg = DataMsg::new_quit(service);
        msg.dump()
    }

    fn load_data_message(&self, data: &[u8]) -> Result<DataMsg, DataMessageError> {
        let mut msg = match DataMsg::load(&Bytes::from(data.to_vec())) {
            Ok(loaded) => loaded,
            Err(err) => return Err(DataMessageError::Malformed(format!("DataMsg load error: {}", err))),
        };

        if self.encryption && !msg.nonce.is_empty() {
            let nonce = match Nonce::try_from(msg.nonce.as_slice()) {
                Ok(parsed_nonce) => parsed_nonce,
                Err(_) => {
                    let err_msg = "Invalid nonce length".to_string();
                    error!("{}", err_msg);
                    return Err(DataMessageError::Malformed(err_msg));
                }
            };
            if let Some(cipher) = &self.cipher {
                match cipher.decrypt(&nonce, msg.data.as_ref()) {
                    Ok(res) => msg.data = Bytes::from(res),
                    Err(err) => {
                        error!("Unexpected cipher using error: {}", err);
                        return Err(DataMessageError::BadPayload);
                    }
                }
            } else {
                return Err(DataMessageError::Malformed("Encryption enabled but cipher not initialized".to_string()));
            }
        } else if self.encryption && msg.nonce.is_empty() && !msg.is_quit() {
            let err_msg = "Encryption enabled but nonce is empty".to_string();
            error!("{}", err_msg);
            return Err(DataMessageError::Malformed(err_msg));
        }

        Ok(msg)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use uuid::Uuid;

    struct TestEncryptionData {
        key: String,
    }

    impl EncryptionData for TestEncryptionData {
        fn main_cipher_key(&self) -> String {
            self.key.clone()
        }
    }

    const VALID_KEY: &str = "f6a5a635556a59f6eef8a65c7d146d2f138941accaa70547d27b9286b958ad7b";
    const ANOTHER_VALID_KEY: &str = "1234567890123456789012345678901234567890123456789012345678901234";
    const EMPTY_KEY: &str = "";

    fn get_uuid() -> Uuid {
        Uuid::new_v4()
    }

    #[test]
    fn test_cipher_key_valid() {
        assert!(cipher_key_valid(VALID_KEY));
        // Empty means "no key configured", not a valid one.
        assert!(!cipher_key_valid(EMPTY_KEY));
        assert!(!cipher_key_valid("zzz")); // not hex
        assert!(!cipher_key_valid(&"ab".repeat(31))); // 31 bytes: wrong length for AES-256
    }

    #[test]
    fn test_handler_no_encryption() {
        let settings = TestEncryptionData { key: EMPTY_KEY.to_string() };
        let handler = DataHandlerSettings::new(&settings);
        assert!(!handler.encryption_enabled());
        assert!(handler.cipher.is_none());
        let data = b"Hello, World!".to_vec();
        let service = get_uuid();
        let packet = handler.make_data_message(&data, &service).expect("encrypt frame");
        let msg = DataMsg::load(&packet).expect("load msg");
        assert_eq!(msg.service, service);
        assert!(msg.nonce.is_empty());
        assert_eq!(msg.data, data);
        let loaded = handler.load_data_message(&packet.to_vec()).unwrap();
        assert_eq!(loaded.service, service);
        assert_eq!(loaded.data, data);
    }

    #[test]
    fn test_handler_encryption_valid_key() {
        let settings = TestEncryptionData { key: VALID_KEY.to_string() };
        let handler = DataHandlerSettings::new(&settings);
        assert!(handler.encryption_enabled());
        assert!(handler.cipher.is_some());
        let data = b"Secret Data".to_vec();
        let service = get_uuid();
        let packet = handler.make_data_message(&data, &service).expect("encrypt frame");
        let msg = DataMsg::load(&packet).expect("load msg");
        assert_eq!(msg.service, service);
        assert!(!msg.nonce.is_empty());
        assert_ne!(msg.data, data);
        let loaded = handler.load_data_message(&packet.to_vec()).unwrap();
        assert_eq!(loaded.service, service);
        assert_eq!(loaded.data, data);
    }

    #[test]
    fn test_handler_encryption_invalid_hex_format() {
        let settings = TestEncryptionData { key: "zzz".to_string() };
        let handler = DataHandlerSettings::new(&settings);
        assert!(!handler.encryption_enabled());
        assert!(handler.cipher.is_none());
    }

    #[test]
    fn test_handler_encryption_decryption_mismatch() {
        let settings_encrypt = TestEncryptionData { key: VALID_KEY.to_string() };
        let handler_encrypt = DataHandlerSettings::new(&settings_encrypt);
        let settings_decrypt = TestEncryptionData { key: ANOTHER_VALID_KEY.to_string() };
        let handler_decrypt = DataHandlerSettings::new(&settings_decrypt);
        let data = b"Secret".to_vec();
        let service = get_uuid();
        let packet = handler_encrypt.make_data_message(&data, &service).expect("encrypt frame");
        match handler_decrypt.load_data_message(&packet.to_vec()) {
            Err(DataMessageError::BadPayload) => {},
            other => panic!("expected BadPayload error, got {:?}", other),
        }
    }

    #[test]
    fn test_load_error_variants() {
        let settings = TestEncryptionData { key: VALID_KEY.to_string() };
        let handler = DataHandlerSettings::new(&settings);
        assert!(handler.encryption_enabled());
        // valid packet from the same handler loads fine (control case)
        let own_packet = handler.make_data_message(b"Secret", &get_uuid()).expect("encrypt frame");
        assert!(handler.load_data_message(&own_packet).is_ok());
        // not a dumped message at all -> Malformed
        match handler.load_data_message(&vec![1u8, 2u8, 3u8]) {
            Err(DataMessageError::Malformed(_)) => {},
            other => panic!("expected Malformed, got {:?}", other),
        }
    }

    #[test]
    fn test_strict_mode_rejects_nonce_less_frames() {
        let settings = TestEncryptionData { key: VALID_KEY.to_string() };
        let handler = DataHandlerSettings::new(&settings);
        assert!(handler.encryption_enabled());
        let service = get_uuid();

        // A plaintext payload (no nonce) must be rejected when encryption is on.
        let forged_msg = DataMsg {
            service,
            nonce: Vec::new(),
            data: Bytes::from(vec![1u8, 2, 3]),
        };
        let forged = forged_msg.dump();
        match handler.load_data_message(&forged) {
            Err(DataMessageError::Malformed(_)) => {},
            other => panic!("expected Malformed for nonce-less frame, got {:?}", other),
        }

        // Quit markers stay plaintext by design and are still accepted.
        let quit = DataMsg::new_quit(&service).dump();
        let msg = handler.load_data_message(&quit).expect("quit marker accepted");
        assert!(msg.is_quit());
    }

    #[test]
    fn test_plaintext_mode_accepts_nonce_less_frames() {
        // Without a key the channel stays plaintext: nonce-less frames load unchanged.
        let settings = TestEncryptionData { key: EMPTY_KEY.to_string() };
        let handler = DataHandlerSettings::new(&settings);
        assert!(!handler.encryption_enabled());
        let service = get_uuid();
        let plain_msg = DataMsg {
            service,
            nonce: Vec::new(),
            data: Bytes::from(b"open".to_vec()),
        };
        let plain = plain_msg.dump();
        let msg = handler.load_data_message(&plain).expect("plaintext frame accepted");
        assert_eq!(&msg.data[..], b"open");
    }

    #[test]
    fn test_encryption_nonce_uniqueness() {
        let settings = TestEncryptionData { key: VALID_KEY.to_string() };
        let handler = DataHandlerSettings::new(&settings);
        assert!(handler.encryption_enabled());
        let data = b"Repeated Secret Message".to_vec();
        let service = get_uuid();
        let packet1 = handler.make_data_message(&data, &service).expect("encrypt frame");
        let packet2 = handler.make_data_message(&data, &service).expect("encrypt frame");
        let msg1 = DataMsg::load(&packet1).expect("load msg");
        let msg2 = DataMsg::load(&packet2).expect("load msg");

        assert!(!msg1.nonce.is_empty());
        assert!(!msg2.nonce.is_empty());
        assert_ne!(msg1.nonce, msg2.nonce);
        assert_ne!(msg1.data, msg2.data);
        let loaded1 = handler.load_data_message(&packet1.to_vec()).unwrap();
        let loaded2 = handler.load_data_message(&packet2.to_vec()).unwrap();
        assert_eq!(loaded1.data, data);
        assert_eq!(loaded2.data, data);
    }

    #[test]
    fn test_make_quit_message() {
        let settings = TestEncryptionData { key: EMPTY_KEY.to_string() };
        let handler = DataHandlerSettings::new(&settings);
        let service = get_uuid();
        let packet = handler.make_quit_message(&service);
        let msg = DataMsg::load(&packet).expect("load msg");
        assert_eq!(msg.service, service);
        assert!(msg.nonce.is_empty());
        assert!(msg.data.is_empty());
        assert!(msg.is_quit());
    }

    #[test]
    fn test_dump_and_load_roundtrip() {
        let service_uuid = Uuid::parse_str("550e8400-e29b-41d4-a716-446655440000").unwrap();
        let nonce = vec![1, 2, 3, 4];
        let data = Bytes::from(vec![5, 6, 7, 8, 9]);
        let original_msg = DataMsg {
            service: service_uuid,
            nonce,
            data,
        };
        let dumped_bytes = original_msg.dump();
        let loaded_msg = DataMsg::load(&dumped_bytes).expect("Failed to load message");
        assert_eq!(loaded_msg.service, original_msg.service);
        assert_eq!(loaded_msg.nonce, original_msg.nonce);
        assert_eq!(loaded_msg.data, original_msg.data);
    }

    #[test]
    fn test_load_invalid_data_length() {
        let short_data = Bytes::from(vec![0u8; 5]); // Too short to contain all fields
        let result = DataMsg::load(&short_data);
        assert!(result.is_err());
    }

    #[test]
    fn test_load_nonce_length_mismatch() {
        let mut bytes = Vec::new();
        bytes.push(10u8); // Claim nonce length is 10
        bytes.extend_from_slice(&5u16.to_le_bytes()); // Data length 5
        bytes.extend_from_slice(Uuid::nil().as_bytes()); // Service UUID
        bytes.extend_from_slice(&vec![1u8; 3]); // Only provide 3 bytes for nonce
        let dumped_bytes = Bytes::from(bytes);
        let result = DataMsg::load(&dumped_bytes);
        assert!(result.is_err());
    }

    #[test]
    fn test_load_data_length_mismatch() {
        let mut bytes = Vec::new();
        bytes.push(2u8); // Nonce length 2
        bytes.extend_from_slice(&10u16.to_le_bytes()); // Claim data length is 10
        bytes.extend_from_slice(Uuid::nil().as_bytes()); // Service UUID
        bytes.extend_from_slice(&vec![1u8; 2]); // Provide nonce
        bytes.extend_from_slice(&vec![2u8; 3]); // Only provide 3 bytes for data
        let dumped_bytes = Bytes::from(bytes);
        let result = DataMsg::load(&dumped_bytes);
        assert!(result.is_err());
    }

    #[test]
    fn test_session_key_message_roundtrip() {
        let settings = TestEncryptionData { key: VALID_KEY.to_string() };
        let handler = DataHandlerSettings::new(&settings);
        let service = get_uuid();
        let client_half = DataHandlerSettings::random_key_half();
        let packet = handler.make_session_key_message(&client_half, &service, 4).expect("encrypt handshake");
        let msg = handler.load_data_message(&packet).expect("load handshake");
        assert_eq!(msg.data.len(), HANDSHAKE_PAYLOAD_LEN);
        // The pool size rides in the first padding byte and survives the roundtrip.
        assert_eq!(DataHandlerSettings::extract_session_key_half(&msg), Some((client_half, 4)));
    }

    #[test]
    fn test_session_handler_pair_encrypt_decrypt() {
        let main = DataHandlerSettings::new(&TestEncryptionData { key: VALID_KEY.to_string() });
        let client_half = DataHandlerSettings::random_key_half();
        let server_half = DataHandlerSettings::random_key_half();
        let mut session_key = [0u8; SESSION_KEY_LEN];
        session_key[..SESSION_KEY_HALF_LEN].copy_from_slice(&client_half);
        session_key[SESSION_KEY_HALF_LEN..].copy_from_slice(&server_half);

        let client_handler = main.with_session_key(&session_key);
        let server_handler = main.with_session_key(&session_key);
        let data = b"session secret".to_vec();
        let service = get_uuid();

        let packet = client_handler.make_data_message(&data, &service).expect("encrypt frame");
        let msg = server_handler.load_data_message(&packet).expect("server decrypt");
        assert_eq!(msg.data, data);

        let reply = server_handler.make_data_message(&data, &service).expect("encrypt frame");
        let reply_msg = client_handler.load_data_message(&reply).expect("client decrypt");
        assert_eq!(reply_msg.data, data);
    }

    #[test]
    fn test_main_and_session_keys_do_not_interoperate() {
        let main = DataHandlerSettings::new(&TestEncryptionData { key: VALID_KEY.to_string() });
        let session_key = [7u8; SESSION_KEY_LEN];
        let session = main.with_session_key(&session_key);
        let data = b"cross key".to_vec();
        let service = get_uuid();

        let main_packet = main.make_data_message(&data, &service).expect("encrypt frame");
        match session.load_data_message(&main_packet) {
            Err(DataMessageError::BadPayload) => {},
            other => panic!("expected BadPayload for main-key packet in session handler, got {:?}", other),
        }

        let session_packet = session.make_data_message(&data, &service).expect("encrypt frame");
        match main.load_data_message(&session_packet) {
            Err(DataMessageError::BadPayload) => {},
            other => panic!("expected BadPayload for session-key packet in main handler, got {:?}", other),
        }
    }

    #[test]
    fn test_extract_session_key_half_rejects_wrong_length_or_tail() {
        let service = Uuid::new_v4();

        let short_msg = DataMsg {
            service,
            nonce: Vec::new(),
            data: Bytes::from(vec![0u8; HANDSHAKE_PAYLOAD_LEN - 1]),
        };
        assert!(DataHandlerSettings::extract_session_key_half(&short_msg).is_none());

        let long_data = vec![0u8; HANDSHAKE_PAYLOAD_LEN + 1];
        let long_msg = DataMsg {
            service,
            nonce: Vec::new(),
            data: Bytes::from(long_data),
        };
        assert!(DataHandlerSettings::extract_session_key_half(&long_msg).is_none());

        let mut valid_data = vec![1u8; HANDSHAKE_PAYLOAD_LEN];
        valid_data[HANDSHAKE_PAYLOAD_LEN - HANDSHAKE_SERVICE_TAIL_LEN..].copy_from_slice(
            &service.as_bytes()[16 - HANDSHAKE_SERVICE_TAIL_LEN..]
        );
        let valid_msg = DataMsg {
            service,
            nonce: Vec::new(),
            data: Bytes::from(valid_data),
        };
        let (half, pool) = DataHandlerSettings::extract_session_key_half(&valid_msg).expect("valid handshake message");
        assert_eq!(half, [1u8; SESSION_KEY_HALF_LEN]);
        // Byte 16 of the all-ones payload carries the advertised pool size.
        assert_eq!(pool, 1);

        let mut bad_tail_data = valid_msg.data.to_vec();
        bad_tail_data[HANDSHAKE_PAYLOAD_LEN - 1] ^= 0xff;
        let bad_tail_msg = DataMsg {
            service,
            nonce: Vec::new(),
            data: Bytes::from(bad_tail_data),
        };
        assert!(DataHandlerSettings::extract_session_key_half(&bad_tail_msg).is_none());
    }
}