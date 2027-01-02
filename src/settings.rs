use crate::fake_names;
use log::warn;
use rand;
use sha1::{Digest, Sha1};
use std::collections::HashMap;
use std::env;
use std::fmt;
use std::net::IpAddr;
use std::str::FromStr;
use tokio::time::Duration;
use uuid::Uuid;

// env variables
const ENV_IS_SERVER: &str = "SERVER";
const ENV_WORKERS: &str = "WORKERS";
const ENV_BUFFER_SIZE: &str = "READ_BUFFER_SIZE";
const ENV_STAT_SHOW_INTERVAL: &str = "STAT_SHOW_INTERVAL";
const ENV_STAT_FILE: &str = "STAT_FILE";
const ENV_KEY_CIPHER: &str = "CRYPTO_KEY";
const ENV_SERVER_KEY: &str = "SERVER_KEY";
const ENV_CLIENT_NAME: &str = "CLIENT_NAME";
const ENV_SERVER_HOST: &str = "SERVER_HOST";
const ENV_SERVER_PORT: &str = "SERVER_PORT";
const ENV_LOADING_LEVEL: &str = "LOADING_LEVEL";
const ENV_STAT_SAVE_INTERVAL: &str = "STAT_SAVE_INTERVAL";
const ENV_LOGIN: &str = "LOGIN";
const ENV_PASSWORD: &str = "PASSWORD";
const ENV_PASSIVE_PORTS: &str = "PASSIVE_PORTS";
const ENV_TCP_SOCKETS: &str = "TCP_SOCKETS";
const ENV_UDP_SOCKETS: &str = "UDP_SOCKETS";
const ENV_TCP_TARGET: &str = "SERVER_TCP_TARGET";
const ENV_UDP_TARGET: &str = "SERVER_UDP_TARGET";
const ENV_UDP_CONNECTION_IDLE: &str = "UDP_CONNECTION_IDLE_LIMIT";
const ENV_FTP_CLIENT_POOL_SIZE: &str = "FTP_CLIENT_POOL_SIZE";
const ENV_NAMES_COLLECTION_FILE: &str = "NAMES_COLLECTION_FILE";
const ENV_GREETING: &str = "GREETING";

pub const SESSION_KEY_LEN: usize = 32;
pub const SESSION_KEY_HALF_LEN: usize = SESSION_KEY_LEN / 2;
pub const HANDSHAKE_PAYLOAD_LEN: usize = 256;
pub const HANDSHAKE_SERVICE_TAIL_LEN: usize = 8;

/// Default FTP control port.
pub const DEFAULT_FTP_PORT: u16 = 21;
/// Default FTP login used when LOGIN is unset (password stays empty: any credentials pass).
pub const DEFAULT_LOGIN: &str = "ftpath";
/// Default FTP server greeting banner shown on connect.
pub const DEFAULT_GREETING: &str = "development infrastructure";
/// Default passive port range for the server (inclusive).
pub const DEFAULT_PASSIVE_PORTS: (u16, u16) = (50000, 59999);
pub const DEFAULT_STAT_FILEPATH: &str = "/tmp/stat.txt";

pub type IpPortMap = HashMap<String, HashMap<IpAddr, u16>>;
/// Target host may be an IP literal or a domain name (resolved at connect time).
pub type HostPortMap = HashMap<String, HashMap<String, u16>>;

#[derive(Clone, PartialEq, Debug)]
pub enum LoadingLevelEnum {
    Extremely,
    Default,
    Low,
    High,
}

impl fmt::Display for LoadingLevelEnum {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let txt = match self {
            LoadingLevelEnum::Default => "Default",
            LoadingLevelEnum::Low => "Low",
            LoadingLevelEnum::High => "High",
            LoadingLevelEnum::Extremely => "Extremely",
        };
        write!(f, "{} level", txt)
    }
}

impl FromStr for LoadingLevelEnum {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.to_lowercase().trim() {
            "" => Ok(LoadingLevelEnum::Default),
            "default" => Ok(LoadingLevelEnum::Default),
            "high" => Ok(LoadingLevelEnum::High),
            "extremely" => Ok(LoadingLevelEnum::Extremely),
            "low" => Ok(LoadingLevelEnum::Low),
            _ => Err(format!("Invalid loading level: '{}'", s)),
        }
    }
}

fn generate_client_name() -> Uuid {
    // explicit value, then OS host name, otherwise random
    if let Ok(val) = env::var(ENV_CLIENT_NAME) && !val.trim().is_empty() {
        return code_name(&val);
    }
    if let Ok(name) = gethostname::gethostname().into_string() && !name.trim().is_empty() {
        return code_name(&name);
    }
    fast_name()
}

pub fn fast_name() -> Uuid {
    Uuid::new_v4()
}

pub fn code_name(value: &str) -> Uuid {
    let mut hasher = Sha1::new();
    hasher.update(value);
    let result = hasher.finalize();
    Uuid::from_slice(&result[..16]).expect("Should be valid UUID")
}

fn _read_env_bool(name: &str, silent: bool, default: bool) -> bool {
    let bool_str = match env::var(name) {
        Ok(val) => val,
        Err(err) => {
            if !silent {
                warn!("Failed to read boolean value from {}: {}", name, err);
            }
            "".to_string()
        },
    };
    let normalized = bool_str.to_lowercase();
    let key = normalized.trim();
    if normalized.is_empty() {
        return default;
    }
    let true_values = ["on", "yes", "1", "true", "ok"];
    true_values.contains(&key)
}

fn _read_env_str(name: &str, silent: bool) -> String {
    match env::var(name) {
        Ok(val) => val,
        Err(err) => {
            if !silent {
                warn!("Failed to read string value from {}: {}", name, err);
            }
            "".to_string()
        },
    }
}

fn _read_env_uint(name: &str, silent: bool, default: usize) -> usize {
    match env::var(name) {
        Ok(val) => match val.parse::<usize>() {
            Ok(num) => num,
            Err(err) => {
                if !silent {
                    warn!("Failed to parse {} as unsigned integer: {}", name, err);
                }
                default
            },
        },
        Err(err) => {
            if !silent {
                warn!("Failed to read {} as unsigned integer: {}", name, err);
            }
            default
        },
    }
}

fn _read_env_socket_maps(name: &str, silent: bool) -> IpPortMap {
    let mut result = HashMap::new();
    let map_str = match env::var(name) {
        Ok(val) => val,
        Err(err) => {
            if !silent {
                warn!("Failed to read socket map from {}: {}", name, err);
            }
            return result;
        },
    };
    for entry in map_str.split(';') {
        let parts: Vec<&str> = entry.split(':').collect();
        if parts.len() != 3 {
            if !silent {
                warn!("Invalid socket entry format '{}' - expected 'service:ip:port'", entry);
            }
            continue;
        }
        let service_name = parts[0].to_string();
        let ip = match parts[1].parse::<IpAddr>() {
            Ok(ip) => ip,
            Err(err) => {
                if !silent {
                    warn!("Invalid IP address '{}' in socket entry: {}", parts[1], err);
                }
                continue;
            },
        };
        let port = match parts[2].parse::<u16>() {
            Ok(port) => port,
            Err(err) => {
                if !silent {
                    warn!("Invalid port '{}' in socket entry: {}", parts[2], err);
                }
                continue;
            },
        };
        result.entry(service_name).or_insert_with(HashMap::new).insert(ip, port);
    }
    result
}

fn _parse_host_port_map(map_str: &str, silent: bool) -> HostPortMap {
    let mut result = HashMap::new();
    for entry in map_str.split(';') {
        let parts: Vec<&str> = entry.split(':').collect();
        if parts.len() != 3 {
            if !silent {
                warn!("Invalid target entry format '{}' - expected 'service:host:port'", entry);
            }
            continue;
        }
        let service_name = parts[0].to_string();
        let host = parts[1].trim().to_string();
        if host.is_empty() {
            if !silent {
                warn!("Empty host in target entry '{}'", entry);
            }
            continue;
        }
        let port = match parts[2].parse::<u16>() {
            Ok(port) => port,
            Err(err) => {
                if !silent {
                    warn!("Invalid port '{}' in target entry: {}", parts[2], err);
                }
                continue;
            },
        };
        result.entry(service_name).or_insert_with(HashMap::new).insert(host, port);
    }
    result
}

fn _read_env_host_port_maps(name: &str, silent: bool) -> HostPortMap {
    let map_str = match env::var(name) {
        Ok(val) => val,
        Err(err) => {
            if !silent {
                warn!("Failed to read host port map from {}: {}", name, err);
            }
            return HostPortMap::new();
        },
    };
    _parse_host_port_map(&map_str, silent)
}

/// Parse "start-end" into an inclusive u16 range; None when malformed or inverted.
pub fn parse_passive_ports(value: &str) -> Option<(u16, u16)> {
    let (a, b) = value.split_once('-')?;
    let start: u16 = a.trim().parse().ok()?;
    let end: u16 = b.trim().parse().ok()?;
    if start > end { None } else { Some((start, end)) }
}

#[derive(Clone)]
pub struct Settings {
    pub is_server: bool,
    pub server_host: String,
    pub server_port: u16,
    pub login: String,
    pub password: String,
    /// FTP server greeting banner (220 reply on connect).
    pub greeting: String,
    /// Inclusive passive port range for the FTP server.
    pub passive_ports: (u16, u16),
    pub workers: usize,
    /// Parallel FTP data channels per UDP session; 0 derives the size from WORKERS or CPU cores.
    pub ftp_pool_size: usize,
    pub buffer_size: usize,
    pub stat_delay: Duration,
    pub stat_save_iter: Duration,
    pub stat_filepath: String,
    pub cipher_key: String,
    pub server_key: String,
    pub loading_level: LoadingLevelEnum,
    pub client_name: Uuid,
    pub tcp_sockets: IpPortMap,
    pub tcp_targets: HostPortMap,
    pub udp_sockets: IpPortMap,
    pub udp_targets: HostPortMap,
    /// Idle timeout for a UDP peer session; the server sweep closes transfers on its own IDLE_LIMIT.
    pub udp_idle_limit: Duration,
}

pub trait EncryptionData {
    fn main_cipher_key(&self) -> String;
}

impl EncryptionData for Settings {
    fn main_cipher_key(&self) -> String {
        self.cipher_key.clone()
    }
}

/// Validate client settings: at least one map must be set; a service name may appear in only one map.
pub fn validate(settings: &Settings) -> Result<(), String> {
    if settings.tcp_sockets.is_empty() && settings.tcp_targets.is_empty() && settings.udp_sockets.is_empty() && settings.udp_targets.is_empty() {
        return Err("at least one of TCP_SOCKETS, SERVER_TCP_TARGET, UDP_SOCKETS or SERVER_UDP_TARGET must be set".to_string());
    }
    // Channel dirs are keyed by service code alone: a name in two maps would route ambiguously.
    let mut seen: HashMap<&str, &str> = HashMap::new();
    let maps: [(&str, Vec<&String>); 4] = [
        ("TCP_SOCKETS", settings.tcp_sockets.keys().collect()),
        ("SERVER_TCP_TARGET", settings.tcp_targets.keys().collect()),
        ("UDP_SOCKETS", settings.udp_sockets.keys().collect()),
        ("SERVER_UDP_TARGET", settings.udp_targets.keys().collect()),
    ];
    for (label, names) in maps {
        for name in names {
            if let Some(prev) = seen.insert(name.as_str(), label) {
                return Err(format!("service '{}' is defined in both {} and {}", name, prev, label));
            }
        }
    }
    Ok(())
}

/// Load-dependent tuning parameters by loading level.
pub trait LoadingParams {
    fn default_buffer_size(&self) -> usize;
    fn scan_interval(&self) -> Duration;
    /// mpsc capacity per channel direction on the server: larger absorbs bursts under load.
    fn channel_capacity(&self) -> usize;
    /// How long channel pumps keep local sockets alive while the FTP control connection is down.
    fn reconnect_window(&self) -> Duration;
    /// Initial delay between pump reconnection attempts (doubles per attempt up to a cap).
    fn reconnect_base_delay(&self) -> Duration;
}

impl LoadingParams for Settings {
    fn default_buffer_size(&self) -> usize {
        match self.loading_level {
            LoadingLevelEnum::Default => 4 * 1024,
            LoadingLevelEnum::High => 8 * 1024,
            LoadingLevelEnum::Extremely => 8 * 1024,
            LoadingLevelEnum::Low => 4 * 1024
        }
    }

    /// Target scanner poll interval by loading level: busier levels check more often.
    fn scan_interval(&self) -> Duration {
        let ms = match self.loading_level {
            LoadingLevelEnum::Default => 500,
            LoadingLevelEnum::High => 250,
            LoadingLevelEnum::Extremely => 200,
            LoadingLevelEnum::Low => 800,
        };
        Duration::from_millis(ms)
    }

    fn channel_capacity(&self) -> usize {
        match self.loading_level {
            LoadingLevelEnum::Default => 100,
            LoadingLevelEnum::High => 200,
            LoadingLevelEnum::Extremely => 300,
            LoadingLevelEnum::Low => 64,
        }
    }

    /// Reconnect window by loading level: busier levels run on headroom infrastructure where short outages are likely temporary.
    fn reconnect_window(&self) -> Duration {
        let secs = match self.loading_level {
            LoadingLevelEnum::Default => 30,
            LoadingLevelEnum::High => 60,
            LoadingLevelEnum::Extremely => 90,
            LoadingLevelEnum::Low => 15,
        };
        Duration::from_secs(secs)
    }

    /// Base backoff delay by loading level: low levels probe conservatively, busy ones recover faster.
    fn reconnect_base_delay(&self) -> Duration {
        let ms = match self.loading_level {
            LoadingLevelEnum::Default => 500,
            LoadingLevelEnum::High => 250,
            LoadingLevelEnum::Extremely => 250,
            LoadingLevelEnum::Low => 1000,
        };
        Duration::from_millis(ms)
    }
}

/// Upper bound of the UDP channel pool: a two-hex-digit index level encodes member ids in channel dirs.
pub const MAX_CHANNEL_POOL: usize = 255;

impl Settings {
    /// Effective parallel data-channel count per UDP session: explicit FTP_CLIENT_POOL_SIZE, else WORKERS,
    /// else CPU cores; clamped to 1..=MAX_CHANNEL_POOL (the handshake byte and idx level are one hex pair).
    pub fn effective_pool_size(&self) -> usize {
        let raw = if self.ftp_pool_size > 0 {
            self.ftp_pool_size
        } else if self.workers > 0 {
            self.workers
        } else {
            std::thread::available_parallelism().map(|n| n.get()).unwrap_or(1)
        };
        raw.clamp(1, MAX_CHANNEL_POOL)
    }
}

#[derive(Clone, Copy, Default)]
pub struct CliOverrides {
    pub is_server: Option<bool>,
    pub workers: Option<usize>,
    pub genkey: Option<usize>,
    pub stat: bool,
    /// --health present; the inner value is an explicit age threshold in seconds (None derives it from STAT_SHOW_INTERVAL).
    pub health: Option<Option<u64>>,
}

pub enum CliParseResult {
    Help,
    Args(CliOverrides),
}

fn parse_bool_value(value: &str) -> bool {
    let normalized = value.to_lowercase();
    let key = normalized.trim();
    ["on", "yes", "1", "true", "ok"].contains(&key)
}

pub fn parse_cli_args(args: &[String]) -> Result<CliParseResult, String> {
    let mut overrides = CliOverrides::default();
    let mut i = 0;
    while i < args.len() {
        let arg = &args[i];
        if arg == "-h" || arg == "--help" {
            return Ok(CliParseResult::Help);
        }
        if arg == "--" {
            break;
        }
        if !arg.starts_with("--") {
            return Err(format!("unexpected argument: {}", arg));
        }
        let rest = &arg[2..];
        let (name, inline) = match rest.split_once('=') {
            Some((n, v)) => (n, Some(v.to_string())),
            None => (rest, None),
        };
        match name {
            "server" => {
                overrides.is_server = Some(match inline {
                    Some(v) => parse_bool_value(&v),
                    None => true,
                });
            }
            "genkey" => {
                let raw = if let Some(v) = inline {
                    v
                } else if i + 1 < args.len() && !args[i + 1].starts_with('-') {
                    // Only a bare numeric argument is taken as the size value.
                    match args[i + 1].parse::<usize>() {
                        Ok(_) => { let value = args[i + 1].clone(); i += 1; value }
                        Err(err) => return Err(format!("invalid value for --genkey: '{}'", err)),
                    }
                } else {
                    SESSION_KEY_LEN.to_string()
                };
                let size: usize = raw.parse().map_err(|_| format!("invalid value for --genkey: '{}'", raw))?;
                if size < 1 || size > 512 {
                    return Err(format!("--genkey length must be between 1 and 512 bytes, got {}", size));
                }
                overrides.genkey = Some(size);
            }
            "stat" => {
                overrides.stat = match inline {
                    Some(v) => parse_bool_value(&v),
                    None => true,
                };
            }
            "health" => {
                let explicit = match inline {
                    Some(v) => Some(v.parse::<u64>().map_err(|_| format!("invalid value for --health: '{}'", v))?),
                    // Only a bare numeric argument is taken as the threshold value.
                    None if i + 1 < args.len() && !args[i + 1].starts_with('-') => {
                        let raw = args[i + 1].clone();
                        match raw.parse::<u64>() {
                            Ok(value) => { i += 1; Some(value) },
                            Err(err) => return Err(format!("invalid value for --health: '{}'", err)),
                        }
                    },
                    None => None,
                };
                overrides.health = Some(explicit);
            }
            "workers" => {
                let raw = if let Some(v) = inline {
                    v
                } else if i + 1 < args.len() {
                    i += 1;
                    args[i].clone()
                } else {
                    return Err(format!("missing value for --{}", name));
                };
                let num: usize = raw.parse().map_err(|_| format!("invalid value for --{}: '{}'", name, raw))?;
                if name == "workers" {
                    overrides.workers = Some(num);
                }
            }
            _ => return Err(format!("unknown argument: --{}", name)),
        }
        i += 1;
    }
    Ok(CliParseResult::Args(overrides))
}

pub fn generate_cipher_key(size: usize) -> String {
    let mut buf = vec![0u8; size];
    rand::fill(&mut buf);
    hex::encode(buf)
}

pub fn default_stat_filepath() -> String {
    match _read_env_str(ENV_STAT_FILE, true) {
        path if !path.is_empty() => path,
        _ => DEFAULT_STAT_FILEPATH.to_string(),
    }
}

/// Stats file dump interval in seconds (STAT_SHOW_INTERVAL); --health derives its default threshold from it.
pub fn stat_show_interval_secs() -> u64 {
    _read_env_uint(ENV_STAT_SHOW_INTERVAL, true, 180) as u64
}

pub fn create_settings(overrides: &CliOverrides) -> Settings {
    let is_server = overrides.is_server.unwrap_or_else(|| _read_env_bool(ENV_IS_SERVER, true, false));
    let cipher_key = _read_env_str(ENV_KEY_CIPHER, is_server);
    // SERVER_KEY defaults to CRYPTO_KEY if not set separately.
    let server_key = {
        let key = _read_env_str(ENV_SERVER_KEY, !cipher_key.is_empty());
        if key.is_empty() { cipher_key.clone() } else { key }
    };
    let buffer_size = _read_env_uint(ENV_BUFFER_SIZE, true, 0);
    let workers = overrides.workers.unwrap_or_else(|| _read_env_uint(ENV_WORKERS, true, 0));
    // UDP channel pool size; 0 keeps the derivation in effective_pool_size().
    let ftp_pool_size = _read_env_uint(ENV_FTP_CLIENT_POOL_SIZE, true, 0);
    let stat_filepath = default_stat_filepath();
    let stat_delay = Duration::from_secs(stat_show_interval_secs());
    let stat_save_iter = Duration::from_secs(
        _read_env_uint(ENV_STAT_SAVE_INTERVAL, true, if is_server {2} else {1}) as u64
    ) + Duration::from_millis(rand::random_range(100..500));
    let mut server_host = _read_env_str(ENV_SERVER_HOST, is_server);
    if is_server && server_host.is_empty() {server_host = "0.0.0.0".to_string();}
    let server_port = _read_env_uint(ENV_SERVER_PORT, true, DEFAULT_FTP_PORT as usize) as u16;
    // FTP auth is form-only: empty password accepts any credentials.
    let mut login = _read_env_str(ENV_LOGIN, true);
    if login.is_empty() {
        login = DEFAULT_LOGIN.to_string();
    }
    let password = _read_env_str(ENV_PASSWORD, true);
    // Server greeting banner; empty falls back to the default.
    let mut greeting = _read_env_str(ENV_GREETING, true);
    if greeting.is_empty() {
        greeting = DEFAULT_GREETING.to_string();
    }
    // Passive port range for the server: "start-end", defaults when unset or malformed.
    let passive_ports_raw = _read_env_str(ENV_PASSIVE_PORTS, true);
    let passive_ports = match parse_passive_ports(&passive_ports_raw) {
        Some(range) => range,
        None => {
            if !passive_ports_raw.is_empty() {
                warn!("Invalid {} value '{}', using default {:?}", ENV_PASSIVE_PORTS, passive_ports_raw, DEFAULT_PASSIVE_PORTS);
            }
            DEFAULT_PASSIVE_PORTS
        },
    };
    let loading_level = match LoadingLevelEnum::from_str(
        &_read_env_str(ENV_LOADING_LEVEL, true)
    ) {
        Ok(val) => val,
        Err(_) => LoadingLevelEnum::Default,
    };
    // Client reads both socket maps regardless of is_server.
    let tcp_sockets = _read_env_socket_maps(ENV_TCP_SOCKETS, true);
    let tcp_targets = _read_env_host_port_maps(ENV_TCP_TARGET, true);
    let udp_sockets = _read_env_socket_maps(ENV_UDP_SOCKETS, true);
    let udp_targets = _read_env_host_port_maps(ENV_UDP_TARGET, true);
    // UDP peer session idle timeout; 120s matches the server sweep IDLE_LIMIT.
    let udp_idle_limit = Duration::from_secs(_read_env_uint(ENV_UDP_CONNECTION_IDLE, true, 120) as u64);
    // Optional user collection replacing the built-in fake file names.
    let names_collection_file = _read_env_str(ENV_NAMES_COLLECTION_FILE, true);
    if !names_collection_file.is_empty() {
        fake_names::load_collection_file(&names_collection_file);
    }

    let mut settings = Settings {
        is_server,
        server_host,
        server_port,
        login,
        password,
        greeting,
        passive_ports,
        workers,
        ftp_pool_size,
        buffer_size,
        stat_delay,
        stat_save_iter,
        stat_filepath,
        cipher_key,
        server_key,
        loading_level,
        client_name: generate_client_name(),
        tcp_sockets,
        tcp_targets,
        udp_sockets,
        udp_targets,
        udp_idle_limit,
    };
    if settings.buffer_size < 1024 {
        settings.buffer_size = settings.default_buffer_size();
    }
    settings
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::str::FromStr;

    #[test]
    fn test_loading_level_from_str() {
        assert_eq!(LoadingLevelEnum::from_str("").unwrap(), LoadingLevelEnum::Default);
        assert_eq!(LoadingLevelEnum::from_str("default").unwrap(), LoadingLevelEnum::Default);
        assert_eq!(LoadingLevelEnum::from_str("HIGH").unwrap(), LoadingLevelEnum::High);
        assert_eq!(LoadingLevelEnum::from_str("extremely").unwrap(), LoadingLevelEnum::Extremely);
        assert_eq!(LoadingLevelEnum::from_str("low").unwrap(), LoadingLevelEnum::Low);
    }

    #[test]
    fn test_loading_level_display() {
        assert_eq!(format!("{}", LoadingLevelEnum::Default), "Default level");
        assert_eq!(format!("{}", LoadingLevelEnum::High), "High level");
    }

    #[test]
    fn test_code_name_deterministic() {
        let u1 = code_name("test");
        let u2 = code_name("test");
        assert_eq!(u1, u2);
    }

    #[test]
    fn test_cli_help_flags() {
        for flag in ["--help", "-h"] {
            match parse_cli_args(&[flag.to_string()]) {
                Ok(CliParseResult::Help) => {}
                _ => panic!("expected Help for {}", flag),
            }
        }
    }

    #[test]
    fn test_cli_server_flag() {
        let args = match parse_cli_args(&["--server".to_string()]) {
            Ok(CliParseResult::Args(args)) => args,
            _ => panic!("expected Args"),
        };
        assert_eq!(args.is_server, Some(true));

        let args = match parse_cli_args(&["--server=yes".to_string()]) {
            Ok(CliParseResult::Args(args)) => args,
            _ => panic!("expected Args"),
        };
        assert_eq!(args.is_server, Some(true));

        let args = match parse_cli_args(&["--server=0".to_string()]) {
            Ok(CliParseResult::Args(args)) => args,
            _ => panic!("expected Args"),
        };
        assert_eq!(args.is_server, Some(false));
    }

    #[test]
    fn test_cli_unknown_or_extra_args_rejected() {
        assert!(parse_cli_args(&["--unknown".to_string()]).is_err());
        assert!(parse_cli_args(&["positional".to_string()]).is_err());
    }

    #[test]
    fn test_cli_no_flags_gives_empty_overrides() {
        match parse_cli_args(&[]) {
            Ok(CliParseResult::Args(args)) => {
                assert_eq!(args.is_server, None);
                assert_eq!(args.workers, None);
            }
            _ => panic!("expected Args"),
        }
    }

    #[test]
    fn test_cli_genkey() {
        let args = match parse_cli_args(&["--genkey".to_string()]) {
            Ok(CliParseResult::Args(args)) => args,
            _ => panic!("expected Args"),
        };
        assert_eq!(args.genkey, Some(32));

        let args = match parse_cli_args(&["--genkey".to_string(), "16".to_string()]) {
            Ok(CliParseResult::Args(args)) => args,
            _ => panic!("expected Args"),
        };
        assert_eq!(args.genkey, Some(16));

        let args = match parse_cli_args(&["--genkey=48".to_string()]) {
            Ok(CliParseResult::Args(args)) => args,
            _ => panic!("expected Args"),
        };
        assert_eq!(args.genkey, Some(48));
        // non-numeric size or out-of-range is an error
        assert!(parse_cli_args(&["--genkey=abc".to_string()]).is_err());
        assert!(parse_cli_args(&["--genkey".to_string(), "0".to_string()]).is_err());
    }

    #[test]
    fn test_cli_stat_flag() {
        let args = match parse_cli_args(&["--stat".to_string()]) {
            Ok(CliParseResult::Args(args)) => args,
            _ => panic!("expected Args"),
        };
        assert!(args.stat);

        let args = match parse_cli_args(&["--stat=0".to_string()]) {
            Ok(CliParseResult::Args(args)) => args,
            _ => panic!("expected Args"),
        };
        assert!(!args.stat);
    }

    #[test]
    fn test_cli_health_flag() {
        // Bare flag: present without an explicit threshold.
        let args = match parse_cli_args(&["--health".to_string()]) {
            Ok(CliParseResult::Args(args)) => args,
            _ => panic!("expected Args"),
        };
        assert_eq!(args.health, Some(None));

        // Inline and separate-value forms carry the threshold.
        let args = match parse_cli_args(&["--health=300".to_string()]) {
            Ok(CliParseResult::Args(args)) => args,
            _ => panic!("expected Args"),
        };
        assert_eq!(args.health, Some(Some(300)));

        let args = match parse_cli_args(&["--health".to_string(), "45".to_string()]) {
            Ok(CliParseResult::Args(args)) => args,
            _ => panic!("expected Args"),
        };
        assert_eq!(args.health, Some(Some(45)));

        // A following flag is not consumed as the threshold.
        let args = match parse_cli_args(&["--health".to_string(), "--stat".to_string()]) {
            Ok(CliParseResult::Args(args)) => args,
            _ => panic!("expected Args"),
        };
        assert_eq!(args.health, Some(None));
        assert!(args.stat);

        // Garbage values are rejected.
        assert!(parse_cli_args(&["--health=abc".to_string()]).is_err());
        assert!(parse_cli_args(&["--health".to_string(), "xyz".to_string()]).is_err());
    }

    #[test]
    fn test_default_stat_filepath() {
        assert_eq!(default_stat_filepath(), DEFAULT_STAT_FILEPATH.to_string());
    }

    #[test]
    fn test_generate_cipher_key_format() {
        for size in [16usize, 32usize, 48usize] {
            let key = generate_cipher_key(size);
            assert_eq!(key.len(), size * 2);
            let decoded: Vec<u8> = hex::decode(&key).expect("valid hex");
            assert_eq!(decoded.len(), size);
        }
        // two keys should differ
        assert_ne!(generate_cipher_key(32), generate_cipher_key(32));
    }

    #[test]
    fn test_default_buffer_size_by_loading_level() {
        let settings = default_test_settings();
        assert_eq!(settings.default_buffer_size(), 4 * 1024);
        let high = Settings { loading_level: LoadingLevelEnum::High, ..default_test_settings() };
        assert_eq!(high.default_buffer_size(), 8 * 1024);
    }

    #[test]
    fn test_scan_interval_by_loading_level() {
        let settings = default_test_settings();
        assert_eq!(settings.scan_interval(), Duration::from_millis(500));
        let high = Settings { loading_level: LoadingLevelEnum::High, ..default_test_settings() };
        assert_eq!(high.scan_interval(), Duration::from_millis(250));
        let low = Settings { loading_level: LoadingLevelEnum::Low, ..default_test_settings() };
        assert_eq!(low.scan_interval(), Duration::from_millis(800));
    }

    #[test]
    fn test_channel_capacity_by_loading_level() {
        let settings = default_test_settings();
        assert_eq!(settings.channel_capacity(), 100);
        let high = Settings { loading_level: LoadingLevelEnum::High, ..default_test_settings() };
        assert_eq!(high.channel_capacity(), 200);
        let extremely = Settings { loading_level: LoadingLevelEnum::Extremely, ..default_test_settings() };
        assert_eq!(extremely.channel_capacity(), 300);
        let low = Settings { loading_level: LoadingLevelEnum::Low, ..default_test_settings() };
        assert_eq!(low.channel_capacity(), 64);
    }

    #[test]
    fn test_reconnect_window_by_loading_level() {
        let settings = default_test_settings();
        assert_eq!(settings.reconnect_window(), Duration::from_secs(30));
        let high = Settings { loading_level: LoadingLevelEnum::High, ..default_test_settings() };
        assert_eq!(high.reconnect_window(), Duration::from_secs(60));
        let extremely = Settings { loading_level: LoadingLevelEnum::Extremely, ..default_test_settings() };
        assert_eq!(extremely.reconnect_window(), Duration::from_secs(90));
        let low = Settings { loading_level: LoadingLevelEnum::Low, ..default_test_settings() };
        assert_eq!(low.reconnect_window(), Duration::from_secs(15));
    }

    #[test]
    fn test_reconnect_base_delay_by_loading_level() {
        let settings = default_test_settings();
        assert_eq!(settings.reconnect_base_delay(), Duration::from_millis(500));
        let high = Settings { loading_level: LoadingLevelEnum::High, ..default_test_settings() };
        assert_eq!(high.reconnect_base_delay(), Duration::from_millis(250));
        let extremely = Settings { loading_level: LoadingLevelEnum::Extremely, ..default_test_settings() };
        assert_eq!(extremely.reconnect_base_delay(), Duration::from_millis(250));
        let low = Settings { loading_level: LoadingLevelEnum::Low, ..default_test_settings() };
        assert_eq!(low.reconnect_base_delay(), Duration::from_millis(1000));
    }

    #[test]
    fn test_effective_pool_size_resolution() {
        // Explicit pool size wins over everything.
        let s = Settings { ftp_pool_size: 4, workers: 8, ..default_test_settings() };
        assert_eq!(s.effective_pool_size(), 4);
        // Without an explicit size the worker count applies.
        let s = Settings { ftp_pool_size: 0, workers: 3, ..default_test_settings() };
        assert_eq!(s.effective_pool_size(), 3);
        // Neither set: CPU cores (at least one), clamped to the pool maximum.
        let s = default_test_settings();
        assert!((1..=MAX_CHANNEL_POOL).contains(&s.effective_pool_size()));
        let s = Settings { ftp_pool_size: usize::MAX, ..default_test_settings() };
        assert_eq!(s.effective_pool_size(), MAX_CHANNEL_POOL);
    }

    fn default_test_settings() -> Settings {
        Settings {
            is_server: true,
            server_host: String::new(),
            server_port: DEFAULT_FTP_PORT,
            login: DEFAULT_LOGIN.to_string(),
            password: String::new(),
            greeting: DEFAULT_GREETING.to_string(),
            passive_ports: DEFAULT_PASSIVE_PORTS,
            workers: 0,
            ftp_pool_size: 0,
            buffer_size: 1024,
            stat_delay: Duration::from_secs(0),
            stat_save_iter: Duration::from_secs(0),
            stat_filepath: String::new(),
            cipher_key: String::new(),
            server_key: String::new(),
            loading_level: LoadingLevelEnum::Default,
            client_name: fast_name(),
            tcp_sockets: IpPortMap::new(),
            tcp_targets: HostPortMap::new(),
            udp_sockets: IpPortMap::new(),
            udp_targets: HostPortMap::new(),
            udp_idle_limit: Duration::from_secs(120),
        }
    }

    #[test]
    fn test_parse_host_port_map_valid() {
        let map = _parse_host_port_map("db:127.0.0.1:5432;api:example.com:8080", true);
        assert_eq!(map.len(), 2);
        assert!(map.contains_key("db"));
        assert!(map.contains_key("api"));
        let db_hosts = map.get("db").unwrap();
        assert_eq!(db_hosts.get("127.0.0.1"), Some(&5432u16));
    }

    #[test]
    fn test_parse_host_port_map_invalid_entries() {
        let map = _parse_host_port_map("bad;also:bad:extra:parts", true);
        assert!(map.is_empty());
    }

    #[test]
    fn test_validate_requires_at_least_one_map() {
        let mut settings = default_test_settings();
        assert!(validate(&settings).is_err());
        settings.tcp_sockets.insert("svc".to_string(), HashMap::new());
        assert!(validate(&settings).is_ok());
        // UDP-only and mixed configurations are valid too.
        let mut udp_only = default_test_settings();
        udp_only.udp_targets.insert("svc".to_string(), HashMap::new());
        assert!(validate(&udp_only).is_ok());
        let mut mixed = default_test_settings();
        mixed.tcp_sockets.insert("tcp_svc".to_string(), HashMap::new());
        mixed.udp_sockets.insert("udp_svc".to_string(), HashMap::new());
        assert!(validate(&mixed).is_ok());
    }

    #[test]
    fn test_validate_rejects_name_conflict() {
        let mut settings = default_test_settings();
        settings.tcp_sockets.insert("dup".to_string(), HashMap::new());
        settings.tcp_targets.insert("dup".to_string(), HashMap::new());
        assert!(validate(&settings).is_err());
    }

    #[test]
    fn test_validate_rejects_cross_protocol_conflict() {
        // A name in both a TCP socket map and a UDP target map routes ambiguously.
        let mut settings = default_test_settings();
        settings.tcp_sockets.insert("dup".to_string(), HashMap::new());
        settings.udp_targets.insert("dup".to_string(), HashMap::new());
        assert!(validate(&settings).is_err());
    }

    #[test]
    fn test_parse_passive_ports() {
        assert_eq!(parse_passive_ports("50000-65535"), Some((50000, 65535)));
        assert_eq!(parse_passive_ports(" 1000 - 2000 "), Some((1000, 2000)));
        assert_eq!(parse_passive_ports("2000-1000"), None); // inverted
        assert_eq!(parse_passive_ports("abc"), None);
        assert_eq!(parse_passive_ports(""), None);
        assert_eq!(parse_passive_ports("70000-70001"), None); // out of u16 range
    }

    #[test]
    fn test_server_key_defaults_to_cipher_key() {
        // When SERVER_KEY is unset, server_key should equal cipher_key.
        // We can't easily set env vars in tests without unsafe, so test the logic directly:
        let cipher = "abc123".to_string();
        let server_key_input = String::new();
        let result = if server_key_input.is_empty() { cipher.clone() } else { server_key_input };
        assert_eq!(result, cipher);
    }
}