use std::collections::BTreeMap;
use std::fs;
use std::time::{SystemTime, UNIX_EPOCH};

use log::error;

use crate::crypto::cipher_key_valid;
use crate::paths::uuid_part;
use crate::settings::{
    Settings, DEFAULT_FTP_PORT, DEFAULT_GREETING, DEFAULT_LOGIN, DEFAULT_PASSIVE_PORTS, SESSION_KEY_LEN, code_name
};
use crate::stat::{MEMORY_MODE, TRAFFIC_TS_METRIC, UPTIME_METRIC, memory_content};

const B85_ALPHABET: &[u8; 85] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz!#$%&()*+-;<=>?@^_`{|}~";

// Decode like Python base64.b85decode: pad with '~' to a multiple of 5, then drop the tail bytes.
pub fn decode_base85(s: &str) -> Option<Vec<u8>> {
    let bytes = s.as_bytes();
    let padding = (5 - bytes.len() % 5) % 5;
    let mut lookup = [255u8; 128];
    for (i, &c) in B85_ALPHABET.iter().enumerate() {
        lookup[c as usize] = i as u8;
    }
    let mut padded: Vec<u8> = bytes.to_vec();
    padded.resize(padded.len() + padding, b'~');
    let mut out = Vec::with_capacity(padded.len() / 5 * 4);
    for chunk in padded.chunks(5) {
        let mut value: u64 = 0;
        for &c in chunk {
            if c >= 128 || lookup[c as usize] == 255 {
                return None;
            }
            value = value * 85 + lookup[c as usize] as u64;
        }
        let word = u32::try_from(value).ok()?;
        out.extend_from_slice(&word.to_be_bytes());
    }
    if padding > 0 {
        out.truncate(out.len() - padding);
    }
    Some(out)
}

// Print startup info to stdout regardless of RUST_LOG level.
pub fn main_info(settings: &Settings) {
    if settings.is_server {
        println!(
            "Mode: server | listening on ftp://{}:{} for clients", settings.server_host, settings.server_port
        );
    } else {
        println!(
            "Mode: client ({}) | will connect to ftp://{}:{}",
            settings.client_name,
            settings.server_host,
            settings.server_port,
        );
        println!("Encryption: {}", encryption_status(settings));
        for line in target_lines(settings) {
            println!("{}", line);
        }
    }
    println!(
        "Loading level: {} | stat update interval: {:.1}s",
        settings.loading_level,
        settings.stat_save_iter.as_secs_f64(),
    );
}

/// One-line encryption status for the startup output.
fn encryption_status(settings: &Settings) -> String {
    if settings.cipher_key.is_empty() {
        return "disabled (CRYPTO_KEY unset)".to_string();
    }
    if cipher_key_valid(&settings.cipher_key) {
        format!("AES-256-GCM enabled ({}-byte key)", SESSION_KEY_LEN)
    } else {
        format!("DISABLED - CRYPTO_KEY is not a valid {}-byte hex key", SESSION_KEY_LEN)
    }
}

/// One line per configured target: name, protocol, destination socket and service code prefix.
fn target_lines(settings: &Settings) -> Vec<String> {
    let mut lines = Vec::new();
    for (proto, map) in [("tcp", &settings.tcp_targets), ("udp", &settings.udp_targets)] {
        let mut names: Vec<&String> = map.keys().collect();
        names.sort();
        for name in names {
            let code = uuid_part(&code_name(name), 8);
            let mut hosts: Vec<(&String, &u16)> = map[name].iter().collect();
            hosts.sort();
            for (host, port) in hosts {
                lines.push(format!("Target '{}' [{}] -> {}:{} code={}", name, proto, host, port, code));
            }
        }
    }
    lines
}

pub fn print_env_help() {
    let envs: Vec<(&str, String)> = vec![
        ("CLIENT_NAME", "client identifier name, hashed to a UUID code (default: OS host name)".to_string()),
        ("CRYPTO_KEY", format!("cipher key in hex, AES-256-GCM requires {} bytes; generate with --genkey", SESSION_KEY_LEN)),
        ("FTP_CLIENT_POOL_SIZE", "parallel FTP data channels per UDP session; 0 or unset falls back to WORKERS, then CPU cores (capped at 255); peers negotiate the smaller advertised size".to_string()),
        ("GREETING", format!("FTP server greeting banner shown on connect (default: {})", DEFAULT_GREETING)),
        ("LOADING_LEVEL", "loading level: default, low, high, extremely (default: default)".to_string()),
        ("LOGIN", format!("FTP login for server auth (default: {})", DEFAULT_LOGIN)),
        ("NAMES_COLLECTION_FILE", "path to a file with custom fake file names (one per line or ';' separated); use it if you need other file names in logs for some reason".to_string()),
        ("PASSIVE_PORTS", format!("server passive port range as 'start-end' (default: {}-{})", DEFAULT_PASSIVE_PORTS.0, DEFAULT_PASSIVE_PORTS.1)),
        ("PASSWORD", "FTP password for server auth; exact match with the server value is required (default: empty)".to_string()),
        ("READ_BUFFER_SIZE", "read buffer size in bytes; below 1024 uses the loading-level default".to_string()),
        ("SERVER", "run as server when set to on/yes/true/ok/1, otherwise runs as a client".to_string()),
        ("SERVER_HOST", "listen address for the server, target host for the client (default: 0.0.0.0)".to_string()),
        ("SERVER_KEY", "cipher key for index.bin encryption; defaults to CRYPTO_KEY if unset".to_string()),
        ("SERVER_PORT", format!("FTP control port (default: {})", DEFAULT_FTP_PORT)),
        ("SERVER_TCP_TARGET", "target services as 'service:host:port;...' (host may be IP or domain)".to_string()),
        ("SERVER_UDP_TARGET", "target UDP services as 'service:host:port;...' (host may be IP or domain)".to_string()),
        ("STAT_FILE", "statistics file path (default: /tmp/stat.txt); use 'memory' to keep stats in process memory instead of a file".to_string()),
        ("STAT_SAVE_INTERVAL", "stats save interval in seconds (server default: 2, client default: 1)".to_string()),
        ("STAT_SHOW_INTERVAL", "stats display interval in seconds (default: 180); bounds --health granularity, lower it for strict thresholds".to_string()),
        ("TCP_SOCKETS", "local listening sockets as 'service:ip:port;...'".to_string()),
        ("UDP_CONNECTION_IDLE_LIMIT", "idle timeout for a UDP peer session in seconds (default: 120); the side that times out sends a quit marker and closes the session".to_string()),
        ("UDP_SOCKETS", "local listening UDP sockets as 'service:ip:port;...'".to_string()),
        ("WORKERS", "tokio worker threads; 0 or unset means auto-detect CPU cores".to_string()),
    ];
    println!("Environment variables (alphabetical):");
    for (var, desc) in envs {
        println!("  {:<27} {}", var, desc);
    }
}

pub fn print_usage(bin_name: &str) {
    println!("{}", bin_name);
    println!();
    println!("Rust-based tunnel application that moves file chunks between named services");
    println!("through an FTP server. Paths encode service names and transfer ids. The server");
    println!("exposes no filesystem access; traffic analysis does not ease reverse engineering.");
    println!();
    println!("Usage: {} [OPTIONS]", bin_name);
    println!();
    println!("Options:");
    println!("  --server           run as server (without this flag the app runs as a client)");
    println!("  --workers <N>      tokio worker threads; 0 or unset means auto-detect CPU cores");
    println!("  --genkey [N]       generate a random cipher key of N bytes in hex and exit (default: {}, AES-256)", SESSION_KEY_LEN);
    println!("  --stat             read statistics (file STAT_FILE, default /tmp/stat.txt; 'memory' reads the in-process buffer) and print it as a table");
    println!("  --health [N]       check the last two-way exchange age from STAT_FILE and exit: 0 when fresh, 1 when stale");
    println!("                     (default threshold: STAT_SHOW_INTERVAL + 1s; N <= interval only warns — dump granularity is too coarse)");
    println!("  -h, --help         print this help message and exit");
    println!();
    print_env_help();
}

#[derive(Default)]
struct StatRow {
    in_traffic: Option<String>,
    out_traffic: Option<String>,
    conn_total: Option<String>,
    conn_lost: Option<String>,
    errors: Option<String>,
    metric: Option<String>,
}

fn split_marker<'a>(body: &'a str, marker: &str) -> Option<(&'a str, &'a str)> {
    let pos = body.rfind(marker)?;
    Some((&body[..pos], &body[pos + marker.len()..]))
}

// Parse the stat file format produced by Stat::format_stats into per-service rows.
fn parse_stat_content(content: &str) -> BTreeMap<String, StatRow> {
    let mut rows: BTreeMap<String, StatRow> = BTreeMap::new();

    enum Section { Traffic, Connections, Errors, Security, Metrics }

    let mut section: Option<Section> = None;
    for line in content.lines() {
        if !line.starts_with(' ') {
            section = match line.trim() {
                "traffic:" => Some(Section::Traffic),
                "connections:" => Some(Section::Connections),
                "errors:" => Some(Section::Errors),
                "security:" => Some(Section::Security),
                "metrics:" => Some(Section::Metrics),
                _ => None,
            };
            continue;
        }
        let rest = line.trim();
        if !rest.starts_with("target ") {
            continue;
        }
        let body = &rest["target ".len()..];
        match section {
            Some(Section::Traffic) => {
                let Some((name, rest)) = split_marker(body, " in:") else { continue };
                let Some((in_val, out_val)) = split_marker(rest, " out:") else { continue };
                let row = rows.entry(name.trim().to_string()).or_default();
                row.in_traffic = Some(in_val.trim().to_string());
                row.out_traffic = Some(out_val.trim().to_string());
            }
            Some(Section::Connections) => {
                let Some((name, rest)) = split_marker(body, " total:") else { continue };
                let Some((total, lost)) = split_marker(rest, " lost:") else { continue };
                let row = rows.entry(name.trim().to_string()).or_default();
                row.conn_total = Some(total.trim().to_string());
                row.conn_lost = Some(lost.trim().to_string());
            }
            Some(Section::Errors) => {
                let Some((name, count)) = split_marker(body, " errors:") else { continue };
                rows.entry(name.trim().to_string()).or_default().errors = Some(count.trim().to_string());
            }
            // Security events share the metrics line format: "target <code> value: <count>".
            Some(Section::Security) | Some(Section::Metrics) => {
                let Some((name, value)) = split_marker(body, " value:") else { continue };
                rows.entry(name.trim().to_string()).or_default().metric = Some(value.trim().to_string());
            }
            None => {}
        }
    }
    rows
}

fn build_stat_table(content: &str) -> String {
    let rows = parse_stat_content(content);
    if rows.is_empty() {
        return "(no statistics recorded)".to_string();
    }
    const HEADERS: [&str; 7] = ["service", "in", "out", "total conns", "lost conns", "errors", "metric"];

    let data: Vec<Vec<String>> = rows.iter().map(|(name, row)| {
        vec![
            name.clone(),
            cell(&row.in_traffic),
            cell(&row.out_traffic),
            cell(&row.conn_total),
            cell(&row.conn_lost),
            cell(&row.errors),
            cell(&row.metric),
        ]
    }).collect();

    let mut widths: Vec<usize> = HEADERS.iter().map(|h| h.chars().count()).collect();
    for r in &data {
        for (i, c) in r.iter().enumerate() {
            widths[i] = widths[i].max(c.chars().count());
        }
    }

    let mut out = String::new();
    out.push_str(&HEADERS.iter().enumerate().map(
        |(i, h)| format!("{:<w$}", h, w = widths[i])
    ).collect::<Vec<_>>().join("  "));
    out.push('\n');
    out.push_str(&widths.iter().map(|w| "-".repeat(*w)).collect::<Vec<_>>().join("  "));
    for r in &data {
        out.push('\n');
        out.push_str(&r.iter().enumerate().map(
            |(i, c)| format!("{:<w$}", c, w = widths[i])
        ).collect::<Vec<_>>().join("  "));
    }
    out
}

fn cell(value: &Option<String>) -> String {
    value.clone().unwrap_or_else(|| "-".to_string())
}

pub fn show_stat_table(filepath: &str) -> Result<(), String> {
    let content = if filepath == MEMORY_MODE {
        memory_content()
    } else {
        fs::read_to_string(filepath).map_err(
            |err| format!("failed to read statistics file '{}': {}", filepath, err)
        )?
    };
    println!("{}", build_stat_table(&content));
    Ok(())
}

/// Log the cause and exit non-zero so an external supervisor restarts a clean process.
pub fn fatal_exit(reason: &str) -> ! {
    error!("FATAL: {}. Crashing the process now; an external supervisor must restart it.", reason);
    std::process::exit(1);
}

/// Health check for --health: a missing stat file is normal (nothing dumped yet), any other read error fails.
pub fn check_health(filepath: &str, threshold_secs: u64, dump_interval_secs: u64) -> Result<String, String> {
    match fs::read_to_string(filepath) {
        Ok(content) => check_health_content(&content, threshold_secs, dump_interval_secs),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            Ok(format!("no statistics file '{}' yet", filepath))
        },
        Err(err) => Err(format!("failed to read statistics file '{}': {}", filepath, err)),
    }
}

/// Core --health logic over stat file content: the traffic_ts metric age must stay under the threshold.
fn check_health_content(content: &str, threshold_secs: u64, dump_interval_secs: u64) -> Result<String, String> {
    // Dump granularity cannot tell "hung" from "not dumped yet": warn but pass.
    if threshold_secs <= dump_interval_secs {
        return Ok(format!(
            "warning: threshold {}s does not exceed the stat dump interval {}s; lower STAT_SHOW_INTERVAL for a strict check",
            threshold_secs,
            dump_interval_secs
        ));
    }
    let rows = parse_stat_content(content);
    let now = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    let metric_value = |key: &str| -> Option<u64> {
        rows.get(key).and_then(|row| row.metric.as_deref()).and_then(|v| v.parse().ok())
    };
    match metric_value(TRAFFIC_TS_METRIC) {
        Some(ts) => {
            let age = now.saturating_sub(ts);
            if age > threshold_secs {
                Err(format!("last exchange {}s ago exceeds the {}s threshold", age, threshold_secs))
            } else {
                Ok(format!("last exchange {}s ago (threshold {}s)", age, threshold_secs))
            }
        },
        // No exchange recorded: fail only when the process has been alive longer than the dump interval.
        None => match metric_value(UPTIME_METRIC) {
            Some(mins) if mins.saturating_mul(60) >= dump_interval_secs => {
                Err(format!("no exchange recorded while the process is alive {}min", mins))
            },
            _ => Ok("no exchange recorded yet".to_string()),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::settings::{DEFAULT_GREETING, DEFAULT_PASSIVE_PORTS, HostPortMap, IpPortMap, LoadingLevelEnum};
    use std::time::Duration;
    use uuid::Uuid;

    fn test_settings() -> Settings {
        Settings {
            is_server: false,
            server_host: "127.0.0.1".to_string(),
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
            client_name: Uuid::new_v4(),
            tcp_sockets: IpPortMap::new(),
            tcp_targets: HostPortMap::new(),
            udp_sockets: IpPortMap::new(),
            udp_targets: HostPortMap::new(),
            udp_idle_limit: Duration::from_secs(120),
        }
    }

    #[test]
    fn test_encryption_status_lines() {
        let mut settings = test_settings();
        assert!(encryption_status(&settings).contains("disabled"));
        settings.cipher_key = "f6a5a635556a59f6eef8a65c7d146d2f138941accaa70547d27b9286b958ad7b".to_string();
        assert!(encryption_status(&settings).contains("enabled"));
        settings.cipher_key = "zzz".to_string();
        assert!(encryption_status(&settings).contains("DISABLED"));
    }

    #[test]
    fn test_target_lines_lists_name_code_and_addr() {
        let mut settings = test_settings();
        settings.tcp_targets.entry("api".to_string()).or_default().insert("127.0.0.1".to_string(), 8881);
        settings.udp_targets.entry("dns".to_string()).or_default().insert("10.0.0.5".to_string(), 53);
        let lines = target_lines(&settings);
        assert_eq!(lines.len(), 2);
        // TCP entries come first, then UDP; each line carries name, protocol, address and code.
        assert!(lines[0].contains("'api'") && lines[0].contains("[tcp]") && lines[0].contains("127.0.0.1:8881"));
        assert!(lines[0].contains(&uuid_part(&code_name("api"), 8)));
        assert!(lines[1].contains("'dns'") && lines[1].contains("[udp]") && lines[1].contains("10.0.0.5:53"));
    }

    const SAMPLE: &str = "\
traffic:
  target db in: 123.4 kb out: 567.8 mb
  target api in: 10.0 kb out: 2.5 kb
connections:
  target db total: 12 lost: 1
errors:
  target db errors: 7
security:
  target login-attempt-203.0.113.9 value: 3
metrics:
  target api value: 99
";

    #[test]
    fn test_parse_stat_content_sorted() {
        let rows = parse_stat_content(SAMPLE);
        assert_eq!(rows.keys().collect::<Vec<_>>(), vec!["api", "db", "login-attempt-203.0.113.9"]);
        assert_eq!(rows.get("db").unwrap().in_traffic.as_deref(), Some("123.4 kb"));
        assert_eq!(rows.get("db").unwrap().out_traffic.as_deref(), Some("567.8 mb"));
        assert_eq!(rows.get("api").unwrap().metric.as_deref(), Some("99"));
        // Security events land in the metric column like other value entries.
        assert_eq!(rows.get("login-attempt-203.0.113.9").unwrap().metric.as_deref(), Some("3"));
    }

    #[test]
    fn test_build_stat_table() {
        let table = build_stat_table(SAMPLE);
        assert!(table.contains("service"));
        assert!(table.contains("-----"));
        assert!(table.contains("123.4 kb"));
        assert!(table.contains("567.8 mb"));
    }

    #[test]
    fn test_build_stat_table_empty() {
        assert_eq!(build_stat_table(""), "(no statistics recorded)");
    }

    fn now_secs() -> u64 {
        SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs()
    }

    #[test]
    fn test_check_health_fresh_and_stale() {
        let now = now_secs();
        let fresh = format!("metrics:\n  target traffic_ts value: {}\n", now - 5);
        assert!(check_health_content(&fresh, 300, 180).is_ok());
        let stale = format!("metrics:\n  target traffic_ts value: {}\n", now - 1000);
        let err = check_health_content(&stale, 300, 180).expect_err("stale metric must fail");
        assert!(err.contains("exceeds"), "unexpected message: {}", err);
    }

    #[test]
    fn test_check_health_threshold_not_above_interval_warns() {
        // Threshold <= dump interval: granularity is too coarse, warn but pass even with a stale metric.
        let now = now_secs();
        let stale = format!("metrics:\n  target traffic_ts value: {}\n", now - 10000);
        let msg = check_health_content(&stale, 60, 180).expect("must pass with warning");
        assert!(msg.contains("warning"), "unexpected message: {}", msg);
    }

    #[test]
    fn test_check_health_missing_metric_uses_uptime() {
        // No exchange recorded and the process is alive longer than the dump interval: fail.
        let long_alive = "metrics:\n  target uptime value: 10\n";
        assert!(check_health_content(long_alive, 300, 180).is_err());
        // Young process (or no uptime info): pass — it may simply not have exchanged yet.
        let young = "metrics:\n  target uptime value: 1\n";
        assert!(check_health_content(young, 300, 180).is_ok());
        assert!(check_health_content("", 300, 180).is_ok());
    }

    #[test]
    fn test_check_health_missing_file_is_ok() {
        let msg = check_health("/tmp/ftpath_no_such_stat_file.txt", 300, 180).expect("missing file must pass");
        assert!(msg.contains("no statistics file"), "unexpected message: {}", msg);
    }

    #[test]
    fn test_decode_base85_known_vectors() {
        // Reference values from Python base64.b85encode/b85decode
        assert_eq!(decode_base85("VE").unwrap(), b"a".to_vec());
        assert_eq!(decode_base85("VPa!s").unwrap(), b"abcd".to_vec());
        assert_eq!(decode_base85("Xk~0{Zy<MXa%^M").unwrap(), b"hello world".to_vec());
        // '/' is not in the base85 alphabet; 5 max digits overflow a u32 word
        assert_eq!(decode_base85("V/a!s"), None);
        assert_eq!(decode_base85("~~~~~"), None);
    }
}