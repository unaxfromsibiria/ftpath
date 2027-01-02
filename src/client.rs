//! FTP client shared logic: publishes services via index.bin, scans for targets, common channel helpers. TCP pumps live in `tcp`, UDP front-end in `udp`.

use bytes::{Buf, BufMut, Bytes, BytesMut};
use log::{debug, error, info, warn};
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex as StdMutex};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Instant, SystemTime, UNIX_EPOCH};
use tokio::io::AsyncWriteExt;
use tokio::net::{TcpListener, TcpStream};
use tokio::net::UdpSocket;
use tokio::sync::watch;
use tokio::time::{Duration, interval, sleep};
use uuid::Uuid;

use crate::crypto::{DataHandler, DataHandlerSettings};
use crate::ftp_client::{FtpClient, FtpError};
use crate::index;
use crate::listing::{CHECKSUM_LEN, entry_key, listing_checksum};
use crate::paths::{ChannelDirection, parse_channel_dir, uuid_part};
use crate::settings::{EncryptionData, LoadingParams, Settings, code_name};
use crate::stat::{TRAFFIC_TS_METRIC, periodic_dump, update_metric, update_traffic_stats};
use crate::tcp::{handle_local_connection, handle_target_connection};
use crate::udp;
use crate::utils;

/// Poll attempts while waiting for the peer's handshake file; each attempt sleeps HANDSHAKE_POLL_INTERVAL.
const HANDSHAKE_POLL_ATTEMPTS: usize = 150;
/// Sleep between handshake poll attempts when the peer's file is not yet present.
const HANDSHAKE_POLL_INTERVAL: Duration = Duration::from_millis(200);
/// Short delay before retrying a channel read that returned "not found" (file not created yet).
pub(crate) const CHANNEL_READ_RETRY_DELAY: Duration = Duration::from_millis(50);
/// Read buffer size for streaming channel data.
pub(crate) const CHANNEL_READ_CHUNK: usize = 64 * 1024;
/// Delay before retrying a failed index.bin publish.
const PUBLISH_RETRY_DELAY: Duration = Duration::from_secs(5);
/// Periodic index.bin re-publish; keeps the server's client record fresh for stale sweeping.
const INDEX_PUBLISH_INTERVAL: Duration = Duration::from_secs(60);
/// Cap for the pump reconnection backoff delay (base doubles per attempt up to this).
const RECONNECT_MAX_DELAY: Duration = Duration::from_secs(5);

/// Set once the first FTP login succeeds, so the ready confirmation logs a single time.
static FTP_READY_LOGGED: AtomicBool = AtomicBool::new(false);

/// One-time confirmation that the server is reachable and credentials are accepted.
fn log_ftp_ready(settings: &Settings) {
    if !FTP_READY_LOGGED.swap(true, Ordering::Relaxed) {
        info!(
            "FTP server {}:{} reachable; login '{}' accepted",
            settings.server_host, settings.server_port, settings.login
        );
    }
}

/// Per-connection traffic counters shared by both pump tasks.
#[derive(Default)]
pub struct ConnStats {
    in_bytes: AtomicUsize,
    out_bytes: AtomicUsize,
    err_count: AtomicUsize,
}

impl ConnStats {
    pub(crate) fn add_in(&self, n: usize) { self.in_bytes.fetch_add(n, Ordering::Relaxed); }
    pub(crate) fn add_out(&self, n: usize) { self.out_bytes.fetch_add(n, Ordering::Relaxed); }
    pub(crate) fn add_err(&self, n: usize) { self.err_count.fetch_add(n, Ordering::Relaxed); }

    /// Take and reset all counters as (in, out, errors).
    fn take(&self) -> (usize, usize, usize) {
        (
            self.in_bytes.swap(0, Ordering::Relaxed),
            self.out_bytes.swap(0, Ordering::Relaxed),
            self.err_count.swap(0, Ordering::Relaxed),
        )
    }
}

/// Write a framed message: u32_le length prefix + payload.
pub fn write_framed(buf: &mut BytesMut, payload: &[u8]) {
    buf.put_u32_le(payload.len() as u32);
    buf.extend_from_slice(payload);
}

/// Pull one [framed message][raw checksum] pair from the buffer; None when incomplete.
pub(crate) fn take_frame_with_checksum(acc: &mut BytesMut) -> Option<(Bytes, [u8; CHECKSUM_LEN])> {
    if acc.len() < 4 + CHECKSUM_LEN {
        return None;
    }
    let len = u32::from_le_bytes([acc[0], acc[1], acc[2], acc[3]]) as usize;
    if acc.len() < 4 + len + CHECKSUM_LEN {
        return None;
    }
    acc.advance(4);
    let frame = acc.split_to(len).freeze();
    let cks: [u8; CHECKSUM_LEN] = acc.split_to(CHECKSUM_LEN).as_ref().try_into().expect("exact length");
    Some((frame, cks))
}

/// Shared listing checksum state between channel pumps (observers) and the scanner (LIST results).
struct ListingState {
    cks: [u8; CHECKSUM_LEN],
    confirmed_at: Option<Instant>,
}

impl Default for ListingState {
    fn default() -> Self {
        Self { cks: [0u8; CHECKSUM_LEN], confirmed_at: None }
    }
}

/// Event bridge from channel pumps to the target scanner.
#[derive(Clone)]
pub(crate) struct ListingWatch {
    state: Arc<StdMutex<ListingState>>,
    events_tx: watch::Sender<bool>,
    events_rx: watch::Receiver<bool>,
}

impl ListingWatch {
    fn new() -> Self {
        let (events_tx, events_rx) = watch::channel(false);
        Self { state: Arc::new(StdMutex::new(ListingState::default())), events_tx, events_rx }
    }

    /// Record a checksum seen in the stream; notify the scanner when it differs from the last known one.
    pub(crate) fn observe(&self, cks: [u8; CHECKSUM_LEN]) {
        let mut st = self.state.lock().expect("listing lock");
        if st.cks != cks {
            st.cks = cks;
            st.confirmed_at = None;
            let _ = self.events_tx.send(true);
        } else {
            st.confirmed_at = Some(Instant::now());
        }
    }

    /// Store the checksum computed from a fresh LIST result.
    fn update(&self, cks: [u8; CHECKSUM_LEN]) {
        let mut st = self.state.lock().expect("listing lock");
        st.cks = cks;
        st.confirmed_at = Some(Instant::now());
    }

    /// True when pumps recently confirmed the checksum unchanged (periodic LIST can be skipped).
    fn recently_confirmed(&self, within: Duration) -> bool {
        self.state.lock().expect("listing lock").confirmed_at.is_some_and(|t| t.elapsed() < within)
    }
}

/// Published service codes: TCP and UDP target names hashed the same way.
fn published_services(settings: &Settings) -> Vec<Uuid> {
    settings.tcp_targets.keys().chain(settings.udp_targets.keys()).map(|name| code_name(name)).collect()
}

/// Service code prefix (8 hex) → (target name, is_udp), for quick scanner lookup.
fn target_codes(settings: &Settings) -> HashMap<String, (String, bool)> {
    let mut map = HashMap::new();
    for name in settings.tcp_targets.keys() {
        map.insert(uuid_part(&code_name(name), 8), (name.clone(), false));
    }
    for name in settings.udp_targets.keys() {
        map.insert(uuid_part(&code_name(name), 8), (name.clone(), true));
    }
    map
}

/// Publish index.bin with the client id, current server id and all published service codes.
pub async fn publish_index(settings: &Settings, ftp: &mut FtpClient, server_id: Uuid) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let services = published_services(settings);
    if services.is_empty() {
        debug!("No target services to publish");
        return Ok(());
    }
    let payload = index::build_payload(
        &settings.client_name, &server_id, &services
    ).map_err(|err| format!("index payload: {}", err))?;

    // Encrypt with SERVER_KEY handler (separate from main CRYPTO_KEY).
    struct ServerKeyEnclosure(String);
    impl EncryptionData for ServerKeyEnclosure {
        fn main_cipher_key(&self) -> String { self.0.clone() }
    }
    let enc_settings = ServerKeyEnclosure(settings.server_key.clone());
    let handler = DataHandlerSettings::new(&enc_settings);
    let service_uuid = settings.client_name;
    let encrypted = handler.make_data_message(
        &payload, &service_uuid
    ).map_err(|err| format!("encrypt index.bin: {}", err))?;

    let path = format!("/{}", settings.client_name.as_simple());
    ftp.store_bytes(&format!("{}/index.bin", path), &encrypted).await?;
    info!("Published index.bin with {} target services for server {}", services.len(), server_id);
    Ok(())
}

/// Poll a handshake info file until it appears or the attempts are exhausted.
async fn poll_info_file(ftp: &mut FtpClient, path: &str) -> Result<Option<Bytes>, String> {
    let start = Instant::now();
    for attempt in 0..HANDSHAKE_POLL_ATTEMPTS {
        match ftp.retrieve_bytes(path).await {
            Ok(data) => return Ok(Some(Bytes::from(data))),
            Err(err) if err.is_not_found() => {
                // Periodic progress so a missing peer stays visible in logs.
                if attempt > 0 && attempt % 25 == 0 {
                    info!("Still waiting for {} ({}s elapsed)", path, start.elapsed().as_secs());
                }
                sleep(HANDSHAKE_POLL_INTERVAL).await
            },
            Err(err) => return Err(format!("failed to read {}: {}", path, err)),
        }
    }
    Ok(None)
}

/// Initiator handshake: store our key half in info-client.bin, poll the peer's half from info-server.bin.
/// Returns the session key and the peer's advertised UDP channel pool size (0 when unset or unencrypted).
pub async fn handshake_initiator(
    ftp_write: &mut FtpClient,
    ftp_read: &mut FtpClient,
    channel_path: &str,
    main_handler: &DataHandlerSettings,
    service: &Uuid,
    pool_size: u8,
) -> Result<([u8; 32], u8), String> {
    if !main_handler.encryption_enabled() {
        // No encryption: use a zero key (channels stay plaintext); no pool exchange happens.
        return Ok(([0u8; 32], 0));
    }
    let our_half = DataHandlerSettings::random_key_half();
    let msg = main_handler.make_session_key_message(&our_half, service, pool_size)
        .map_err(|err| format!("encrypt session key message: {}", err))?;
    ftp_write.store_bytes(
        &format!("{}info-client.bin", channel_path), &msg
    ).await.map_err(|err| format!("store info-client.bin: {}", err))?;

    let their_msg = poll_info_file(
        ftp_read, &format!("{}info-server.bin", channel_path)
    ).await?.ok_or_else(|| "timeout waiting for info-server.bin".to_string())?;
    let (their_half, their_pool) = decrypt_key_half(main_handler, &their_msg)?;

    let mut session_key = [0u8; 32];
    session_key[..16].copy_from_slice(&our_half);
    session_key[16..].copy_from_slice(&their_half);
    Ok((session_key, their_pool))
}

/// Target handshake: poll the initiator's half from info-client.bin, store our own half in info-server.bin.
/// Returns the session key and the peer's advertised UDP channel pool size (0 when unset or unencrypted).
pub async fn handshake_target(
    ftp_write: &mut FtpClient,
    ftp_read: &mut FtpClient,
    channel_path: &str,
    main_handler: &DataHandlerSettings,
    service: &Uuid,
    pool_size: u8,
) -> Result<([u8; 32], u8), String> {
    if !main_handler.encryption_enabled() {
        return Ok(([0u8; 32], 0));
    }
    let their_msg = poll_info_file(
        ftp_read, &format!("{}info-client.bin", channel_path)
    ).await?.ok_or_else(|| "timeout waiting for info-client.bin".to_string())?;
    let (their_half, their_pool) = decrypt_key_half(main_handler, &their_msg)?;

    let our_half = DataHandlerSettings::random_key_half();
    let msg = main_handler.make_session_key_message(&our_half, service, pool_size)
        .map_err(|err| format!("encrypt session key message: {}", err))?;
    ftp_write.store_bytes(
        &format!("{}info-server.bin", channel_path), &msg
    ).await.map_err(|err| format!("store info-server.bin: {}", err))?;

    let mut session_key = [0u8; 32];
    session_key[..16].copy_from_slice(&their_half);
    session_key[16..].copy_from_slice(&our_half);
    Ok((session_key, their_pool))
}

/// Decrypt a handshake message and extract the peer's key half plus advertised pool size.
fn decrypt_key_half(handler: &DataHandlerSettings, msg_bytes: &[u8]) -> Result<([u8; 16], u8), String> {
    let msg = handler.load_data_message(msg_bytes).map_err(|err| format!("decrypt handshake message: {}", err))?;
    DataHandlerSettings::extract_session_key_half(&msg).ok_or_else(|| "invalid session key message from peer".to_string())
}

/// Flush accumulated counters into the traffic stats; a two-way exchange stamps the health metric.
pub(crate) async fn flush_stats(stats: &ConnStats, service_name: &str) {
    let (in_bytes, out_bytes, err_count) = stats.take();
    if in_bytes > 0 || out_bytes > 0 || err_count > 0 {
        update_traffic_stats(service_name, in_bytes, out_bytes, err_count).await;
    }
    // Successful exchange = traffic flowed both ways since the last take (handshake bypasses ConnStats).
    if in_bytes > 0 && out_bytes > 0 {
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs();
        update_metric(TRAFFIC_TS_METRIC, now as usize, false).await;
    }
}

/// Write a quit marker frame into the open STOR stream (best effort).
pub(crate) async fn write_quit_frame(stream: &mut TcpStream, handler: &DataHandlerSettings, service: &Uuid) {
    let msg = handler.make_quit_message(service);
    let mut framed = BytesMut::new();
    write_framed(&mut framed, &msg);
    if stream.write_all(&framed).await.is_err() {
        debug!("Quit marker send failed");
    }
}

/// Delete info files on the server; a DELE destroys the whole transfer regardless of directory.
pub(crate) async fn cleanup_channels(ftp: &mut FtpClient, dirs: &[&str]) {
    for dir in dirs {
        // Try to delete known fixed-name files; ignore not-found errors.
        let _ = ftp.delete(&format!("{}info-client.bin", dir)).await;
        let _ = ftp.delete(&format!("{}info-server.bin", dir)).await;
    }
}

/// Connect and login to the FTP server in one step.
pub(crate) async fn connect_ftp(settings: &Settings) -> Result<FtpClient, FtpError> {
    let mut ftp = FtpClient::connect(&settings.server_host, settings.server_port).await?;
    ftp.login(&settings.login, &settings.password).await?;
    log_ftp_ready(settings);
    Ok(ftp)
}

/// Extract the file name from a LIST line (last whitespace-separated token).
fn entry_name(entry: &str) -> &str {
    entry.split_whitespace().next_back().unwrap_or("")
}

/// Parse a server id listing entry `info-<uuid>.bin`; leading slashes allowed.
fn parse_server_info_entry(entry: &str) -> Option<Uuid> {
    let name = entry_name(entry).trim_matches('/');
    let uuid_str = name.strip_prefix("info-")?.strip_suffix(".bin")?;
    Uuid::parse_str(uuid_str).ok()
}

/// Wait for the retry delay or a shutdown signal; false means shut down.
async fn wait_retry_or_shutdown(shutdown: &mut watch::Receiver<bool>, delay: Duration) -> bool {
    tokio::select! {
        _ = sleep(delay) => true,
        _ = shutdown.changed() => false,
    }
}

/// Next backoff delay: doubles the previous one, capped so retries never space out too much.
fn next_backoff(delay: Duration) -> Duration {
    (delay * 2).min(RECONNECT_MAX_DELAY)
}

/// Reconnect the control connection with exponential backoff until the window expires or shutdown hits.
pub(crate) async fn reconnect_ftp(
    settings: &Settings,
    shutdown: &mut watch::Receiver<bool>,
) -> Result<FtpClient, ()> {
    let deadline = Instant::now() + settings.reconnect_window();
    let mut delay = settings.reconnect_base_delay();
    loop {
        if !wait_retry_or_shutdown(shutdown, delay).await {
            return Err(());
        }
        if Instant::now() >= deadline {
            return Err(());
        }
        match connect_ftp(settings).await {
            Ok(client) => return Ok(client),
            Err(err) => {
                debug!("FTP reconnect failed: {}", err);
                delay = next_backoff(delay);
            },
        }
    }
}

/// Publish index.bin whenever the server id changes; runs separately so sending never blocks the scanner.
async fn run_index_publisher(
    settings: Arc<Settings>,
    mut server_id_rx: watch::Receiver<Option<Uuid>>,
    mut shutdown: watch::Receiver<bool>,
) {
    let mut ftp: Option<FtpClient> = None;
    let mut tick = interval(INDEX_PUBLISH_INTERVAL);
    loop {
        tokio::select! {
            _ = shutdown.changed() => break,
            result = server_id_rx.changed() => {
                if result.is_err() {
                    break;
                }
            },
            // Heartbeat tick: re-publish so the server does not sweep our record as stale.
            _ = tick.tick() => {},
        }
        let server_id = match *server_id_rx.borrow() {
            Some(id) => id,
            None => continue, // scanner has not found the server yet
        };
        info!("Publishing index.bin for server {}", server_id);
        loop {
            if ftp.is_none() {
                match connect_ftp(&settings).await {
                    Ok(client) => ftp = Some(client),
                    Err(err) => {
                        error!("Publisher FTP connect failed: {}", err);
                        if !wait_retry_or_shutdown(&mut shutdown, PUBLISH_RETRY_DELAY).await {
                            return;
                        }
                        continue;
                    },
                }
            }
            let client = ftp.as_mut().expect("ftp connected above");
            match publish_index(&settings, client, server_id).await {
                Ok(()) => break,
                Err(err) => {
                    error!("Failed to publish index.bin: {}", err);
                    ftp = None;
                    if !wait_retry_or_shutdown(&mut shutdown, PUBLISH_RETRY_DELAY).await {
                        return;
                    }
                },
            }
        }
    }
}

/// Scan the listing for target channels and the server id file; wakes on pump checksum events with a periodic fallback.
async fn run_target_scanner(
    settings: Arc<Settings>,
    server_id_tx: watch::Sender<Option<Uuid>>,
    mut listing: ListingWatch,
    mut shutdown: watch::Receiver<bool>,
) {
    // Map service code prefix (8 hex) → target name for quick lookup.
    let codes_by_part = target_codes(&settings);
    // Transfers already handled; each channel is spawned exactly once.
    let mut seen: HashSet<(String, String)> = HashSet::new();

    let scan_interval = settings.scan_interval();
    let mut ftp: Option<FtpClient> = None;
    loop {
        if *shutdown.borrow() {
            break;
        }
        // Wait for a listing-change event from the pumps or the periodic timeout.
        let mut timed_out = false;
        tokio::select! {
            _ = shutdown.changed() => {
                break
            },
            r = listing.events_rx.changed() => {
                if r.is_err() {
                    break;
                }
            },
            _ = sleep(scan_interval) => {
                timed_out = true;
            },
        }
        // Skip the periodic poll when pumps recently confirmed an unchanged checksum.
        if timed_out && listing.recently_confirmed(scan_interval) {
            continue;
        }
        if ftp.is_none() {
            match FtpClient::connect(&settings.server_host, settings.server_port).await {
                Ok(c) => ftp = Some(c),
                Err(err) => {
                    debug!("Target scanner connect failed: {}", err);
                    continue;
                },
            }
            let client = ftp.as_mut().expect("connected above");
            if let Err(err) = client.login(&settings.login, &settings.password).await {
                error!("Target scanner login failed: {}", err);
                ftp = None;
                continue;
            }
            log_ftp_ready(&settings);
        }
        match ftp.as_mut().expect("connected above").list_dir("/").await {
            Ok(entries) => {
                // Checksum of the fresh listing stops pump notifications for this state.
                let keys: Vec<String> = entries.iter()
                    .filter_map(|entry| entry_key(entry_name(entry))).collect();
                listing.update(listing_checksum(&keys));
                for entry in &entries {
                    let name = entry_name(entry);
                    // Server id file: a new uuid re-triggers index.bin publishing.
                    if let Some(id) = parse_server_info_entry(name) {
                        if *server_id_tx.borrow() != Some(id) {
                            info!("New server id {} detected", id);
                            let _ = server_id_tx.send(Some(id));
                        }
                    }
                    // Channel dirs: spawn a target handler for Read ('a') dirs of known services.
                    if let Some((svc_part, tfr_part, dir)) = parse_channel_dir(name) {
                        if dir == ChannelDirection::Read {
                            if let Some((target_name, is_udp)) = codes_by_part.get(&svc_part) {
                                if seen.insert((svc_part.clone(), tfr_part.clone())) {
                                    info!("Detected target channel for service '{}' transfer {}", target_name, tfr_part);
                                    let s2 = Arc::clone(&settings);
                                    let n2 = target_name.clone();
                                    let lw2 = listing.clone();
                                    let rx2 = shutdown.clone();
                                    if *is_udp {
                                        tokio::spawn(udp::handle_udp_target_connection(s2, n2, svc_part, tfr_part, lw2, rx2));
                                    } else {
                                        tokio::spawn(handle_target_connection(s2, n2, svc_part, tfr_part, lw2, rx2));
                                    }
                                }
                            }
                        }
                    }
                }
            },
            Err(err) => {
                // Connection-level failure (server restart/drop): reconnect on the next pass.
                debug!("Target scanner list failed: {}", err);
                ftp = None;
            },
        }
    }
}

pub async fn run(settings: Settings) {
    info!(
        "FTP client starting for {}:{} with {} local sockets and {} targets ({} tcp, {} udp)",
        settings.server_host, settings.server_port,
        settings.tcp_sockets.len() + settings.udp_sockets.len(),
        settings.tcp_targets.len() + settings.udp_targets.len(),
        settings.tcp_targets.len(), settings.udp_targets.len()
    );

    let settings = Arc::new(settings);
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    // Current server id shared between scanner (writer) and publisher (reader).
    let (server_id_tx, server_id_rx) = watch::channel(None::<Uuid>);
    // Listing checksum events shared between channel pumps and the target scanner.
    let listing = ListingWatch::new();

    // Spawn publisher and target scanner if we have targets to publish/scan for.
    let mut set = tokio::task::JoinSet::new();
    if !settings.tcp_targets.is_empty() || !settings.udp_targets.is_empty() {
        let s = Arc::clone(&settings);
        let rx = shutdown_rx.clone();
        set.spawn(run_index_publisher(s, server_id_rx, rx));

        let s = Arc::clone(&settings);
        let lw = listing.clone();
        let rx = shutdown_rx.clone();
        set.spawn(run_target_scanner(s, server_id_tx, lw, rx));
    }

    // Periodic statistics dump to file with memory/uptime metrics.
    {
        let stat_delay = settings.stat_delay;
        let stat_filepath = settings.stat_filepath.clone();
        set.spawn(async move {
            periodic_dump(&stat_filepath, stat_delay).await;
        });
    }

    // Spawn local listeners for each TCP_SOCKETS entry.
    let socket_entries: Vec<(
        String, std::collections::HashMap<std::net::IpAddr, u16>
    )> = settings.tcp_sockets.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
    for (service_name, addrs) in socket_entries {
        let s = Arc::clone(&settings);
        let name = service_name.clone();
        let lw = listing.clone();
        let rx = shutdown_rx.clone();
        set.spawn(async move {
            for (ip, port) in addrs {
                let listener = match TcpListener::bind((ip, port)).await {
                    Ok(l) => l,
                    Err(err) => {
                        error!("Failed to bind {}:{}: {}", ip, port, err);
                        continue;
                    },
                };
                info!("Listening on {}:{}", ip, port);
                let mut rx_inner = rx.clone();
                loop {
                    tokio::select! {
                        result = listener.accept() => {
                            match result {
                                Ok((socket, _)) => {
                                    let s2 = Arc::clone(&s);
                                    let n2 = name.clone();
                                    let lw2 = lw.clone();
                                    let rx2 = rx_inner.clone();
                                    tokio::spawn(handle_local_connection(socket, s2, n2, lw2, rx2));
                                },
                                Err(err) => {
                                    error!("Accept failed: {}", err);
                                    break;
                                }
                            }
                        }
                        _ = rx_inner.changed() => break,
                    }
                }
            }
        });
    }

    // Spawn UDP listeners for each UDP_SOCKETS entry; peers are demuxed by address inside udp.rs.
    let udp_entries: Vec<(
        String, std::collections::HashMap<std::net::IpAddr, u16>
    )> = settings.udp_sockets.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
    for (service_name, addrs) in udp_entries {
        for (ip, port) in addrs {
            let s = Arc::clone(&settings);
            let name = service_name.clone();
            let lw = listing.clone();
            let rx = shutdown_rx.clone();
            set.spawn(async move {
                match UdpSocket::bind((ip, port)).await {
                    Ok(socket) => {
                        info!("Listening UDP on {}:{}", ip, port);
                        udp::run_udp_listener(socket, name, s, lw, rx).await;
                    },
                    Err(err) => error!("Failed to bind UDP {}:{}: {}", ip, port, err),
                }
            });
        }
    }

    // Wait for Ctrl-C; a critical task ending first means a half-alive process, so log
    // the cause and crash for an external supervisor to restart us.
    while !set.is_empty() {
        tokio::select! {
            res = tokio::signal::ctrl_c() => {
                if let Err(err) = res {
                    warn!("Ctrl-C handler failed: {}", err);
                }
                break;
            },
            joined = set.join_next() => match joined {
                Some(Ok(())) => utils::fatal_exit("a critical task ended unexpectedly before shutdown"),
                Some(Err(err)) if err.is_panic() => utils::fatal_exit("a critical task panicked (see panic output above)"),
                Some(Err(err)) => utils::fatal_exit(&format!("a critical task failed: {}", err)),
                None => utils::fatal_exit("the critical task set drained unexpectedly"),
            },
        }
    }
    info!("Shutting down");
    let _ = shutdown_tx.send(true);
    // Reap the remaining tasks after the shutdown signal.
    while set.join_next().await.is_some() {}
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::settings::{DEFAULT_GREETING, DEFAULT_LOGIN, DEFAULT_PASSIVE_PORTS, HostPortMap, IpPortMap, LoadingLevelEnum};

    fn test_settings() -> Settings {
        Settings {
            is_server: false,
            server_host: "127.0.0.1".to_string(),
            // Nothing listens on this port; shutdown must fire before any connect matters.
            server_port: 1,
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
    fn test_published_services_covers_tcp_and_udp() {
        let mut s = test_settings();
        s.tcp_targets.insert("alpha".to_string(), HashMap::new());
        s.udp_targets.insert("beta".to_string(), HashMap::new());
        let codes = published_services(&s);
        assert_eq!(codes.len(), 2);
        assert!(codes.contains(&code_name("alpha")));
        assert!(codes.contains(&code_name("beta")));
    }

    #[test]
    fn test_target_codes_marks_protocol() {
        let mut s = test_settings();
        s.tcp_targets.insert("alpha".to_string(), HashMap::new());
        s.udp_targets.insert("beta".to_string(), HashMap::new());
        let map = target_codes(&s);
        assert_eq!(map.get(&uuid_part(&code_name("alpha"), 8)), Some(&("alpha".to_string(), false)));
        assert_eq!(map.get(&uuid_part(&code_name("beta"), 8)), Some(&("beta".to_string(), true)));
    }

    #[test]
    fn test_backoff_doubles_and_caps() {
        let mut delay = Duration::from_millis(250);
        for _ in 0..10 {
            delay = next_backoff(delay);
            assert!(delay <= RECONNECT_MAX_DELAY);
        }
        assert_eq!(delay, RECONNECT_MAX_DELAY);
    }

    #[tokio::test]
    async fn test_reconnect_ftp_stops_on_shutdown() {
        let settings = test_settings();
        let (tx, mut rx) = watch::channel(false);
        tx.send(true).unwrap();
        assert!(reconnect_ftp(&settings, &mut rx).await.is_err());
    }

    #[test]
    fn test_take_frame_with_checksum_roundtrip() {
        let data = b"hello framed world";
        let mut buf = BytesMut::new();
        write_framed(&mut buf, data);
        buf.extend_from_slice(&[7u8; CHECKSUM_LEN]);
        assert_eq!(buf.len(), 4 + data.len() + CHECKSUM_LEN);
        let (frame, cks) = take_frame_with_checksum(&mut buf).expect("should read pair");
        assert_eq!(&frame[..], data);
        assert_eq!(cks, [7u8; CHECKSUM_LEN]);
        assert!(buf.is_empty());
    }

    #[test]
    fn test_take_frame_with_checksum_incomplete() {
        // No checksum bytes yet.
        let mut buf = BytesMut::new();
        write_framed(&mut buf, b"x");
        assert!(take_frame_with_checksum(&mut buf).is_none());
        // Truncated frame body.
        let mut buf = BytesMut::from(&[9u8, 0, 0, 0, 1, 2, 3][..]);
        assert!(take_frame_with_checksum(&mut buf).is_none());
    }

    #[test]
    fn test_entry_name_from_long_format() {
        // libunftp LIST lines: type+perms, links, uid, gid, size, modified (3 tokens), name.
        let line = "-rw-r--r--           1          0          0              512 Jan  1 1970 info-abc.bin";
        assert_eq!(entry_name(line), "info-abc.bin");
        // Plain names pass through unchanged; empty input yields "".
        assert_eq!(entry_name("deadbeef-a12345678"), "deadbeef-a12345678");
        assert_eq!(entry_name(""), "");
    }

    #[test]
    fn test_parse_server_info_entry() {
        let id = Uuid::parse_str("550e8400-e29b-41d4-a716-446655440000").unwrap();
        // Hyphenated and simple hex forms, with or without leading slash.
        assert_eq!(parse_server_info_entry("/info-550e8400-e29b-41d4-a716-446655440000.bin"), Some(id));
        assert_eq!(parse_server_info_entry("info-550e8400e29b41d4a716446655440000.bin"), Some(id));
        // Long-format LIST line with the name as last token.
        let long = "-rw-r--r--           1          0          0              512 Jan  1 1970 info-550e8400-e29b-41d4-a716-446655440000.bin";
        assert_eq!(parse_server_info_entry(long), Some(id));
        // Wrong prefix, suffix, or not a uuid.
        assert_eq!(parse_server_info_entry("/index.bin"), None);
        assert_eq!(parse_server_info_entry("info-550e8400-e29b-41d4-a716-446655440000.txt"), None);
        assert_eq!(parse_server_info_entry("/info-notauuid.bin"), None);
        // Channel dirs and nested paths must not match.
        assert_eq!(parse_server_info_entry("/deadbeef-a1234567/"), None);
        assert_eq!(parse_server_info_entry("/sub/info-550e8400-e29b-41d4-a716-446655440000.bin"), None);
    }

    #[test]
    fn test_conn_stats_take_resets() {
        let stats = ConnStats::default();
        stats.add_in(10);
        stats.add_out(20);
        stats.add_err(1);
        assert_eq!(stats.take(), (10, 20, 1));
        assert_eq!(stats.take(), (0, 0, 0));
    }

    #[tokio::test]
    async fn test_flush_stats_stamps_traffic_ts_only_on_two_way_exchange() {
        use crate::stat::get_metric;
        // One-way flows must not stamp the metric (handshake bypasses ConnStats entirely).
        let stats = ConnStats::default();
        stats.add_in(10);
        flush_stats(&stats, "test_svc_ts").await;
        assert_eq!(get_metric(TRAFFIC_TS_METRIC).await, 0);
        stats.add_out(5);
        flush_stats(&stats, "test_svc_ts").await;
        assert_eq!(get_metric(TRAFFIC_TS_METRIC).await, 0);
        // Both directions within one flush interval stamp it.
        stats.add_in(3);
        stats.add_out(7);
        flush_stats(&stats, "test_svc_ts").await;
        assert!(get_metric(TRAFFIC_TS_METRIC).await > 0);
    }

    #[test]
    fn test_session_key_assembly_roundtrip() {
        // Verify that two halves assemble into a valid session key usable by with_session_key.
        struct TestKey(String);
        impl EncryptionData for TestKey {
            fn main_cipher_key(&self) -> String { self.0.clone() }
        }
        let main = DataHandlerSettings::new(&TestKey(
            "f6a5a635556a59f6eef8a65c7d146d2f138941accaa70547d27b9286b958ad7b".to_string()
        ));
        let half_a = DataHandlerSettings::random_key_half();
        let half_b = DataHandlerSettings::random_key_half();
        let mut key = [0u8; 32];
        key[..16].copy_from_slice(&half_a);
        key[16..].copy_from_slice(&half_b);

        let handler = main.with_session_key(&key);
        assert!(handler.encryption_enabled());
        let svc = Uuid::new_v4();
        let packet = handler.make_data_message(b"test", &svc).expect("encrypt test frame");
        let msg = handler.load_data_message(&packet).unwrap();
        assert_eq!(&msg.data[..], b"test");
    }
}