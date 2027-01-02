//! In-memory server state: client registry from index.bin, transfer channels with mpsc slots, virtual listings, idle sweep.

use std::{
    collections::HashMap,
    fmt,
    sync::{Arc, Mutex as StdMutex, RwLock, atomic::{AtomicU64, Ordering}},
    time::{Duration, Instant},
};

use bytes::Bytes;
use log::{debug, error, info};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::sync::mpsc;
use unftp_core::storage::{Error, ErrorKind};
use uuid::Uuid;

use crate::{
    crypto::{DataHandler, DataHandlerSettings},
    index,
    listing,
    paths::{ChannelDirection, parse_channel_dir, uuid_part},
    settings::{EncryptionData, LoadingParams, Settings},
    stat::{add_connection, lost_connection, update_metric, update_traffic_stats},
};

/// Idle limit before the sweep closes a transfer.
pub const IDLE_LIMIT: Duration = Duration::from_secs(120);
/// Tombstone retention after close before the entry is removed.
pub const TOMBSTONE_LIMIT: Duration = Duration::from_secs(300);
/// Client record lifetime without a fresh index.bin publish before the sweep removes it.
pub const CLIENT_STALE_LIMIT: Duration = Duration::from_secs(300);
/// Sweep interval for idle and tombstone cleanup.
pub const SWEEP_INTERVAL: Duration = Duration::from_secs(30);
/// Max wait for the first data chunk when opening a stream; on timeout an empty EOF reader is returned.
const FIRST_CHUNK_TIMEOUT: Duration = Duration::from_secs(30);
/// Duplex buffer between the channel pump task and the FTP data connection.
const DUPLEX_BUF: usize = 64 * 1024;
/// Sanity bound for a single frame length in a channel STOR stream.
const MAX_FRAME_LEN: usize = 16 * 1024 * 1024;
/// Frames sent between idle-timestamp refreshes while streaming channel data.
const TOUCH_EVERY_FRAMES: usize = 16;

/// Stat key for relayed channel traffic (aggregate in/out bytes).
pub const STAT_KEY_TRAFFIC: &str = "tunnel";
/// Stat key for transfer connection counts (created/closed).
pub const STAT_KEY_CONNECTIONS: &str = "transfers";
/// Gauge keys for live state sizes; zero counts mean the sweep cleaned everything up.
pub const STAT_KEY_CLIENTS: &str = "clients";
pub const STAT_KEY_TRANSFERS_OPEN: &str = "transfers_open";
pub const STAT_KEY_TRANSFERS_TOMBSTONES: &str = "transfers_tombstones";

/// Transient failure (FTP 450): client treats it as fatal for the current operation.
pub fn transient<E: Into<Box<dyn std::error::Error + Send + Sync>>>(source: E) -> Error {
    Error::new(ErrorKind::TransientFileNotAvailable, source)
}

/// Permanent failure (FTP 550): client maps it to "not found" and may retry.
pub fn permanent<E: Into<Box<dyn std::error::Error + Send + Sync>>>(source: E) -> Error {
    Error::new(ErrorKind::PermanentFileNotAvailable, source)
}

/// A registered ("real") client: published services plus the raw index.bin bytes.
#[derive(Clone)]
pub struct ClientRecord {
    pub services: Vec<Uuid>,
    pub updated: Instant,
    pub index_raw: Bytes,
}

/// One channel direction: writer sends chunks in, a single reader takes them out.
#[derive(Default)]
pub struct ChannelSlot {
    tx: Option<mpsc::Sender<Bytes>>,
    rx: Arc<StdMutex<Option<mpsc::Receiver<Bytes>>>>,
}

impl ChannelSlot {
    fn new(capacity: usize) -> Self {
        let (tx, rx) = mpsc::channel(capacity);
        Self { tx: Some(tx), rx: Arc::new(StdMutex::new(Some(rx))) }
    }

    /// Close the writer side; a blocked or future reader sees EOF.
    fn close(&mut self) {
        self.tx = None;
    }
}

/// A transfer pair of channels plus handshake info files shared by both directions.
pub struct TransferEntry {
    pub read: ChannelSlot,
    pub write: ChannelSlot,
    /// Stored handshake files (info-client.bin / info-server.bin), keyed by file name.
    pub info: Arc<StdMutex<HashMap<String, Bytes>>>,
    pub closed: bool,
    pub last: Instant,
    pub closed_at: Option<Instant>,
}

impl TransferEntry {
    fn new(channel_capacity: usize) -> Self {
        Self {
            read: ChannelSlot::new(channel_capacity),
            write: ChannelSlot::new(channel_capacity),
            info: Arc::new(StdMutex::new(HashMap::new())),
            closed: false,
            last: Instant::now(),
            closed_at: None,
        }
    }

    fn slot(&self, dir: ChannelDirection) -> &ChannelSlot {
        match dir {
            ChannelDirection::Read => &self.read,
            ChannelDirection::Write => &self.write,
        }
    }

    /// Mark closed and drop writers so readers on both sides see EOF; true when this call did the closing.
    fn close(&mut self) -> bool {
        if !self.closed {
            self.closed = true;
            self.closed_at = Some(Instant::now());
            self.read.close();
            self.write.close();
            debug!("Transfer closed");
            return true;
        }
        false
    }
}

/// Classification of a virtual path (pure, testable).
#[derive(Debug, PartialEq)]
pub enum PathKind {
    Root,
    /// Client dir uuid plus optional file name inside it.
    ClientDir(Uuid, Option<String>),
    /// (service part, transfer part, direction, pool index level, optional file name)
    Channel(String, String, ChannelDirection, Option<u8>, Option<String>),
    Unknown,
}

/// Classify a virtual FTP path into root / client dir / channel dir(+file) / unknown.
pub fn classify(path: &str) -> PathKind {
    let trimmed = path.trim_matches('/');
    if trimmed.is_empty() {
        return PathKind::Root;
    }
    let (dir_part, name) = match trimmed.split_once('/') {
        Some((d, n)) if !n.is_empty() => (d, Some(n.to_string())),
        _ => (trimmed, None),
    };
    if let Some((svc, tfr, dir)) = parse_channel_dir(dir_part) {
        return match name {
            None => PathKind::Channel(svc, tfr, dir, None, None),
            Some(rest) => match rest.split_once('/') {
                // Pooled data path: /<channel dir>/<idx2>/<name>; the index level is exactly two hex digits.
                Some((idx, file)) if idx.len() == 2 && idx.chars().all(|c| c.is_ascii_hexdigit())
                    && !file.is_empty() && !file.contains('/') => {
                    let parsed = u8::from_str_radix(idx, 16).expect("two hex digits");
                    PathKind::Channel(svc, tfr, dir, Some(parsed), Some(file.to_string()))
                },
                // Root-level file: handshake info files and legacy single-channel data names.
                _ => PathKind::Channel(svc, tfr, dir, None, Some(rest)),
            },
        };
    }
    if dir_part.len() == 32 && dir_part.chars().all(|c| c.is_ascii_hexdigit()) {
        if let Ok(u) = Uuid::parse_str(dir_part) {
            return PathKind::ClientDir(u, name);
        }
    }
    PathKind::Unknown
}

struct Inner {
    clients: HashMap<Uuid, ClientRecord>,
    /// (service part, transfer part, pool index level) → entry; key parts are 8-hex strings from paths.rs.
    transfers: HashMap<(String, String, Option<u8>), TransferEntry>,
    /// Cached checksum of the root listing appended to channel data streams.
    checksum: [u8; listing::CHECKSUM_LEN],
}

/// Shared server state behind Arc<ServerState>; one backend instance per session via factory.
pub struct ServerState {
    pub server_id: Uuid,
    index_handler: DataHandlerSettings,
    channel_capacity: usize,
    inner: RwLock<Inner>,
    // Aggregate stat counters (lock-free), flushed into the global stats by the server loop.
    bytes_in: AtomicU64,
    bytes_out: AtomicU64,
    errors: AtomicU64,
    transfers_created: AtomicU64,
    transfers_closed: AtomicU64,
}

impl fmt::Debug for ServerState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ServerState").field("server_id", &self.server_id).finish_non_exhaustive()
    }
}

/// Enclosure exposing only SERVER_KEY to the index handler.
struct ServerKeyEnclosure(String);

impl EncryptionData for ServerKeyEnclosure {
    fn main_cipher_key(&self) -> String { self.0.clone() }
}

impl ServerState {
    pub fn new(server_id: Uuid, settings: &Settings) -> Self {
        let index_handler = DataHandlerSettings::new(&ServerKeyEnclosure(settings.server_key.clone()));
        let mut inner = Inner {
            clients: HashMap::new(),
            transfers: HashMap::new(),
            checksum: [0u8; listing::CHECKSUM_LEN],
        };
        Self::refresh_checksum(&server_id, &mut inner);
        Self {
            server_id,
            index_handler,
            channel_capacity: settings.channel_capacity(),
            inner: RwLock::new(inner),
            bytes_in: AtomicU64::new(0),
            bytes_out: AtomicU64::new(0),
            errors: AtomicU64::new(0),
            transfers_created: AtomicU64::new(0),
            transfers_closed: AtomicU64::new(0),
        }
    }

    /// Root listing entries: server info file, client dirs and open channel dirs of published services.
    fn root_entry_names(inner: &Inner, server_id: &Uuid) -> Vec<(String, bool)> {
        let published = Self::published_parts(inner);
        let mut entries: Vec<(String, bool)> = vec![
            (format!("info-{}.bin", server_id.as_simple()), false),
        ];
        for cid in inner.clients.keys() {
            entries.push((cid.as_simple().to_string(), true));
        }
        // One listing entry pair per (service, transfer): pooled index levels share the channel dirs.
        let mut seen_pairs = std::collections::HashSet::new();
        for ((svc, tfr, _), entry) in &inner.transfers {
            if !entry.closed && published.contains(svc) && seen_pairs.insert((svc.clone(), tfr.clone())) {
                entries.push((format!("{}-a{}", svc, tfr), true));
                entries.push((format!("{}-b{}", svc, tfr), true));
            }
        }
        entries
    }

    /// Recompute the cached listing checksum after a state mutation.
    fn refresh_checksum(server_id: &Uuid, inner: &mut Inner) {
        let keys: Vec<String> = Self::root_entry_names(
            inner, server_id
        ).iter().filter_map(|(name, _)| listing::entry_key(name)).collect();
        inner.checksum = listing::listing_checksum(&keys);
    }

    /// Current cached listing checksum appended to channel data streams.
    pub fn listing_checksum(&self) -> [u8; listing::CHECKSUM_LEN] {
        self.inner.read().expect("state lock").checksum
    }

    /// Register a client from the raw encrypted index.bin; rejects bad payloads and id mismatches.
    pub fn register_index(&self, client_id: Uuid, raw: &[u8]) -> Result<(), String> {
        let msg = self.index_handler.load_data_message(raw).map_err(
            |err| format!("decrypt index.bin: {}", err)
        )?;
        if msg.service != client_id {
            return Err("index service field does not match client dir".to_string());
        }
        let (cid, sid, services) = index::parse_payload(&msg.data)?;
        if cid != client_id {
            return Err("client id mismatch in index payload".to_string());
        }
        if sid != self.server_id {
            return Err(format!("server id mismatch: payload {} vs own {}", sid, self.server_id));
        }
        let mut inner = self.inner.write().expect("state lock");
        info!("Client {} registered with {} services", client_id, services.len());
        inner.clients.insert(client_id, ClientRecord {
            services,
            updated: Instant::now(),
            index_raw: Bytes::copy_from_slice(raw),
        });
        Self::refresh_checksum(&self.server_id, &mut inner);
        Ok(())
    }

    pub fn unregister_client(&self, client_id: &Uuid) {
        let mut inner = self.inner.write().expect("state lock");
        if inner.clients.remove(client_id).is_some() {
            info!("Client {} unregistered", client_id);
            Self::refresh_checksum(&self.server_id, &mut inner);
        }
    }

    /// Service code prefixes (8 hex) published by any registered client.
    fn published_parts(inner: &Inner) -> std::collections::HashSet<String> {
        let mut set = std::collections::HashSet::new();
        for rec in inner.clients.values() {
            for svc in &rec.services {
                set.insert(uuid_part(svc, 8));
            }
        }
        set
    }

    /// Create or touch a transfer entry so opening never fails with "file not found".
    pub fn ensure_transfer(&self, svc: &str, tfr: &str, idx: Option<u8>) {
        let mut inner = self.inner.write().expect("state lock");
        let key = (svc.to_string(), tfr.to_string(), idx);
        if inner.transfers.contains_key(&key) {
            return;
        }
        inner.transfers.insert(key, TransferEntry::new(self.channel_capacity));
        self.transfers_created.fetch_add(1, Ordering::Relaxed);
        Self::refresh_checksum(&self.server_id, &mut inner);
    }

    /// Build a virtual listing; channel dirs appear only for services published by clients.
    pub fn list_entries(&self, path: &str) -> Result<Vec<(String, bool)>, Error> {
        let inner = self.inner.read().expect("state lock");
        match classify(path) {
            PathKind::Root => Ok(Self::root_entry_names(&inner, &self.server_id)),
            PathKind::ClientDir(cid, _) => match inner.clients.get(&cid) {
                Some(_) => Ok(vec![("index.bin".to_string(), false)]),
                None => Err(permanent(format!("unknown client {}", cid))),
            },
            // A channel dir lists its root-level info files; pooled data entries alone list empty.
            PathKind::Channel(svc, tfr, _, _, _) => {
                match inner.transfers.get(&(svc.clone(), tfr.clone(), None)) {
                    Some(entry) => {
                        let guard = entry.info.lock().expect("info lock");
                        Ok(guard.keys().map(|k| (k.clone(), false)).collect())
                    },
                    None if inner.transfers.keys().any(|(s, t, _)| s == &svc && t == &tfr) => Ok(vec![]),
                    None => Err(permanent(format!("unknown channel {}", path.trim_matches('/')))),
                }
            },
            PathKind::Unknown => Err(permanent(format!("unknown path {}", path))),
        }
    }

    /// Read stored bytes: handshake info files in channel dirs and index.bin in client dirs.
    pub fn get_stored(&self, path: &str) -> Result<Bytes, Error> {
        let inner = self.inner.read().expect("state lock");
        match classify(path) {
            // Info files live at the channel dir root (no pool index level).
            PathKind::Channel(svc, tfr, _, None, Some(name)) if name.starts_with("info-") => {
                let entry = inner.transfers.get(&(svc, tfr, None)).ok_or_else(
                    || permanent(format!("no channel {}", path))
                )?;
                let stored = entry.info.lock().expect("info lock").get(&name).cloned();
                stored.ok_or_else(|| permanent(format!("no info file {}", name)))
            },
            PathKind::ClientDir(cid, Some(name)) if name == "index.bin" => {
                let stored = inner.clients.get(&cid).map(|r| r.index_raw.clone());
                stored.ok_or_else(|| permanent(format!("unknown client {}", cid)))
            },
            _ => Err(permanent(format!("no stored data for {}", path))),
        }
    }

    /// Open a streaming reader on a channel data file, waiting briefly for the first chunk.
    pub async fn open_stream(self: &Arc<Self>, path: &str) -> Result<Box<dyn AsyncRead + Send + Sync + Unpin>, Error> {
        let (svc, tfr, dir, idx) = match classify(path) {
            PathKind::Channel(svc, tfr, dir, idx, _) => (svc, tfr, dir, idx),
            _ => return Err(permanent(format!("not a channel data path: {}", path))),
        };
        self.ensure_transfer(&svc, &tfr, idx);
        let mut rx = {
            let mut inner = self.inner.write().expect("state lock");
            let entry = inner.transfers.get_mut(&(svc.clone(), tfr.clone(), idx)).expect("ensured above");
            entry.last = Instant::now();
            if entry.closed {
                return Err(transient("channel closed"));
            }
            let taken = entry.slot(dir).rx.lock().expect("rx lock").take();
            taken.ok_or_else(
                || transient("channel busy: another reader is active")
            )?
        };
        // Wait for the first chunk; on timeout restore the receiver and yield an empty stream.
        let first = match tokio::time::timeout(FIRST_CHUNK_TIMEOUT, rx.recv()).await {
            Ok(Some(chunk)) => chunk,
            Ok(None) => return Ok(Box::new(tokio::io::empty())), // closed while waiting: EOF
            Err(_) => {
                self.restore_rx(&svc, &tfr, idx, dir, rx);
                return Ok(Box::new(tokio::io::empty()));
            },
        };
        let (mut writer, reader) = tokio::io::duplex(DUPLEX_BUF);
        let state = Arc::clone(self);
        tokio::spawn(async move {
            // Each chunk is followed by the raw listing checksum (outside encryption).
            if writer.write_all(&first).await.is_err() || writer.write_all(&state.listing_checksum()).await.is_err() {
                state.restore_rx(&svc, &tfr, idx, dir, rx);
                return;
            }
            state.bytes_out.fetch_add(first.len() as u64, Ordering::Relaxed);
            let mut since_touch = 0usize;
            while let Some(chunk) = rx.recv().await {
                if writer.write_all(&chunk).await.is_err() || writer.write_all(&state.listing_checksum()).await.is_err() {
                    // Session died mid-stream: keep the channel alive for a re-opened RETR.
                    state.restore_rx(&svc, &tfr, idx, dir, rx);
                    break;
                }
                state.bytes_out.fetch_add(chunk.len() as u64, Ordering::Relaxed);
                since_touch += 1;
                // Keep the idle timestamp fresh during long low-rate deliveries (mirror of pump_frames).
                if since_touch >= TOUCH_EVERY_FRAMES {
                    state.touch_transfer(&svc, &tfr, idx);
                    since_touch = 0;
                }
            }
        });
        Ok(Box::new(reader))
    }

    /// Return a taken receiver to its slot after a forwarding failure; no-op when closed or already restored.
    fn restore_rx(&self, svc: &str, tfr: &str, idx: Option<u8>, dir: ChannelDirection, rx: mpsc::Receiver<Bytes>) {
        let mut inner = self.inner.write().expect("state lock");
        if let Some(entry) = inner.transfers.get_mut(&(svc.to_string(), tfr.to_string(), idx)) {
            if !entry.closed {
                let mut guard = entry.slot(dir).rx.lock().expect("rx lock");
                if guard.is_none() {
                    *guard = Some(rx);
                }
            }
        }
    }

    /// Store bytes: index.bin registers a client, info-* files are kept, channel data goes to the peer.
    pub async fn put_bytes<R: AsyncRead + Unpin>(&self, path: &str, mut input: R) -> Result<u64, Error> {
        match classify(path) {
            PathKind::ClientDir(cid, Some(name)) if name == "index.bin" => {
                let mut data = Vec::new();
                input.read_to_end(&mut data).await.map_err(transient)?;
                // The FTP 550 reply is generic; log the real reason (e.g. stale server id) for diagnosis.
                self.register_index(cid, &data).map_err(|reason| {
                    error!("Rejected index.bin from client {}: {}", cid, reason);
                    permanent(reason)
                })?;
                Ok(data.len() as u64)
            },
            PathKind::Channel(svc, tfr, dir, idx, name) => {
                if let Some(n) = name.as_deref().filter(|n| n.starts_with("info-")) {
                    // Handshake files are small fixed-name payloads stored whole at the channel root.
                    let mut data = Vec::new();
                    input.read_to_end(&mut data).await.map_err(transient)?;
                    self.ensure_transfer(&svc, &tfr, None);
                    let len = data.len() as u64;
                    let mut inner = self.inner.write().expect("state lock");
                    let entry = inner.transfers.get_mut(&(svc.clone(), tfr.clone(), None)).expect("ensured above");
                    entry.last = Instant::now();
                    entry.info.lock().expect("info lock").insert(n.to_string(), Bytes::from(data));
                    return Ok(len);
                }
                // Channel data: one long-lived STOR per pool member carries framed messages; push each frame as it arrives.
                self.ensure_transfer(&svc, &tfr, idx);
                let tx = {
                    let mut inner = self.inner.write().expect("state lock");
                    let entry = inner.transfers.get_mut(&(svc.clone(), tfr.clone(), idx)).expect("ensured above");
                    entry.last = Instant::now();
                    if entry.closed {
                        return Err(transient("channel closed"));
                    }
                    entry.slot(dir).tx.clone().ok_or_else(|| transient("peer reader gone"))?
                };
                let result = self.pump_frames(&svc, &tfr, idx, input, tx).await;
                if result.is_err() {
                    self.errors.fetch_add(1, Ordering::Relaxed);
                }
                result
            },
            _ => Err(permanent(format!("cannot store to {}", path))),
        }
    }

    /// Read framed messages ([u32_le len][payload]) from a STOR stream until EOF, forwarding each whole frame into the channel.
    async fn pump_frames<R: AsyncRead + Unpin>(&self, svc: &str, tfr: &str, idx: Option<u8>, mut input: R, tx: mpsc::Sender<Bytes>) -> Result<u64, Error> {
        let mut total = 0u64;
        let mut since_touch = 0usize;
        let mut len_buf = [0u8; 4];
        loop {
            // Clean EOF at a frame boundary ends the stream.
            if input.read(&mut len_buf[..1]).await.map_err(transient)? == 0 {
                break;
            }
            input.read_exact(&mut len_buf[1..]).await.map_err(|err| transient(format!("truncated length prefix: {}", err)))?;
            let len = u32::from_le_bytes(len_buf) as usize;
            if len > MAX_FRAME_LEN {
                return Err(transient("frame length exceeds limit"));
            }
            // Readers expect the wire format [u32_le len][payload], so re-emit the prefix with the body.
            let mut frame = vec![0u8; 4 + len];
            frame[..4].copy_from_slice(&len_buf);
            input.read_exact(&mut frame[4..]).await.map_err(|err| transient(format!("truncated frame body: {}", err)))?;
            if len > 0 {
                tx.send(Bytes::from(frame)).await.map_err(|_| transient("peer reader gone"))?;
                total += (4 + len) as u64;
                self.bytes_in.fetch_add((4 + len) as u64, Ordering::Relaxed);
                since_touch += 1;
                // Keep the idle timestamp fresh during long streaming transfers.
                if since_touch >= TOUCH_EVERY_FRAMES {
                    self.touch_transfer(svc, tfr, idx);
                    since_touch = 0;
                }
            }
        }
        Ok(total)
    }

    /// Refresh the idle timestamp of a transfer while data flows through it.
    fn touch_transfer(&self, svc: &str, tfr: &str, idx: Option<u8>) {
        let mut inner = self.inner.write().expect("state lock");
        if let Some(entry) = inner.transfers.get_mut(&(svc.to_string(), tfr.to_string(), idx)) {
            entry.last = Instant::now();
        }
    }

    /// Delete: info files destroy the transfer, index.bin unregisters the client, data files are no-ops.
    pub fn del_path(&self, path: &str) -> Result<(), Error> {
        match classify(path) {
            // Info files sit at the channel root; DELE destroys the whole transfer:
            // the root entry and any indexed data entries (pool members / fixed "00" level) of the pair.
            PathKind::Channel(svc, tfr, _, None, Some(name)) if name.starts_with("info-") => {
                let mut inner = self.inner.write().expect("state lock");
                if !inner.transfers.contains_key(&(svc.clone(), tfr.clone(), None)) {
                    return Err(permanent(format!("no channel {}", path)));
                }
                debug!("Transfer {}-{} destroyed via DELE", svc, tfr);
                let mut closed = 0;
                for ((s, t, _), entry) in inner.transfers.iter_mut() {
                    if s == &svc && t == &tfr && !entry.closed && entry.close() {
                        closed += 1;
                    }
                }
                self.transfers_closed.fetch_add(closed, Ordering::Relaxed);
                Self::refresh_checksum(&self.server_id, &mut inner);
                Ok(())
            },
            PathKind::ClientDir(cid, Some(name)) if name == "index.bin" => {
                self.unregister_client(&cid);
                Ok(())
            },
            PathKind::Channel(..) => Ok(()), // virtual data files: nothing to delete
            _ => Err(permanent(format!("cannot delete {}", path))),
        }
    }

    /// Close idle transfers, drop old tombstones and stale client records.
    pub fn sweep(&self) {
        let now = Instant::now();
        let mut inner = self.inner.write().expect("state lock");
        let mut changed = false;
        for entry in inner.transfers.values_mut() {
            if !entry.closed && now.duration_since(entry.last) > IDLE_LIMIT {
                info!("Sweep: closing idle transfer");
                if entry.close() {
                    self.transfers_closed.fetch_add(1, Ordering::Relaxed);
                }
                changed = true;
            }
        }
        inner.transfers.retain(|_, entry| {
            !(entry.closed && entry.closed_at.map_or(true, |t| now.duration_since(t) > TOMBSTONE_LIMIT))
        });
        // Clients re-publish index.bin periodically; a silent record means the client is gone.
        let before = inner.clients.len();
        inner.clients.retain(|_, rec| now.duration_since(rec.updated) <= CLIENT_STALE_LIMIT);
        if inner.clients.len() != before {
            info!("Sweep: removed {} stale client records", before - inner.clients.len());
            changed = true;
        }
        if changed {
            Self::refresh_checksum(&self.server_id, &mut inner);
        }
    }

    /// Push accumulated counters into the global stats (deltas since the last flush).
    pub async fn flush_stats(&self) {
        let in_bytes = self.bytes_in.swap(0, Ordering::Relaxed) as usize;
        let out_bytes = self.bytes_out.swap(0, Ordering::Relaxed) as usize;
        let errors = self.errors.swap(0, Ordering::Relaxed) as usize;
        if in_bytes > 0 || out_bytes > 0 || errors > 0 {
            update_traffic_stats(STAT_KEY_TRAFFIC, in_bytes, out_bytes, errors).await;
        }
        // Connection counts go through the per-event API; deltas are small between flushes.
        let created = self.transfers_created.swap(0, Ordering::Relaxed);
        for _ in 0..created {
            add_connection(STAT_KEY_CONNECTIONS).await;
        }
        let closed = self.transfers_closed.swap(0, Ordering::Relaxed);
        for _ in 0..closed {
            lost_connection(STAT_KEY_CONNECTIONS).await;
        }
    }

    /// Push live state sizes as gauge metrics: distinguishes "state not swept" from allocator retention.
    pub async fn push_state_metrics(&self) {
        let (clients, open, tombstones) = {
            let inner = self.inner.read().expect("state lock");
            (
                inner.clients.len(),
                inner.transfers.values().filter(|entry| !entry.closed).count(),
                inner.transfers.values().filter(|entry| entry.closed).count(),
            )
        };
        update_metric(STAT_KEY_CLIENTS, clients, false).await;
        update_metric(STAT_KEY_TRANSFERS_OPEN, open, false).await;
        update_metric(STAT_KEY_TRANSFERS_TOMBSTONES, tombstones, false).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::paths::channel_data_path;
    use crate::settings::{DEFAULT_FTP_PORT, DEFAULT_GREETING, DEFAULT_LOGIN, DEFAULT_PASSIVE_PORTS, HostPortMap, IpPortMap, LoadingLevelEnum};
    use crate::stat::get_metric;
    use std::io::Cursor;

    const KEY: &str = "f6a5a635556a59f6eef8a65c7d146d2f138941accaa70547d27b9286b958ad7b";

    fn test_settings(key: &str) -> Settings {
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
            cipher_key: key.to_string(),
            server_key: key.to_string(),
            loading_level: LoadingLevelEnum::Default,
            client_name: Uuid::new_v4(),
            tcp_sockets: IpPortMap::new(),
            tcp_targets: HostPortMap::new(),
            udp_sockets: IpPortMap::new(),
            udp_targets: HostPortMap::new(),
            udp_idle_limit: Duration::from_secs(120),
        }
    }

    fn state_with(server_id: Uuid) -> ServerState {
        ServerState::new(server_id, &test_settings(KEY))
    }

    /// Encrypt an index payload the way a client would (SERVER_KEY handler).
    fn encrypted_index(server_id: &Uuid, client: &Uuid, services: &[Uuid]) -> Bytes {
        let payload = index::build_payload(client, server_id, services).unwrap();
        struct K(String);
        impl EncryptionData for K { fn main_cipher_key(&self) -> String { self.0.clone() } }
        let handler = DataHandlerSettings::new(&K(KEY.to_string()));
        handler.make_data_message(&payload, client).expect("encrypt index payload")
    }

    /// Append a framed message ([u32_le len][payload]) to a buffer.
    fn write_frame(buf: &mut Vec<u8>, payload: &[u8]) {
        buf.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        buf.extend_from_slice(payload);
    }

    #[test]
    fn test_classify_paths() {
        assert_eq!(classify("/"), PathKind::Root);
        let u = Uuid::new_v4();
        assert_eq!(classify(&format!("/{}", u.as_simple())), PathKind::ClientDir(u, None));
        assert_eq!(
            classify(&format!("/{}/index.bin", u.as_simple())),
            PathKind::ClientDir(u, Some("index.bin".to_string()))
        );
        assert_eq!(
            classify("/deadbeef-a12345678/"),
            PathKind::Channel("deadbeef".into(), "12345678".to_string(), ChannelDirection::Read, None, None)
        );
        assert_eq!(
            classify("/deadbeef-b12345678/stream.dat"),
            PathKind::Channel("deadbeef".into(), "12345678".to_string(), ChannelDirection::Write, None, Some("stream.dat".to_string()))
        );
        // Pooled data paths carry a two-hex-digit index level under the channel dir.
        assert_eq!(
            classify("/deadbeef-b12345678/0f/stream.dat"),
            PathKind::Channel("deadbeef".into(), "12345678".to_string(), ChannelDirection::Write, Some(15), Some("stream.dat".to_string()))
        );
        // TCP data uses the fixed "00" level: same shape as a UDP pool member.
        assert_eq!(
            classify("/deadbeef-b12345678/00/stream.dat"),
            PathKind::Channel("deadbeef".into(), "12345678".to_string(), ChannelDirection::Write, Some(0), Some("stream.dat".to_string()))
        );
        assert_eq!(
            classify("/deadbeef-a12345678/ff/x"),
            PathKind::Channel("deadbeef".into(), "12345678".to_string(), ChannelDirection::Read, Some(255), Some("x".to_string()))
        );
        // Info files stay at the channel root; malformed index levels fall back to plain names.
        assert_eq!(
            classify("/deadbeef-a12345678/info-client.bin"),
            PathKind::Channel("deadbeef".into(), "12345678".to_string(), ChannelDirection::Read, None, Some("info-client.bin".to_string()))
        );
        assert_eq!(
            classify("/deadbeef-b12345678/xyz/file"),
            PathKind::Channel("deadbeef".into(), "12345678".to_string(), ChannelDirection::Write, None, Some("xyz/file".to_string()))
        );
        assert_eq!(classify("/not-a-channel/"), PathKind::Unknown);
    }

    #[test]
    fn test_register_index_valid_and_mismatch() {
        let server_id = Uuid::new_v4();
        let st = state_with(server_id);
        let client = Uuid::new_v4();
        let svc = Uuid::new_v4();
        let raw = encrypted_index(&server_id, &client, &[svc]);
        assert!(st.register_index(client, &raw).is_ok());
        // wrong server id inside the payload → rejected
        let bad = encrypted_index(&Uuid::new_v4(), &client, &[svc]);
        assert!(st.register_index(client, &bad).is_err());
        // garbage → rejected
        assert!(st.register_index(client, b"not a valid message").is_err());
    }

    #[test]
    fn test_root_listing_shows_info_client_dirs_and_channels() {
        let server_id = Uuid::new_v4();
        let st = state_with(server_id);
        // root always has the info file only
        let entries = st.list_entries("/").unwrap();
        assert_eq!(entries, vec![(format!("info-{}.bin", server_id.as_simple()), false)]);

        let client = Uuid::new_v4();
        let svc = Uuid::new_v4();
        let raw = encrypted_index(&server_id, &client, &[svc]);
        st.register_index(client, &raw).unwrap();
        let svc_part = uuid_part(&svc, 8);
        // channel dirs appear only for published services
        st.ensure_transfer(&svc_part, "12345678", None);
        let entries = st.list_entries("/").unwrap();
        assert!(entries.contains(&(client.as_simple().to_string(), true)));
        assert!(entries.contains(&(format!("{}-a12345678", svc_part), true)));
        assert!(entries.contains(&(format!("{}-b12345678", svc_part), true)));

        // unpublished service → hidden from listings
        st.ensure_transfer("ffffffff", "aaaaaaaa", None);
        let entries = st.list_entries("/").unwrap();
        assert!(!entries.iter().any(|(n, _)| n.starts_with("ffffffff")));
    }

    #[tokio::test]
    async fn test_channel_direction_and_info_files() {
        let server_id = Uuid::new_v4();
        let st = Arc::new(state_with(server_id));
        let dir = "/deadbeef-a12345678/";
        // put framed data into the read channel, then stream it back out (each chunk followed by a checksum)
        let mut input = Vec::new();
        write_frame(&mut input, b"hello tunnel");
        write_frame(&mut input, b"second frame");
        let n = st.put_bytes(&format!("{}stream.dat", dir), &mut Cursor::new(input)).await.unwrap();
        assert_eq!(n, 16 + 16);
        let mut reader = st.open_stream(&format!("{}stream.dat", dir)).await.unwrap();
        for expected in [&b"hello tunnel"[..], &b"second frame"[..]] {
            // Channel chunks carry the wire format [u32_le len][payload] followed by a checksum.
            let mut pre = [0u8; 4];
            reader.read_exact(&mut pre).await.unwrap();
            assert_eq!(u32::from_le_bytes(pre) as usize, expected.len());
            let mut out = vec![0u8; expected.len()];
            reader.read_exact(&mut out).await.unwrap();
            assert_eq!(&out, expected);
            let mut cks = [0u8; listing::CHECKSUM_LEN];
            reader.read_exact(&mut cks).await.unwrap();
        }

        // info files are stored and retrievable per name
        let mut cur = Cursor::new(b"half".to_vec());
        st.put_bytes(&format!("{}info-client.bin", dir), &mut cur).await.unwrap();
        assert_eq!(st.get_stored(&format!("{}info-client.bin", dir)).unwrap(), Bytes::from_static(b"half"));

        // DELE of an info file destroys the transfer: later puts fail with 450
        st.del_path(&format!("{}info-client.bin", dir)).unwrap();
        let mut cur = Cursor::new(b"x".to_vec());
        assert!(st.put_bytes(&format!("{}stream.dat", dir), &mut cur).await.is_err());
    }

    #[tokio::test]
    async fn test_indexed_data_path_roundtrip() {
        let st = Arc::new(state_with(Uuid::new_v4()));
        // TCP-style fixed index level: frames flow through the (svc, tfr, Some(0)) entry.
        let path = channel_data_path("/deadbeef-a12345678/", 0, "stream.dat");
        let mut input = Vec::new();
        write_frame(&mut input, b"indexed frame");
        st.put_bytes(&path, &mut Cursor::new(input)).await.unwrap();
        let mut reader = st.open_stream(&path).await.unwrap();
        let mut pre = [0u8; 4];
        reader.read_exact(&mut pre).await.unwrap();
        assert_eq!(u32::from_le_bytes(pre) as usize, 13);
        let mut out = vec![0u8; 13];
        reader.read_exact(&mut out).await.unwrap();
        assert_eq!(&out, b"indexed frame");
    }

    #[test]
    fn test_dele_info_closes_indexed_entries() {
        let st = state_with(Uuid::new_v4());
        // Indexed data entries belong to the same transfer as the root info entry.
        st.ensure_transfer("deadbeef", "12345678", None);
        st.ensure_transfer("deadbeef", "12345678", Some(0));
        st.ensure_transfer("cafebabe", "11111111", None);
        st.del_path("/deadbeef-a12345678/info-client.bin").unwrap();
        let inner = st.inner.read().unwrap();
        assert!(inner.transfers.get(&("deadbeef".to_string(), "12345678".to_string(), None)).unwrap().closed);
        assert!(inner.transfers.get(&("deadbeef".to_string(), "12345678".to_string(), Some(0))).unwrap().closed);
        // A different transfer pair is untouched.
        assert!(!inner.transfers.get(&("cafebabe".to_string(), "11111111".to_string(), None)).unwrap().closed);
    }

    #[tokio::test]
    async fn test_put_frames_truncated_errors() {
        let st = Arc::new(state_with(Uuid::new_v4()));
        let dir = "/deadbeef-a12345678/";
        // valid frame followed by a truncated body → transient error
        let mut input = Vec::new();
        write_frame(&mut input, b"ok");
        input.extend_from_slice(&5u32.to_le_bytes()); // length prefix promises 5 bytes
        input.extend_from_slice(b"ab");               // only 2 arrive → truncated
        assert!(st.put_bytes(&format!("{}stream.dat", dir), &mut Cursor::new(input)).await.is_err());
    }

    #[tokio::test]
    async fn test_put_frames_empty_stream_ok() {
        let st = Arc::new(state_with(Uuid::new_v4()));
        let dir = "/deadbeef-a12345678/";
        // immediate EOF: nothing to parse, zero bytes stored
        let n = st.put_bytes(&format!("{}stream.dat", dir), &mut Cursor::new(Vec::new())).await.unwrap();
        assert_eq!(n, 0);
    }

    #[tokio::test]
    async fn test_put_frames_oversize_length_rejected() {
        let st = Arc::new(state_with(Uuid::new_v4()));
        let dir = "/deadbeef-a12345678/";
        // garbage length prefix beyond the sanity bound → transient error, no allocation blowup
        let mut input = Vec::new();
        input.extend_from_slice(&((MAX_FRAME_LEN + 1) as u32).to_le_bytes());
        assert!(st.put_bytes(&format!("{}stream.dat", dir), &mut Cursor::new(input)).await.is_err());
    }

    #[test]
    fn test_listing_shrinks_after_channel_deleted() {
        let server_id = Uuid::new_v4();
        let st = state_with(server_id);
        let client = Uuid::new_v4();
        let svc = Uuid::new_v4();
        let raw = encrypted_index(&server_id, &client, &[svc]);
        st.register_index(client, &raw).unwrap();
        let svc_part = uuid_part(&svc, 8);
        st.ensure_transfer(&svc_part, "12345678", None);
        let entries = st.list_entries("/").unwrap();
        assert!(entries.contains(&(format!("{}-a12345678", svc_part), true)));
        let cks_before = st.listing_checksum();

        // DELE of an info file closes the transfer: dirs disappear from the listing and the checksum changes.
        st.del_path(&format!("/{}-a12345678/info-client.bin", svc_part)).unwrap();
        let entries = st.list_entries("/").unwrap();
        assert!(!entries.iter().any(|(n, _)| n.starts_with(&svc_part)));
        assert_ne!(cks_before, st.listing_checksum());
    }

    #[tokio::test]
    async fn test_open_stream_restores_rx_after_forwarder_death() {
        let st = Arc::new(state_with(Uuid::new_v4()));
        let dir = "/deadbeef-a12345678/";
        // Buffer two frames; the forwarding task takes the first and dies writing it once the reader is dropped.
        let mut input = Vec::new();
        write_frame(&mut input, b"first");
        write_frame(&mut input, b"second");
        st.put_bytes(&format!("{}stream.dat", dir), &mut Cursor::new(input)).await.unwrap();
        let reader = st.open_stream(&format!("{}stream.dat", dir)).await.unwrap();
        drop(reader);
        // Wait for the forwarding task to restore rx instead of racing it.
        let restored = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                let taken = {
                    let inner = st.inner.read().unwrap();
                    let entry = inner.transfers.get(&("deadbeef".to_string(), "12345678".to_string(), None)).unwrap();
                    entry.slot(ChannelDirection::Read).rx.lock().unwrap().is_some()
                };
                if taken { break; }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        }).await;
        assert!(restored.is_ok(), "rx was not restored after forwarder death");

        // Re-open must succeed (no "channel busy") and deliver the frame still buffered in the channel.
        let mut reader2 = st.open_stream(&format!("{}stream.dat", dir)).await.unwrap();
        let mut pre = [0u8; 4];
        reader2.read_exact(&mut pre).await.unwrap();
        assert_eq!(u32::from_le_bytes(pre) as usize, 6);
        let mut out = vec![0u8; 6];
        reader2.read_exact(&mut out).await.unwrap();
        assert_eq!(&out, b"second");
    }

    #[tokio::test]
    async fn test_open_stream_refreshes_idle_during_slow_delivery() {
        let st = Arc::new(state_with(Uuid::new_v4()));
        let dir = "/deadbeef-a12345678/";
        // Buffer more frames than TOUCH_EVERY_FRAMES so the forwarder must touch mid-stream.
        let mut input = Vec::new();
        for i in 0..(TOUCH_EVERY_FRAMES + 4) {
            write_frame(&mut input, &format!("chunk-{}", i).into_bytes());
        }
        st.put_bytes(&format!("{}stream.dat", dir), &mut Cursor::new(input)).await.unwrap();
        let mut reader = st.open_stream(&format!("{}stream.dat", dir)).await.unwrap();
        // Simulate a long-running transfer whose idle timestamp went stale.
        {
            let mut inner = st.inner.write().unwrap();
            inner.transfers.get_mut(&("deadbeef".to_string(), "12345678".to_string(), None)).unwrap().last =
                Instant::now() - IDLE_LIMIT - Duration::from_secs(1);
        }
        // The forwarder drains the buffered chunks on its own; wait for it to refresh `last`.
        let refreshed = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                let fresh = {
                    let inner = st.inner.read().unwrap();
                    let entry = inner.transfers.get(&("deadbeef".to_string(), "12345678".to_string(), None)).unwrap();
                    Instant::now().duration_since(entry.last) < IDLE_LIMIT / 2
                };
                if fresh { break; }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        }).await;
        assert!(refreshed.is_ok(), "idle timestamp was not refreshed during delivery");
        // With a fresh timestamp the sweep must keep the transfer alive.
        st.sweep();
        let inner = st.inner.read().unwrap();
        assert!(!inner.transfers.get(&("deadbeef".to_string(), "12345678".to_string(), None)).unwrap().closed);
        // Drain one chunk so the reader stays valid until the end of the test.
        let mut pre = [0u8; 4];
        tokio::time::timeout(Duration::from_secs(5), reader.read_exact(&mut pre)).await.unwrap().unwrap();
    }

    #[test]
    fn test_sweep_closes_idle_transfers() {
        let server_id = Uuid::new_v4();
        let st = state_with(server_id);
        st.ensure_transfer("deadbeef", "12345678", None);
        // force idle expiry by rewinding `last`
        {
            let mut inner = st.inner.write().unwrap();
            inner.transfers.get_mut(&("deadbeef".to_string(), "12345678".to_string(), None)).unwrap().last =
                Instant::now() - IDLE_LIMIT - Duration::from_secs(1);
        }
        st.sweep();
        let inner = st.inner.read().unwrap();
        assert!(inner.transfers.values().all(|entry| entry.closed));
        assert_eq!(st.transfers_closed.load(Ordering::Relaxed), 1);
    }

    #[tokio::test]
    async fn test_stat_counters_track_traffic_and_transfers() {
        let st = Arc::new(state_with(Uuid::new_v4()));
        let dir = "/deadbeef-a12345678/";
        // STOR frames count as incoming bytes (wire format includes the 4-byte prefix).
        let mut input = Vec::new();
        write_frame(&mut input, b"hello");
        st.put_bytes(&format!("{}stream.dat", dir), &mut Cursor::new(input)).await.unwrap();
        assert_eq!(st.bytes_in.load(Ordering::Relaxed), 9);

        // RETR forwarding counts the same chunk as outgoing bytes.
        let mut reader = st.open_stream(&format!("{}stream.dat", dir)).await.unwrap();
        let mut pre = [0u8; 4];
        reader.read_exact(&mut pre).await.unwrap();
        assert_eq!(u32::from_le_bytes(pre) as usize, 5);
        let mut out = vec![0u8; 5];
        reader.read_exact(&mut out).await.unwrap();
        assert_eq!(&out, b"hello");
        // The forwarder accounts the chunk after the write completes: wait for it.
        let counted = tokio::time::timeout(Duration::from_secs(5), async {
            while st.bytes_out.load(Ordering::Relaxed) == 0 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        }).await;
        assert!(counted.is_ok(), "bytes_out was not accounted");
        assert_eq!(st.bytes_out.load(Ordering::Relaxed), 9);

        // Transfer creation and DELE-driven close are counted.
        st.ensure_transfer("cafebabe", "11111111", None);
        assert_eq!(st.transfers_created.load(Ordering::Relaxed), 2);
        st.del_path(&format!("{}info-client.bin", dir)).unwrap();
        assert_eq!(st.transfers_closed.load(Ordering::Relaxed), 1);

        // Flush pushes deltas into the global stats and resets the counters.
        st.flush_stats().await;
        assert_eq!(st.bytes_in.load(Ordering::Relaxed), 0);
        assert_eq!(st.bytes_out.load(Ordering::Relaxed), 0);
        assert_eq!(st.transfers_created.load(Ordering::Relaxed), 0);
        assert_eq!(st.transfers_closed.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn test_sweep_removes_stale_clients() {
        let server_id = Uuid::new_v4();
        let st = state_with(server_id);
        let client = Uuid::new_v4();
        let raw = encrypted_index(&server_id, &client, &[Uuid::new_v4()]);
        st.register_index(client, &raw).unwrap();

        // A record silent beyond CLIENT_STALE_LIMIT is swept.
        {
            let mut inner = st.inner.write().unwrap();
            inner.clients.get_mut(&client).unwrap().updated =
                Instant::now() - CLIENT_STALE_LIMIT - Duration::from_secs(1);
        }
        st.sweep();
        assert!(st.inner.read().unwrap().clients.is_empty());

        // Re-publishing re-registers the client and it survives the next sweep.
        st.register_index(client, &raw).unwrap();
        st.sweep();
        assert_eq!(st.inner.read().unwrap().clients.len(), 1);
    }

    #[tokio::test]
    async fn test_state_metrics_track_sizes_and_clear_after_sweep() {
        let server_id = Uuid::new_v4();
        let st = Arc::new(state_with(server_id));
        let client = Uuid::new_v4();
        let raw = encrypted_index(&server_id, &client, &[Uuid::new_v4()]);
        st.register_index(client, &raw).unwrap();
        st.ensure_transfer("deadbeef", "12345678", None);

        st.push_state_metrics().await;
        assert_eq!(get_metric(STAT_KEY_CLIENTS).await, 1);
        assert_eq!(get_metric(STAT_KEY_TRANSFERS_OPEN).await, 1);
        assert_eq!(get_metric(STAT_KEY_TRANSFERS_TOMBSTONES).await, 0);

        // DELE closes the transfer: it becomes a tombstone.
        st.del_path("/deadbeef-a12345678/info-client.bin").unwrap();
        st.push_state_metrics().await;
        assert_eq!(get_metric(STAT_KEY_TRANSFERS_OPEN).await, 0);
        assert_eq!(get_metric(STAT_KEY_TRANSFERS_TOMBSTONES).await, 1);

        // Rewound past the limits: one sweep removes everything and metrics return to zero.
        {
            let mut inner = st.inner.write().unwrap();
            inner.clients.get_mut(&client).unwrap().updated =
                Instant::now() - CLIENT_STALE_LIMIT - Duration::from_secs(1);
            inner.transfers.get_mut(&("deadbeef".to_string(), "12345678".to_string(), None)).unwrap().closed_at =
                Some(Instant::now() - TOMBSTONE_LIMIT - Duration::from_secs(1));
        }
        st.sweep();
        st.push_state_metrics().await;
        assert_eq!(get_metric(STAT_KEY_CLIENTS).await, 0);
        assert_eq!(get_metric(STAT_KEY_TRANSFERS_OPEN).await, 0);
        assert_eq!(get_metric(STAT_KEY_TRANSFERS_TOMBSTONES).await, 0);
    }
}