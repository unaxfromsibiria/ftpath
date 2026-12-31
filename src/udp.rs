//! UDP front-end: datagram peers bridged onto FTP channels with the same framing, encryption and cleanup as TCP.

use bytes::{Bytes, BytesMut};
use log::{debug, error, info, warn};
use std::collections::{HashMap, VecDeque};
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::Mutex as StdMutex;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket, lookup_host};
use tokio::sync::{mpsc, watch};
use tokio::sync::mpsc::error::TryRecvError;
use tokio::time::{Duration, Instant, interval, sleep, sleep_until};
use uuid::Uuid;

use crate::client::{
    CHANNEL_READ_CHUNK, CHANNEL_READ_RETRY_DELAY, ConnStats, ListingWatch, cleanup_channels, connect_ftp,
    flush_stats, handshake_initiator, handshake_target, reconnect_ftp, take_frame_with_checksum, write_framed, write_quit_frame
};
use crate::crypto::{DataHandler, DataHandlerSettings, DataMessageError};
use crate::fake_names::data_name;
use crate::ftp_client::{FtpClient, is_transfer_ok};
use crate::paths::{ChannelDirection, channel_data_path, channel_dir, parse_channel_dir};
use crate::settings::{Settings, code_name, fast_name};
use crate::stat::{add_connection, add_error, lost_connection};

/// Maximum datagram size; UDP payloads never exceed this.
const MAX_DATAGRAM: usize = 65535;
/// Inbound datagram queue depth per peer session before packets start dropping.
const SESSION_QUEUE: usize = 64;

/// Listen for UDP datagrams and bridge each peer to its own FTP channel session.
pub(crate) async fn run_udp_listener(
    socket: UdpSocket,
    service_name: String,
    settings: Arc<Settings>,
    listing: ListingWatch,
    mut shutdown: watch::Receiver<bool>,
) {
    // Per-peer inbound queues; the listener demuxes datagrams by source address.
    let peers: Arc<StdMutex<HashMap<SocketAddr, mpsc::Sender<Bytes>>>> = Arc::new(StdMutex::new(HashMap::new()));
    // UdpSocket is not Clone in tokio: share one handle between the listener and sessions.
    let socket = Arc::new(socket);
    let mut buf = vec![0u8; MAX_DATAGRAM];
    loop {
        tokio::select! {
            _ = shutdown.changed() => break,
            r = socket.recv_from(&mut buf) => match r {
                Ok((n, peer)) => {
                    let data = Bytes::copy_from_slice(&buf[..n]);
                    let existing = peers.lock().unwrap().get(&peer).cloned();
                    match existing {
                        Some(tx) => {
                            if tx.try_send(data).is_err() {
                                debug!("UDP queue full for {}, dropping datagram", peer);
                            }
                        },
                        None => {
                            let (tx, rx) = mpsc::channel(SESSION_QUEUE);
                            peers.lock().unwrap().insert(peer, tx.clone());
                            let s = Arc::clone(&settings);
                            let name = service_name.clone();
                            let lw = listing.clone();
                            let rx2 = shutdown.clone();
                            let p = Arc::clone(&peers);
                            let sock = Arc::clone(&socket);
                            tokio::spawn(async move {
                                // Hand the first datagram to the new session before it starts.
                                if tx.try_send(data).is_err() {
                                    debug!("UDP queue full for {}, dropping first datagram", peer);
                                }
                                let res = initiator_session(sock, peer, name, s, lw, rx2, rx).await;
                                p.lock().unwrap().remove(&peer);
                                if let Err(err) = res {
                                    error!("UDP session for {} failed: {}", peer, err);
                                }
                            });
                        },
                    }
                },
                Err(err) => { error!("UDP recv failed: {}", err); break; }
            }
        }
    }
}

/// Set up one initiator UDP session for a peer and run it until teardown.
async fn initiator_session(
    socket: Arc<UdpSocket>,
    peer: SocketAddr,
    service_name: String,
    settings: Arc<Settings>,
    listing: ListingWatch,
    shutdown: watch::Receiver<bool>,
    rx: mpsc::Receiver<Bytes>,
) -> Result<(), String> {
    let service = code_name(&service_name);
    let transfer = fast_name();
    // Initiator STORs peer datagrams into 'b' and RETRs replies from 'a'.
    let write_dir = channel_dir(&service, &transfer, ChannelDirection::Write);
    let read_dir = channel_dir(&service, &transfer, ChannelDirection::Read);

    let mut ftp_a = match connect_ftp(&settings).await {
        Ok(c) => c,
        Err(err) => { add_error(&service_name).await; return Err(format!("FTP connect failed: {}", err)); },
    };
    let mut ftp_b = match connect_ftp(&settings).await {
        Ok(c) => c,
        Err(err) => { add_error(&service_name).await; return Err(format!("FTP connect failed: {}", err)); },
    };

    add_connection(&service_name).await;

    let main_handler = DataHandlerSettings::new(settings.as_ref());
    let own_pool = settings.effective_pool_size();
    let (session_key, peer_pool) = match handshake_initiator(&mut ftp_a, &mut ftp_b, &read_dir, &main_handler, &service, own_pool as u8).await {
        Ok(v) => v,
        Err(msg) => {
            error!("UDP initiator handshake failed: {}", msg);
            cleanup_channels(&mut ftp_a, &[&read_dir]).await;
            add_error(&service_name).await;
            lost_connection(&service_name).await;
            return Err(msg);
        },
    };
    let session_handler = main_handler.with_session_key(&session_key);
    let pool = agree_pool_size(own_pool, peer_pool);

    info!("UDP session for service '{}' peer {} transfer {} pool {}", service_name, peer, transfer, pool);
    udp_session(
        settings, service_name, ftp_a, ftp_b, write_dir, read_dir, session_handler, service,
        peer, socket, rx, Arc::new(ConnStats::default()), listing, shutdown, pool,
    ).await?;
    Ok(())
}

/// Handle one detected UDP target channel: bind an ephemeral socket toward the target app, handshake as responder, bridge datagrams.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn handle_udp_target_connection(
    settings: Arc<Settings>,
    service_name: String,
    svc_part: String,
    tfr_part: String,
    listing: ListingWatch,
    shutdown: watch::Receiver<bool>,
) {
    let service = code_name(&service_name);
    let read_dir = format!("/{}-a{}/", svc_part, tfr_part);
    let write_dir = format!("/{}-b{}/", svc_part, tfr_part);

    // Target address: deterministic first entry of the service's UDP target map.
    let addr: (String, u16) = match settings.udp_targets.get(&service_name) {
        Some(map) if !map.is_empty() => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            let host = keys[0].clone();
            (host.clone(), map[host.as_str()])
        },
        _ => {
            error!("No UDP target address for service '{}'", service_name);
            add_error(&service_name).await;
            return;
        },
    };
    // Resolve once: the session sends replies to this exact socket address.
    let app_addr = match lookup_host((addr.0.as_str(), addr.1)).await.ok().and_then(|mut it| it.next()) {
        Some(a) => a,
        None => { error!("UDP target '{}' unresolvable at {}:{}", service_name, addr.0, addr.1); add_error(&service_name).await; return; }
    };

    // Ephemeral socket toward the target app; family follows the resolved address.
    let bind_host = if app_addr.is_ipv4() { "0.0.0.0" } else { "::" };
    let socket = match UdpSocket::bind((bind_host, 0)).await {
        Ok(s) => Arc::new(s),
        Err(err) => { error!("UDP target bind for '{}' failed: {}", service_name, err); add_error(&service_name).await; return; }
    };

    let mut ftp_a = match connect_ftp(&settings).await {
        Ok(c) => c,
        Err(err) => { error!("FTP connect failed: {}", err); add_error(&service_name).await; return; }
    };
    let mut ftp_b = match connect_ftp(&settings).await {
        Ok(c) => c,
        Err(err) => { error!("FTP connect failed: {}", err); add_error(&service_name).await; return; }
    };

    add_connection(&service_name).await;

    let main_handler = DataHandlerSettings::new(settings.as_ref());
    let own_pool = settings.effective_pool_size();
    let (session_key, peer_pool) = match handshake_target(&mut ftp_a, &mut ftp_b, &read_dir, &main_handler, &service, own_pool as u8).await {
        Ok(v) => v,
        Err(msg) => {
            error!("UDP target handshake failed: {}", msg);
            cleanup_channels(&mut ftp_a, &[&read_dir]).await;
            add_error(&service_name).await;
            lost_connection(&service_name).await;
            return;
        },
    };
    let session_handler = main_handler.with_session_key(&session_key);
    let pool = agree_pool_size(own_pool, peer_pool);

    // Forwarder feeds app datagrams into the session; it ends when the session drops its receiver.
    let (tx, rx) = mpsc::channel(SESSION_QUEUE);
    tokio::spawn(udp_forward(Arc::clone(&socket), tx, shutdown.clone()));

    info!("UDP target channel for service '{}' transfer {} peer {} pool {}", service_name, tfr_part, app_addr, pool);
    // Target STORs app datagrams into 'a' and RETRs replies from 'b'.
    if let Err(msg) = udp_session(
        settings, service_name, ftp_a, ftp_b, read_dir, write_dir, session_handler, service,
        app_addr, socket, rx, Arc::new(ConnStats::default()), listing, shutdown, pool,
    ).await {
        error!("UDP target session failed: {}", msg);
    }
}

/// Agree on the channel pool size with the peer: both sides use the smaller advertised value (0 means unset).
fn agree_pool_size(own: usize, peer: u8) -> usize {
    if peer == 0 || peer as usize == own {
        return own;
    }
    warn!("UDP channel pool mismatch: own {} vs peer {}, using {}", own, peer, own.min(peer as usize));
    own.min(peer as usize)
}

/// Relay datagrams from the socket into the session queue until shutdown or receiver drop.
async fn udp_forward(socket: Arc<UdpSocket>, tx: mpsc::Sender<Bytes>, mut shutdown: watch::Receiver<bool>) {
    let mut buf = vec![0u8; MAX_DATAGRAM];
    loop {
        tokio::select! {
            _ = shutdown.changed() => break,
            r = socket.recv_from(&mut buf) => match r {
                Ok((n, _)) => {
                    if tx.send(Bytes::copy_from_slice(&buf[..n])).await.is_err() {
                        break; // session gone
                    }
                },
                Err(err) => { debug!("UDP forward recv failed: {}", err); break; }
            },
        }
    }
}

/// Command from the session loop to one pool member worker.
enum Ctrl {
    /// Outbound datagram for this member's STOR channel.
    Data(Bytes),
    /// Idle timeout: write the quit marker, close and drain the STOR stream, then exit.
    QuitNow,
}

/// Event from a pool member worker to the session loop.
enum Inbound {
    /// Decrypted datagram ready for delivery to the peer socket.
    Data(Bytes),
    /// Peer quit marker seen on this member's channel: tear down everything.
    Quit,
    /// Fatal session error (key mismatch): tear down without reconnecting.
    Fatal,
}

/// Open this member's long-lived STOR stream, reconnecting its control connection on failure; None means shut down.
async fn open_member_stor(
    stor_conn: &mut FtpClient, settings: &Settings, stats: &ConnStats, shutdown: &mut watch::Receiver<bool>, path: &str,
) -> Option<TcpStream> {
    loop {
        tokio::select! {
            _ = shutdown.changed() => return None,
            r = stor_conn.open_stor_stream(path) => match r {
                Ok(s) => return Some(s),
                Err(err) => {
                    warn!("UDP write channel open failed: {}", err);
                    stats.add_err(1);
                    match reconnect_ftp(settings, shutdown).await {
                        Ok(c) => *stor_conn = c,
                        Err(()) => return None,
                    }
                },
            },
        }
    }
}

/// Frame and write one outbound datagram into this member's STOR stream; on failure reconnect and re-open it. False means shut down.
#[allow(clippy::too_many_arguments)]
async fn write_datagram(
    stor_conn: &mut FtpClient,
    stor_stream: &mut TcpStream,
    settings: &Settings,
    stats: &ConnStats,
    shutdown: &mut watch::Receiver<bool>,
    handler: &DataHandlerSettings,
    service: &Uuid,
    stor_path: &str,
    data: &[u8],
) -> bool {
    let msg = match handler.make_data_message(data, service) {
        Ok(msg) => msg,
        Err(err) => {
            error!("UDP frame encryption failed: {}", err);
            stats.add_err(1);
            return false;
        },
    };
    let mut framed = BytesMut::new();
    write_framed(&mut framed, &msg);
    if stor_stream.write_all(&framed).await.is_ok() {
        return true;
    }
    // Session loss is temporary: re-open this member's STOR and drop the datagram, mirroring the old restart semantics.
    warn!("UDP write channel store failed");
    stats.add_err(1);
    match reconnect_ftp(settings, shutdown).await {
        Ok(c) => *stor_conn = c,
        Err(()) => return false,
    }
    match open_member_stor(stor_conn, settings, stats, shutdown, stor_path).await {
        Some(s) => {
            *stor_stream = s;
            true
        },
        None => false,
    }
}

/// Write the quit marker into this member's STOR stream, close it and drain the completion reply (bounded).
async fn quit_member(stor_conn: &mut FtpClient, stor_stream: &mut TcpStream, handler: &DataHandlerSettings, service: &Uuid) {
    write_quit_frame(stor_stream, handler, service).await;
    let _ = stor_stream.shutdown().await;
    match tokio::time::timeout(Duration::from_secs(2), stor_conn.drain_reply()).await {
        Ok(Ok(reply)) if !is_transfer_ok(&reply) => debug!("UDP write channel closed by server: {}", reply),
        _ => {},
    }
}

/// One pool member for the whole session: owns its STOR and RETR control connections (libunftp serializes transfers per control connection), cycles the RETR stream on EOF/error and self-heals both sides.
#[allow(clippy::too_many_arguments)]
async fn pool_member(
    mut stor_conn: FtpClient,
    mut retr_conn: FtpClient,
    settings: Arc<Settings>,
    handler: DataHandlerSettings,
    service: Uuid,
    stats: Arc<ConnStats>,
    listing: ListingWatch,
    stor_path: String,
    retr_path: String,
    mut shutdown: watch::Receiver<bool>,
    mut ctrl_rx: mpsc::Receiver<Ctrl>,
    in_tx: mpsc::Sender<Inbound>,
) {
    let mut stor_stream = match open_member_stor(&mut stor_conn, &settings, &stats, &mut shutdown, &stor_path).await {
        Some(s) => s,
        None => return,
    };
    // RETR cycle: every stream ends at a clean EOF or an error; both paths re-open on this member's own connection.
    'cycle: loop {
        let mut pending: VecDeque<Bytes> = VecDeque::new();
        let mut retr_stream = loop {
            // Control messages are polled without blocking: cancelling an in-flight open would leave its FTP replies unread and desync the connection.
            loop {
                match ctrl_rx.try_recv() {
                    Ok(Ctrl::Data(d)) => pending.push_back(d), // flushed once the stream is open
                    Ok(Ctrl::QuitNow) => {
                        quit_member(&mut stor_conn, &mut stor_stream, &handler, &service).await;
                        return;
                    }
                    Err(TryRecvError::Empty) => break,
                    Err(_) => return, // senders gone: session ended
                }
            }
            tokio::select! {
                _ = shutdown.changed() => return,
                r = retr_conn.open_retr_stream(&retr_path) => match r {
                    Ok(s) => break s,
                    Err(err) if err.is_not_found() => {
                        // Wait out the retry delay; nothing is in flight, so interrupting on shutdown is safe.
                        tokio::select! {
                            _ = sleep(CHANNEL_READ_RETRY_DELAY) => {},
                            _ = shutdown.changed() => return,
                        }
                    },
                    Err(err) => {
                        warn!("UDP read channel open failed: {}", err);
                        stats.add_err(1);
                        match reconnect_ftp(&settings, &mut shutdown).await {
                            Ok(c) => retr_conn = c,
                            Err(()) => return,
                        }
                    },
                },
            }
        };
        while let Some(d) = pending.pop_front() {
            if !write_datagram(&mut stor_conn, &mut stor_stream, &settings, &stats, &mut shutdown, &handler, &service, &stor_path, &d).await { return; }
            stats.add_out(d.len());
        }
        let mut acc = BytesMut::new();
        let mut buf = vec![0u8; CHANNEL_READ_CHUNK];
        'read: loop {
            tokio::select! {
                _ = shutdown.changed() => return,
                c = ctrl_rx.recv() => match c {
                    None => return,
                    Some(Ctrl::QuitNow) => {
                        quit_member(&mut stor_conn, &mut stor_stream, &handler, &service).await;
                        return;
                    }
                    Some(Ctrl::Data(d)) => {
                        if !write_datagram(&mut stor_conn, &mut stor_stream, &settings, &stats, &mut shutdown, &handler, &service, &stor_path, &d).await {
                            return;
                        }
                        stats.add_out(d.len());
                    },
                },
                r = retr_stream.read(&mut buf) => match r {
                    Ok(0) => {
                        break 'read // clean EOF: classify the completion reply below
                    },
                    Ok(n) => {
                        acc.extend_from_slice(&buf[..n])
                    },
                    Err(err) => {
                        warn!("UDP read channel failed: {}", err);
                        stats.add_err(1);
                        match reconnect_ftp(&settings, &mut shutdown).await {
                            Ok(c) => retr_conn = c,
                            Err(()) => return,
                        }
                        continue 'cycle;
                    },
                },
            }
            while let Some((frame, cks)) = take_frame_with_checksum(&mut acc) {
                match handler.load_data_message(&frame) {
                    Ok(msg) => {
                        if msg.is_quit() {
                            let _ = in_tx.send(Inbound::Quit).await;
                            return;
                        }
                        stats.add_in(msg.data.len());
                        // Session gone: stop reading; the streams drop with this task.
                        if in_tx.send(Inbound::Data(msg.data)).await.is_err() {
                            return;
                        }
                    },
                    Err(DataMessageError::BadPayload) => {
                        error!("UDP session key mismatch");
                        let _ = in_tx.send(Inbound::Fatal).await;
                        return;
                    },
                    Err(err) => {
                        warn!("UDP channel frame error: {}", err);
                        stats.add_err(1);
                    }
                }
                listing.observe(cks);
            }
        }
        // Clean EOF on this member's RETR: an ok completion reply means re-open shortly, anything else reconnects first.
        if !matches!(retr_conn.drain_reply().await, Ok(reply) if is_transfer_ok(&reply)) {
            error!("UDP read channel closed by server");
            stats.add_err(1);
            match reconnect_ftp(&settings, &mut shutdown).await {
                Ok(c) => retr_conn = c,
                Err(()) => return,
            }
        } else {
            sleep(CHANNEL_READ_RETRY_DELAY).await;
        }
    }
}

/// Bridge one UDP peer to its FTP channel pool until idle timeout, quit marker or shutdown.
#[allow(clippy::too_many_arguments)]
async fn udp_session(
    settings: Arc<Settings>,
    service_name: String,
    ftp_a: FtpClient,
    ftp_b: FtpClient,
    stor_dir: String,
    retr_dir: String,
    handler: DataHandlerSettings,
    service: Uuid,
    peer: SocketAddr,
    socket: Arc<UdpSocket>,
    mut rx: mpsc::Receiver<Bytes>,
    stats: Arc<ConnStats>,
    listing: ListingWatch,
    mut shutdown: watch::Receiver<bool>,
    pool: usize,
) -> Result<(), String> {
    // Derived fake file names; both dirs share the transfer, so one derivation covers both.
    let (svc, tfr, _) = parse_channel_dir(&stor_dir).expect("valid channel dir");
    let name = data_name(&svc, &tfr);
    // One data path per pool member under a two-hex-digit index level: /<channel dir>/<idx2>/<name>.
    let stor_paths: Vec<String> = (0..pool).map(|i| channel_data_path(&stor_dir, i as u8, &name)).collect();
    let retr_paths: Vec<String> = (0..pool).map(|i| channel_data_path(&retr_dir, i as u8, &name)).collect();

    // Member 0 reuses the handshake connections; every other member needs its own pair because libunftp serializes transfers per control connection.
    let mut stor_conns = vec![ftp_a];
    let mut retr_conns = vec![ftp_b];
    for _ in 1..pool {
        match connect_ftp(&settings).await {
            Ok(c) => stor_conns.push(c),
            Err(err) => {
                cleanup_channels(&mut stor_conns[0], &[&stor_dir, &retr_dir]).await;
                return Err(format!("FTP connect failed: {}", err));
            },
        }
        match connect_ftp(&settings).await {
            Ok(c) => retr_conns.push(c),
            Err(err) => {
                cleanup_channels(&mut stor_conns[0], &[&stor_dir, &retr_dir]).await;
                return Err(format!("FTP connect failed: {}", err));
            },
        }
    }

    // One command queue per member and one shared event channel back to this loop.
    let mut ctrl_txs = Vec::with_capacity(pool);
    let (in_tx, mut in_rx) = mpsc::channel(pool * SESSION_QUEUE);
    for (i, (sc, rc)) in stor_conns.into_iter().zip(retr_conns.into_iter()).enumerate() {
        let (ctrl_tx, ctrl_rx) = mpsc::channel(SESSION_QUEUE);
        ctrl_txs.push(ctrl_tx);
        let h = handler.clone();
        let st = Arc::clone(&stats);
        let lw = listing.clone();
        let tx2 = in_tx.clone();
        let sd = Arc::clone(&settings);
        let sh = shutdown.clone();
        tokio::spawn(pool_member(sc, rc, sd, h, service, st, lw, stor_paths[i].clone(), retr_paths[i].clone(), sh, ctrl_rx, tx2));
    }

    let idle_limit = settings.udp_idle_limit;
    // Deadline refreshed by real traffic only, so empty polls never keep a dead peer alive.
    let mut idle_deadline = Instant::now() + idle_limit;
    let mut stat_tick = interval(settings.stat_save_iter.max(Duration::from_secs(1)));
    // Carousel index of the next member for an outbound datagram.
    let mut next_idx = 0usize;
    loop {
        tokio::select! {
            _ = shutdown.changed() => break,
            _ = sleep_until(idle_deadline) => {
                // Channel vanished while idle: tell every member to send its quit marker before tearing down.
                info!("UDP idle timeout for {}, sending quit", peer);
                for tx in &ctrl_txs {
                    let _ = tx.send(Ctrl::QuitNow).await;
                }
                break;
            },
            _ = stat_tick.tick() => { flush_stats(&stats, &service_name).await; },
            d = rx.recv() => match d {
                Some(data) => {
                    if ctrl_txs[next_idx].try_send(Ctrl::Data(data)).is_err() {
                        debug!("UDP member queue full for {}, dropping datagram", peer);
                    } else {
                        next_idx = (next_idx + 1) % pool;
                        idle_deadline = Instant::now() + idle_limit;
                    }
                },
                None => break, // listener gone: no more inbound datagrams
            },
            ev = in_rx.recv() => match ev {
                Some(Inbound::Data(msg)) => {
                    if socket.send_to(&msg, peer).await.is_err() {
                        warn!("UDP send to {} failed", peer);
                        stats.add_err(1);
                        break;
                    }
                    idle_deadline = Instant::now() + idle_limit;
                },
                Some(Inbound::Quit) => {
                    info!("UDP peer quit marker received for {}", peer);
                    break;
                },
                Some(Inbound::Fatal) => { stats.add_err(1); break; },
                None => break, // all member workers gone: nothing can feed the peer anymore
            },
        }
    }
    // Workers exit when both senders drop: closed command queue and closed event channel.
    drop(ctrl_txs);
    drop(in_rx);
    // Common tail on every exit path, mirroring the TCP pumps' cleanup.
    // Best-effort channel cleanup on a fresh connection; a DELE destroys the whole transfer regardless of directory.
    match connect_ftp(&settings).await {
        Ok(mut c) => cleanup_channels(&mut c, &[&stor_dir, &retr_dir]).await,
        Err(err) => debug!("UDP session cleanup connect failed: {}", err),
    }
    lost_connection(&service_name).await;
    flush_stats(&stats, &service_name).await;
    info!("UDP session closed for service '{}' peer {}", service_name, peer);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_udp_forward_stops_on_shutdown() {
        let socket = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let (tx, mut rx) = mpsc::channel(SESSION_QUEUE);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let handle = tokio::spawn(udp_forward(Arc::clone(&socket), tx, shutdown_rx));
        shutdown_tx.send(true).unwrap();
        handle.await.unwrap();
        assert!(rx.try_recv().is_err()); // nothing was forwarded
    }

    #[tokio::test]
    async fn test_udp_forward_stops_on_receiver_drop() {
        let socket = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let (tx, rx) = mpsc::channel::<Bytes>(SESSION_QUEUE);
        let (_shutdown_tx, shutdown_rx) = watch::channel(false);
        let handle = tokio::spawn(udp_forward(Arc::clone(&socket), tx, shutdown_rx));
        drop(rx); // session gone: the next send fails and the forwarder exits
        // Give the forwarder a datagram to hit the closed receiver with.
        let sock2 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        sock2.send_to(b"probe", socket.local_addr().unwrap()).await.unwrap();
        tokio::time::timeout(Duration::from_secs(5), handle).await.expect("forwarder should exit").unwrap();
    }
}