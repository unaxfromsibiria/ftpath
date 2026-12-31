//! TCP front-end: local socket and target app pumps bridging traffic through encrypted FTP channels.

use bytes::BytesMut;
use log::{debug, error, info, warn};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::TcpStream;
use tokio::sync::watch;
use tokio::time::{Duration, interval, sleep};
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

/// Outcome of one local-socket read iteration in the STOR pump.
enum StorEnd {
    /// Local socket died (quit marker sent) or shutdown/cancel: tear down for good.
    Final,
    /// FTP session lost on write: reconnect and re-open within the window.
    Reconnect,
}

/// Pump local socket data into a channel directory via one long-lived STOR stream of framed messages.
#[allow(clippy::too_many_arguments)]
async fn pump_socket_to_channel(
    settings: Arc<Settings>,
    mut ftp: FtpClient,
    mut sock_read: OwnedReadHalf,
    handler: DataHandlerSettings,
    service: Uuid,
    store_dir: String,
    buffer_size: usize,
    stats: Arc<ConnStats>,
    cancel_tx: watch::Sender<bool>,
    mut shutdown: watch::Receiver<bool>,
    mut cancel_rx: watch::Receiver<bool>,
) {
    // Derived fake file name at the fixed "00" index level; same path shape as UDP pool members.
    let (svc, tfr, _) = parse_channel_dir(&store_dir).expect("valid channel dir");
    let path = channel_data_path(&store_dir, 0, &data_name(&svc, &tfr));
    'outer: loop {
        let mut stream = match ftp.open_stor_stream(&path).await {
            Ok(s) => s,
            Err(err) => {
                warn!("Write channel open failed: {}", err);
                stats.add_err(1);
                match reconnect_ftp(&settings, &mut shutdown).await {
                    Ok(client) => ftp = client,
                    Err(()) => break 'outer,
                }
                continue 'outer;
            },
        };
        let mut buf = vec![0u8; buffer_size];
        let end = loop {
            tokio::select! {
                _ = shutdown.changed() => break StorEnd::Final,
                _ = cancel_rx.changed() => break StorEnd::Final,
                result = sock_read.read(&mut buf) => match result {
                    Ok(0) => {
                        debug!("Source socket closed, sending quit marker");
                        write_quit_frame(&mut stream, &handler, &service).await;
                        break StorEnd::Final;
                    },
                    Ok(n) => {
                        let msg = match handler.make_data_message(&buf[..n], &service) {
                            Ok(msg) => msg,
                            Err(err) => {
                                error!("Frame encryption failed: {}", err);
                                stats.add_err(1);
                                break StorEnd::Final;
                            },
                        };
                        let mut framed = BytesMut::new();
                        write_framed(&mut framed, &msg);
                        if stream.write_all(&framed).await.is_err() {
                            // Session loss is temporary: re-open the STOR stream and continue with the next whole frame.
                            warn!("Write channel store failed");
                            stats.add_err(1);
                            break StorEnd::Reconnect;
                        }
                        stats.add_out(n);
                    },
                    Err(err) => {
                        debug!("Socket read error: {}", err);
                        write_quit_frame(&mut stream, &handler, &service).await;
                        break StorEnd::Final;
                    }
                }
            }
        };
        match end {
            StorEnd::Reconnect => {
                drop(stream); // dead data connection; the re-opened session starts fresh
                match reconnect_ftp(&settings, &mut shutdown).await {
                    Ok(client) => ftp = client,
                    Err(()) => break 'outer,
                }
            },
            StorEnd::Final => {
                // End the STOR stream and drain its completion reply so cleanup stays in sync.
                let _ = stream.shutdown().await;
                drop(stream);
                match ftp.drain_reply().await {
                    Ok(reply) if !is_transfer_ok(&reply) => { error!("Write channel closed by server: {}", reply); stats.add_err(1); },
                    Err(err) => debug!("Write channel drain failed: {}", err),
                    _ => {},
                }
                break 'outer;
            },
        }
    }
    // Signal the peer pump to stop, then best-effort cleanup (duplicate DELEs are harmless).
    let _ = cancel_tx.send(true);
    cleanup_channels(&mut ftp, &[&store_dir]).await;
}

/// Outcome of one streaming RETR session.
enum SessionEnd {
    /// Stream ended empty with an ok reply (no data yet): re-open shortly on the same connection.
    Retry,
    /// Session lost (read/open/drain failure): reconnect control and re-open within the window.
    Reconnect,
    /// Fatal: quit marker, local write error, shutdown or cancel.
    Stopped,
}

/// Open the RETR stream, retrying NotFound; Stopped on shutdown/cancel, Reconnect on other errors.
async fn open_retr_session(
    ftp: &mut FtpClient,
    path: &str,
    shutdown: &mut watch::Receiver<bool>,
    cancel_rx: &mut watch::Receiver<bool>,
) -> Result<TcpStream, SessionEnd> {
    loop {
        tokio::select! {
            _ = shutdown.changed() => return Err(SessionEnd::Stopped),
            _ = cancel_rx.changed() => return Err(SessionEnd::Stopped),
            r = ftp.open_retr_stream(path) => match r {
                Ok(s) => return Ok(s),
                // NotFound means the directory is not visible yet; other errors lose the session.
                Err(err) if err.is_not_found() => sleep(CHANNEL_READ_RETRY_DELAY).await,
                Err(err) => { warn!("Read channel open failed: {}", err); return Err(SessionEnd::Reconnect); },
            },
        }
    }
}

/// Pump channel data into a local socket via one long-running RETR, reassembling frames across chunks.
#[allow(clippy::too_many_arguments)]
async fn pump_channel_to_stream(
    settings: Arc<Settings>,
    mut ftp: FtpClient,
    mut out_write: OwnedWriteHalf,
    handler: DataHandlerSettings,
    fetch_dir: String,
    stats: Arc<ConnStats>,
    listing: ListingWatch,
    cancel_tx: watch::Sender<bool>,
    mut shutdown: watch::Receiver<bool>,
    mut cancel_rx: watch::Receiver<bool>,
) {
    // Derived fake file name at the fixed "00" index level; same path shape as UDP pool members.
    let (svc, tfr, _) = parse_channel_dir(&fetch_dir).expect("valid channel dir");
    let path = channel_data_path(&fetch_dir, 0, &data_name(&svc, &tfr));
    'outer: loop {
        let mut stream = match open_retr_session(&mut ftp, &path, &mut shutdown, &mut cancel_rx).await {
            Ok(s) => s,
            Err(SessionEnd::Stopped) => break 'outer,
            Err(_) => {
                stats.add_err(1);
                match reconnect_ftp(&settings, &mut shutdown).await {
                    Ok(client) => ftp = client,
                    Err(()) => break 'outer,
                }
                continue 'outer;
            },
        };
        let mut acc = BytesMut::new();
        let mut buf = vec![0u8; CHANNEL_READ_CHUNK];
        let outcome = loop {
            tokio::select! {
                _ = shutdown.changed() => break SessionEnd::Stopped,
                _ = cancel_rx.changed() => break SessionEnd::Stopped,
                r = stream.read(&mut buf) => match r {
                    Ok(0) => break SessionEnd::Retry, // empty stream: no data yet or channel closed
                    Ok(n) => acc.extend_from_slice(&buf[..n]),
                    Err(err) => { warn!("Read channel failed: {}", err); stats.add_err(1); break SessionEnd::Reconnect; },
                }
            }
            let mut stop = false;
            while let Some((frame, cks)) = take_frame_with_checksum(&mut acc) {
                match handler.load_data_message(&frame) {
                    Ok(msg) => {
                        if msg.is_quit() {
                            info!("Peer quit marker received, closing connection");
                            stop = true;
                            break;
                        }
                        stats.add_in(msg.data.len());
                        if out_write.write_all(&msg.data).await.is_err() {
                            stop = true;
                            break;
                        }
                    },
                    Err(DataMessageError::BadPayload) => {
                        error!("Session key mismatch");
                        stats.add_err(1);
                        stop = true;
                        break;
                    },
                    Err(err) => {
                        warn!("Channel frame error: {}", err);
                        stats.add_err(1);
                    }
                }
                listing.observe(cks);
            }
            if stop { break SessionEnd::Stopped; }
        };
        drop(stream);
        // Classify the completion reply: an ok one keeps waiting for data, any error loses the session.
        let outcome = match outcome {
            SessionEnd::Retry => {
                if matches!(ftp.drain_reply().await, Ok(reply) if is_transfer_ok(&reply)) {
                    SessionEnd::Retry
                } else {
                    error!("Read channel closed by server");
                    stats.add_err(1);
                    SessionEnd::Reconnect
                }
            },
            // A read error already logged; a fresh connection follows anyway, so skip the drain.
            other => other,
        };
        match outcome {
            SessionEnd::Retry => sleep(CHANNEL_READ_RETRY_DELAY).await, // loop re-opens the RETR
            SessionEnd::Reconnect => match reconnect_ftp(&settings, &mut shutdown).await {
                Ok(client) => ftp = client,
                Err(()) => break 'outer,
            },
            SessionEnd::Stopped => {
                // Keep the control stream in sync for the DELE cleanup below.
                let _ = ftp.drain_reply().await;
                break 'outer;
            },
        }
    }
    let _ = cancel_tx.send(true);
    cleanup_channels(&mut ftp, &[&fetch_dir]).await;
}

/// Run the two pumps for one connection and flush stats until both finish or shutdown hits.
async fn run_pumps(
    pump_out: tokio::task::JoinHandle<()>,
    pump_in: tokio::task::JoinHandle<()>,
    stats: Arc<ConnStats>,
    service_name: &str,
    stat_save_iter: Duration,
    mut shutdown: watch::Receiver<bool>,
) {
    let mut stat_tick = interval(stat_save_iter);
    let mut joined = Box::pin(async move {
        let _ = pump_out.await;
        let _ = pump_in.await;
    });
    loop {
        tokio::select! {
            _ = stat_tick.tick() => flush_stats(&stats, service_name).await,
            _ = shutdown.changed() => break,
            _ = &mut joined => break,
        }
    }
    // Final flush of whatever the pumps accumulated.
    flush_stats(&stats, service_name).await;
}

/// Handle a single local TCP connection (initiator side): create channels, handshake, forward traffic.
pub(crate) async fn handle_local_connection(
    socket: TcpStream,
    settings: Arc<Settings>,
    service_name: String,
    listing: ListingWatch,
    shutdown: watch::Receiver<bool>,
) {
    let service = code_name(&service_name);
    let transfer = fast_name();
    let read_dir = channel_dir(&service, &transfer, ChannelDirection::Read);
    let write_dir = channel_dir(&service, &transfer, ChannelDirection::Write);

    info!("Local connection for service '{}' transfer {}", service_name, transfer);

    // Two control connections keep the pumps from interleaving commands on one channel.
    let mut ftp_a = match connect_ftp(&settings).await {
        Ok(c) => c,
        Err(err) => { error!("FTP connect failed: {}", err); add_error(&service_name).await; return; },
    };
    let mut ftp_b = match connect_ftp(&settings).await {
        Ok(c) => c,
        Err(err) => { error!("FTP connect failed: {}", err); add_error(&service_name).await; return; },
    };

    add_connection(&service_name).await;

    let main_handler = DataHandlerSettings::new(settings.as_ref());
    // TCP keeps one data channel (byte order matters); the pool size is UDP-only.
    let session_key = match handshake_initiator(&mut ftp_a, &mut ftp_b, &read_dir, &main_handler, &service, 1).await {
        Ok((k, _)) => k,
        Err(msg) => {
            error!("Handshake failed: {}", msg);
            cleanup_channels(&mut ftp_a, &[&read_dir]).await;
            add_error(&service_name).await;
            lost_connection(&service_name).await;
            return;
        },
    };
    let session_handler = main_handler.with_session_key(&session_key);

    let (sock_read, sock_write) = socket.into_split();
    let stats = Arc::new(ConnStats::default());
    let (cancel_tx, cancel_rx) = watch::channel(false);

    // Out: local app → write channel ('b'); in: read channel ('a') → local app.
    let pump_out = tokio::spawn(pump_socket_to_channel(
        Arc::clone(&settings), ftp_a, sock_read, session_handler.clone(), service, write_dir.clone(),
        settings.buffer_size, Arc::clone(&stats), cancel_tx.clone(), shutdown.clone(), cancel_rx.clone(),
    ));
    let pump_in = tokio::spawn(pump_channel_to_stream(
        Arc::clone(&settings), ftp_b, sock_write, session_handler, read_dir.clone(),
        Arc::clone(&stats), listing, cancel_tx, shutdown.clone(), cancel_rx,
    ));

    run_pumps(pump_out, pump_in, stats, &service_name, settings.stat_save_iter, shutdown).await;
    lost_connection(&service_name).await;
    info!("Connection closed for service '{}' transfer {}", service_name, transfer);
}

/// Handle one detected target channel: connect to the local target app, handshake as responder, forward traffic.
pub(crate) async fn handle_target_connection(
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

    // Target address: deterministic first entry of the service's target map.
    let addr: (String, u16) = match settings.tcp_targets.get(&service_name) {
        Some(map) if !map.is_empty() => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            let host = keys[0].clone();
            (host.clone(), map[host.as_str()])
        },
        _ => {
            error!("No target address for service '{}'", service_name);
            add_error(&service_name).await;
            return;
        },
    };
    let socket = match TcpStream::connect((addr.0.as_str(), addr.1)).await {
        Ok(s) => s,
        Err(err) => {
            error!("Target '{}' unreachable at {}:{} ({}); the peer side will time out waiting", service_name, addr.0, addr.1, err);
            add_error(&service_name).await;
            return;
        },
    };

    let mut ftp_a = match connect_ftp(&settings).await {
        Ok(c) => c,
        Err(err) => { error!("FTP connect failed: {}", err); add_error(&service_name).await; return; },
    };
    let mut ftp_b = match connect_ftp(&settings).await {
        Ok(c) => c,
        Err(err) => { error!("FTP connect failed: {}", err); add_error(&service_name).await; return; },
    };

    add_connection(&service_name).await;

    let main_handler = DataHandlerSettings::new(settings.as_ref());
    let session_key = match handshake_target(&mut ftp_a, &mut ftp_b, &read_dir, &main_handler, &service, 1).await {
        Ok((k, _)) => k,
        Err(msg) => {
            error!("Target handshake failed: {}", msg);
            cleanup_channels(&mut ftp_a, &[&read_dir]).await;
            add_error(&service_name).await;
            lost_connection(&service_name).await;
            return;
        },
    };
    let session_handler = main_handler.with_session_key(&session_key);

    let (tgt_read, tgt_write) = socket.into_split();
    let stats = Arc::new(ConnStats::default());
    let (cancel_tx, cancel_rx) = watch::channel(false);

    // Out: target app → read channel ('a'); in: write channel ('b') → target app.
    let pump_out = tokio::spawn(pump_socket_to_channel(
        Arc::clone(&settings), ftp_a, tgt_read, session_handler.clone(), service, read_dir.clone(),
        settings.buffer_size, Arc::clone(&stats), cancel_tx.clone(), shutdown.clone(), cancel_rx.clone(),
    ));
    let pump_in = tokio::spawn(pump_channel_to_stream(
        Arc::clone(&settings), ftp_b, tgt_write, session_handler, write_dir.clone(),
        Arc::clone(&stats), listing, cancel_tx, shutdown.clone(), cancel_rx,
    ));

    run_pumps(pump_out, pump_in, stats, &service_name, settings.stat_save_iter, shutdown).await;
    lost_connection(&service_name).await;
    info!("Target channel closed for service '{}' transfer {}", service_name, tfr_part);
}