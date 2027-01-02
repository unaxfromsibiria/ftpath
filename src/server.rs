//! FTP server entry point: listens on host:port, serves shared state, sweeps idle transfers.

use std::sync::Arc;

use libunftp::ServerBuilder;
use log::info;
use slog::{Drain, Key, KV, Level, OwnedKVList, Record, Serializer};
use uuid::Uuid;

use crate::{
    backend::{ChannelAuth, ChannelBackend},
    server_state::{SWEEP_INTERVAL, ServerState},
    settings::Settings,
    stat::{add_security_event, periodic_dump},
    utils,
};

/// libunftp logs every passive-port open, transfer result and DELE at info level; scanner polling makes it spam.
const NOISY_LOG_PREFIXES: [&str; 3] = ["Successful ", "Listening on passive port", "DELE: "];

/// Captures the session "source" KV (client address) from a serialized slog KV list.
struct SourceCapture {
    source: Option<String>,
}

impl Serializer for SourceCapture {
    fn emit_arguments(&mut self, key: Key, val: &std::fmt::Arguments<'_>) -> slog::Result {
        if key == "source" && self.source.is_none() {
            self.source = Some(val.to_string());
        }
        Ok(())
    }
}

/// Host part of an address string ("ip:port", IPv6 keeps brackets).
fn ip_of(addr: &str) -> &str {
    addr.rsplit_once(':').map_or(addr, |(host, _)| host)
}

/// Security event code for a libunftp log record keyed by source IP; None when not security-relevant.
/// Session-scoped events (login/data attempts) need the "source" KV from the control-loop logger.
fn security_event(msg: &str, source: Option<&str>) -> Option<String> {
    if let Some(addr) = msg.strip_prefix("Incoming control connection from ") {
        return Some(format!("conn-{}", ip_of(addr)));
    }
    let source_ip = ip_of(source?);
    if msg.starts_with("PASS: Login attempt for unknown user") || msg.starts_with("PASS: Failed login attempt") {
        return Some(format!("login-attempt-{}", source_ip));
    }
    // Unauthenticated data commands (RETR/STOR/LIST...) are answered with 530 NotLoggedIn.
    if msg.starts_with("Control channel reply") && msg.contains("NotLoggedIn") {
        return Some(format!("data-attempt-{}", source_ip));
    }
    None
}

/// Forwards libunftp slog records to the log crate, demoting per-transfer noise to debug.
struct NoisyLogDrain;

impl Drain for NoisyLogDrain {
    type Ok = ();
    type Err = std::io::Error;

    fn log(&self, record: &Record<'_>, values: &OwnedKVList) -> std::io::Result<()> {
        let msg = record.msg().to_string();
        // Count security events before the noisy-message demotion below.
        let mut capture = SourceCapture { source: None };
        let _ = values.serialize(record, &mut capture);
        if let Some(code) = security_event(&msg, capture.source.as_deref()) {
            add_security_event(&code);
        }
        if record.level() == Level::Info && NOISY_LOG_PREFIXES.iter().any(|p| msg.starts_with(p)) {
            let mut target = record.tag();
            if target.is_empty() {
                target = record.module();
            }
            log::logger().log(
                &log::Record::builder().args(format_args!("{}", record.msg())).level(log::Level::Debug).target(target).build(),
            );
            return Ok(());
        }
        slog_stdlog::StdLog.log(record, values)
    }
}

/// Crash with a logged reason when a critical task ends; panics are already printed by the panic hook.
fn fatal_task(name: &str, res: Result<(), tokio::task::JoinError>) -> ! {
    match res {
        Ok(()) => utils::fatal_exit(&format!("{} task ended unexpectedly", name)),
        Err(err) if err.is_panic() => utils::fatal_exit(&format!("{} task panicked (see panic output above)", name)),
        Err(err) => utils::fatal_exit(&format!("{} task failed: {}", name, err)),
    }
}

pub async fn run(settings: Settings) {
    let state = Arc::new(ServerState::new(Uuid::new_v4(), &settings));
    info!("FTP server id: {}", state.server_id);
    // Periodic cleanup of idle transfers and tombstones; also pushes stat counters into the dump.
    let mut sweep_handle = {
        let st = Arc::clone(&state);
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(SWEEP_INTERVAL).await;
                st.sweep();
                st.flush_stats().await;
                st.push_state_metrics().await;
            }
        })
    };

    // Periodic statistics dump to file with memory/uptime metrics.
    let mut dump_handle = {
        let stat_delay = settings.stat_delay;
        let stat_filepath = settings.stat_filepath.clone();
        tokio::spawn(async move {
            periodic_dump(&stat_filepath, stat_delay).await;
        })
    };

    let ftp_logger = slog::Logger::root(NoisyLogDrain.fuse(), slog::o!());
    // libunftp requires a &'static str greeting; leak the configured banner once per process.
    let greeting: &'static str = Box::leak(settings.greeting.clone().into_boxed_str());
    let builder = ServerBuilder::with_authenticator(
        Box::new(move || ChannelBackend::new(Arc::clone(&state))),
        Arc::new(ChannelAuth::from_settings(&settings)),
    ).greeting(greeting).passive_ports(settings.passive_ports.0..=settings.passive_ports.1).logger(ftp_logger);

    let addr = format!("{}:{}", settings.server_host, settings.server_port);
    match builder.build() {
        Ok(server) => {
            info!("FTP server listening on {}", addr);
            // Fail-fast: the listener ending or a critical task dying leaves a half-alive
            // server, so log the cause and crash for an external supervisor to restart us.
            tokio::select! {
                res = server.listen(addr) => match res {
                    Ok(()) => utils::fatal_exit("FTP listener stopped without error"),
                    Err(err) => utils::fatal_exit(&format!("FTP listener failed: {}", err)),
                },
                res = &mut sweep_handle => fatal_task("sweep", res),
                res = &mut dump_handle => fatal_task("statistics dump", res),
            }
        },
        Err(err) => utils::fatal_exit(&format!("failed to build FTP server: {}", err)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_ip_of_extracts_host() {
        assert_eq!(ip_of("205.210.31.22:56137"), "205.210.31.22");
        assert_eq!(ip_of("[2001:db8::1]:21"), "[2001:db8::1]");
        // No port separator: the whole string is the host.
        assert_eq!(ip_of("205.210.31.22"), "205.210.31.22");
    }

    #[test]
    fn test_security_event_control_connection() {
        // Root listener logger carries no source KV; the address is in the message.
        let msg = "Incoming control connection from 205.210.31.22:56137";
        assert_eq!(security_event(msg, None).as_deref(), Some("conn-205.210.31.22"));
    }

    #[test]
    fn test_security_event_login_attempts() {
        let source = Some("198.51.100.7:40210");
        assert_eq!(
            security_event("PASS: Login attempt for unknown user admin", source).as_deref(),
            Some("login-attempt-198.51.100.7")
        );
        assert_eq!(
            security_event("PASS: Failed login attempt for user ftpath, reason=BadPassword", source).as_deref(),
            Some("login-attempt-198.51.100.7")
        );
        // Successful logins are not a security event.
        assert_eq!(security_event("PASS: User ftpath logged in", source), None);
    }

    #[test]
    fn test_security_event_data_attempts() {
        let source = Some("198.51.100.7:40210");
        let reply = "Control channel reply CodeAndMsg { code: NotLoggedIn, msg: \"Please authenticate\" }";
        assert_eq!(security_event(reply, source).as_deref(), Some("data-attempt-198.51.100.7"));
        // Authenticated replies are not security events.
        assert_eq!(security_event("Control channel reply CodeAndMsg { code: FileStatusOkay }", source), None);
    }

    #[test]
    fn test_security_event_ignores_unrelated_and_missing_source() {
        assert_eq!(security_event("Starting control loop", Some("1.2.3.4:5")), None);
        // Session-scoped events without a source KV cannot be attributed to an IP.
        assert_eq!(security_event("PASS: Login attempt for unknown user x", None), None);
    }
}
