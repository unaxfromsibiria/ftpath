use log::{error, info};
use once_cell::sync::Lazy;
use std::collections::HashMap;
use std::fs;
use std::sync::RwLock as StdRwLock;
use std::time::{Duration, Instant};
use tokio::sync::RwLock;
use tokio::time::sleep;

pub const MEMORY_MODE: &str = "memory";
/// Global metric key: unix seconds of the last successful two-way exchange (client health-check source).
pub const TRAFFIC_TS_METRIC: &str = "traffic_ts";
/// Global metric key: process uptime in minutes, refreshed by periodic_dump.
pub const UPTIME_METRIC: &str = "uptime";

struct Stat {
    // { service_name: (incoming, outgoing) }
    traffic: HashMap<String, (usize, usize)>,
    // { service_name: (current_connections, total_connections) }
    connections: HashMap<String, (usize, usize)>,
    // { service_name: count }
    errors: HashMap<String, usize>,
    metrics: HashMap<String, usize>,
}

impl Stat {
    fn new() -> Self {
        Self {
            traffic: HashMap::new(),
            connections: HashMap::new(),
            errors: HashMap::new(),
            metrics: HashMap::new(),
        }
    }

    fn format_stats(&self) -> String {
        let mut output = String::from("traffic:\n");
        for (key, (in_value, out_value)) in &self.traffic {
            let print_value = |value: usize| -> (f64, &'static str) {
                let v = value as f64;
                if v >= 1024.0 * 1024.0 * 1024.0 * 1024.0 {
                    let tb = v / (1024.0 * 1024.0 * 1024.0 * 1024.0) * 10.0;
                    (tb.round() / 10.0, "tb")
                } else if v >= 1024.0 * 1024.0 * 1024.0 {
                    let gb = v / (1024.0 * 1024.0 * 1024.0) * 10.0;
                    (gb.round() / 10.0, "gb")
                } else if v >= 1024.0 * 1024.0 {
                    let mb = v / (1024.0 * 1024.0) * 10.0;
                    (mb.round() / 10.0, "mb")
                } else {
                    let kb = v / 1024.0 * 10.0;
                    (kb.round() / 10.0, "kb")
                }
            };
            let (in_val, in_unit) = print_value(*in_value);
            let (out_val, out_unit) = print_value(*out_value);
            output.push_str(&format!("  target {} in: {:.1} {} out: {:.1} {}\n", key, in_val, in_unit, out_val, out_unit));
        }

        output.push_str("connections:\n");
        for (key, (total, lost)) in &self.connections {
            output.push_str(&format!("  target {} total: {} lost: {}\n", key, total, lost));
        }

        output.push_str("errors:\n");
        for (key, error_count) in &self.errors {
            output.push_str(&format!("  target {} errors: {}\n", key, error_count));
        }

        output.push_str("security:\n");
        for (code, count) in SECURITY_EVENTS.read().unwrap().iter() {
            output.push_str(&format!("  target {} value: {}\n", code, count));
        }

        output.push_str("metrics:\n");
        for (key, value) in &self.metrics {
            output.push_str(&format!("  target {} value: {}\n", key, value));
        }

        output
    }
}

// In-memory stat buffer used when STAT_FILE is "memory".
static MEMORY_CONTENT: StdRwLock<Vec<u8>> = StdRwLock::new(Vec::new());

pub fn memory_content() -> String {
    let guard = MEMORY_CONTENT.read().unwrap();
    String::from_utf8_lossy(&guard).into_owned()
}

// Cumulative security event counters keyed by event code (e.g. login-attempt-<ip>).
// Sync access because the log drain that feeds them is not async.
static SECURITY_EVENTS: Lazy<StdRwLock<HashMap<String, usize>>> = Lazy::new(|| StdRwLock::new(HashMap::new()));

pub fn add_security_event(code: &str) {
    let mut events = SECURITY_EVENTS.write().unwrap();
    *events.entry(code.to_string()).or_insert(0) += 1;
}

static GLOBAL_STAT: Lazy<RwLock<Stat>> = Lazy::new(|| {
    RwLock::new(Stat::new())
});


pub async fn add_connection(service: &str) {
    let mut stat = GLOBAL_STAT.write().await;
    let entry = stat.connections.entry(service.to_string()).or_insert((0, 0));
    entry.0 += 1;
}

pub async fn lost_connection(service: &str) {
    let mut stat = GLOBAL_STAT.write().await;
    if let Some(conn) = stat.connections.get_mut(service) {
        conn.1 += 1;
    }
}

// Count one failed operation for the service (errors section of the stats).
pub async fn add_error(service: &str) {
    let mut stat = GLOBAL_STAT.write().await;
    *stat.errors.entry(service.to_string()).or_insert(0) += 1;
}

// Update a metric: replace the stored value (accumulate=false) or add to it.
pub async fn update_metric(service: &str, value: usize, accumulate: bool) {
    let mut stat = GLOBAL_STAT.write().await;
    match accumulate {
        true => *stat.metrics.entry(service.to_string()).or_insert(0) += value,
        false => { stat.metrics.insert(service.to_string(), value); }
    }
}

// Test-only accessor for a metric value (server_state metrics tests).
#[cfg(test)]
pub async fn get_metric(service: &str) -> usize {
    GLOBAL_STAT.read().await.metrics.get(service).copied().unwrap_or(0)
}

pub async fn update_traffic_stats(service: &str, in_bytes: usize, out_bytes: usize, errors: usize) {
    let mut stat = GLOBAL_STAT.write().await;
    let traffic_entry = stat.traffic.entry(service.to_string()).or_insert((0, 0));
    traffic_entry.0 += in_bytes;
    traffic_entry.1 += out_bytes;
    if errors > 0 {
        let error_count = stat.errors.entry(service.to_string()).or_insert(0);
        *error_count += errors;
    }
}

pub async fn show_stats(filepath: &str) {
    let stat = GLOBAL_STAT.read().await;
    let stats_content = stat.format_stats();
    if filepath == MEMORY_MODE {
        *MEMORY_CONTENT.write().unwrap() = stats_content.into_bytes();
        info!("Statistics updated in memory");
        return;
    }
    match fs::write(filepath, stats_content.as_bytes()) {
        Ok(_) => info!("Statistics updated in file: {}", filepath),
        Err(err) => error!("Failed to write statistics to file {}: {}", filepath, err),
    }
}

// Periodic loop: record process memory/uptime metrics and dump statistics.
pub async fn periodic_dump(filepath: &str, interval: Duration) {
    let start_time = Instant::now();
    loop {
        sleep(interval).await;
        update_metric(UPTIME_METRIC, (start_time.elapsed().as_secs() / 60) as usize, false).await;
        if let Some(usage) = memory_stats::memory_stats() {
            update_metric("physical_mem_kb", (usage.physical_mem / 1024) as usize, false).await;
            update_metric("virtual_mem_kb", (usage.virtual_mem / 1024) as usize, false).await;
        }
        show_stats(filepath).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use tokio::sync::Mutex;
    use once_cell::sync::Lazy;

    static TEST_MUTEX: Lazy<Mutex<()>> = Lazy::new(|| Mutex::new(()));

    async fn test_guard() -> tokio::sync::MutexGuard<'static, ()> {
        TEST_MUTEX.lock().await
    }

    #[tokio::test]
    async fn test_add_connection_increases_current() {
        let _g = test_guard().await;
        let service = "test_service_1";
        let stat = GLOBAL_STAT.write().await;
        let initial_current = stat.connections.get(service).map(|(c, _)| *c).unwrap_or(0);
        drop(stat);

        add_connection(service).await;

        let stat = GLOBAL_STAT.read().await;
        let (current, _) = stat.connections.get(service).cloned().unwrap_or((0, 0));
        assert_eq!(current, initial_current + 1);
    }

    #[tokio::test]
    async fn test_lost_connection_increases_lost() {
        let _g = test_guard().await;
        let service = "test_service_2";
        add_connection(service).await;
        let stat = GLOBAL_STAT.write().await;
        let initial_lost = stat.connections.get(service).map(|(_, l)| *l).unwrap_or(0);
        drop(stat);

        lost_connection(service).await;

        let stat = GLOBAL_STAT.read().await;
        let (_, lost) = stat.connections.get(service).cloned().unwrap_or((0, 0));

        assert_eq!(lost, initial_lost + 1);
    }

    #[tokio::test]
    async fn test_add_error_increases() {
        let _g = test_guard().await;
        let service = "test_service_8";
        let stat = GLOBAL_STAT.read().await;
        let initial = stat.errors.get(service).copied().unwrap_or(0);
        drop(stat);

        add_error(service).await;

        let stat = GLOBAL_STAT.read().await;
        assert_eq!(stat.errors.get(service).copied().unwrap_or(0), initial + 1);
    }

    #[tokio::test]
    async fn test_update_traffic_stats() {
        let _g = test_guard().await;
        let service = "test_service_3";
        let stat = GLOBAL_STAT.write().await;
        let initial_traffic = stat.traffic.get(service).cloned().unwrap_or((0, 0));
        let initial_errors = stat.errors.get(service).cloned().unwrap_or(0);
        drop(stat);

        update_traffic_stats(service, 100, 200, 2).await;

        let stat = GLOBAL_STAT.read().await;
        let (in_bytes, out_bytes) = stat.traffic.get(service).cloned().unwrap_or((0, 0));
        let errors = stat.errors.get(service).cloned().unwrap_or(0);

        assert_eq!(in_bytes, initial_traffic.0 + 100);
        assert_eq!(out_bytes, initial_traffic.1 + 200);
        assert_eq!(errors, initial_errors + 2);
    }

    #[tokio::test]
    async fn test_update_traffic_stats_no_errors() {
        let _g = test_guard().await;
        let service = "test_service_4";

        let stat = GLOBAL_STAT.write().await;
        let initial_errors = stat.errors.get(service).cloned().unwrap_or(0);
        drop(stat);
        update_traffic_stats(service, 50, 100, 0).await;
        let stat = GLOBAL_STAT.read().await;
        let errors = stat.errors.get(service).cloned().unwrap_or(0);
        assert_eq!(errors, initial_errors);
    }

    #[tokio::test]
    async fn test_update_metric() {
        let _g = test_guard().await;
        let service = "test_service_5";
        let value1 = 42;
        let value2 = 100;

        update_metric(service, value1, false).await;
        let stat = GLOBAL_STAT.read().await;
        assert_eq!(*stat.metrics.get(service).unwrap(), value1);
        drop(stat);

        update_metric(service, value2, false).await;

        let stat = GLOBAL_STAT.read().await;
        assert_eq!(*stat.metrics.get(service).unwrap(), value2);
        drop(stat);

        // accumulate=true adds to the stored value
        update_metric(service, 7, true).await;
        let stat = GLOBAL_STAT.read().await;
        assert_eq!(*stat.metrics.get(service).unwrap(), value2 + 7);
    }

    #[tokio::test]
    async fn test_show_stats_writes_to_file() {
        let _g = test_guard().await;
        let service = "test_service_6";
        add_connection(service).await;
        update_traffic_stats(service, 100, 200, 1).await;
        update_metric(service, 10, false).await;
        let filepath = "/tmp/test_stats.txt";
        let _ = fs::remove_file(filepath);
        show_stats(filepath).await;
        assert!(fs::metadata(filepath).is_ok(), "File should exist");
        let content = fs::read_to_string(filepath).expect("Failed to read file");
        assert!(content.contains("test_service_6"), "File should contain service name");
        assert!(content.contains("traffic:"), "File should contain traffic section");
        assert!(content.contains("connections:"), "File should contain connections section");
        assert!(content.contains("errors:"), "File should contain errors section");
        assert!(content.contains("metrics:"), "File should contain metrics section");
        let _ = fs::remove_file(filepath);
    }

    #[tokio::test]
    async fn test_show_stats_memory_mode() {
        let _g = test_guard().await;
        let service = "test_service_7";
        add_connection(service).await;
        update_metric(service, 5, false).await;

        show_stats(MEMORY_MODE).await;

        let content = memory_content();
        assert!(content.contains("test_service_7"), "Memory buffer should contain service name");
        assert!(content.contains("traffic:"), "Memory buffer should contain traffic section");
    }

    #[tokio::test]
    async fn test_security_events_cumulative_and_dumped() {
        let _g = test_guard().await;
        add_security_event("login-attempt-203.0.113.9");
        add_security_event("login-attempt-203.0.113.9");
        add_security_event("conn-198.51.100.7");
        assert_eq!(SECURITY_EVENTS.read().unwrap().get("login-attempt-203.0.113.9"), Some(&2));

        let filepath = "/tmp/test_stats_security.txt";
        let _ = fs::remove_file(filepath);
        show_stats(filepath).await;
        let content = fs::read_to_string(filepath).unwrap();
        assert!(content.contains("security:"));
        assert!(content.contains("target login-attempt-203.0.113.9 value: 2"));
        assert!(content.contains("target conn-198.51.100.7 value: 1"));
        let _ = fs::remove_file(filepath);
    }
}