use bypax_ipc::{AppProxyLocalConnectionDto, AppProxyLocalStatsDto};
use dashmap::DashMap;
use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};

const MAX_ACTIVE_SNAPSHOT: usize = 512;
const MAX_CLOSED_LOCAL_CONNECTIONS: usize = 4096;

pub type TelemetryLogSink = Arc<dyn Fn(&str, String) + Send + Sync>;

/// Zero-double-counting telemetry store for `bypax-appproxy`.
///
/// Connections forwarded into `sing-box`'s `app-proxy-in` are metered authoritatively by
/// `sing-box` Clash API `/connections` (attributed via `OriginRegistry`), so this hub tracks
/// only connection counts for proxied flows and full byte/connection records for **local**
/// (non-core) `local_direct` and `local_reject` flows.
///
/// Active `local_direct` connections are kept strictly separated from closed `local_direct`
/// and `local_reject` history records so live monitor views never mix closed rows into active
/// connections while GUI/CLI consumers can incrementally persist every closed local flow
/// with its exact final byte counts via monotonic sequence cursors.
#[derive(Default)]
pub struct AppProxyTelemetry {
    next_id: AtomicU64,
    closed_seq: AtomicU64,
    local_direct_bytes_tx: AtomicU64,
    local_direct_bytes_rx: AtomicU64,
    local_direct_connections: AtomicU64,
    local_reject_connections: AtomicU64,
    proxied_connections: AtomicU64,
    active_proxied_connections: AtomicU64,
    active_local: DashMap<String, AppProxyLocalConnectionDto>,
    closed_local: RwLock<VecDeque<(u64, AppProxyLocalConnectionDto)>>,
    log_sink: RwLock<Option<TelemetryLogSink>>,
}

impl AppProxyTelemetry {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    pub fn set_log_sink(&self, sink: TelemetryLogSink) {
        if let Ok(mut slot) = self.log_sink.write() {
            *slot = Some(sink);
        }
    }

    fn emit_log(&self, level: &str, message: String) {
        if let Ok(slot) = self.log_sink.read() {
            if let Some(ref sink) = *slot {
                sink(level, message);
            }
        }
    }

    pub fn on_proxied_open(&self) {
        self.proxied_connections.fetch_add(1, Ordering::Relaxed);
        self.active_proxied_connections.fetch_add(1, Ordering::Relaxed);
    }

    pub fn on_proxied_close(&self) {
        decrement_saturating(&self.active_proxied_connections);
    }

    pub fn open_local_direct(
        &self,
        pid: Option<u32>,
        process_name: String,
        ancestor_app: Option<String>,
        ancestor_chain: Vec<String>,
        destination: String,
        rule_name: String,
    ) -> String {
        let id = format!("ap-dir-{}", self.next_id.fetch_add(1, Ordering::Relaxed) + 1);
        self.local_direct_connections.fetch_add(1, Ordering::Relaxed);

        let log_rule = if rule_name.is_empty() {
            "direct"
        } else {
            rule_name.as_str()
        };
        let log_proc = ancestor_app
            .as_deref()
            .filter(|a| !a.is_empty() && *a != process_name.as_str())
            .map(|a| format!("{a} > {process_name}"))
            .unwrap_or_else(|| process_name.clone());
        self.emit_log(
            "INFO",
            format!("app-proxy: local_direct [{log_rule}] {log_proc} -> {destination}"),
        );

        let rec = AppProxyLocalConnectionDto {
            id: id.clone(),
            pid,
            process_name,
            ancestor_app,
            ancestor_chain,
            destination,
            rule_name,
            local_action: "local_direct".to_string(),
            upload_bytes: 0,
            download_bytes: 0,
            started_at: chrono::Utc::now().to_rfc3339(),
            closed_at: None,
            active: true,
        };
        self.active_local.insert(id.clone(), rec);
        id
    }

    pub fn add_local_direct_bytes(&self, id: &str, tx: u64, rx: u64) {
        if tx > 0 {
            self.local_direct_bytes_tx.fetch_add(tx, Ordering::Relaxed);
        }
        if rx > 0 {
            self.local_direct_bytes_rx.fetch_add(rx, Ordering::Relaxed);
        }
        if let Some(mut item) = self.active_local.get_mut(id) {
            item.upload_bytes = item.upload_bytes.saturating_add(tx);
            item.download_bytes = item.download_bytes.saturating_add(rx);
        }
    }

    pub fn close_local_direct(&self, id: &str) {
        if let Some((_, mut item)) = self.active_local.remove(id) {
            item.active = false;
            item.closed_at = Some(chrono::Utc::now().to_rfc3339());
            self.push_closed(item);
        }
    }

    pub fn close_all_active(&self) {
        let keys: Vec<String> = self.active_local.iter().map(|e| e.key().clone()).collect();
        for key in keys {
            self.close_local_direct(&key);
        }
    }

    pub fn record_local_reject(
        &self,
        pid: Option<u32>,
        process_name: String,
        ancestor_app: Option<String>,
        ancestor_chain: Vec<String>,
        destination: String,
        rule_name: String,
    ) {
        let id = format!("ap-blk-{}", self.next_id.fetch_add(1, Ordering::Relaxed) + 1);
        self.local_reject_connections.fetch_add(1, Ordering::Relaxed);

        let log_rule = if rule_name.is_empty() {
            "reject"
        } else {
            rule_name.as_str()
        };
        let log_proc = ancestor_app
            .as_deref()
            .filter(|a| !a.is_empty() && *a != process_name.as_str())
            .map(|a| format!("{a} > {process_name}"))
            .unwrap_or_else(|| process_name.clone());
        self.emit_log(
            "WARN",
            format!("app-proxy: local_reject [{log_rule}] {log_proc} -> {destination}"),
        );

        let now = chrono::Utc::now().to_rfc3339();
        let rec = AppProxyLocalConnectionDto {
            id,
            pid,
            process_name,
            ancestor_app,
            ancestor_chain,
            destination,
            rule_name,
            local_action: "local_reject".to_string(),
            upload_bytes: 0,
            download_bytes: 0,
            started_at: now.clone(),
            closed_at: Some(now),
            active: false,
        };
        self.push_closed(rec);
    }

    fn push_closed(&self, rec: AppProxyLocalConnectionDto) {
        let seq = self.closed_seq.fetch_add(1, Ordering::AcqRel) + 1;
        if let Ok(mut list) = self.closed_local.write() {
            list.push_back((seq, rec));
            while list.len() > MAX_CLOSED_LOCAL_CONNECTIONS {
                list.pop_front();
            }
        }
    }

    pub fn closed_since(&self, since_seq: u64, limit: usize) -> (Vec<AppProxyLocalConnectionDto>, u64) {
        let cap = if limit == 0 {
            512
        } else {
            limit.clamp(1, MAX_CLOSED_LOCAL_CONNECTIONS)
        };
        let current_seq = self.closed_seq.load(Ordering::Acquire);
        let Ok(list) = self.closed_local.read() else {
            return (Vec::new(), current_seq);
        };
        let mut items = Vec::new();
        let mut cursor = since_seq;
        for (seq, rec) in list.iter() {
            if *seq <= since_seq {
                continue;
            }
            items.push(rec.clone());
            cursor = *seq;
            if items.len() >= cap {
                break;
            }
        }
        if items.is_empty() {
            (items, current_seq)
        } else {
            (items, cursor)
        }
    }

    pub fn snapshot(&self) -> AppProxyLocalStatsDto {
        let mut local_connections: Vec<AppProxyLocalConnectionDto> = self
            .active_local
            .iter()
            .map(|entry| entry.value().clone())
            .collect();
        local_connections.sort_by(|a, b| {
            let ta = a.upload_bytes.saturating_add(a.download_bytes);
            let tb = b.upload_bytes.saturating_add(b.download_bytes);
            tb.cmp(&ta).then_with(|| b.started_at.cmp(&a.started_at))
        });
        if local_connections.len() > MAX_ACTIVE_SNAPSHOT {
            local_connections.truncate(MAX_ACTIVE_SNAPSHOT);
        }
        AppProxyLocalStatsDto {
            local_direct_bytes_tx: self.local_direct_bytes_tx.load(Ordering::Relaxed),
            local_direct_bytes_rx: self.local_direct_bytes_rx.load(Ordering::Relaxed),
            local_direct_connections: self.local_direct_connections.load(Ordering::Relaxed),
            local_reject_connections: self.local_reject_connections.load(Ordering::Relaxed),
            proxied_connections: self.proxied_connections.load(Ordering::Relaxed),
            active_proxied_connections: self.active_proxied_connections.load(Ordering::Relaxed),
            latest_closed_seq: self.closed_seq.load(Ordering::Acquire),
            local_connections,
        }
    }
}

fn decrement_saturating(counter: &AtomicU64) {
    let mut cur = counter.load(Ordering::Relaxed);
    while cur > 0 {
        match counter.compare_exchange_weak(cur, cur - 1, Ordering::Relaxed, Ordering::Relaxed) {
            Ok(_) => break,
            Err(next) => cur = next,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    #[test]
    fn active_and_closed_local_connections_stay_separated_with_exact_final_bytes() {
        let tel = AppProxyTelemetry::new();
        let captured_logs = Arc::new(Mutex::new(Vec::<(String, String)>::new()));
        let sink_buf = Arc::clone(&captured_logs);
        tel.set_log_sink(Arc::new(move |lvl, msg| {
            sink_buf.lock().unwrap().push((lvl.to_string(), msg));
        }));

        let id1 = tel.open_local_direct(
            Some(4242),
            "steam.exe".into(),
            Some("Steam".into()),
            vec!["Steam".into(), "steam.exe".into()],
            "static-gslb-cm.sycontroller.com:80".into(),
            "Steam".into(),
        );
        tel.add_local_direct_bytes(&id1, 1024, 1_048_576);

        let snap_open = tel.snapshot();
        assert_eq!(snap_open.local_connections.len(), 1);
        assert!(snap_open.local_connections[0].active);
        assert_eq!(snap_open.local_connections[0].download_bytes, 1_048_576);
        assert_eq!(snap_open.latest_closed_seq, 0);

        tel.record_local_reject(
            Some(4242),
            "steam.exe".into(),
            Some("Steam".into()),
            vec!["Steam".into(), "steam.exe".into()],
            "ads.example:443".into(),
            "Steam".into(),
        );
        // Reject must not pollute active connections.
        assert_eq!(tel.snapshot().local_connections.len(), 1);

        tel.close_local_direct(&id1);
        let snap_closed = tel.snapshot();
        assert!(snap_closed.local_connections.is_empty());
        assert_eq!(snap_closed.latest_closed_seq, 2);
        assert_eq!(snap_closed.local_direct_bytes_rx, 1_048_576);

        let (batch1, seq1) = tel.closed_since(0, 1);
        assert_eq!(batch1.len(), 1);
        assert_eq!(seq1, 1);
        assert_eq!(batch1[0].local_action, "local_reject");
        assert!(!batch1[0].active);

        let (batch2, seq2) = tel.closed_since(seq1, 10);
        assert_eq!(batch2.len(), 1);
        assert_eq!(seq2, 2);
        assert_eq!(batch2[0].local_action, "local_direct");
        assert_eq!(batch2[0].download_bytes, 1_048_576);
        assert!(batch2[0].closed_at.is_some());

        let (batch3, seq3) = tel.closed_since(seq2, 10);
        assert!(batch3.is_empty());
        assert_eq!(seq3, 2);

        let logs = captured_logs.lock().unwrap();
        assert_eq!(logs.len(), 2);
        assert!(logs[0].1.contains("local_direct [Steam]"));
        assert!(logs[1].1.contains("local_reject [Steam]"));
    }
}
