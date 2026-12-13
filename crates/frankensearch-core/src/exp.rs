//! Opt-in stage timers and I/O counters.
//!
//! Everything here is inert unless `FSFS_EXP_STAGE_TIMING=<path>` is set: it
//! turns on stage timing and names the file that receives one JSON line per
//! finished stage. There are no feature switches: every adopted change is the
//! default (bd-hp-decide-switch-adoption-huy7q, bd-dv0dx).

use std::fs::OpenOptions;
use std::io::Write as _;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Instant;

const TIMING_ENV: &str = "FSFS_EXP_STAGE_TIMING";

fn timing_path() -> Option<&'static str> {
    static PATH: OnceLock<Option<String>> = OnceLock::new();
    PATH.get_or_init(|| {
        std::env::var(TIMING_ENV)
            .ok()
            .filter(|value| !value.is_empty())
    })
    .as_deref()
}

/// Whether stage timing is on (`FSFS_EXP_STAGE_TIMING` set and non-empty).
#[must_use]
pub fn timing_enabled() -> bool {
    timing_path().is_some()
}

static SYNCS: AtomicU64 = AtomicU64::new(0);
static READ_BYTES: AtomicU64 = AtomicU64::new(0);
static WRITE_BYTES: AtomicU64 = AtomicU64::new(0);
static FILES: AtomicU64 = AtomicU64::new(0);

/// Counts one durable sync (fsync or equivalent).
pub fn count_sync() {
    SYNCS.fetch_add(1, Ordering::Relaxed);
}

/// Counts bytes read.
pub fn count_read(bytes: u64) {
    READ_BYTES.fetch_add(bytes, Ordering::Relaxed);
}

/// Counts bytes written.
pub fn count_write(bytes: u64) {
    WRITE_BYTES.fetch_add(bytes, Ordering::Relaxed);
}

/// Counts one file opened or created.
pub fn count_file() {
    FILES.fetch_add(1, Ordering::Relaxed);
}

#[derive(Clone, Copy)]
struct Snapshot {
    read_bytes: u64,
    write_bytes: u64,
    files: u64,
    syncs: u64,
}

impl Snapshot {
    fn take() -> Self {
        Self {
            read_bytes: READ_BYTES.load(Ordering::Relaxed),
            write_bytes: WRITE_BYTES.load(Ordering::Relaxed),
            files: FILES.load(Ordering::Relaxed),
            syncs: SYNCS.load(Ordering::Relaxed),
        }
    }
}

#[derive(Clone, Debug)]
struct StageRecord {
    stage: &'static str,
    ns: u64,
    read_bytes: u64,
    write_bytes: u64,
    files: u64,
    syncs: u64,
}

type Sink = Arc<Mutex<Vec<StageRecord>>>;

fn global_sink() -> &'static Sink {
    static SINK: OnceLock<Sink> = OnceLock::new();
    SINK.get_or_init(|| Arc::new(Mutex::new(Vec::new())))
}

struct Active {
    sink: Sink,
    stage: &'static str,
    start: Instant,
    before: Snapshot,
}

/// Records one stage record on drop when timing is on; otherwise inert.
#[must_use = "a stage is measured until its guard is dropped"]
pub struct StageGuard {
    active: Option<Active>,
}

fn stage_in(sink: &Sink, name: &'static str, timing_on: bool) -> StageGuard {
    let active = timing_on.then(|| Active {
        sink: Arc::clone(sink),
        stage: name,
        start: Instant::now(),
        before: Snapshot::take(),
    });
    StageGuard { active }
}

/// Starts timing a stage. Inert unless [`timing_enabled`].
pub fn stage(name: &'static str) -> StageGuard {
    stage_in(global_sink(), name, timing_enabled())
}

impl Drop for StageGuard {
    fn drop(&mut self) {
        let Some(active) = self.active.take() else {
            return;
        };
        let ns = u64::try_from(active.start.elapsed().as_nanos()).unwrap_or(u64::MAX);
        let after = Snapshot::take();
        let record = StageRecord {
            stage: active.stage,
            ns,
            read_bytes: after.read_bytes.saturating_sub(active.before.read_bytes),
            write_bytes: after.write_bytes.saturating_sub(active.before.write_bytes),
            files: after.files.saturating_sub(active.before.files),
            syncs: after.syncs.saturating_sub(active.before.syncs),
        };
        if let Ok(mut records) = active.sink.lock() {
            records.push(record);
        }
    }
}

fn json_string(text: &str) -> String {
    serde_json::to_string(text).unwrap_or_else(|_| "\"\"".to_owned())
}

/// Line format version 2: version 1 ended with a `switches` array, removed
/// with the last feature switch.
fn render_lines(sink: &Sink, operation: &str) -> Vec<String> {
    let pid = std::process::id();
    let op = json_string(operation);
    let Ok(records) = sink.lock() else {
        return Vec::new();
    };
    records
        .iter()
        .map(|r| {
            format!(
                "{{\"v\":2,\"pid\":{pid},\"op\":{op},\"stage\":{},\"ns\":{},\"read_bytes\":{},\"write_bytes\":{},\"files\":{},\"syncs\":{}}}",
                json_string(r.stage),
                r.ns,
                r.read_bytes,
                r.write_bytes,
                r.files,
                r.syncs,
            )
        })
        .collect()
}

/// One JSON line per finished stage, in completion order.
#[must_use]
pub fn render_report(operation: &str) -> Vec<String> {
    render_lines(global_sink(), operation)
}

fn write_lines_to(path: &Path, lines: &[String]) -> std::io::Result<()> {
    let mut file = OpenOptions::new().create(true).append(true).open(path)?;
    let mut buffer = String::new();
    for line in lines {
        buffer.push_str(line);
        buffer.push('\n');
    }
    file.write_all(buffer.as_bytes())
}

/// Appends the report lines to the `FSFS_EXP_STAGE_TIMING` file and clears the
/// finished stages. A no-op when timing is off. Never panics.
///
/// # Errors
/// Returns the I/O error when the timing file cannot be opened or written.
pub fn write_report(operation: &str) -> std::io::Result<()> {
    let Some(path) = timing_path() else {
        return Ok(());
    };
    let lines = render_report(operation);
    if lines.is_empty() {
        return Ok(());
    }
    write_lines_to(Path::new(path), &lines)?;
    if let Ok(mut records) = global_sink().lock() {
        records.clear();
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};

    static SERIAL: Mutex<()> = Mutex::new(());

    #[test]
    fn stage_guard_records_counter_deltas() {
        let _serial = SERIAL.lock().unwrap();
        let sink = Arc::new(Mutex::new(Vec::new()));
        {
            let _guard = stage_in(&sink, "scan", true);
            count_sync();
            count_read(10);
            count_write(7);
            count_file();
        }
        let records = sink.lock().unwrap().clone();
        assert_eq!(records.len(), 1);
        let record = &records[0];
        assert_eq!(record.stage, "scan");
        assert_eq!(record.syncs, 1);
        assert_eq!(record.read_bytes, 10);
        assert_eq!(record.write_bytes, 7);
        assert_eq!(record.files, 1);
        assert!(record.ns > 0);
    }

    #[test]
    fn inert_guard_records_nothing() {
        let _serial = SERIAL.lock().unwrap();
        let sink = Arc::new(Mutex::new(Vec::new()));
        {
            let _guard = stage_in(&sink, "scan", false);
        }
        assert!(sink.lock().unwrap().is_empty());
    }

    #[test]
    fn report_line_is_valid_json_with_fixed_field_order() {
        let _serial = SERIAL.lock().unwrap();
        let sink = Arc::new(Mutex::new(Vec::new()));
        drop(stage_in(&sink, "total", true));
        let lines = render_lines(&sink, "index");
        assert_eq!(lines.len(), 1);
        let value: serde_json::Value = serde_json::from_str(&lines[0]).unwrap();
        assert_eq!(value["v"], 2);
        assert_eq!(value["op"], "index");
        assert_eq!(value["stage"], "total");
        assert!(value.get("switches").is_none(), "{value}");
        let keys = [
            "\"v\"",
            "\"pid\"",
            "\"op\"",
            "\"stage\"",
            "\"ns\"",
            "\"read_bytes\"",
            "\"write_bytes\"",
            "\"files\"",
            "\"syncs\"",
        ];
        let positions: Vec<usize> = keys.iter().map(|k| lines[0].find(k).unwrap()).collect();
        assert!(positions.windows(2).all(|w| w[0] < w[1]), "{}", lines[0]);
    }

    #[test]
    fn write_report_to_unwritable_path_returns_err_without_panic() {
        let dir = std::env::temp_dir()
            .join("fsfs-exp-no-such-dir-xyz")
            .join("nested");
        let result = write_lines_to(&dir.join("timing.jsonl"), &["{}".to_owned()]);
        assert!(result.is_err());
    }
}
