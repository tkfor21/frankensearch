//! Opt-in experiment switches, stage timers, and I/O counters.
//!
//! Everything here is inert unless the matching environment variable is set:
//! `FSFS_EXP_<LABEL>=1` turns on one experiment switch, and
//! `FSFS_EXP_STAGE_TIMING=<path>` turns on stage timing and names the file that
//! receives one JSON line per finished stage.

use std::fs::OpenOptions;
use std::io::Write as _;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Instant;

const TIMING_ENV: &str = "FSFS_EXP_STAGE_TIMING";

/// One experiment switch. Each is enabled by `FSFS_EXP_<LABEL>=1`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Switch {
    A1,
    A2,
    B2,
    B3a,
    B3b,
    B3c,
    C1a,
    C1b,
    C2,
    C3,
    D1,
    D2a,
    D2b,
    D3a,
    D3b,
    D3c,
    E1,
    E2,
    E3,
    F1,
    F2,
}

impl Switch {
    /// Every switch, in declaration order.
    pub const ALL: &'static [Self] = &[
        Self::A1,
        Self::A2,
        Self::B2,
        Self::B3a,
        Self::B3b,
        Self::B3c,
        Self::C1a,
        Self::C1b,
        Self::C2,
        Self::C3,
        Self::D1,
        Self::D2a,
        Self::D2b,
        Self::D3a,
        Self::D3b,
        Self::D3c,
        Self::E1,
        Self::E2,
        Self::E3,
        Self::F1,
        Self::F2,
    ];

    /// Environment variable that enables this switch.
    #[must_use]
    pub const fn env_name(self) -> &'static str {
        match self {
            Self::A1 => "FSFS_EXP_A1",
            Self::A2 => "FSFS_EXP_A2",
            Self::B2 => "FSFS_EXP_B2",
            Self::B3a => "FSFS_EXP_B3A",
            Self::B3b => "FSFS_EXP_B3B",
            Self::B3c => "FSFS_EXP_B3C",
            Self::C1a => "FSFS_EXP_C1A",
            Self::C1b => "FSFS_EXP_C1B",
            Self::C2 => "FSFS_EXP_C2",
            Self::C3 => "FSFS_EXP_C3",
            Self::D1 => "FSFS_EXP_D1",
            Self::D2a => "FSFS_EXP_D2A",
            Self::D2b => "FSFS_EXP_D2B",
            Self::D3a => "FSFS_EXP_D3A",
            Self::D3b => "FSFS_EXP_D3B",
            Self::D3c => "FSFS_EXP_D3C",
            Self::E1 => "FSFS_EXP_E1",
            Self::E2 => "FSFS_EXP_E2",
            Self::E3 => "FSFS_EXP_E3",
            Self::F1 => "FSFS_EXP_F1",
            Self::F2 => "FSFS_EXP_F2",
        }
    }

    /// Short label used in reports, such as `B3a`.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::A1 => "A1",
            Self::A2 => "A2",
            Self::B2 => "B2",
            Self::B3a => "B3a",
            Self::B3b => "B3b",
            Self::B3c => "B3c",
            Self::C1a => "C1a",
            Self::C1b => "C1b",
            Self::C2 => "C2",
            Self::C3 => "C3",
            Self::D1 => "D1",
            Self::D2a => "D2a",
            Self::D2b => "D2b",
            Self::D3a => "D3a",
            Self::D3b => "D3b",
            Self::D3c => "D3c",
            Self::E1 => "E1",
            Self::E2 => "E2",
            Self::E3 => "E3",
            Self::F1 => "F1",
            Self::F2 => "F2",
        }
    }

    const fn index(self) -> usize {
        self as usize
    }
}

/// A switch is on only for the literal value `1`.
#[must_use]
pub fn switch_from_env_value(value: Option<&str>) -> bool {
    value == Some("1")
}

fn switch_table() -> &'static [bool] {
    static TABLE: OnceLock<Vec<bool>> = OnceLock::new();
    TABLE.get_or_init(|| {
        Switch::ALL
            .iter()
            .map(|switch| switch_from_env_value(std::env::var(switch.env_name()).ok().as_deref()))
            .collect()
    })
}

/// Whether `switch` is enabled. The environment is read once per process.
#[must_use]
pub fn enabled(switch: Switch) -> bool {
    switch_table()[switch.index()]
}

/// Labels of every enabled switch, in declaration order.
#[must_use]
pub fn enabled_labels() -> Vec<&'static str> {
    Switch::ALL
        .iter()
        .filter(|switch| enabled(**switch))
        .map(|switch| switch.label())
        .collect()
}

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

fn render_lines(sink: &Sink, operation: &str, switches: &[&str]) -> Vec<String> {
    let switches_json = {
        let quoted: Vec<String> = switches.iter().map(|label| json_string(label)).collect();
        format!("[{}]", quoted.join(","))
    };
    let pid = std::process::id();
    let op = json_string(operation);
    let Ok(records) = sink.lock() else {
        return Vec::new();
    };
    records
        .iter()
        .map(|r| {
            format!(
                "{{\"v\":1,\"pid\":{pid},\"op\":{op},\"stage\":{},\"ns\":{},\"read_bytes\":{},\"write_bytes\":{},\"files\":{},\"syncs\":{},\"switches\":{switches_json}}}",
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
    render_lines(global_sink(), operation, &enabled_labels())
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
    use std::collections::HashSet;
    use std::sync::{Arc, Mutex};

    static SERIAL: Mutex<()> = Mutex::new(());

    #[test]
    fn switch_env_names_are_unique_and_prefixed() {
        assert_eq!(Switch::ALL.len(), 21);
        let mut seen = HashSet::new();
        for switch in Switch::ALL {
            assert!(switch.env_name().starts_with("FSFS_EXP_"));
            assert!(
                seen.insert(switch.env_name()),
                "duplicate {}",
                switch.env_name()
            );
        }
        assert_eq!(Switch::B3a.env_name(), "FSFS_EXP_B3A");
        assert_eq!(Switch::B3a.label(), "B3a");
    }

    #[test]
    fn only_literal_one_enables() {
        assert!(switch_from_env_value(Some("1")));
        for value in [None, Some(""), Some("0"), Some("true")] {
            assert!(!switch_from_env_value(value), "{value:?}");
        }
    }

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
        let lines = render_lines(&sink, "index", &["A1", "B3a"]);
        assert_eq!(lines.len(), 1);
        let value: serde_json::Value = serde_json::from_str(&lines[0]).unwrap();
        assert_eq!(value["v"], 1);
        assert_eq!(value["op"], "index");
        assert_eq!(value["stage"], "total");
        assert_eq!(value["switches"], serde_json::json!(["A1", "B3a"]));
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
            "\"switches\"",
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
