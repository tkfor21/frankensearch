//! Production-executable correctness checks for opt-in experiment switches.
//!
//! Switch and timing variables are set only on the spawned child, never on
//! this test process. Each check runs the same command on identical
//! lexical-only stores with the switch off and on, and then requires that a
//! store mutated with the switch on still opens, searches and accepts another
//! mutation with nothing set.
#![cfg(unix)]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::time::{Duration, Instant};

use frankensearch_fsfs::FsfsConfig;
use serde_json::Value;

const TIMING_ENV: &str = "FSFS_EXP_STAGE_TIMING";

struct Fixture {
    directory: tempfile::TempDir,
    source: PathBuf,
    store: PathBuf,
    config: PathBuf,
    executable: PathBuf,
}

impl Fixture {
    /// A published lexical-only complete-generation store of three documents.
    fn lexical_store() -> Self {
        let directory = tempfile::tempdir().expect("fixture");
        let source = directory.path().join("source");
        let store = directory.path().join("store");
        let config = directory.path().join("fsfs.toml");
        fs::create_dir(&source).expect("source");
        for name in ["alpha", "beta", "gamma"] {
            fs::write(
                source.join(format!("{name}.md")),
                format!("sharedtoken {name} document"),
            )
            .expect("document");
        }
        let mut settings = FsfsConfig::default();
        settings.indexing.offline = true;
        settings.indexing.watch_mode = false;
        settings.indexing.quality_model.clear();
        settings.search.fast_only = true;
        settings.search.rerank = false;
        "{index_dir}/catalog.sqlite".clone_into(&mut settings.storage.db_path);
        fs::write(&config, settings.to_toml().expect("TOML")).expect("fixture config");
        let fixture = Self {
            directory,
            source,
            store,
            config,
            executable: PathBuf::from(env!("CARGO_BIN_EXE_fsfs")),
        };
        let indexed = json_output(
            &execute(
                fixture
                    .command("index", &[])
                    .env("FSFS_COMPLETE_GENERATIONS", "1")
                    .arg("--no-watch-mode"),
            ),
        );
        assert_eq!(indexed["data"]["indexed_files"], 3, "{indexed}");
        fixture
    }

    fn command(&self, command: &str, args: &[&str]) -> Command {
        let mut child = Command::new(&self.executable);
        // Remove application overrides inherited from the test process.
        for (key, _) in std::env::vars_os() {
            let name = key.to_string_lossy();
            if name.starts_with("FSFS_") || name.starts_with("FRANKENSEARCH_") {
                child.env_remove(key);
            }
        }
        let home = self.directory.path().join("home");
        child
            .current_dir(self.directory.path())
            .env("FRANKENSEARCH_CHECK_UPDATES", "0")
            .arg(command);
        if command == "index" {
            child.arg(&self.source);
        }
        child
            .args(args)
            .arg("--config")
            .arg(&self.config)
            .arg("--index-dir")
            .arg(&self.store)
            .args(["--format", "json", "--quiet"])
            .env("HOME", &home)
            .env_remove("GIT_CONFIG_GLOBAL")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .env("XDG_CONFIG_HOME", home.join("config"))
            .env("XDG_CACHE_HOME", home.join("cache"))
            .env("XDG_DATA_HOME", home.join("data"))
            .env("TMPDIR", self.directory.path())
            .env("FRANKENSEARCH_MODEL_DIR", home.join("models"))
            .env("FRANKENSEARCH_ALLOW_DOWNLOAD", "0")
            .env(
                "FRANKENSEARCH_PRESSURE_DEGRADATION_OVERRIDE",
                "force_lexical_only",
            );
        child
    }

    /// Paths of the hits for `sharedtoken`, sorted.
    fn search_paths(&self) -> Vec<String> {
        let value = json_output(&execute(
            &mut self.command("search", &["sharedtoken", "--no-daemon"]),
        ));
        let mut paths: Vec<String> = value["data"]["hits"]
            .as_array()
            .unwrap_or_else(|| panic!("hits: {value}"))
            .iter()
            .map(|hit| {
                hit["path"]
                    .as_str()
                    .unwrap_or_else(|| panic!("hit path: {hit}"))
                    .replace(&self.directory.path().display().to_string(), "<root>")
            })
            .collect();
        paths.sort();
        paths
    }

    fn timing_path(&self) -> PathBuf {
        let folder = self.directory.path().join("timing");
        fs::create_dir_all(&folder).expect("timing folder");
        folder.join("stages.jsonl")
    }
}

fn execute(command: &mut Command) -> Output {
    let capture = tempfile::tempdir().expect("capture");
    let stdin_path = capture.path().join("stdin");
    fs::write(&stdin_path, b"").expect("request input");
    let stdout_path = capture.path().join("stdout");
    let stderr_path = capture.path().join("stderr");
    let mut child = command
        .stdin(fs::File::open(stdin_path).expect("stdin"))
        .stdout(fs::File::create(&stdout_path).expect("stdout"))
        .stderr(fs::File::create(&stderr_path).expect("stderr"))
        .spawn()
        .expect("spawn production fsfs");
    let started = Instant::now();
    let status = loop {
        if let Some(status) = child.try_wait().expect("poll fsfs") {
            break status;
        }
        if started.elapsed() >= Duration::from_secs(180) {
            let _ = child.kill();
            let _ = child.wait();
            panic!(
                // ubs:ignore — integration-test assertion: a timed-out child must fail the test.
                "fsfs timed out\nstdout: {}\nstderr: {}",
                fs::read_to_string(&stdout_path).unwrap_or_default(),
                fs::read_to_string(&stderr_path).unwrap_or_default(),
            );
        }
        std::thread::sleep(Duration::from_millis(10));
    };
    Output {
        status,
        stdout: fs::read(stdout_path).expect("captured stdout"),
        stderr: fs::read(stderr_path).expect("captured stderr"),
    }
}

fn json_output(output: &Output) -> Value {
    assert!(
        output.status.success(),
        "status: {}\nstdout: {}\nstderr: {}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    let value: Value = serde_json::from_slice(&output.stdout).expect("one JSON envelope");
    assert_eq!(value["ok"], true, "{value}");
    value
}

/// Remove the fields that differ between two otherwise identical runs.
fn normalized(stdout: &[u8], root: &Path) -> Value {
    let text = String::from_utf8(stdout.to_vec()).expect("UTF-8 stdout");
    let root = root.display().to_string();
    let mut value: Value =
        serde_json::from_str(&text.replace(&root, "<root>")).expect("one JSON envelope");
    let object = value.as_object_mut().expect("envelope object");
    object.remove("ts");
    if let Some(data) = object.get_mut("data").and_then(Value::as_object_mut) {
        for field in ["generation_id", "generation_path", "manifest_sha256"] {
            data.remove(field);
        }
    }
    value
}

#[test]
fn c1a_delete_matches_switch_off_and_round_trips_without_the_switch() {
    let plain = Fixture::lexical_store();
    let off = execute(&mut plain.command("delete", &["alpha.md"]));
    assert_eq!(json_output(&off)["data"]["deleted"], 1);

    let cloned = Fixture::lexical_store();
    let timing = cloned.timing_path();
    let on = execute(
        cloned
            .command("delete", &["alpha.md"])
            .env("FSFS_EXP_C1A", "1")
            .env(TIMING_ENV, &timing),
    );
    assert_eq!(json_output(&on)["data"]["deleted"], 1);
    assert_eq!(
        normalized(&on.stdout, cloned.directory.path()),
        normalized(&off.stdout, plain.directory.path()),
        "switch C1a changed the delete output"
    );

    let copy_lines: Vec<Value> = fs::read_to_string(&timing)
        .expect("timing report")
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).expect("one JSON object per line"))
        .filter(|line| line["stage"] == "copy_candidate")
        .collect();
    assert_eq!(copy_lines.len(), 1, "{copy_lines:?}");
    assert_eq!(copy_lines[0]["switches"], serde_json::json!(["C1a"]));
    eprintln!("C1a copy_candidate: {}", copy_lines[0]);

    let remaining = vec!["beta.md".to_owned(), "gamma.md".to_owned()];
    assert_eq!(plain.search_paths(), remaining);
    assert_eq!(cloned.search_paths(), remaining);

    // Round trip: the store mutated with the switch on accepts another
    // mutation, and then a search, with nothing set.
    let again = execute(&mut cloned.command("delete", &["beta.md"]));
    assert_eq!(json_output(&again)["data"]["deleted"], 1);
    assert_eq!(cloned.search_paths(), vec!["gamma.md".to_owned()]);
}
