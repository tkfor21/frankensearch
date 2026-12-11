//! Production-executable coverage for opt-in stage timing.
//!
//! `FSFS_EXP_STAGE_TIMING` is set only on the spawned child, never on this
//! test process. Lexical-only stores need no models. The vector stages need a
//! semantic store, so those cases are ignored unless a verified model cache is
//! provisioned through `FSFS_COMPLETE_GENERATION_TEST_MODEL_DIR`, exactly as in
//! `complete_generations_cli.rs`.
#![cfg(unix)]

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::time::{Duration, Instant};

use frankensearch_fsfs::FsfsConfig;
use serde_json::Value;

const TIMING_ENV: &str = "FSFS_EXP_STAGE_TIMING";
const MODEL_DIR_ENV: &str = "FSFS_COMPLETE_GENERATION_TEST_MODEL_DIR";

struct Fixture {
    directory: tempfile::TempDir,
    source: PathBuf,
    store: PathBuf,
    config: PathBuf,
    executable: PathBuf,
    semantic: bool,
}

impl Fixture {
    fn new() -> Self {
        let directory = tempfile::tempdir().expect("fixture");
        let source = directory.path().join("source");
        let store = directory.path().join("store");
        let config = directory.path().join("fsfs.toml");
        fs::create_dir(&source).expect("source");
        fs::write(source.join("alpha.md"), "sharedtoken alpha document").expect("alpha");
        fs::write(source.join("beta.md"), "sharedtoken beta document").expect("beta");
        let fixture = Self {
            directory,
            source,
            store,
            config,
            executable: PathBuf::from(env!("CARGO_BIN_EXE_fsfs")),
            semantic: false,
        };
        fixture.write_config(None);
        fixture
    }

    fn write_config(&self, model_dir: Option<&Path>) {
        let mut config = FsfsConfig::default();
        config.indexing.offline = true;
        config.indexing.watch_mode = false;
        config.indexing.quality_model.clear();
        config.search.fast_only = true;
        config.search.rerank = false;
        "{index_dir}/catalog.sqlite".clone_into(&mut config.storage.db_path);
        if let Some(path) = model_dir {
            config.indexing.model_dir = path.display().to_string();
        }
        fs::write(&self.config, config.to_toml().expect("TOML")).expect("fixture config");
    }

    /// A published lexical-only complete-generation store. Needs no models.
    fn lexical_store() -> Self {
        let fixture = Self::new();
        let indexed = json_output(
            &execute(
                fixture
                    .command("index", "json")
                    .env("FSFS_COMPLETE_GENERATIONS", "1")
                    .arg("--no-watch-mode"),
            ),
            true,
        );
        assert_eq!(indexed["data"]["indexed_files"], 2, "{indexed}");
        fixture
    }

    /// A published semantic (fast-tier) complete-generation store.
    fn semantic_store() -> Self {
        let models = PathBuf::from(
            std::env::var_os(MODEL_DIR_ENV)
                .expect("provide the verified semantic model-cache root"),
        );
        let models = fs::canonicalize(models).expect("model-cache root");
        let mut fixture = Self::new();
        fixture.semantic = true;
        fixture.write_config(Some(&models));
        let indexed = json_output(
            &execute(
                fixture
                    .command("index", "json")
                    .env("FSFS_COMPLETE_GENERATIONS", "1")
                    .arg("--no-watch-mode"),
            ),
            true,
        );
        assert_eq!(indexed["data"]["publication"], "durable", "{indexed}");
        fixture
    }

    fn command(&self, command: &str, format: &str) -> Command {
        let mut child = Command::new(&self.executable);
        // Remove only application overrides from this child's environment,
        // including any timing path inherited from the test process.
        for (key, _) in std::env::vars_os() {
            let name = key.to_string_lossy();
            if name.starts_with("FSFS_") || name.starts_with("FRANKENSEARCH_") {
                child.env_remove(key);
            }
        }
        child
            .current_dir(self.directory.path())
            .env("FRANKENSEARCH_CHECK_UPDATES", "0")
            .arg(command);
        match command {
            "index" => {
                child.arg(&self.source);
            }
            "search" => {
                child.arg("sharedtoken");
            }
            "delete" => {
                child.arg("alpha.md");
            }
            _ => {}
        }
        child
            .arg("--config")
            .arg(&self.config)
            .arg("--index-dir")
            .arg(&self.store)
            .args(["--format", format, "--quiet"]);
        if !self.semantic {
            let home = self.directory.path().join("home");
            child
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
        }
        child
    }

    /// The timing file, in a folder that exists.
    fn timing_path(&self) -> PathBuf {
        let folder = self.directory.path().join("timing");
        fs::create_dir_all(&folder).expect("timing folder");
        folder.join("stages.jsonl")
    }
}

fn execute(command: &mut Command) -> Output {
    execute_with_input(command, b"")
}

fn execute_with_input(command: &mut Command, input: &[u8]) -> Output {
    let capture = tempfile::tempdir().expect("capture");
    let stdin_path = capture.path().join("stdin");
    fs::write(&stdin_path, input).expect("request input");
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

fn json_output(output: &Output, success: bool) -> Value {
    assert_eq!(
        output.status.success(),
        success,
        "status: {}\nstdout: {}\nstderr: {}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    let value: Value = serde_json::from_slice(&output.stdout).expect("one JSON envelope");
    assert_eq!(value["ok"], success);
    value
}

fn report_lines(path: &Path) -> Vec<Value> {
    let text = fs::read_to_string(path)
        .unwrap_or_else(|error| panic!("timing report {}: {error}", path.display()));
    text.lines()
        .map(|line| serde_json::from_str(line).expect("one JSON object per line"))
        .collect()
}

fn stage_counts(lines: &[Value]) -> BTreeMap<String, usize> {
    let mut counts = BTreeMap::new();
    for line in lines {
        let stage = line["stage"].as_str().expect("stage name").to_owned();
        *counts.entry(stage).or_insert(0) += 1;
    }
    counts
}

fn ns(line: &Value) -> u64 {
    line["ns"].as_u64().expect("ns")
}

/// Every line belongs to `op` and took time; exactly one `total` covers every
/// other stage; each `required` stage appears; and the per-stage line counts
/// observed on this fixture are pinned.
fn assert_report(path: &Path, op: &str, required: &[&str], observed: &[(&str, usize)]) {
    let lines = report_lines(path);
    let counts = stage_counts(&lines);
    for line in &lines {
        assert_eq!(line["v"], 1, "{line}");
        assert_eq!(line["op"], op, "{line}");
        assert!(ns(line) > 0, "{line}");
    }
    for stage in required {
        assert!(
            counts.get(*stage).copied().unwrap_or(0) >= 1,
            "missing {stage}: {counts:?}"
        );
    }
    assert_eq!(counts.get("total"), Some(&1), "{counts:?}");
    let total = lines
        .iter()
        .find(|line| line["stage"] == "total")
        .map(ns)
        .expect("total line");
    for line in &lines {
        assert!(total >= ns(line), "total {total} < {line}");
    }
    let expected = observed
        .iter()
        .map(|(stage, count)| ((*stage).to_owned(), *count))
        .collect::<BTreeMap<_, _>>();
    assert_eq!(counts, expected, "observed per-stage line counts");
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

/// The same `delete` on three identical stores: nothing set, timing unset with
/// the report folder present, and timing on. Only the timing-on run writes a
/// report, and all three print the same normalized stdout, so turning timing
/// on changes no output. That the timing-off path matches the base commit was
/// established by inspection: with the variable unset every guard holds `None`
/// and `write_report` is never called, so no code path differs from the base.
#[test]
fn timing_off_creates_no_file_and_changes_no_output() {
    // Nothing set.
    let plain = Fixture::lexical_store();
    let first = execute(&mut plain.command("delete", "json"));
    assert_eq!(json_output(&first, true)["data"]["deleted"], 1);

    // Timing still unset, but the folder a report would go to is present.
    let with_folder = Fixture::lexical_store();
    let timing = with_folder.timing_path();
    let second = execute(&mut with_folder.command("delete", "json"));
    assert_eq!(json_output(&second, true)["data"]["deleted"], 1);

    // Timing on.
    let timed = Fixture::lexical_store();
    let timed_report = timed.timing_path();
    let third = execute(
        timed
            .command("delete", "json")
            .env(TIMING_ENV, &timed_report),
    );
    assert_eq!(json_output(&third, true)["data"]["deleted"], 1);

    assert!(!timing.exists(), "timing off must not create a report");
    assert_eq!(
        fs::read_dir(timing.parent().unwrap()).unwrap().count(),
        0,
        "timing off must not write into the timing folder"
    );
    assert!(
        !plain.directory.path().join("timing").exists(),
        "the run with nothing set must not create a timing folder"
    );
    assert!(!report_lines(&timed_report).is_empty());
    let off = normalized(&first.stdout, plain.directory.path());
    assert_eq!(
        off,
        normalized(&second.stdout, with_folder.directory.path())
    );
    assert_eq!(off, normalized(&third.stdout, timed.directory.path()));
}

#[test]
fn delete_on_lexical_store_reports_reached_stages() {
    let fixture = Fixture::lexical_store();
    let timing = fixture.timing_path();
    let output = execute(fixture.command("delete", "json").env(TIMING_ENV, &timing));
    let value = json_output(&output, true);
    assert_eq!(value["data"]["deleted"], 1, "{value}");
    assert_report(
        &timing,
        "delete",
        &[
            "total",
            "admit_hash",
            "quill_target_select",
            "copy_candidate",
            "quill_open",
            "quill_write",
            "quill_publish",
            "sidecar_encode",
            "seal_hash",
            "seal_flush",
            "pointer_switch",
            "retention",
        ],
        &[
            ("total", 1),
            ("admit_hash", 3),
            ("quill_target_select", 1),
            ("copy_candidate", 1),
            ("quill_open", 1),
            ("quill_write", 1),
            ("quill_publish", 2),
            ("sidecar_encode", 1),
            ("seal_hash", 2),
            ("seal_flush", 1),
            ("pointer_switch", 1),
            ("retention", 1),
        ],
    );
}

#[test]
#[ignore = "requires FSFS_COMPLETE_GENERATION_TEST_MODEL_DIR with a verified Potion cache"]
fn delete_reports_every_mutation_stage() {
    let fixture = Fixture::semantic_store();
    let timing = fixture.timing_path();
    let output = execute(fixture.command("delete", "json").env(TIMING_ENV, &timing));
    let value = json_output(&output, true);
    assert_eq!(value["data"]["deleted"], 1, "{value}");
    assert_report(
        &timing,
        "delete",
        &[
            "total",
            "admit_hash",
            "copy_candidate",
            "vector_mutate",
            "vector_rewrite",
            "sidecar_encode",
            "quill_open",
            "quill_write",
            "quill_publish",
            "seal_hash",
            "seal_flush",
            "pointer_switch",
        ],
        &[
            ("total", 1),
            ("admit_hash", 3),
            ("quill_target_select", 1),
            ("copy_candidate", 1),
            ("vector_mutate", 1),
            ("vector_rewrite", 1),
            ("quill_open", 1),
            ("quill_write", 1),
            ("quill_publish", 2),
            ("sidecar_encode", 1),
            ("seal_hash", 2),
            ("seal_flush", 1),
            ("pointer_switch", 1),
            ("retention", 1),
        ],
    );
}

#[test]
fn append_reports_stages() {
    let fixture = Fixture::lexical_store();
    let timing = fixture.timing_path();
    let output = execute_with_input(
        fixture
            .command("append-batch", "json")
            .env(TIMING_ENV, &timing),
        b"{\"id\":\"gamma.md\",\"text\":\"sharedtoken gamma document\"}\n",
    );
    let value = json_output(&output, true);
    assert_eq!(value["data"]["appended"], 1, "{value}");
    assert_report(
        &timing,
        "append-batch",
        &[
            "total",
            "admit_hash",
            "copy_candidate",
            "quill_open",
            "quill_write",
            "quill_publish",
            "sidecar_encode",
            "seal_hash",
            "seal_flush",
            "pointer_switch",
            "retention",
        ],
        &[
            ("total", 1),
            ("admit_hash", 4),
            ("copy_candidate", 1),
            ("quill_open", 1),
            ("quill_write", 1),
            ("quill_publish", 2),
            ("sidecar_encode", 1),
            ("seal_hash", 2),
            ("seal_flush", 1),
            ("pointer_switch", 1),
            ("retention", 1),
        ],
    );
}

#[test]
#[ignore = "requires FSFS_COMPLETE_GENERATION_TEST_MODEL_DIR with a verified Potion cache"]
fn compact_reports_stages() {
    let fixture = Fixture::semantic_store();
    let timing = fixture.timing_path();
    let output = execute(fixture.command("compact", "json").env(TIMING_ENV, &timing));
    let value = json_output(&output, true);
    assert_eq!(value["data"]["generation_changed"], true, "{value}");
    assert_report(
        &timing,
        "compact",
        &[
            "total",
            "admit_hash",
            "copy_candidate",
            "vector_rewrite",
            "sidecar_encode",
            "seal_hash",
            "seal_flush",
            "pointer_switch",
            "retention",
        ],
        &[
            ("total", 1),
            ("admit_hash", 4),
            ("copy_candidate", 1),
            ("vector_rewrite", 1),
            ("sidecar_encode", 1),
            ("seal_hash", 2),
            ("seal_flush", 1),
            ("pointer_switch", 1),
            ("retention", 1),
        ],
    );
}

#[test]
fn search_reports_stages() {
    let fixture = Fixture::lexical_store();
    let timing = fixture.timing_path();
    let output = execute(
        fixture
            .command("search", "json")
            .arg("--no-daemon")
            .env(TIMING_ENV, &timing),
    );
    let value = json_output(&output, true);
    assert_eq!(
        value["data"]["hits"].as_array().map(Vec::len),
        Some(2),
        "{value}"
    );
    assert_report(
        &timing,
        "search",
        &["total", "search_open", "search_query"],
        &[
            ("total", 1),
            ("admit_hash", 1),
            ("search_open", 1),
            ("search_query", 1),
        ],
    );
}

#[test]
#[ignore = "requires FSFS_COMPLETE_GENERATION_TEST_MODEL_DIR with a verified Potion cache"]
fn semantic_append_reports_model_and_vector_stages() {
    let fixture = Fixture::semantic_store();
    let timing = fixture.timing_path();
    let output = execute_with_input(
        fixture
            .command("append-batch", "json")
            .env(TIMING_ENV, &timing),
        b"{\"id\":\"gamma.md\",\"text\":\"sharedtoken gamma document\"}\n",
    );
    let value = json_output(&output, true);
    assert_eq!(value["data"]["appended"], 1, "{value}");
    assert_report(
        &timing,
        "append-batch",
        &[
            "total",
            "model_load_fast",
            "identity_check",
            "vector_mutate",
            "vector_rewrite",
        ],
        &[
            ("total", 1),
            ("admit_hash", 4),
            ("copy_candidate", 1),
            ("model_load_fast", 1),
            ("identity_check", 3),
            ("quill_open", 1),
            ("quill_write", 1),
            ("quill_publish", 2),
            ("vector_mutate", 2),
            ("vector_rewrite", 1),
            ("sidecar_encode", 1),
            ("seal_hash", 2),
            ("seal_flush", 1),
            ("pointer_switch", 1),
            ("retention", 1),
        ],
    );
}

#[test]
#[ignore = "requires FSFS_COMPLETE_GENERATION_TEST_MODEL_DIR with a verified Potion cache"]
fn semantic_search_reports_model_stages() {
    let fixture = Fixture::semantic_store();
    let timing = fixture.timing_path();
    let output = execute(
        fixture
            .command("search", "json")
            .arg("--no-daemon")
            .env(TIMING_ENV, &timing),
    );
    let value = json_output(&output, true);
    assert_eq!(
        value["data"]["hits"].as_array().map(Vec::len),
        Some(2),
        "{value}"
    );
    assert_report(
        &timing,
        "search",
        &[
            "total",
            "search_open",
            "search_query",
            "model_load_fast",
            "identity_check",
        ],
        &[
            ("total", 1),
            ("admit_hash", 1),
            ("search_open", 1),
            ("model_load_fast", 1),
            ("identity_check", 1),
            ("search_query", 1),
        ],
    );

    // The same query again may be answered from the persisted answer cache,
    // whose fast producer is checked by `CachedFastProducer::validate`.
    let repeat = timing.with_file_name("repeat.jsonl");
    let output = execute(
        fixture
            .command("search", "json")
            .arg("--no-daemon")
            .env(TIMING_ENV, &repeat),
    );
    json_output(&output, true);
    assert_report(
        &repeat,
        "search",
        &["total", "search_open", "search_query", "identity_check"],
        &[
            ("total", 1),
            ("admit_hash", 1),
            ("search_open", 1),
            ("identity_check", 5),
            ("search_query", 1),
        ],
    );
}

#[test]
fn unwritable_timing_path_does_not_fail_the_command() {
    let fixture = Fixture::lexical_store();
    let timing = fixture
        .directory
        .path()
        .join("missing-folder")
        .join("stages.jsonl");
    let output = execute(fixture.command("delete", "json").env(TIMING_ENV, &timing));
    assert_eq!(output.status.code(), Some(0));
    let value = json_output(&output, true);
    assert_eq!(value["data"]["deleted"], 1, "{value}");
    assert_eq!(value["data"]["generation_changed"], true, "{value}");
    assert!(!timing.exists());
    assert!(!timing.parent().unwrap().exists());
}

#[test]
fn failed_command_still_reports_reached_stages() {
    let fixture = Fixture::new();
    // The configured index directory is an ordinary folder, not a store.
    fs::create_dir(&fixture.store).expect("not a store");
    fs::write(fixture.store.join("notes.txt"), "not an index").expect("plain file");
    let timing = fixture.timing_path();
    let output = execute(fixture.command("delete", "json").env(TIMING_ENV, &timing));
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    json_output(&output, false);
    // A plain folder takes the legacy route, which fails before any guarded
    // stage (`index_not_found`): only `total` is reached.
    assert_report(&timing, "delete", &["total"], &[("total", 1)]);
}

#[test]
fn failed_command_after_admit_reports_admit_hash() {
    use std::os::unix::fs::PermissionsExt;

    let fixture = Fixture::lexical_store();
    // The selected generation is admitted, then allocating the successor in a
    // read-only generations folder fails.
    let generations = fixture.store.join("generations");
    let original = fs::metadata(&generations).unwrap().permissions();
    fs::set_permissions(&generations, fs::Permissions::from_mode(0o555)).unwrap();
    let timing = fixture.timing_path();
    let output = execute(fixture.command("delete", "json").env(TIMING_ENV, &timing));
    fs::set_permissions(&generations, original).unwrap();
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    json_output(&output, false);
    // Admission and target selection finish; allocation fails with
    // `io_error` (PermissionDenied) before the candidate copy.
    assert_report(
        &timing,
        "delete",
        &["total", "admit_hash", "quill_target_select"],
        &[("total", 1), ("admit_hash", 1), ("quill_target_select", 1)],
    );
}
