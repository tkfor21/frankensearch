//! Production-executable correctness checks for opt-in experiment switches.
//!
//! Switch and timing variables are set only on the spawned child, never on
//! this test process. Each check runs the same command on identical
//! lexical-only stores with the switch off and on, and then requires that a
//! store mutated with the switch on still opens, searches and accepts another
//! mutation with nothing set.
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
    /// A published lexical-only complete-generation store of three documents.
    fn lexical_store() -> Self {
        Self::store(None)
    }

    /// A published semantic (fast-tier) complete-generation store of three
    /// documents, built from the verified model cache named by
    /// `FSFS_COMPLETE_GENERATION_TEST_MODEL_DIR`.
    fn semantic_store() -> Self {
        Self::store_with(Some(&Self::model_cache()), false)
    }

    fn model_cache() -> PathBuf {
        let models = PathBuf::from(
            std::env::var_os(MODEL_DIR_ENV)
                .expect("provide the verified semantic model-cache root"),
        );
        fs::canonicalize(models).expect("model-cache root")
    }

    fn store(model_dir: Option<&Path>) -> Self {
        Self::store_with(model_dir, false)
    }

    fn store_with(model_dir: Option<&Path>, quality: bool) -> Self {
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
        if !quality {
            settings.indexing.quality_model.clear();
        }
        settings.search.fast_only = !quality;
        settings.search.rerank = false;
        "{index_dir}/catalog.sqlite".clone_into(&mut settings.storage.db_path);
        if let Some(path) = model_dir {
            settings.indexing.model_dir = path.display().to_string();
        }
        fs::write(&config, settings.to_toml().expect("TOML")).expect("fixture config");
        let fixture = Self {
            directory,
            source,
            store,
            config,
            executable: PathBuf::from(env!("CARGO_BIN_EXE_fsfs")),
            semantic: model_dir.is_some(),
        };
        let indexed = json_output(&execute(
            fixture
                .command("index", &[])
                .env("FSFS_COMPLETE_GENERATIONS", "1")
                .arg("--no-watch-mode"),
        ));
        assert_eq!(indexed["data"]["indexed_files"], 3, "{indexed}");
        if fixture.semantic {
            assert_eq!(indexed["data"]["publication"], "durable", "{indexed}");
        }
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
            .args(["--format", "json", "--quiet"]);
        if self.semantic {
            // As in `exp_stage_timing`: the semantic store reads its models
            // from the configured cache, so the profile is not isolated.
            return child;
        }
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

/// Copy a store folder, keeping its relative layout and symbolic links.
fn copy_dir(from: &Path, to: &Path) {
    fs::create_dir(to).expect("copy folder");
    for entry in fs::read_dir(from).expect("read folder") {
        let entry = entry.expect("entry");
        let (source, target) = (entry.path(), to.join(entry.file_name()));
        let kind = entry.file_type().expect("file type");
        if kind.is_dir() {
            copy_dir(&source, &target);
        } else if kind.is_symlink() {
            std::os::unix::fs::symlink(fs::read_link(&source).expect("link"), &target)
                .expect("copy link");
        } else if kind.is_file() {
            fs::copy(&source, &target).expect("copy file");
        } else {
            panic!("unexpected store entry {}", source.display()); // ubs:ignore — test fixture.
        }
    }
}

/// Generation-relative path to SHA-256 of every regular file under `root`.
fn digests(root: &Path) -> BTreeMap<String, Vec<u8>> {
    use sha2::{Digest, Sha256};
    fn walk(root: &Path, folder: &Path, out: &mut BTreeMap<String, Vec<u8>>) {
        for entry in fs::read_dir(folder).expect("read generation") {
            let path = entry.expect("entry").path();
            let kind = fs::symlink_metadata(&path).expect("metadata").file_type();
            if kind.is_dir() {
                walk(root, &path, out);
            } else {
                assert!(kind.is_file(), "non-regular {}", path.display());
                let relative = path.strip_prefix(root).expect("relative");
                let digest = Sha256::digest(fs::read(&path).expect("read file"));
                out.insert(relative.display().to_string(), digest.to_vec());
            }
        }
    }
    let mut out = BTreeMap::new();
    walk(root, root, &mut out);
    out
}

/// The single `copy_candidate` timing line of one command.
fn copy_line(timing: &Path) -> Value {
    let lines: Vec<Value> = fs::read_to_string(timing)
        .expect("timing report")
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).expect("one JSON object per line"))
        .filter(|line| line["stage"] == "copy_candidate")
        .collect();
    assert_eq!(lines.len(), 1, "{lines:?}");
    lines.into_iter().next().expect("one line")
}

impl Fixture {
    /// Every hit for `sharedtoken` as (path, score), in ranked order.
    fn search_hits(&self) -> Vec<(String, String)> {
        let value = json_output(&execute(
            &mut self.command("search", &["sharedtoken", "--no-daemon"]),
        ));
        value["data"]["hits"]
            .as_array()
            .unwrap_or_else(|| panic!("hits: {value}"))
            .iter()
            .map(|hit| {
                (
                    hit["path"].as_str().unwrap_or_default().to_owned(),
                    hit["score"].to_string(),
                )
            })
            .collect()
    }
}

/// Files whose bytes embed something run-specific, compared by name only. A
/// second switch-off run of the same mutation is printed beside them as
/// evidence (Quill's manifests carry a time in seconds, so two quick runs can
/// agree on them by chance).
const RUN_SPECIFIC: &[&str] = &[
    // The seal inventory: the generation id and the digests of the files below.
    "FSFS-BUNDLE.json",
    // Reuse receipt and sentinel: the generation path and the command's time.
    "FSFS-REUSE.json",
    "index_sentinel.json",
    // Quill's manifest and its predecessor copy: a commit time.
    "lexical/quill-v1/MANIFEST",
    "lexical/quill-v1/MANIFEST.prev",
    // An append's document revision is the wall-clock time in milliseconds.
    "lexical/index_manifest.json",
    "vector/index_manifest.json",
];

#[test]
#[ignore = "requires FSFS_COMPLETE_GENERATION_TEST_MODEL_DIR with a verified Potion cache"]
fn c1b_generation_matches_switch_off() {
    let fixture = Fixture::semantic_store();
    let folder = fixture.directory.path().to_path_buf();
    // Every run starts from a copy of this store at the same absolute path.
    let base = folder.join("base");
    copy_dir(&fixture.store, &base);
    fs::rename(&fixture.store, folder.join("indexed")).expect("set the indexed store aside");
    let cases: [(&str, &[&str], &[u8]); 3] = [
        ("delete", &["alpha.md"], b""),
        (
            "append-batch",
            &[],
            b"{\"id\":\"delta.md\",\"text\":\"sharedtoken delta document\"}\n",
        ),
        ("compact", &[], b""),
    ];
    let variants: [(&str, &[&str]); 4] = [
        ("off", &[]),
        ("off-again", &[]),
        ("c1b", &["FSFS_EXP_C1B"]),
        ("c1a+c1b", &["FSFS_EXP_C1A", "FSFS_EXP_C1B"]),
    ];
    for (command, args, input) in cases {
        let mut runs = Vec::new();
        for (label, switches) in variants {
            copy_dir(&base, &fixture.store);
            let timing = folder.join(format!("timing-{command}-{label}.jsonl"));
            let mut child = fixture.command(command, args);
            for switch in switches {
                child.env(switch, "1");
            }
            let output = execute_with_input(child.env(TIMING_ENV, &timing), input);
            let value = json_output(&output);
            let generation = PathBuf::from(
                value["data"]["generation_path"]
                    .as_str()
                    .unwrap_or_else(|| panic!("generation_path: {value}")),
            );
            let files = digests(&generation);
            let hits = fixture.search_hits();
            let copied = copy_line(&timing);
            eprintln!("{command} {label} copy_candidate: {copied}");
            if !switches.is_empty() {
                // Round trip with nothing set: mutate, then search.
                let again = execute(&mut fixture.command("delete", &["beta.md"]));
                assert_eq!(
                    json_output(&again)["data"]["deleted"],
                    1,
                    "{command} {label}"
                );
                let after = fixture.search_hits();
                assert!(!after.is_empty(), "{command} {label}");
                assert!(
                    after.iter().all(|(path, _)| !path.ends_with("beta.md")),
                    "{command} {label}: {after:?}"
                );
            }
            fs::rename(&fixture.store, folder.join(format!("{command}-{label}")))
                .expect("set the mutated store aside");
            let mut output = normalized(&output.stdout, &folder);
            // Compaction reports its wall-clock durations.
            if let Some(data) = output["data"].as_object_mut() {
                data.retain(|key, _| !key.ends_with("_elapsed_ms"));
            }
            runs.push((label, output, files, hits, copied));
        }
        let (_, off_output, off_files, off_hits, off_copied) = &runs[0];
        // The files C1b leaves out or clones are compared by digest.
        for name in ["vector/index.fsvi", "vector/index.fsvi.fec"] {
            assert!(off_files.contains_key(name), "{command}: {name} absent");
            assert!(!RUN_SPECIFIC.contains(&name), "{name}");
        }
        for (label, output, files, hits, copied) in &runs[1..] {
            assert_eq!(output, off_output, "{command} {label}: output");
            assert_eq!(hits, off_hits, "{command} {label}: search results");
            assert_eq!(
                files.keys().collect::<Vec<_>>(),
                off_files.keys().collect::<Vec<_>>(),
                "{command} {label}: file names"
            );
            let differing: Vec<&String> = files
                .iter()
                .filter(|(name, digest)| off_files[*name] != **digest)
                .map(|(name, _)| name)
                .collect();
            eprintln!("{command} {label} run-specific files: {differing:?}");
            for name in &differing {
                assert!(
                    RUN_SPECIFIC.contains(&name.as_str()),
                    "{command} {label}: {name} differs from the switch-off generation"
                );
            }
            if *label == "off-again" {
                continue;
            }
            assert_eq!(
                copied["switches"].as_array().map(Vec::len),
                Some(switches_len(label))
            );
            assert!(
                copied["write_bytes"].as_u64() < off_copied["write_bytes"].as_u64(),
                "{command} {label}: the copy wrote no less: {copied} vs {off_copied}"
            );
        }
    }
}

fn switches_len(label: &str) -> usize {
    label.split('+').count()
}

/// Longer than the digest memo's fine-grained settling margin (100 ms): a
/// receipt entry is honored only for a file whose ctime is that old.
const C2_SETTLE: Duration = Duration::from_millis(250);

impl Fixture {
    fn receipts(&self) -> PathBuf {
        self.store.join("digest-receipts")
    }

    /// The selected generation id (second line of `FSFS-CURRENT`).
    fn current_generation(&self) -> String {
        fs::read_to_string(self.store.join("FSFS-CURRENT"))
            .expect("selection pointer")
            .lines()
            .nth(1)
            .expect("generation id line")
            .to_owned()
    }

    /// A search with C2 on: its hits, and the bytes its admission read.
    fn c2_search(&self, label: &str) -> (Vec<String>, u64) {
        let timing = self
            .directory
            .path()
            .join(format!("timing-c2-{label}.jsonl"));
        let output = execute(
            self.command("search", &["sharedtoken", "--no-daemon"])
                .env("FSFS_EXP_C2", "1")
                .env(TIMING_ENV, &timing),
        );
        let value = json_output(&output);
        let mut paths: Vec<String> = value["data"]["hits"]
            .as_array()
            .unwrap_or_else(|| panic!("hits: {value}"))
            .iter()
            .map(|hit| hit["path"].as_str().unwrap_or_default().to_owned())
            .collect();
        paths.sort();
        let admits: Vec<Value> = fs::read_to_string(&timing)
            .expect("timing report")
            .lines()
            .map(|line| serde_json::from_str::<Value>(line).expect("one JSON object per line"))
            .filter(|line| line["stage"] == "admit_hash")
            .collect();
        assert!(!admits.is_empty(), "{label}: no admit_hash stage");
        assert!(
            admits
                .iter()
                .all(|line| line["switches"] == serde_json::json!(["C2"])),
            "{label}: {admits:?}"
        );
        let read = admits
            .iter()
            .map(|line| line["read_bytes"].as_u64().expect("read_bytes"))
            .sum();
        eprintln!(
            "C2 {label}: {} admit_hash stage(s), read_bytes {read}",
            admits.len()
        );
        (paths, read)
    }

    /// Exit code of a search, with or without C2, that must fail.
    fn failing_search(&self, c2: bool) -> Option<i32> {
        let mut command = self.command("search", &["sharedtoken", "--no-daemon"]);
        if c2 {
            command.env("FSFS_EXP_C2", "1");
        }
        let output = execute(&mut command);
        assert!(
            !output.status.success(),
            "a tampered store was admitted (C2 {c2}): {}",
            String::from_utf8_lossy(&output.stdout)
        );
        output.status.code()
    }

    /// The largest file of the selected generation other than its sealed
    /// inventory.
    fn tamper_target(&self) -> PathBuf {
        let generation = self
            .store
            .join("generations")
            .join(self.current_generation());
        let mut files: Vec<PathBuf> = digests(&generation)
            .into_keys()
            .filter(|name| name != "FSFS-BUNDLE.json")
            .map(|name| generation.join(name))
            .collect();
        files.sort_by_key(|path| fs::metadata(path).expect("metadata").len());
        files.pop().expect("a generation file")
    }
}

/// `read_bytes` of each line for `stage` in a timing report, in order.
fn stage_reads(timing: &Path, stage: &str) -> Vec<u64> {
    let reads: Vec<u64> = fs::read_to_string(timing)
        .expect("timing report")
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).expect("one JSON object per line"))
        .filter(|line| line["stage"] == stage)
        .map(|line| line["read_bytes"].as_u64().expect("read_bytes"))
        .collect();
    assert!(
        !reads.is_empty(),
        "no {stage} stage in {}",
        timing.display()
    );
    reads
}

/// Total length of every regular file under a generation directory.
fn generation_bytes(generation: &Path) -> u64 {
    fn walk(folder: &Path) -> u64 {
        let mut total = 0;
        for entry in fs::read_dir(folder).expect("read generation") {
            let path = entry.expect("entry").path();
            let metadata = fs::symlink_metadata(&path).expect("metadata");
            if metadata.is_dir() {
                total += walk(&path);
            } else {
                total += metadata.len();
            }
        }
        total
    }
    walk(generation)
}

/// Flip the first byte of `path` in place, keeping its length; optionally put
/// its mtime back (ctime still moves). Returns the original byte.
fn flip_first_byte(path: &Path, restore_mtime: bool) -> u8 {
    use std::io::{Read, Seek, SeekFrom, Write};
    let modified = fs::metadata(path)
        .expect("metadata")
        .modified()
        .expect("mtime");
    let mut file = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)
        .expect("open for tampering");
    let mut first = [0_u8; 1];
    file.read_exact(&mut first).expect("read first byte");
    file.seek(SeekFrom::Start(0)).expect("seek");
    file.write_all(&[first[0] ^ 0x5a]).expect("tamper");
    if restore_mtime {
        file.set_modified(modified).expect("restore mtime");
    }
    drop(file);
    if restore_mtime {
        assert_eq!(
            fs::metadata(path)
                .expect("metadata")
                .modified()
                .expect("mtime"),
            modified
        );
    }
    first[0]
}

fn put_first_byte(path: &Path, byte: u8) {
    use std::io::Write;
    let mut file = fs::OpenOptions::new()
        .write(true)
        .open(path)
        .expect("open to restore");
    file.write_all(&[byte]).expect("restore byte");
}

#[test]
fn c2_receipts_skip_admission_reads_and_never_mask_corruption() {
    let fixture = Fixture::lexical_store();
    let all = vec![
        "alpha.md".to_owned(),
        "beta.md".to_owned(),
        "gamma.md".to_owned(),
    ];
    let names = |paths: Vec<String>| -> Vec<String> {
        paths
            .into_iter()
            .map(|path| {
                Path::new(&path)
                    .file_name()
                    .expect("hit file name")
                    .to_string_lossy()
                    .into_owned()
            })
            .collect()
    };
    let off = names(fixture.search_paths());
    assert_eq!(off, all);
    assert!(!fixture.receipts().exists(), "switch off wrote a receipt");

    // First C2 admission reads and records; the second reads nothing.
    std::thread::sleep(C2_SETTLE);
    let (hits, read) = fixture.c2_search("first");
    assert_eq!(names(hits), off);
    assert!(read > 0, "the first admission must read");
    let receipt = fixture
        .receipts()
        .join(format!("{}.v1", fixture.current_generation()));
    assert!(receipt.is_file(), "no receipt at {}", receipt.display());
    let (hits, read) = fixture.c2_search("second");
    assert_eq!(names(hits), off);
    assert_eq!(read, 0, "a matching receipt must spare every read");

    // A C2 mutation admits its predecessor from the primed receipt, so every
    // admission of the predecessor reads nothing. Receipt hits are NOT put
    // in the in-process memo (only real reads are), so retention's plain
    // verification reads the predecessor's files itself, once. It records
    // the new generation's receipt at seal.
    //
    // Retention does re-admit the successor it just sealed. Whether those
    // files are read again depends on whether their ctimes had settled
    // (100 ms) when sealed, so that number varies between runs with the
    // switch on or off; it is bounded here, not compared against a
    // switch-off run (which flaked: its own number varies the same way).
    let predecessor = fixture
        .store
        .join("generations")
        .join(fixture.current_generation());
    let predecessor_bytes = generation_bytes(&predecessor);
    let timing = fixture.directory.path().join("timing-c2-delete.jsonl");
    let deleted = execute(
        fixture
            .command("delete", &["alpha.md"])
            .env("FSFS_EXP_C2", "1")
            .env(TIMING_ENV, &timing),
    );
    let admits = stage_reads(&timing, "admit_hash");
    let retention = stage_reads(&timing, "retention");
    eprintln!("C2 delete: admit_hash {admits:?}, retention {retention:?}");
    assert!(
        admits.len() >= 2,
        "expected the predecessor's admissions and retention's: {admits:?}"
    );
    let (retention_admit, predecessor_admits) = admits.split_last().expect("admissions");
    assert!(
        predecessor_admits.iter().all(|read| *read == 0),
        "every admission of the receipted predecessor must read nothing: {admits:?}"
    );
    assert_eq!(retention.len(), 1);
    let deleted = json_output(&deleted);
    assert_eq!(deleted["data"]["deleted"], 1);
    let successor = deleted["data"]["generation_id"]
        .as_str()
        .unwrap_or_else(|| panic!("generation_id: {deleted}"))
        .to_owned();
    assert_eq!(successor, fixture.current_generation());
    // Retention reads in its one admission of the selected successor (at
    // most the successor's files once) and, outside it, the predecessor's
    // files a receipt served: more than nothing, at most all of them once.
    let successor_bytes = generation_bytes(&fixture.store.join("generations").join(&successor));
    eprintln!(
        "C2 delete: successor {successor_bytes} bytes, predecessor {predecessor_bytes} bytes"
    );
    assert!(
        *retention_admit <= successor_bytes,
        "retention's admission read {retention_admit} bytes, more than the successor's {successor_bytes}"
    );
    let outside = retention[0]
        .checked_sub(*retention_admit)
        .expect("retention reads include its admission's");
    assert!(
        outside > 0,
        "retention trusted receipt-served digests without reading the predecessor"
    );
    assert!(
        outside <= predecessor_bytes,
        "retention read {outside} bytes outside its admission, more than the predecessor's {predecessor_bytes}"
    );
    let receipt = fixture.receipts().join(format!("{successor}.v1"));
    assert!(receipt.is_file(), "seal wrote no receipt");
    std::thread::sleep(C2_SETTLE);
    let remaining = vec!["beta.md".to_owned(), "gamma.md".to_owned()];
    // Files written within the settling margin of the seal's final hash are
    // read once more here (all of them in this tiny store); then none.
    let (hits, after_seal) = fixture.c2_search("after-delete");
    assert_eq!(names(hits), remaining);
    let (hits, read) = fixture.c2_search("after-delete-again");
    assert_eq!(names(hits), remaining);
    assert_eq!(read, 0);
    eprintln!("C2 first admission after a C2 delete read {after_seal} bytes");

    // A garbage receipt is ignored: same hits, every file read.
    fs::write(&receipt, b"\x00\xffnot a receipt").expect("corrupt receipt");
    let (hits, read) = fixture.c2_search("garbage-receipt");
    assert_eq!(names(hits), remaining);
    assert!(read > 0, "a garbage receipt must not spare reads");

    // Nothing set: the receipts folder is ignored by search and mutation.
    assert_eq!(names(fixture.search_paths()), remaining);
    let again = execute(&mut fixture.command("delete", &["beta.md"]));
    assert_eq!(json_output(&again)["data"]["deleted"], 1);
    assert_eq!(names(fixture.search_paths()), vec!["gamma.md".to_owned()]);
    assert!(fixture.receipts().is_dir());
    let unreceipted = fixture
        .receipts()
        .join(format!("{}.v1", fixture.current_generation()));
    assert!(!unreceipted.exists(), "switch-off delete wrote a receipt");

    // Receipted again, then tampered: C2 must fail exactly as switch-off.
    std::thread::sleep(C2_SETTLE);
    fixture.c2_search("before-tamper");
    let (_, read) = fixture.c2_search("receipted");
    assert_eq!(read, 0);
    let target = fixture.tamper_target();
    let original = flip_first_byte(&target, false);
    std::thread::sleep(C2_SETTLE);
    let c2_code = fixture.failing_search(true);
    assert_eq!(c2_code, fixture.failing_search(false), "tamper exit codes");

    // Healthy again, receipted again, then tampered with mtime restored.
    put_first_byte(&target, original);
    std::thread::sleep(C2_SETTLE);
    let (hits, read) = fixture.c2_search("restored");
    assert_eq!(names(hits), vec!["gamma.md".to_owned()]);
    assert!(read > 0);
    let (_, read) = fixture.c2_search("restored-again");
    assert_eq!(read, 0);
    flip_first_byte(&target, true);
    std::thread::sleep(C2_SETTLE);
    let c2_code = fixture.failing_search(true);
    assert_eq!(
        c2_code,
        fixture.failing_search(false),
        "tamper with restored mtime exit codes"
    );
}

/// A generation id of the store's exact shape that no store minted.
const FOREIGN_GENERATION: &str = "g-0123456789abcdef0123456789abcdef-01234567-0123456789abcdef";

/// Names directly inside `folder`, sorted.
fn listing(folder: &Path) -> Vec<String> {
    let mut names: Vec<String> = fs::read_dir(folder)
        .expect("read folder")
        .map(|entry| {
            entry
                .expect("entry")
                .file_name()
                .to_string_lossy()
                .into_owned()
        })
        .collect();
    names.sort();
    names
}

/// Write `bytes` to `path` and age its mtime by an hour.
fn plant_old(path: &Path, bytes: &[u8]) {
    fs::write(path, bytes).expect("plant");
    let file = fs::OpenOptions::new()
        .write(true)
        .open(path)
        .expect("open planted file");
    file.set_modified(std::time::SystemTime::now() - Duration::from_secs(3600))
        .expect("age planted file");
}

#[test]
fn c2_receipt_cleanup_keeps_receipts_bounded_and_spares_foreign_names() {
    let fixture = Fixture::lexical_store();
    let receipts = fixture.receipts();
    fs::create_dir(&receipts).expect("receipts folder");
    fs::write(receipts.join("notes.txt"), b"a user's note").expect("plant note");
    let stale = format!(".{FOREIGN_GENERATION}.4242.1765000000123456789.tmp");
    plant_old(&receipts.join(&stale), b"abandoned");
    let fresh = format!(".{FOREIGN_GENERATION}.4243.1765000000123456789.tmp");
    fs::write(receipts.join(&fresh), b"in flight").expect("plant fresh temporary");
    plant_old(
        &receipts.join(format!("{FOREIGN_GENERATION}.v1")),
        b"orphan",
    );
    plant_old(&receipts.join(format!("{FOREIGN_GENERATION}.v2")), b"other");

    let generations = fixture.store.join("generations");
    let mutations = 6;
    for n in 0..mutations {
        std::thread::sleep(C2_SETTLE);
        let input = format!("{{\"id\":\"c2-{n}.md\",\"text\":\"sharedtoken c2 number {n}\"}}\n");
        fixture.mutate("append-batch", &[], input.as_bytes(), &["FSFS_EXP_C2"]);
        let present = listing(&generations);
        let receipted: Vec<String> = listing(&receipts)
            .into_iter()
            .filter_map(|name| name.strip_suffix(".v1").map(str::to_owned))
            .collect();
        eprintln!("C2 cleanup after mutation {n}: generations {present:?}, receipts {receipted:?}");
        assert!(
            receipted.iter().all(|id| present.contains(id)),
            "a receipt outlived its generation: {receipted:?} vs {present:?}"
        );
        let current = fixture.current_generation();
        assert!(
            receipted.contains(&current),
            "the current generation {current} lost its receipt: {receipted:?}"
        );
    }
    let present = listing(&generations);
    assert!(
        present.len() < mutations + 1,
        "retention retired nothing: {present:?}"
    );
    let current = fixture.current_generation();
    assert!(receipts.join(format!("{current}.v1")).is_file());
    // Planted names: only the exact orphan receipt and the stale temporary went.
    let left = listing(&receipts);
    assert!(left.contains(&"notes.txt".to_owned()), "{left:?}");
    assert!(left.contains(&fresh), "{left:?}");
    assert!(
        left.contains(&format!("{FOREIGN_GENERATION}.v2")),
        "{left:?}"
    );
    assert!(!left.contains(&stale), "{left:?}");
    assert!(
        !left.contains(&format!("{FOREIGN_GENERATION}.v1")),
        "{left:?}"
    );
    assert_eq!(
        fs::read(receipts.join("notes.txt")).expect("note"),
        b"a user's note"
    );

    // The current generation's receipt is still used.
    std::thread::sleep(C2_SETTLE);
    fixture.c2_search("cleanup-prime");
    let (hits, read) = fixture.c2_search("cleanup-used");
    assert_eq!(hits.len(), 3 + mutations);
    assert_eq!(read, 0, "the surviving receipt must spare every read");
}

#[test]
fn c2_off_mutation_leaves_the_receipts_folder_untouched() {
    let fixture = Fixture::lexical_store();
    let receipts = fixture.receipts();
    fs::create_dir(&receipts).expect("receipts folder");
    let orphan = receipts.join(format!("{FOREIGN_GENERATION}.v1"));
    let stale = receipts.join(format!(
        ".{FOREIGN_GENERATION}.4242.1765000000123456789.tmp"
    ));
    plant_old(&orphan, b"orphan");
    plant_old(&stale, b"abandoned");
    let before = digests(&receipts);
    let stamps = |path: &Path| {
        fs::metadata(path)
            .expect("metadata")
            .modified()
            .expect("mtime")
    };
    let (orphan_mtime, stale_mtime) = (stamps(&orphan), stamps(&stale));
    let generations = fixture.store.join("generations");
    for n in 0..3 {
        let input = format!("{{\"id\":\"off-{n}.md\",\"text\":\"sharedtoken off number {n}\"}}\n");
        fixture.mutate("append-batch", &[], input.as_bytes(), &[]);
    }
    assert!(listing(&generations).len() < 4, "retention retired nothing");
    assert_eq!(digests(&receipts), before);
    assert_eq!(stamps(&orphan), orphan_mtime);
    assert_eq!(stamps(&stale), stale_mtime);
}

/// Every timing line of one stage.
fn stage_lines(timing: &Path, stage: &str) -> Vec<Value> {
    fs::read_to_string(timing)
        .expect("timing report")
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).expect("one JSON object per line"))
        .filter(|line| line["stage"] == stage)
        .collect()
}

/// The generation a mutation published.
fn generation_of(value: &Value) -> PathBuf {
    PathBuf::from(
        value["data"]["generation_path"]
            .as_str()
            .unwrap_or_else(|| panic!("generation_path: {value}")),
    )
}

impl Fixture {
    /// Run a mutation with the given switches; return the published generation.
    fn mutate(&self, command: &str, args: &[&str], input: &[u8], switches: &[&str]) -> PathBuf {
        let mut child = self.command(command, args);
        for switch in switches {
            child.env(switch, "1");
        }
        generation_of(&json_output(&execute_with_input(&mut child, input)))
    }

    /// File names of the hits for `sharedtoken`, from a process with the
    /// given switches.
    fn hit_names(&self, switches: &[&str]) -> Vec<String> {
        let mut child = self.command("search", &["sharedtoken", "--no-daemon"]);
        for switch in switches {
            child.env(switch, "1");
        }
        let value = json_output(&execute(&mut child));
        let mut names: Vec<String> = value["data"]["hits"]
            .as_array()
            .unwrap_or_else(|| panic!("hits: {value}"))
            .iter()
            .map(|hit| {
                let path = hit["path"].as_str().unwrap_or_default();
                path.rsplit('/').next().unwrap_or(path).to_owned()
            })
            .collect();
        names.sort();
        names
    }
}

#[test]
#[ignore = "requires FSFS_COMPLETE_GENERATION_TEST_MODEL_DIR with a verified Potion cache"]
fn f1_generation_matches_switch_off() {
    let fixture = Fixture::semantic_store();
    let folder = fixture.directory.path().to_path_buf();
    let base = folder.join("base");
    copy_dir(&fixture.store, &base);
    fs::rename(&fixture.store, folder.join("indexed")).expect("set the indexed store aside");
    let cases: [(&str, &[&str], &[u8]); 2] = [
        ("delete", &["alpha.md"], b""),
        (
            "append-batch",
            &[],
            b"{\"id\":\"delta.md\",\"text\":\"sharedtoken delta document\"}\n",
        ),
    ];
    let variants: [(&str, &[&str]); 3] = [
        ("off", &[]),
        ("f1", &["FSFS_EXP_F1"]),
        (
            "f1+c1a+c1b",
            &["FSFS_EXP_F1", "FSFS_EXP_C1A", "FSFS_EXP_C1B"],
        ),
    ];
    for (command, args, input) in cases {
        let mut runs = Vec::new();
        for (label, switches) in variants {
            copy_dir(&base, &fixture.store);
            let timing = folder.join(format!("timing-f1-{command}-{label}.jsonl"));
            let mut child = fixture.command(command, args);
            for switch in switches {
                child.env(switch, "1");
            }
            let output = execute_with_input(child.env(TIMING_ENV, &timing), input);
            let generation = generation_of(&json_output(&output));
            let files = digests(&generation);
            let hits = fixture.search_hits();
            for stage in ["copy_candidate", "seal_hash", "admit_hash"] {
                for line in stage_lines(&timing, stage) {
                    eprintln!("f1 {command} {label} {line}");
                }
            }
            if !switches.is_empty() {
                // Round trip with F1 still on for the reader, then with nothing set.
                let names = fixture.hit_names(switches);
                assert!(!names.is_empty(), "{command} {label}");
                let again = execute(&mut fixture.command("delete", &["beta.md"]));
                assert_eq!(
                    json_output(&again)["data"]["deleted"],
                    1,
                    "{command} {label}"
                );
                let after = fixture.search_hits();
                assert!(!after.is_empty(), "{command} {label}");
                assert!(
                    after.iter().all(|(path, _)| !path.ends_with("beta.md")),
                    "{command} {label}: {after:?}"
                );
            }
            fs::rename(&fixture.store, folder.join(format!("f1-{command}-{label}")))
                .expect("set the mutated store aside");
            let mut output = normalized(&output.stdout, &folder);
            if let Some(data) = output["data"].as_object_mut() {
                data.retain(|key, _| !key.ends_with("_elapsed_ms"));
            }
            runs.push((label, output, files, hits));
        }
        let (_, off_output, off_files, off_hits) = &runs[0];
        for (label, output, files, hits) in &runs[1..] {
            assert_eq!(output, off_output, "{command} {label}: output");
            assert_eq!(hits, off_hits, "{command} {label}: search results");
            assert_eq!(
                files.keys().collect::<Vec<_>>(),
                off_files.keys().collect::<Vec<_>>(),
                "{command} {label}: file names"
            );
            for (name, digest) in files {
                assert!(
                    off_files[name] == *digest || RUN_SPECIFIC.contains(&name.as_str()),
                    "{command} {label}: {name} differs from the switch-off generation"
                );
            }
        }
    }
}

impl Fixture {
    /// Every hit for `query` as (path, score), in ranked order, from a process
    /// with the given switches.
    fn ranked_hits(&self, query: &str, switches: &[&str]) -> Vec<(String, String)> {
        let mut child = self.command("search", &[query, "--no-daemon", "--limit", "100"]);
        for switch in switches {
            child.env(switch, "1");
        }
        let value = json_output(&execute(&mut child));
        value["data"]["hits"]
            .as_array()
            .unwrap_or_else(|| panic!("hits: {value}"))
            .iter()
            .map(|hit| {
                (
                    hit["path"].as_str().unwrap_or_default().to_owned(),
                    hit["score"].to_string(),
                )
            })
            .collect()
    }
}

/// Run a delete and an append on copies of one semantic store, once with
/// nothing set and once with `switches`; require identical output, generation
/// bytes (except `RUN_SPECIFIC`) and ranked hits (switch-on and switch-off
/// readers), then a switch-off delete and search on the switch-on store.
fn mutations_match_switch_off(fixture: &Fixture, tag: &str, switches: &[&str]) {
    let folder = fixture.directory.path().to_path_buf();
    let base = folder.join(format!("{tag}-base"));
    copy_dir(&fixture.store, &base);
    fs::rename(&fixture.store, folder.join(format!("{tag}-indexed")))
        .expect("set the indexed store aside");
    let cases: [(&str, &[&str], &[u8]); 2] = [
        ("delete", &["alpha.md"], b""),
        (
            "append-batch",
            &[],
            b"{\"id\":\"delta.md\",\"text\":\"sharedtoken delta document\"}\n",
        ),
    ];
    for (command, args, input) in cases {
        let mut runs = Vec::new();
        for (label, on) in [("off", &[][..]), (tag, switches)] {
            copy_dir(&base, &fixture.store);
            let mut child = fixture.command(command, args);
            for switch in on {
                child.env(switch, "1");
            }
            let output = execute_with_input(&mut child, input);
            let generation = generation_of(&json_output(&output));
            let files = digests(&generation);
            let hits = fixture.ranked_hits("sharedtoken", &[]);
            let on_hits = fixture.ranked_hits("sharedtoken delta", on);
            assert!(!hits.is_empty(), "{command} {label}");
            if !on.is_empty() {
                let again = execute(&mut fixture.command("delete", &["beta.md"]));
                assert_eq!(
                    json_output(&again)["data"]["deleted"],
                    1,
                    "{command} {label}"
                );
                let after = fixture.ranked_hits("sharedtoken", &[]);
                assert!(!after.is_empty(), "{command} {label}");
                assert!(
                    after.iter().all(|(path, _)| !path.ends_with("beta.md")),
                    "{command} {label}: {after:?}"
                );
            }
            fs::rename(
                &fixture.store,
                folder.join(format!("{tag}-{command}-{label}")),
            )
            .expect("set the mutated store aside");
            let mut output = normalized(&output.stdout, &folder);
            if let Some(data) = output["data"].as_object_mut() {
                data.retain(|key, _| !key.ends_with("_elapsed_ms"));
            }
            runs.push((output, files, hits, on_hits));
        }
        let (off_output, off_files, off_hits, off_query) = &runs[0];
        let (output, files, hits, on_query) = &runs[1];
        assert_eq!(output, off_output, "{command} {tag}: output");
        assert_eq!(hits, off_hits, "{command} {tag}: search results");
        assert_eq!(
            on_query, off_query,
            "{command} {tag}: switch-on reader results"
        );
        assert_eq!(
            files.keys().collect::<Vec<_>>(),
            off_files.keys().collect::<Vec<_>>(),
            "{command} {tag}: file names"
        );
        for (name, digest) in files {
            assert!(
                off_files[name] == *digest || RUN_SPECIFIC.contains(&name.as_str()),
                "{command} {tag}: {name} differs from the switch-off generation"
            );
        }
    }
}

/// Quill segment files of a generation: name to length.
fn quill_segments(generation: &Path) -> BTreeMap<String, u64> {
    let folder = generation.join("lexical").join("quill-v1");
    fs::read_dir(&folder)
        .unwrap_or_else(|error| panic!("{}: {error}", folder.display()))
        .map(|entry| entry.expect("entry"))
        .filter(|entry| entry.file_name().to_string_lossy().ends_with(".fslx"))
        .map(|entry| {
            (
                entry.file_name().to_string_lossy().into_owned(),
                entry.metadata().expect("metadata").len(),
            )
        })
        .collect()
}

#[test]
fn e3_one_document_appends_rewrite_fewer_segment_bytes() {
    let fixture = Fixture::lexical_store();
    let folder = fixture.directory.path().to_path_buf();
    let base = folder.join("e3-base");
    copy_dir(&fixture.store, &base);
    fs::rename(&fixture.store, folder.join("e3-indexed")).expect("set the indexed store aside");
    let mut results = Vec::new();
    for (label, switches) in [("off", &[][..]), ("e3", &["FSFS_EXP_E3"][..])] {
        copy_dir(&base, &fixture.store);
        let mut previous = quill_segments(
            &fixture
                .store
                .join("generations")
                .join(fixture.current_generation()),
        );
        let mut written = 0_u64;
        let mut peak = previous.len();
        for n in 0..64 {
            let input =
                format!("{{\"id\":\"e3-{n}.md\",\"text\":\"sharedtoken e3token number {n}\"}}\n");
            let generation = fixture.mutate("append-batch", &[], input.as_bytes(), switches);
            let current = quill_segments(&generation);
            written += current
                .iter()
                .filter(|(name, _)| !previous.contains_key(*name))
                .map(|(_, len)| len)
                .sum::<u64>();
            peak = peak.max(current.len());
            previous = current;
        }
        let hits = fixture.ranked_hits("e3token", &[]);
        let shared = fixture.ranked_hits("sharedtoken", &[]);
        eprintln!(
            "E3 {label}: 64 one-document appends wrote {written} segment bytes; peak {peak} segments, final {}",
            previous.len()
        );
        // A switch-off delete and search on the result.
        let deleted = execute(&mut fixture.command("delete", &["e3-5.md"]));
        assert_eq!(json_output(&deleted)["data"]["deleted"], 1, "{label}");
        let after = fixture.ranked_hits("e3token", &[]);
        assert_eq!(after.len() + 1, hits.len(), "{label}");
        assert!(
            after.iter().all(|(path, _)| !path.ends_with("e3-5.md")),
            "{label}"
        );
        fs::rename(&fixture.store, folder.join(format!("e3-{label}")))
            .expect("set the store aside");
        results.push((written, peak, hits, shared));
    }
    let (off_written, _, off_hits, off_shared) = &results[0];
    let (on_written, on_peak, on_hits, on_shared) = &results[1];
    assert!(
        on_written < off_written,
        "E3 wrote {on_written}, off {off_written}"
    );
    assert!(*on_peak <= 32, "E3 peak segment count {on_peak}");
    assert_eq!(on_hits.len(), 64);
    assert_eq!(on_hits, off_hits, "e3token results");
    assert_eq!(on_shared, off_shared, "sharedtoken results");
}

#[test]
fn d3c_delete_leaves_segments_for_the_next_writer_to_maintain() {
    let fixture = Fixture::lexical_store();
    let folder = fixture.directory.path().to_path_buf();
    let base = folder.join("d3c-base");
    copy_dir(&fixture.store, &base);
    fs::rename(&fixture.store, folder.join("d3c-indexed")).expect("set the indexed store aside");
    let generation = |store: &Fixture| {
        store
            .store
            .join("generations")
            .join(store.current_generation())
    };
    let names = |hits: Vec<(String, String)>| -> Vec<String> {
        let mut names = hits
            .into_iter()
            .map(|(path, _)| path.rsplit('/').next().unwrap_or_default().to_owned())
            .collect::<Vec<_>>();
        names.sort();
        names
    };
    copy_dir(&base, &fixture.store);
    let indexed = quill_segments(&generation(&fixture));
    fs::rename(&fixture.store, folder.join("d3c-probe")).expect("set the probe aside");

    let mut runs = Vec::new();
    for (label, switches) in [("off", &[][..]), ("d3c", &["FSFS_EXP_D3C"][..])] {
        copy_dir(&base, &fixture.store);
        let deleted = fixture.mutate("delete", &["alpha.md"], b"", switches);
        let segments = quill_segments(&deleted);
        let hits = names(fixture.ranked_hits("sharedtoken", &[]));
        assert_eq!(
            hits,
            ["beta.md", "gamma.md"],
            "{label}: a deleted document came back"
        );
        let on_hits = names(fixture.ranked_hits("alpha document", switches));
        assert!(
            !on_hits.contains(&"alpha.md".to_owned()),
            "{label}: {on_hits:?}"
        );
        eprintln!("D3c {label}: segments {indexed:?} -> {segments:?}");
        runs.push((label, segments));
        if switches.is_empty() {
            fs::rename(&fixture.store, folder.join("d3c-off")).expect("set aside");
        }
    }
    let (_, off_segments) = &runs[0];
    let (_, on_segments) = &runs[1];
    assert_ne!(
        off_segments, &indexed,
        "the switch-off delete should have compacted the tombstoned segment"
    );
    assert_eq!(
        on_segments, &indexed,
        "D3c rewrote a segment on a delete-only call"
    );

    // A later switch-off append runs the maintenance the delete skipped.
    let appended = fixture.mutate(
        "append-batch",
        &[],
        b"{\"id\":\"delta.md\",\"text\":\"sharedtoken delta document\"}\n",
        &[],
    );
    let after = quill_segments(&appended);
    eprintln!("D3c then switch-off append: segments {after:?}");
    assert!(
        indexed.keys().all(|name| !after.contains_key(name)),
        "the switch-off append left the tombstoned segment unmaintained: {after:?}"
    );
    assert_eq!(
        names(fixture.ranked_hits("sharedtoken", &[])),
        ["beta.md", "delta.md", "gamma.md"]
    );
}

/// A copy of the Potion model directory of the verified cache, under
/// `folder`, so a switch that writes next to the model never touches the
/// user's cache. Returns the copied model-cache root.
fn copied_potion_cache(folder: &Path) -> PathBuf {
    let root = folder.join("models");
    let name = "potion-multilingual-128M";
    fs::create_dir_all(&root).expect("model copy root");
    copy_dir(&Fixture::model_cache().join(name), &root.join(name));
    root
}

#[test]
#[ignore = "requires FSFS_COMPLETE_GENERATION_TEST_MODEL_DIR with a verified Potion cache"]
fn b3b_compiled_tokenizer_matches_switch_off() {
    let models = tempfile::tempdir().expect("model copy");
    let root = copied_potion_cache(models.path());
    let cache = root
        .join("potion-multilingual-128M")
        .join(".tokenizer.compiled.v1");
    let fixture = Fixture::store_with(Some(&root), false);
    assert!(
        !cache.exists(),
        "a switch-off index wrote the compiled cache"
    );
    mutations_match_switch_off(&fixture, "b3b", &["FSFS_EXP_B3B"]);
    assert!(cache.is_file(), "B3b wrote no compiled cache");

    // A damaged cache is refused, the tokenizer rebuilt, the cache rewritten.
    // Each query is new to the store it runs on (stores keep a query cache),
    // and the two stores are copies of the same indexed store.
    for store in ["b3b-q-off", "b3b-q-on"] {
        copy_dir(
            &fixture.directory.path().join("b3b-base"),
            &fixture.directory.path().join(store),
        );
    }
    let search_on = |store: &str, query: &str, switches: &[&str]| {
        let parked = fixture.directory.path().join(store);
        fs::rename(&parked, &fixture.store).expect("put the store in place");
        let hits = fixture.ranked_hits(query, switches);
        fs::rename(&fixture.store, &parked).expect("park the store");
        hits
    };
    let mut bytes = fs::read(&cache).expect("cache");
    let middle = bytes.len() / 2;
    bytes[middle] ^= 0x10;
    fs::write(&cache, &bytes).expect("damage the cache");
    for query in ["sharedtoken gamma", "gamma document"] {
        let expected = search_on("b3b-q-off", query, &[]);
        assert!(!expected.is_empty(), "{query}");
        assert_eq!(
            search_on("b3b-q-on", query, &["FSFS_EXP_B3B"]),
            expected,
            "{query}"
        );
        assert_ne!(
            fs::read(&cache).expect("cache"),
            bytes,
            "the damaged cache was not rewritten"
        );
    }
    // The real cache was never written.
    assert!(
        !Fixture::model_cache()
            .join("potion-multilingual-128M")
            .join(".tokenizer.compiled.v1")
            .exists()
    );
}

#[test]
#[ignore = "requires FSFS_COMPLETE_GENERATION_TEST_MODEL_DIR with a verified Potion cache"]
fn b3a_mapped_matrix_matches_switch_off() {
    let fixture = Fixture::semantic_store();
    // The mapped matrix embeds the appended document and the query; the
    // vector tier bytes and the ranked hits must equal the switch-off run's.
    mutations_match_switch_off(&fixture, "b3a", &["FSFS_EXP_B3A"]);
}

/// Full-flush counts (`syncs`) of the copy and seal stages of one delete of
/// `alpha.md` on a copy of `base`, with `switches`.
fn delete_flushes(fixture: &Fixture, base: &Path, tag: &str, switches: &[&str]) -> (u64, u64) {
    let folder = fixture.directory.path();
    if fixture.store.exists() {
        fs::rename(&fixture.store, folder.join(format!("{tag}-aside"))).expect("set aside");
    }
    copy_dir(base, &fixture.store);
    let timing = folder.join(format!("timing-{tag}.jsonl"));
    let mut child = fixture.command("delete", &["alpha.md"]);
    child.env(TIMING_ENV, &timing);
    for switch in switches {
        child.env(switch, "1");
    }
    assert_eq!(
        json_output(&execute(&mut child))["data"]["deleted"],
        1,
        "{tag}"
    );
    let syncs = |stage: &str| -> u64 {
        stage_lines(&timing, stage)
            .iter()
            .map(|line| line["syncs"].as_u64().expect("syncs"))
            .sum()
    };
    (syncs("copy_candidate"), syncs("seal_flush"))
}

#[test]
fn c3_seal_ends_with_one_full_flush_and_round_trips_without_the_switch() {
    let fixture = Fixture::lexical_store();
    let base = fixture.directory.path().join("c3-base");
    copy_dir(&fixture.store, &base);
    let off = delete_flushes(&fixture, &base, "c3-off", &[]);
    let on = delete_flushes(&fixture, &base, "c3-on", &["FSFS_EXP_C3"]);
    eprintln!("C3 full flushes (copy_candidate, seal_flush): off {off:?}, on {on:?}");
    assert!(off.0 > 0 && off.1 > 1, "switch-off flushes {off:?}");
    assert_eq!(
        on,
        (0, 1),
        "C3 must leave exactly the seal's final full flush"
    );
    // The C3 store opens, verifies and accepts mutations with nothing set.
    assert_eq!(
        fixture.hit_names(&[]),
        ["beta.md", "gamma.md"],
        "switch-off reader of the C3 generation"
    );
    let deleted = execute(&mut fixture.command("delete", &["beta.md"]));
    assert_eq!(json_output(&deleted)["data"]["deleted"], 1);
    fixture.mutate(
        "append-batch",
        &[],
        b"{\"id\":\"omega.md\",\"text\":\"sharedtoken omega document\"}\n",
        &[],
    );
    assert_eq!(fixture.hit_names(&[]), ["gamma.md", "omega.md"]);
}

/// Outcome of one killed mutation, judged by a switch-off process.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum KillOutcome {
    /// The store still selects the generation the delete started from.
    Old,
    /// The store selects the delete's generation.
    New,
}

/// Seeded `[0, 1)` sequence (a 64-bit LCG), so a failing delay replays.
fn unit_sequence(seed: u64) -> impl Iterator<Item = f64> {
    let mut state = seed;
    std::iter::repeat_with(move || {
        state = state
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        #[allow(clippy::cast_precision_loss)]
        let unit = (state >> 11) as f64 / (1_u64 << 53) as f64;
        unit
    })
}

/// Kill `fsfs delete alpha.md` (run with `switches`) with SIGKILL at `kills`
/// delays spread over its duration, each on a fresh copy of the store; after
/// each kill a switch-off process must find the old or the new generation,
/// search it, and append to it. Returns (delay ms, outcome) per kill.
fn kill_loop(
    fixture: &Fixture,
    switches: &[&str],
    kills: u32,
    seed: u64,
) -> Vec<(u128, KillOutcome)> {
    let folder = fixture.directory.path().to_path_buf();
    let base = folder.join("kill-base");
    copy_dir(&fixture.store, &base);
    let old_generation = fixture.current_generation();
    let spawn = || {
        let mut child = fixture.command("delete", &["alpha.md"]);
        for switch in switches {
            child.env(switch, "1");
        }
        child
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .expect("spawn fsfs delete")
    };
    // The duration of an uninterrupted run sets the spread of the delays.
    fs::rename(&fixture.store, folder.join("kill-indexed")).expect("set aside");
    copy_dir(&base, &fixture.store);
    let started = Instant::now();
    assert!(spawn().wait().expect("wait").success());
    let duration = started.elapsed();
    let mut outcomes = Vec::new();
    let mut units = unit_sequence(seed);
    for kill in 0..kills {
        fs::rename(&fixture.store, folder.join(format!("kill-{kill}-before"))).expect("aside");
        copy_dir(&base, &fixture.store);
        // Stratified: kill `k` lands in the k-th of `kills` equal slices of
        // 1.1 x the uninterrupted duration, at a seeded point inside it.
        let fraction = (f64::from(kill) + units.next().expect("unit")) / f64::from(kills);
        let delay = duration.mul_f64(1.1 * fraction);
        let mut child = spawn();
        std::thread::sleep(delay);
        let _ = child.kill();
        let _ = child.wait();
        let selected = fixture.current_generation();
        let outcome = if selected == old_generation {
            KillOutcome::Old
        } else {
            KillOutcome::New
        };
        let expected: &[&str] = match outcome {
            KillOutcome::Old => &["alpha.md", "beta.md", "gamma.md"],
            KillOutcome::New => &["beta.md", "gamma.md"],
        };
        assert_eq!(
            fixture.hit_names(&[]),
            expected,
            "kill {kill} after {delay:?}: {outcome:?}"
        );
        let appended = fixture.mutate(
            "append-batch",
            &[],
            b"{\"id\":\"omega.md\",\"text\":\"sharedtoken omega document\"}\n",
            &[],
        );
        assert!(appended.exists(), "kill {kill}");
        let mut after: Vec<&str> = expected.to_vec();
        after.push("omega.md");
        after.sort_unstable();
        assert_eq!(
            fixture.hit_names(&[]),
            after,
            "kill {kill} then a switch-off append"
        );
        outcomes.push((delay.as_millis(), outcome));
    }
    let old = outcomes
        .iter()
        .filter(|(_, o)| *o == KillOutcome::Old)
        .count();
    eprintln!(
        "kill loop {switches:?}: uninterrupted {duration:?}; {} kills: old {old}, new {}; {outcomes:?}",
        outcomes.len(),
        outcomes.len() - old
    );
    outcomes
}

#[test]
#[ignore = "kill loop: spawns and SIGKILLs 24 deletes; run with --include-ignored"]
fn c3_killed_deletes_leave_the_old_or_the_new_generation() {
    let fixture = Fixture::lexical_store();
    let outcomes = kill_loop(&fixture, &["FSFS_EXP_C3"], 24, 0xC3);
    assert_eq!(outcomes.len(), 24);
}
