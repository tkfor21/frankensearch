//! Immutable complete-generation publication for the fsfs library.
//!
//! A rebuild writes to a fresh directory, not to the serving generation. After
//! engine-level admission succeeds, an inventory authenticates the entire bundle
//! and one atomic pointer switch publishes it. Within one process, a file whose
//! identity and change stamps are unchanged since this process hashed it is not
//! hashed again (see `digest_memo`). Publication, cancellation and
//! Drop never delete data: predecessors and abandoned builds stay until an
//! explicit retention pass ([`CompleteGenerationStore::collect_retained`])
//! protects the actual activation predecessors and skips any generation a live
//! reader in any process pins. Immutable activation records bind each selection
//! to the exact selection it replaced; a sealed preview is not a predecessor.
//!
//! This is a cooperative, trusted-directory protocol, not protection against a
//! hostile process replacing directory ancestors or mutating files outside the
//! publication-lease protocol. Synchronous filesystem work belongs on a caller's
//! blocking lane. No new runtime or detached worker is created here.

use std::collections::{BTreeMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Read, Write};
#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use asupersync::Cx;
use frankensearch_core::{
    GenerationAuthorityErrorV1, GenerationRootSecurityProfileV1, SearchError, SearchResult,
};
use frankensearch_storage::ContentHasher;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::lifecycle::PublicationLease;

mod maintenance;
pub use maintenance::PreparedGenerationRestore;

/// A whole-bundle pointer, deliberately distinct from Quill's lexical CURRENT.
pub const COMPLETE_GENERATION_POINTER: &str = "FSFS-CURRENT";
/// The presence of a sealed inventory makes a generation read-only to writers.
pub const COMPLETE_GENERATION_MANIFEST: &str = "FSFS-BUNDLE.json";
const GENERATIONS: &str = "generations";
const LEGACY_MIGRATION: &str = ".FSFS-LEGACY-MIGRATION";
const LEGACY_MIGRATION_PENDING: &[u8] = b"FSFS-LEGACY-MIGRATION-PENDING-v1\n";
/// Per-generation reader pin files; never part of a sealed bundle.
const READER_PINS: &str = "readers";
const POINTER_MAGIC: &str = "FSFS-COMPLETE-GENERATION-v1";
const HISTORY_POINTER_MAGIC: &str = "FSFS-COMPLETE-GENERATION-v2";
const ACTIVATION_HISTORY: &str = "activation-history";
const MAX_POINTER_BYTES: u64 = 256;
const MAX_ACTIVATION_RECORD_BYTES: u64 = 2048;
const MAX_RETENTION_HISTORY_HOPS: usize = 4096;
const MAX_MANIFEST_BYTES: u64 = 16 * 1024 * 1024;
const MAX_ARTIFACTS: usize = 100_000;
const MAX_TREE_DEPTH: usize = 64;
const MAX_ACTIVE_OPEN_ATTEMPTS: usize = 4;
static NEXT_GENERATION: AtomicU64 = AtomicU64::new(0);

/// A v1 selection can still be searched, but supplies no activation ancestry.
/// A v2 selection authenticates one immutable record independently of the bundle.
#[derive(Debug, Clone, PartialEq, Eq)]
struct GenerationSelection {
    id: String,
    manifest_sha256: String,
    activation_sha256: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ActivationRecord {
    schema_version: u16,
    generation: String,
    manifest_sha256: String,
    predecessor: ActivationPredecessor,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum ActivationPredecessor {
    /// Only a new build in a store without earlier sealed bundles or records.
    Genesis,
    /// The exact, structurally valid descriptor replaced by this activation.
    Selected { pointer: String },
    /// Recovery cannot manufacture ancestry from missing or malformed evidence.
    Unresolved { selection_sha256: Option<String> },
}

/// A canonical, stable root containing immutable generations and one pointer.
#[derive(Debug, Clone)]
pub struct CompleteGenerationStore {
    root: PathBuf,
    profile: GenerationRootSecurityProfileV1,
}

/// Bounded selection evidence observed before source-recovery provisioning.
pub(crate) struct RecoverySelection {
    root: PathBuf,
    // Malformed descriptors are private comparison evidence, never diagnostics.
    descriptor: Option<Vec<u8>>,
}

/// One admitted generation. Retaining it pins a directory, not a changing CURRENT.
///
/// All reads for an operation must use this path. Do not resolve CURRENT again
/// between opening the lexical, vector, catalog, or content artifacts. While any
/// clone lives, retention in every process leaves this generation on disk.
#[derive(Debug, Clone)]
pub struct PublishedGeneration {
    path: PathBuf,
    id: String,
    manifest_sha256: String,
    /// Selection installed by this publication, including its activation ancestry.
    /// Opening a historical bundle alone grants no post-publication collection.
    publication_pointer: Option<Arc<[u8]>>,
    pin: Option<Arc<GenerationPin>>,
}

impl PartialEq for PublishedGeneration {
    fn eq(&self, other: &Self) -> bool {
        self.path == other.path
            && self.id == other.id
            && self.manifest_sha256 == other.manifest_sha256
    }
}

impl Eq for PublishedGeneration {}

/// A shared `flock(2)` on one generation's pin file under `readers/`, outside
/// every sealed bundle. Retention deletes a generation only while holding the
/// exclusive lock, so a live reader in any process keeps its bundle on disk,
/// and the kernel releases the pin when that process exits.
#[derive(Debug)]
struct GenerationPin {
    file: File,
}

/// The collector owns the exclusive lock until it leaves the removal scope.
struct CollectorPin {
    #[cfg(unix)]
    file: File,
    #[cfg(unix)]
    creator_pid: u32,
}

#[cfg(unix)]
impl Drop for CollectorPin {
    fn drop(&mut self) {
        // A forked child can retain an alias after this descriptor closes.
        // Only the collecting process may unlock the shared open description.
        if self.creator_pid == std::process::id()
            && let Err(error) = rustix::fs::flock(&self.file, rustix::fs::FlockOperation::Unlock)
        {
            tracing::warn!(%error, "failed to unlock generation collector pin");
        }
    }
}

impl PublishedGeneration {
    /// Stable directory containing this generation's complete artifact set.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Opaque generation identifier, not an ordering or freshness assertion.
    #[must_use]
    pub fn id(&self) -> &str {
        &self.id
    }

    /// Digest binding the selected pointer to the exact bundle inventory.
    #[must_use]
    pub fn manifest_sha256(&self) -> &str {
        &self.manifest_sha256
    }

    /// The sealed inventory admission authenticated: each artifact's
    /// `/`-separated path within the bundle, with its length and SHA-256 hex.
    ///
    /// # Errors
    /// Returns an error when the inventory no longer matches the admitted digest.
    pub(crate) fn sealed_artifacts(&self) -> SearchResult<BTreeMap<String, (u64, String)>> {
        sealed_artifacts_at(&self.path, &self.manifest_sha256)
    }
}

/// The sealed inventory of the generation at `path`, which must still hash to
/// `manifest_sha256`.
fn sealed_artifacts_at(
    path: &Path,
    manifest_sha256: &str,
) -> SearchResult<BTreeMap<String, (u64, String)>> {
    let bytes = read_bounded_regular(&path.join(COMPLETE_GENERATION_MANIFEST), MAX_MANIFEST_BYTES)?;
    if digest(&bytes) != manifest_sha256 {
        return Err(invalid(
            path,
            "bundle inventory digest changed after admission",
        ));
    }
    let manifest: BundleManifest = serde_json::from_slice(&bytes)
        .map_err(|error| invalid(path, &format!("invalid bundle inventory: {error}")))?;
    Ok(manifest
        .files
        .into_iter()
        .map(|artifact| (artifact.path, (artifact.bytes, artifact.sha256)))
        .collect())
}

/// A successful pointer rename is not undone when the following fsync fails.
/// The caller must distinguish visibility from confirmed crash durability.
#[derive(Debug)]
#[must_use]
pub enum GenerationPublication {
    /// The pointer and preceding bundle writes have reached their sync boundary.
    Durable(PublishedGeneration),
    /// The new pointer is visible, but persistence of the directory entry is
    /// uncertain. Do not report this as an aborted or unpublished generation.
    VisibleButDurabilityUncertain {
        /// The generation selected by the completed rename.
        generation: PublishedGeneration,
        /// The failed directory synchronization.
        source: std::io::Error,
    },
}

/// Owns the publisher lease for an entire rebuild, including suspended futures.
/// A dropped value releases the lease and leaves its inert directory untouched.
pub struct GenerationBuild {
    store: CompleteGenerationStore,
    path: PathBuf,
    id: String,
    predecessor: Option<Vec<u8>>,
    // Recovery treats predecessor bytes as an opaque compare guard only.
    // It may never inherit an artifact from an unadmitted generation.
    allow_inherited_files: bool,
    lease: PublicationLease,
}

/// Holds the writer lease during read-only admission, before allocating a
/// candidate directory or changing first-migration routing.
pub(crate) struct GenerationBuildAdmission<'a> {
    store: &'a CompleteGenerationStore,
    lease: PublicationLease,
    pointer: Option<Vec<u8>>,
    predecessor: Option<PublishedGeneration>,
}

impl GenerationBuildAdmission<'_> {
    pub(crate) const fn predecessor(&self) -> Option<&PublishedGeneration> {
        self.predecessor.as_ref()
    }

    pub(crate) fn allocate(self, cx: &Cx, protect_legacy: bool) -> SearchResult<GenerationBuild> {
        let root = &self.store.root;
        checkpoint(cx)?;
        self.lease
            .fence("complete-generation predecessor admission")?;
        if read_pointer(root)? != self.pointer {
            return Err(invalid(
                root,
                "selection changed during predecessor admission",
            ));
        }
        if protect_legacy
            && self.pointer.is_none()
            && entry_is_absent(&root.join(GENERATIONS))?
            && entry_is_absent(&root.join(READER_PINS))?
            && entry_is_absent(&root.join(ACTIVATION_HISTORY))?
        {
            let marker = root.join(LEGACY_MIGRATION);
            if entry_is_absent(&marker)? {
                write_new_synced(&marker, LEGACY_MIGRATION_PENDING)?;
            }
            File::open(root)?.sync_all()?;
        }
        self.store
            .allocate_build(cx, self.lease, self.pointer, true)
    }
}

impl std::fmt::Debug for GenerationBuild {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("GenerationBuild")
            .field("id", &self.id)
            .field("selection_present", &self.predecessor.is_some())
            .field("allow_inherited_files", &self.allow_inherited_files)
            // Recovery may retain arbitrary malformed descriptor bytes. They
            // are comparison evidence, never a diagnostic payload.
            .finish_non_exhaustive()
    }
}

impl CompleteGenerationStore {
    /// Create a store beneath an existing parent, or open an existing store,
    /// without changing its selection. A sealed generation and all of its
    /// descendants are refused before creating any directory.
    ///
    /// Opens under [`GenerationRootSecurityProfileV1::CooperativeLocal`].
    ///
    /// # Errors
    /// Returns cancellation, unsupported-platform, path, or filesystem errors.
    pub fn create(cx: &Cx, root: &Path) -> SearchResult<Self> {
        Self::create_with_profile(cx, root, GenerationRootSecurityProfileV1::CooperativeLocal)
    }

    /// Create or open a store under an explicit [`GenerationRootSecurityProfileV1`].
    ///
    /// [`GenerationRootSecurityProfileV1::RequiredExternal`] is refused because
    /// `CompleteGenerationStore` uses the cooperative local `FSFS-CURRENT`
    /// protocol without an external anti-rollback floor; it never silently
    /// downgrades to [`GenerationRootSecurityProfileV1::CooperativeLocal`].
    /// [`GenerationRootSecurityProfileV1::ReadOnlyUnanchored`] refuses to
    /// create a missing store directory and permits inspection only on an
    /// existing store.
    ///
    /// # Errors
    /// Returns cancellation, unsupported-platform, profile-authorization, path,
    /// or filesystem errors.
    pub fn create_with_profile(
        cx: &Cx,
        root: &Path,
        profile: GenerationRootSecurityProfileV1,
    ) -> SearchResult<Self> {
        checkpoint(cx)?;
        require_supported_platform()?;
        require_store_profile_admissible(root, profile)?;
        reject_symlink_if_present(root)?;
        crate::lifecycle::reject_sealed_ancestry(root)?;
        checkpoint(cx)?;
        let created = match fs::symlink_metadata(root) {
            Ok(_) => false,
            Err(error) if error.kind() == ErrorKind::NotFound => {
                require_store_mutation_authorized(root, profile)?;
                match fs::create_dir(root) {
                    Ok(()) => true,
                    Err(error) if error.kind() == ErrorKind::AlreadyExists => false,
                    Err(error) => return Err(error.into()),
                }
            }
            Err(error) => return Err(error.into()),
        };
        let store = Self::open_with_profile(cx, root, profile)?;
        if created {
            File::open(store.root())?.sync_all()?;
            if let Some(parent) = store.root().parent() {
                File::open(parent)?.sync_all()?;
            }
        }
        Ok(store)
    }

    /// Open an existing store without creating directories or lock files.
    ///
    /// Opens under [`GenerationRootSecurityProfileV1::CooperativeLocal`].
    ///
    /// # Errors
    /// Returns an error for a missing, non-directory, or symlinked root, or a
    /// root inside a sealed generation.
    pub fn open(cx: &Cx, root: &Path) -> SearchResult<Self> {
        Self::open_with_profile(cx, root, GenerationRootSecurityProfileV1::CooperativeLocal)
    }

    /// Open an existing store under an explicit [`GenerationRootSecurityProfileV1`].
    ///
    /// [`GenerationRootSecurityProfileV1::RequiredExternal`] is refused because
    /// `CompleteGenerationStore` has no external anti-rollback floor anchor and
    /// must never silently downgrade to `CooperativeLocal`.
    ///
    /// # Errors
    /// Returns an error for an inadmissible security profile, or a missing,
    /// non-directory, or symlinked root, or a root inside a sealed generation.
    pub fn open_with_profile(
        cx: &Cx,
        root: &Path,
        profile: GenerationRootSecurityProfileV1,
    ) -> SearchResult<Self> {
        checkpoint(cx)?;
        require_supported_platform()?;
        require_store_profile_admissible(root, profile)?;
        require_directory(root)?;
        crate::lifecycle::reject_sealed_ancestry(root)?;
        Ok(Self {
            root: fs::canonicalize(root)?,
            profile,
        })
    }

    /// Canonical absolute store root; later CWD changes cannot retarget it.
    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Explicit security posture under which this store handle operates.
    #[must_use]
    pub const fn security_profile(&self) -> GenerationRootSecurityProfileV1 {
        self.profile
    }

    /// Rebind this handle to an explicit [`GenerationRootSecurityProfileV1`].
    #[must_use]
    pub const fn with_security_profile(mut self, profile: GenerationRootSecurityProfileV1) -> Self {
        self.profile = profile;
        self
    }

    pub(crate) fn require_profile_admissible(&self) -> SearchResult<()> {
        require_store_profile_admissible(&self.root, self.profile)
    }

    pub(crate) fn require_mutation_authorized(&self) -> SearchResult<()> {
        self.require_profile_admissible()?;
        require_store_mutation_authorized(&self.root, self.profile)
    }

    /// Resolve one descriptor and verify exactly the files it authenticates.
    /// An invalid descriptor never falls back to scanning for another generation.
    /// If publication and retention retire that descriptor's bundle before it
    /// can be pinned, retry the newly selected descriptor a bounded number of
    /// times. An admitted predecessor remains a valid result; successful opens
    /// are not restarted merely because a newer generation has been published.
    ///
    /// # Errors
    /// Returns an error for malformed selection, missing/extra/changed artifacts,
    /// cancellation, unsupported filesystem objects, or repeated selection churn.
    pub fn active(&self, cx: &Cx) -> SearchResult<Option<PublishedGeneration>> {
        self.active_with_opener(cx, Self::open_retained)
    }

    fn active_with_opener<F>(&self, cx: &Cx, open: F) -> SearchResult<Option<PublishedGeneration>>
    where
        F: FnMut(&Self, &Cx, &str, &str) -> SearchResult<PublishedGeneration>,
    {
        self.resolve_active(cx, || read_pointer(&self.root), open)
    }

    /// Read selection relative to the directory the live reader actually
    /// opened. A temporary replacement of its public pathname cannot nominate
    /// another store's generation between the caller's identity checks.
    pub(crate) fn active_for_live_reader(
        &self,
        cx: &Cx,
        directory: &File,
        current: Option<&PublishedGeneration>,
    ) -> SearchResult<Option<PublishedGeneration>> {
        self.resolve_active(
            cx,
            || read_pointer_at(directory, &self.root),
            |store, cx, id, digest| {
                if let Some(current) = current
                    && current.id == id
                    && current.manifest_sha256 == digest
                    && current.path == store.root.join(GENERATIONS).join(id)
                {
                    return Ok(current.clone());
                }
                store.open_retained_from(cx, id, digest, Some(directory))
            },
        )
    }

    fn resolve_active(
        &self,
        cx: &Cx,
        read_selection: impl Fn() -> SearchResult<Option<Vec<u8>>>,
        mut open: impl FnMut(&Self, &Cx, &str, &str) -> SearchResult<PublishedGeneration>,
    ) -> SearchResult<Option<PublishedGeneration>> {
        checkpoint(cx)?;
        self.require_profile_admissible()?;
        let Some(mut pointer) = read_selection()? else {
            return Ok(None);
        };
        for _ in 0..MAX_ACTIVE_OPEN_ATTEMPTS {
            checkpoint(cx)?;
            let selection = decode_pointer(&pointer, &self.root)?;
            let error = match open(self, cx, &selection.id, &selection.manifest_sha256) {
                Ok(generation) => return Ok(Some(generation)),
                Err(error) => error,
            };
            // Only a removed bundle or a collector's exclusive pin can be a
            // publication race. Never retry corruption, permission failures or
            // cancellation against a different generation and hide the error.
            if !matches!(&error, SearchError::Io(source)
                if matches!(source.kind(), ErrorKind::NotFound | ErrorKind::WouldBlock))
            {
                return Err(error);
            }
            checkpoint(cx)?;
            let Some(selected) = read_selection()? else {
                // Losing an observed selection is not an empty, healthy store.
                return Err(error);
            };
            if selected == pointer {
                return Err(error);
            }
            pointer = selected;
        }
        Err(SearchError::Io(std::io::Error::new(
            ErrorKind::WouldBlock,
            "complete-generation selection changed repeatedly before reader admission; retry the command",
        )))
    }

    /// Check whether an already admitted generation is still selected.
    ///
    /// This bounded descriptor read does not rehash the bundle or reopen any
    /// engine. It is a selection-change probe, not an integrity check: retain
    /// the previously admitted immutable reader while it returns true, and use
    /// `active` plus normal engine admission before installing a replacement.
    /// An absent selection returns false; malformed or unreadable selection is
    /// an error rather than permission to continue silently with stale results.
    ///
    /// # Errors
    /// Returns cancellation, invalid-descriptor, or filesystem errors.
    pub fn is_selected(&self, cx: &Cx, generation: &PublishedGeneration) -> SearchResult<bool> {
        checkpoint(cx)?;
        self.require_profile_admissible()?;
        let Some(pointer) = read_pointer(&self.root)? else {
            return Ok(false);
        };
        let selection = decode_pointer(&pointer, &self.root)?;
        Ok(generation.id == selection.id
            && generation.manifest_sha256 == selection.manifest_sha256
            && generation.path == self.root.join(GENERATIONS).join(selection.id))
    }

    /// Reserve a fresh directory while excluding every other cooperating writer.
    ///
    /// # Errors
    /// Returns contention, cancellation, corrupt-current, or filesystem errors.
    pub fn begin(&self, cx: &Cx) -> SearchResult<GenerationBuild> {
        self.admit_build(cx)?.allocate(cx, false)
    }

    /// Select the predecessor under the publisher's lease before allocating.
    pub(crate) fn admit_build(&self, cx: &Cx) -> SearchResult<GenerationBuildAdmission<'_>> {
        checkpoint(cx)?;
        self.require_mutation_authorized()?;
        let lease = PublicationLease::acquire(&self.root)?;
        lease.fence("complete-generation build entry")?;
        let pointer = read_pointer(&self.root)?;
        // A corrupt predecessor must be repaired explicitly, not silently
        // overwritten just because a new rebuild could be started.
        let predecessor = self.active(cx)?;
        Ok(GenerationBuildAdmission {
            store: self,
            lease,
            pointer,
            predecessor,
        })
    }

    /// Whether an ordinary first conversion left legacy foreground reads in
    /// place. Even older publishers create `readers` before replacing CURRENT;
    /// a pin namespace can also be left by recovery preview, so it is treated
    /// conservatively. A missing/corrupt CURRENT never grants legacy authority.
    pub(crate) fn legacy_migration_pending(root: &Path) -> SearchResult<bool> {
        let pointer = root.join(COMPLETE_GENERATION_POINTER);
        let pins = root.join(READER_PINS);
        if !entry_is_absent(&pointer)?
            || !entry_is_absent(&pins)?
            || !has_legacy_migration_marker(root)?
        {
            return Ok(false);
        }
        require_supported_platform()?;
        require_directory(root)?;
        require_directory(&root.join(GENERATIONS))?;
        Ok(entry_is_absent(&pins)? && entry_is_absent(&pointer)?)
    }

    fn allocate_build(
        &self,
        cx: &Cx,
        lease: PublicationLease,
        predecessor: Option<Vec<u8>>,
        allow_inherited_files: bool,
    ) -> SearchResult<GenerationBuild> {
        let parent = self.root.join(GENERATIONS);
        reject_symlink_if_present(&parent)?;
        fs::create_dir_all(&parent)?;
        require_directory(&parent)?;
        for _ in 0..64 {
            checkpoint(cx)?;
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_err(|error| invalid(&self.root, &format!("clock before epoch: {error}")))?;
            let serial = NEXT_GENERATION.fetch_add(1, Ordering::Relaxed);
            let id = format!(
                "g-{:032x}-{:08x}-{:016x}",
                now.as_nanos(),
                std::process::id(),
                serial,
            );
            let path = parent.join(&id);
            match fs::create_dir(&path) {
                Ok(()) => {
                    return Ok(GenerationBuild {
                        store: self.clone(),
                        path,
                        id,
                        predecessor,
                        allow_inherited_files,
                        lease,
                    });
                }
                Err(error) if error.kind() == ErrorKind::AlreadyExists => {}
                Err(error) => return Err(error.into()),
            }
        }
        Err(invalid(
            &parent,
            "unable to allocate a fresh generation name",
        ))
    }
}

impl GenerationBuild {
    /// The only directory a rebuild may mutate. All writers must be quiescent
    /// before `publish`; do not retain handles that can change sealed files.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Whether this leased build replaces an existing selection, independently
    /// of whether its source rebuild can reuse any predecessor artifacts.
    pub(crate) const fn has_predecessor(&self) -> bool {
        self.predecessor.is_some()
    }

    /// Validate the engine-level bundle, seal its complete inventory, and switch
    /// the selection. No predecessor file is overwritten or removed.
    ///
    /// `validate` must run the consumer's real completeness/producer-identity
    /// admission, not merely check file existence. The store's hashes complement
    /// that semantic check; they are not a replacement for it.
    ///
    /// # Errors
    /// An error before the pointer rename leaves the predecessor selected.
    /// A failed sync after rename is returned as a distinct visible outcome.
    pub fn publish<F>(self, cx: &Cx, validate: F) -> SearchResult<GenerationPublication>
    where
        F: FnOnce(&Cx, &Path) -> SearchResult<()>,
    {
        self.publish_with_precommit(cx, validate, |_| Ok(()))
    }

    /// Recheck caller-owned source authority after sealing, before selection.
    ///
    /// `precommit` must be read-only: it may refuse publication but must not
    /// modify the candidate, selection or predecessor. It supplements, never
    /// replaces, engine admission and bundle integrity checks. Cancellation,
    /// the lease fence and predecessor comparison are repeated after this hook.
    pub(crate) fn publish_with_precommit<F, G>(
        self,
        cx: &Cx,
        validate: F,
        precommit: G,
    ) -> SearchResult<GenerationPublication>
    where
        F: FnOnce(&Cx, &Path) -> SearchResult<()>,
        G: FnOnce(&Cx) -> SearchResult<()>,
    {
        let manifest_sha256 = self.seal(cx, validate)?;
        let pointer = stage_activation_pointer(
            cx,
            &self.store.root,
            &self.id,
            &manifest_sha256,
            self.predecessor.as_deref(),
            self.allow_inherited_files,
        )?;
        let temporary = self.store.root.join(format!(".FSFS-CURRENT-{}", self.id));
        let _stage = frankensearch_core::exp::stage("pointer_switch");
        write_new_synced(&temporary, &pointer)?;
        precommit(cx)?;
        checkpoint(cx)?;
        self.lease
            .fence("complete-generation pointer publication")?;
        // Ordinary builds admitted their predecessor at begin; recovery builds
        // deliberately captured malformed selection bytes without adopting its
        // artifacts. Both must compare the exact bounded evidence here, rather
        // than re-decoding the damage an independent recovery is replacing.
        if maintenance::selection_evidence(&self.store.root)? != self.predecessor {
            return Err(invalid(
                &self.store.root,
                "selected predecessor changed during rebuild",
            ));
        }
        let pin = pin_generation(&self.store.root, &self.id)?;
        let generation = PublishedGeneration {
            path: self.path,
            id: self.id,
            manifest_sha256,
            publication_pointer: Some(pointer.into()),
            pin,
        };
        install_selection(&self.store.root, &temporary)?;
        // No cancellation point follows the linearization point. An observed
        // cancel cannot turn an already visible commit into a claimed abort.
        match File::open(&self.store.root).and_then(|directory| directory.sync_all()) {
            Ok(()) => {
                frankensearch_core::exp::count_sync();
                Ok(GenerationPublication::Durable(generation))
            }
            Err(source) => {
                Ok(GenerationPublication::VisibleButDurabilityUncertain { generation, source })
            }
        }
    }

    // Both immediate publication and explicit prepare/preview admission use
    // this exact inventory seal. A prepared rebuild never writes a selection
    // pointer merely to obtain a receipted, immutable target.
    fn seal<F>(&self, cx: &Cx, validate: F) -> SearchResult<String>
    where
        F: FnOnce(&Cx, &Path) -> SearchResult<()>,
    {
        checkpoint(cx)?;
        self.lease.fence("complete-generation validation")?;
        reject_published_write(&self.path)?;
        validate(cx, &self.path)?;
        checkpoint(cx)?;
        let files = {
            let _stage = frankensearch_core::exp::stage("seal_hash");
            inventory(cx, &self.path, false)?
        };
        if files.is_empty() {
            return Err(invalid(&self.path, "cannot publish an empty bundle"));
        }
        let shared = self.require_shared_files_unchanged(cx, &files)?;
        let flush = TreeFlush::for_seal(shared, &self.path)?;
        let manifest = BundleManifest {
            schema_version: 1,
            generation: self.id.clone(),
            files,
        };
        let bytes = serde_json::to_vec(&manifest)
            .map_err(|error| invalid(&self.path, &format!("cannot encode inventory: {error}")))?;
        if bytes.len() as u64 > MAX_MANIFEST_BYTES {
            return Err(invalid(
                &self.path,
                "bundle inventory exceeds its size bound",
            ));
        }
        let manifest_sha256 = digest(&bytes);
        let manifest_path = self.path.join(COMPLETE_GENERATION_MANIFEST);
        if flush.plain {
            write_new_plain_synced(&manifest_path, &bytes)?;
        } else {
            write_new_synced(&manifest_path, &bytes)?;
        }
        {
            let _stage = frankensearch_core::exp::stage("seal_flush");
            sync_tree_with(cx, &self.path, 0, &flush)?;
            let generations = File::open(self.store.root.join(GENERATIONS))?;
            sync_candidate_counted(&generations, flush.plain_for_open(&generations)?)?;
            // Every file and directory above reached the device with a
            // plain fsync; this one full flush drains the device's cache,
            // which fcntl(2) documents persists all of them (same device).
            if flush.plain {
                full_flush(&open_regular(&manifest_path)?)?;
            }
        }
        // Detect modifications during validation/sealing before any selection
        // change. Published readers also recheck this inventory on admission.
        let observed = {
            let _stage = frankensearch_core::exp::stage("seal_hash");
            let observed = observed_inventory(cx, &self.path, true, &ReceiptHints::new())?;
            if !same_artifacts(&observed, &manifest.files) {
                return Err(invalid(&self.path, "bundle changed while being sealed"));
            }
            observed
        };
        // Switch C2: the next process admitting this generation reads only
        // the files whose stamps were not yet settled when hashed here.
        if frankensearch_core::exp::enabled(frankensearch_core::exp::Switch::C2) {
            digest_receipt::write(
                &self.store.root,
                &self.id,
                &manifest_sha256,
                &observed,
                &ReceiptHints::new(),
            );
        }
        Ok(manifest_sha256)
    }

    /// Refuse a file that shares its inode with the predecessor's file at the
    /// same path (a linked Quill segment) but no longer hashes to the
    /// predecessor's sealed digest: those bytes decayed or were rewritten in
    /// place, under both generations. `files` read every byte, so a successor
    /// seeded by links needs no earlier pass over the shared files.
    ///
    /// Returns the `(device, inode)` of every such shared file: each is the
    /// predecessor's own sealed, immutable file, so its bytes were made
    /// durable by the seal that first published them.
    #[cfg(unix)]
    fn require_shared_files_unchanged(
        &self,
        cx: &Cx,
        files: &[Artifact],
    ) -> SearchResult<SharedInodes> {
        let mut inodes = SharedInodes::new();
        if !self.allow_inherited_files {
            for artifact in files {
                checkpoint(cx)?;
                let path = self.path.join(&artifact.path);
                if fs::symlink_metadata(&path)?.nlink() != 1 {
                    return Err(invalid(
                        &path,
                        "recovery rebuild must own every artifact; shared files cannot inherit unadmitted predecessor bytes",
                    ));
                }
            }
            return Ok(inodes);
        }
        let Some(pointer) = self.predecessor.as_deref() else {
            return Ok(inodes);
        };
        let selection = decode_pointer(pointer, &self.store.root)?;
        let predecessor = self.store.root.join(GENERATIONS).join(selection.id);
        let mut sealed = None;
        for artifact in files {
            checkpoint(cx)?;
            let path = self.path.join(&artifact.path);
            let metadata = fs::symlink_metadata(&path)?;
            if metadata.nlink() < 2 {
                continue;
            }
            let shared = match fs::symlink_metadata(predecessor.join(&artifact.path)) {
                Ok(previous) => {
                    (previous.dev(), previous.ino()) == (metadata.dev(), metadata.ino())
                }
                Err(error) if error.kind() == ErrorKind::NotFound => false,
                Err(error) => return Err(error.into()),
            };
            if !shared {
                continue;
            }
            let sealed = match &mut sealed {
                Some(sealed) => sealed,
                None => sealed.insert(sealed_artifacts_at(
                    &predecessor,
                    &selection.manifest_sha256,
                )?),
            };
            if sealed.get(&artifact.path) != Some(&(artifact.bytes, artifact.sha256.clone())) {
                return Err(invalid(
                    &path,
                    "a file shared with the predecessor differs from its sealed inventory",
                ));
            }
            inodes.insert((metadata.dev(), metadata.ino()));
        }
        Ok(inodes)
    }

    #[cfg(not(unix))]
    fn require_shared_files_unchanged(
        &self,
        _cx: &Cx,
        _files: &[Artifact],
    ) -> SearchResult<SharedInodes> {
        Ok(SharedInodes::new())
    }
}

/// Whether `root` carries a sealed-generation marker (a symlink marker counts).
///
/// # Errors
/// Returns an error when the marker cannot be inspected.
pub(crate) fn is_sealed(root: &Path) -> SearchResult<bool> {
    match fs::symlink_metadata(root.join(COMPLETE_GENERATION_MANIFEST)) {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error.into()),
    }
}

/// Refuse mutation of a sealed generation, including attempts through the
/// ordinary fsfs publication-lease entry point.
///
/// # Errors
/// Returns an error whenever a sealed marker exists, including a symlink marker.
pub(crate) fn reject_published_write(root: &Path) -> SearchResult<()> {
    if is_sealed(root)? {
        return Err(invalid(
            root,
            "sealed complete generation is read-only; build a successor",
        ));
    }
    Ok(())
}

/// Predecessors a complete-generation command keeps after it publishes.
///
/// Count actual, distinct activation predecessors, not directory creation dates
/// or sealed previews. Re-selecting an old bundle still creates a new activation.
pub const RETAINED_PREDECESSORS: usize = 1;

/// What a complete-generation command does with superseded generations after
/// a durable publication (`FSFS_GENERATION_RETENTION`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum GenerationRetention {
    /// Keep the [`RETAINED_PREDECESSORS`] actual activation predecessors and
    /// remove other generations and abandoned builds unless a live reader pins
    /// them. Unavailable activation history refuses collection.
    #[default]
    Collect,
    /// Report what `Collect` would remove; remove nothing.
    Report,
    /// Keep every generation.
    Off,
}

impl GenerationRetention {
    /// Parse `collect`, `report`, or `off` (ASCII case-insensitive).
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "collect" => Some(Self::Collect),
            "report" => Some(Self::Report),
            "off" => Some(Self::Off),
            _ => None,
        }
    }

    /// The lowercase name `parse` accepts.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Collect => "collect",
            Self::Report => "report",
            Self::Off => "off",
        }
    }
}

/// What one retention pass keeps or would reclaim. Planning never mutates.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RetentionPlan {
    /// The selected generation, which retention never removes.
    pub active: Option<String>,
    /// Distinct actual predecessors, most recently selected first.
    pub retained: Vec<String>,
    /// Generations a collection would remove, ordered by identifier.
    pub reclaimable: Vec<ReclaimableGeneration>,
}

/// One generation directory a retention pass may remove.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReclaimableGeneration {
    /// Generation identifier (its directory name).
    pub id: String,
    /// Bytes removing it frees: a file it shares with a kept generation is not
    /// counted, and one several reclaimable generations share counts once,
    /// for the first in identifier order.
    pub bytes: u64,
    /// False for an abandoned build that never sealed an inventory.
    pub sealed: bool,
}

/// What one collection removed and what live readers kept.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RetentionReport {
    /// Removed generation identifiers in deterministic identifier order.
    pub removed: Vec<String>,
    /// Bytes the removed generations held (see [`ReclaimableGeneration::bytes`]).
    pub reclaimed_bytes: u64,
    /// Reclaimable generations a live reader still pins.
    pub pinned: Vec<String>,
}

impl CompleteGenerationStore {
    /// Plan retention without changing anything: keep the selection and the
    /// `keep_predecessors` distinct bundles actually selected before it. The
    /// immutable activation chain supplies that order; sealed previews cannot
    /// displace a predecessor. Restores of the active or an already counted
    /// bundle do not consume another predecessor allowance.
    ///
    /// Only exact authenticated links are followed, up to a bounded number of
    /// hops. The walk stops once enough distinct predecessors are protected, or
    /// a proven initial activation is reached. An older link beyond that policy
    /// boundary is not required. No activation record is ever collected.
    ///
    /// # Errors
    /// Returns cancellation, changed/malformed selection, unavailable or corrupt
    /// required history, missing/corrupt retained bundles, or filesystem errors.
    /// Legacy selections and unresolved recovery origins cannot establish a
    /// predecessor chain; collection must wait for sufficient known ancestry.
    pub fn plan_retention(&self, cx: &Cx, keep_predecessors: usize) -> SearchResult<RetentionPlan> {
        checkpoint(cx)?;
        self.require_profile_admissible()?;
        let expected_selection = read_pointer(&self.root)?;
        let selection = expected_selection
            .as_deref()
            .map(|pointer| decode_pointer(pointer, &self.root))
            .transpose()?;
        let active = selection.as_ref().map(|selection| selection.id.clone());
        let retained = match selection {
            Some(selection) => self
                .activation_predecessors(cx, selection, keep_predecessors)?
                .into_iter()
                .map(|predecessor| {
                    self.verify_retention_target(cx, &predecessor)?;
                    Ok(predecessor.id)
                })
                .collect::<SearchResult<Vec<_>>>()?,
            None if history_has_objects(&self.root)? => {
                return Err(retention_history_error(
                    &self.root,
                    "activation records remain without a selection",
                ));
            }
            None => Vec::new(),
        };
        let parent = self.root.join(GENERATIONS);
        match fs::symlink_metadata(&parent) {
            Ok(_) => require_directory(&parent)?,
            Err(error) if error.kind() == ErrorKind::NotFound && active.is_none() => {
                return Ok(RetentionPlan {
                    active,
                    ..RetentionPlan::default()
                });
            }
            Err(error) => return Err(error.into()),
        }
        let entries = fs::read_dir(&parent)?;
        let retained_ids = retained.iter().map(String::as_str).collect::<HashSet<_>>();
        let mut candidates = Vec::new();
        for (ordinal, entry) in entries.enumerate() {
            checkpoint(cx)?;
            if ordinal >= MAX_ARTIFACTS {
                return Err(retention_history_error(
                    &self.root,
                    "generation inventory exceeds its entry bound",
                ));
            }
            let entry = entry?;
            let Some(id) = entry.file_name().to_str().map(str::to_owned) else {
                continue;
            };
            if !is_generation_id(&id) || active.as_deref() == Some(id.as_str()) {
                continue;
            }
            require_directory(&entry.path())?;
            let sealed = is_sealed(&entry.path())?;
            if active.is_none() && sealed {
                return Err(retention_history_error(
                    &self.root,
                    "sealed generations remain without a selection",
                ));
            }
            if !retained_ids.contains(id.as_str()) {
                candidates.push((id, sealed));
            }
        }
        candidates.sort_unstable();
        // Shared segments the kept generations link are freed by no removal.
        let mut counted = HashSet::new();
        for id in active.iter().chain(&retained) {
            tree_bytes(cx, &parent.join(id), 0, &mut counted)?;
        }
        let mut reclaimable = Vec::with_capacity(candidates.len());
        for (id, is_sealed) in candidates {
            let bytes = tree_bytes(cx, &parent.join(&id), 0, &mut counted)?;
            reclaimable.push(ReclaimableGeneration {
                id,
                bytes,
                sealed: is_sealed,
            });
        }
        if read_pointer(&self.root)? != expected_selection {
            return Err(retention_history_error(
                &self.root,
                "selection changed during retention planning; retry against the new head",
            ));
        }
        Ok(RetentionPlan {
            active,
            retained,
            reclaimable,
        })
    }

    fn activation_predecessors(
        &self,
        cx: &Cx,
        mut selection: GenerationSelection,
        keep: usize,
    ) -> SearchResult<Vec<GenerationSelection>> {
        let mut retained = Vec::new();
        let mut generations =
            BTreeMap::from([(selection.id.clone(), selection.manifest_sha256.clone())]);
        let mut activations = HashSet::new();
        for _ in 0..MAX_RETENTION_HISTORY_HOPS {
            checkpoint(cx)?;
            if let Some(sha256) = &selection.activation_sha256
                && !activations.insert(sha256.clone())
            {
                return Err(retention_history_error(
                    &self.root,
                    "activation history contains a cycle",
                ));
            }
            let record = read_activation_record(&self.root, &selection)?;
            let pointer = match record.predecessor {
                ActivationPredecessor::Genesis => return Ok(retained),
                ActivationPredecessor::Unresolved { .. } => {
                    return Err(retention_history_error(
                        &self.root,
                        "recovery began without a valid prior selection; required ancestry is unknown",
                    ));
                }
                ActivationPredecessor::Selected { pointer } => pointer,
            };
            let predecessor = decode_pointer(pointer.as_bytes(), &self.root)?;
            if let Some(known) = generations.get(&predecessor.id) {
                if *known != predecessor.manifest_sha256 {
                    return Err(retention_history_error(
                        &self.root,
                        "one generation has conflicting manifest identities in activation history",
                    ));
                }
            } else if keep > 0 {
                generations.insert(predecessor.id.clone(), predecessor.manifest_sha256.clone());
                retained.push(predecessor.clone());
            }
            if retained.len() == keep {
                return Ok(retained);
            }
            selection = predecessor;
        }
        Err(retention_history_error(
            &self.root,
            "activation history exceeds its traversal bound before enough distinct predecessors are protected",
        ))
    }

    /// Validate a protected root without opening/creating a reader pin. Planning
    /// is read-only; collection separately owns the publication lease throughout.
    fn verify_retention_target(
        &self,
        cx: &Cx,
        selection: &GenerationSelection,
    ) -> SearchResult<()> {
        let parent = self.root.join(GENERATIONS);
        require_directory(&parent)?;
        let path = parent.join(&selection.id);
        require_directory(&path)?;
        let bytes =
            read_bounded_regular(&path.join(COMPLETE_GENERATION_MANIFEST), MAX_MANIFEST_BYTES)?;
        if digest(&bytes) != selection.manifest_sha256 {
            return Err(retention_history_error(
                &self.root,
                "a retained predecessor's inventory digest changed",
            ));
        }
        let manifest: BundleManifest = serde_json::from_slice(&bytes).map_err(|_| {
            retention_history_error(&self.root, "a retained predecessor's inventory is invalid")
        })?;
        if manifest.schema_version != 1
            || manifest.generation != selection.id
            || manifest.files.is_empty()
            || inventory(cx, &path, true)? != manifest.files
        {
            return Err(retention_history_error(
                &self.root,
                "a retained predecessor no longer matches its admitted bundle",
            ));
        }
        Ok(())
    }

    /// Remove what [`Self::plan_retention`] finds reclaimable, under the
    /// publication lease, skipping any generation a live reader pins.
    ///
    /// Holding the lease means no build is in progress, so an unsealed
    /// directory is an abandoned build, never a running one.
    /// The selected bundle must pass full admission before anything is removed.
    /// If selection is absent while sealed generations remain, preserve them
    /// for explicit recovery rather than treating every bundle as garbage.
    ///
    /// # Errors
    /// Returns lease contention (a build is running), cancellation,
    /// absent/corrupt selection, or filesystem errors; generations removed before
    /// an error stay removed.
    pub fn collect_retained(
        &self,
        cx: &Cx,
        keep_predecessors: usize,
    ) -> SearchResult<RetentionReport> {
        self.collect_with_receipt(cx, keep_predecessors, None)
    }

    /// Collect superseded bundles only while this exact publication is still selected.
    /// A later restore of the same immutable bundle has a different activation.
    /// The held reader pin also distinguishes a copied store at the same path.
    ///
    /// # Errors
    /// Returns the errors of [`Self::collect_retained`]. A stale or foreign
    /// publication, or a bundle opened without a publication receipt, refuses
    /// collection before removing any files.
    #[cfg(unix)]
    pub fn collect_after_publication(
        &self,
        cx: &Cx,
        publication: &PublishedGeneration,
        keep_predecessors: usize,
    ) -> SearchResult<RetentionReport> {
        self.collect_with_receipt(cx, keep_predecessors, Some(publication))
    }

    fn collect_with_receipt(
        &self,
        cx: &Cx,
        keep_predecessors: usize,
        receipt: Option<&PublishedGeneration>,
    ) -> SearchResult<RetentionReport> {
        checkpoint(cx)?;
        self.require_mutation_authorized()?;
        let lease = PublicationLease::acquire(&self.root)?;
        lease.fence("complete-generation retention")?;
        let expected_selection = read_pointer(&self.root)?;
        if let Some(receipt) = receipt
            && (receipt.publication_pointer.is_none()
                || receipt.publication_pointer.as_deref() != expected_selection.as_deref()
                || receipt.path != self.root.join(GENERATIONS).join(receipt.id()))
        {
            return Err(self.retention_receipt_error());
        }
        let selected = self.active(cx)?;
        #[cfg(unix)]
        if let Some(receipt) = receipt {
            let pin_identity = |generation: &PublishedGeneration| -> SearchResult<(u64, u64)> {
                let pin = generation
                    .pin
                    .as_ref()
                    .ok_or_else(|| self.retention_receipt_error())?;
                let metadata = pin.file.metadata()?;
                Ok((metadata.dev(), metadata.ino()))
            };
            let active = selected
                .as_ref()
                .ok_or_else(|| self.retention_receipt_error())?;
            if active != receipt || pin_identity(active)? != pin_identity(receipt)? {
                return Err(self.retention_receipt_error());
            }
        }
        let plan = self.plan_retention(cx, keep_predecessors)?;
        if read_pointer(&self.root)? != expected_selection
            || plan.active.as_deref() != selected.as_ref().map(PublishedGeneration::id)
        {
            return Err(invalid(
                &self.root,
                "selection changed during retention admission; nothing was removed",
            ));
        }
        if selected.is_none()
            && (!plan.retained.is_empty()
                || plan.reclaimable.iter().any(|generation| generation.sealed))
        {
            return Err(invalid(
                &self.root,
                "sealed generations remain without a selection; restore an explicit trusted generation before collection",
            ));
        }
        let parent = self.root.join(GENERATIONS);
        let mut report = RetentionReport::default();
        for generation in plan.reclaimable {
            checkpoint(cx)?;
            lease.fence("complete-generation retention removal")?;
            // A reader can outlive damage to its generation's manifest. Honor
            // its existing pin even if the inventory now looks unsealed. A
            // never-published build without a pin needs no pin namespace.
            let pin_path = self.root.join(READER_PINS).join(pin_name(&generation.id));
            let exclusive = if generation.sealed || !entry_is_absent(&pin_path)? {
                match exclusive_pin(&self.root, &generation.id)? {
                    Some(pin) => Some(pin),
                    None => {
                        report.pinned.push(generation.id);
                        continue;
                    }
                }
            } else {
                None
            };
            let path = parent.join(&generation.id);
            require_directory(&path)?;
            fs::remove_dir_all(&path)?;
            if exclusive.is_some() {
                match fs::remove_file(pin_path) {
                    Ok(()) => {}
                    Err(error) if error.kind() == ErrorKind::NotFound => {}
                    Err(error) => return Err(error.into()),
                }
            }
            drop(exclusive);
            report.reclaimed_bytes = report.reclaimed_bytes.saturating_add(generation.bytes);
            report.removed.push(generation.id);
        }
        if !report.removed.is_empty() {
            File::open(&parent)?.sync_all()?;
        }
        Ok(report)
    }

    fn retention_receipt_error(&self) -> SearchError {
        SearchError::InvalidConfig {
            field: "generation_retention.publication".into(),
            value: self.root.display().to_string(),
            reason:
                "collection requires the still-selected publication and its original reader pin"
                    .into(),
        }
    }
}

/// Whether `name` has the exact shape [`CompleteGenerationStore::begin`] mints.
fn is_generation_id(name: &str) -> bool {
    let mut parts = name.split('-');
    parts.next() == Some("g")
        && parts.next().is_some_and(|part| hex(part, 32))
        && parts.next().is_some_and(|part| hex(part, 8))
        && parts.next().is_some_and(|part| hex(part, 16))
        && parts.next().is_none()
}

fn pin_name(id: &str) -> String {
    format!("{id}.pin")
}

#[cfg(unix)]
fn pin_open_flags() -> std::io::Result<i32> {
    // A substituted FIFO must not block before require_regular_pin can refuse it.
    let flags = rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::NONBLOCK;
    i32::try_from(flags.bits()).map_err(|_| {
        std::io::Error::new(
            ErrorKind::Unsupported,
            "reader pin flags do not fit the open(2) flag word on this target",
        )
    })
}

#[cfg(unix)]
fn require_pin_directory(directory: &Path) -> std::io::Result<()> {
    if fs::symlink_metadata(directory)?.is_dir() {
        Ok(())
    } else {
        Err(std::io::Error::new(
            ErrorKind::InvalidData,
            "reader pin directory is not a non-symlink directory",
        ))
    }
}

#[cfg(unix)]
fn require_regular_pin(file: File) -> std::io::Result<File> {
    if file.metadata()?.file_type().is_file() {
        Ok(file)
    } else {
        Err(std::io::Error::new(
            ErrorKind::InvalidData,
            "reader pin is not a regular file",
        ))
    }
}

/// Open (creating if needed) one generation's pin file read-write. A new pin
/// file is as readable as the rest of the store (mode 0644 under the owner's
/// umask), so a reader without write access can still lock it shared through
/// [`open_existing_pin_read_only`].
#[cfg(unix)]
fn open_pin_file(root: &Path, id: &str) -> std::io::Result<File> {
    let directory = root.join(READER_PINS);
    match fs::create_dir(&directory) {
        Ok(()) => {}
        Err(error) if error.kind() == ErrorKind::AlreadyExists => {}
        Err(error) => return Err(error),
    }
    require_pin_directory(&directory)?;
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o644)
        .custom_flags(pin_open_flags()?)
        .open(directory.join(pin_name(id)))?;
    require_regular_pin(file)
}

/// Open an existing pin file read-only: `flock(2)` needs no write access, so
/// this pins as firmly as a read-write handle on the same inode.
#[cfg(unix)]
fn open_existing_pin_read_only(root: &Path, id: &str) -> std::io::Result<File> {
    let directory = root.join(READER_PINS);
    require_pin_directory(&directory)?;
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(pin_open_flags()?)
        .open(directory.join(pin_name(id)))?;
    require_regular_pin(file)
}

/// Keep the reader lock on the same store whose selection was sampled, even
/// when another copy with identical bundle bytes temporarily occupies its path.
#[cfg(unix)]
fn open_existing_pin_at(root: &File, id: &str) -> std::io::Result<File> {
    use rustix::fs::{Mode, OFlags, openat};

    let flags = OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW;
    let directory = openat(root, READER_PINS, flags | OFlags::DIRECTORY, Mode::empty())?;
    let pin = openat(
        directory,
        pin_name(id),
        flags | OFlags::NONBLOCK,
        Mode::empty(),
    )?;
    require_regular_pin(File::from(pin))
}

/// The pin file handle a reader or collector locks: read-write (creating it)
/// when it may, else the existing file read-only. `Err` carries both causes.
#[cfg(unix)]
fn lockable_pin_file(
    root: &Path,
    id: &str,
) -> Result<File, (std::io::Error, Option<std::io::Error>)> {
    match open_pin_file(root, id) {
        Ok(file) => Ok(file),
        Err(error)
            if matches!(
                error.kind(),
                ErrorKind::PermissionDenied | ErrorKind::ReadOnlyFilesystem
            ) =>
        {
            open_existing_pin_read_only(root, id).map_err(|fallback| (error, Some(fallback)))
        }
        Err(error) => Err((error, None)),
    }
}

/// Take a shared pin on `id` for as long as the returned handle lives.
///
/// A reader without write access to the store (another user, a read-only
/// mount) locks the existing pin file read-only. A reader that cannot open it
/// at all is refused rather than admitted unpinned: a writable collector in
/// another process would otherwise be free to remove the generation (GH #60).
/// A collector holding the exclusive pin causes `WouldBlock`, not an unbounded
/// wait inside an otherwise cancellation-aware reader admission.
fn pin_generation(root: &Path, id: &str) -> SearchResult<Option<Arc<GenerationPin>>> {
    #[cfg(unix)]
    {
        let file = match lockable_pin_file(root, id) {
            Ok(file) => file,
            Err((error, None)) => return Err(error.into()),
            Err((write, Some(read))) => {
                return Err(SearchError::Io(std::io::Error::new(
                    write.kind(),
                    format!(
                        "cannot pin complete generation {id} for reading (read-write: {write}; \
                         read-only: {read}); without a pin, retention in another process could \
                         remove it while it is open. Run as the store owner, or have the owner \
                         publish again so that {READER_PINS}/{id}.pin exists and is readable"
                    ),
                )));
            }
        };
        rustix::fs::flock(&file, rustix::fs::FlockOperation::NonBlockingLockShared)
            .map_err(|errno| SearchError::Io(std::io::Error::from(errno)))?;
        Ok(Some(Arc::new(GenerationPin { file })))
    }
    #[cfg(not(unix))]
    {
        let _ = (root, id);
        Ok(None)
    }
}

/// Try to take the exclusive pin retention needs before removing `id`.
/// `None` means a live reader holds it.
fn exclusive_pin(root: &Path, id: &str) -> SearchResult<Option<CollectorPin>> {
    #[cfg(unix)]
    {
        let file = lockable_pin_file(root, id).map_err(|(error, _)| SearchError::Io(error))?;
        match rustix::fs::flock(&file, rustix::fs::FlockOperation::NonBlockingLockExclusive) {
            Ok(()) => Ok(Some(CollectorPin {
                file,
                creator_pid: std::process::id(),
            })),
            Err(rustix::io::Errno::AGAIN) => Ok(None),
            Err(errno) => Err(SearchError::Io(std::io::Error::from(errno))),
        }
    }
    #[cfg(not(unix))]
    {
        let _ = (root, id);
        Ok(None)
    }
}

/// Read-only footprint of the whole store, including retained and inactive
/// generations. Missing roots have no footprint; this does not create them.
pub(crate) fn storage_footprint_bytes(cx: &Cx, directory: &Path) -> SearchResult<u64> {
    checkpoint(cx)?;
    match fs::symlink_metadata(directory) {
        Ok(_) => require_directory(directory)?,
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(0),
        Err(error) => return Err(error.into()),
    }
    tree_bytes(cx, directory, 0, &mut HashSet::new())
}

/// Bytes held by regular files under `directory`, without following symlinks.
/// A file with several links counts only if `counted` lacks its inode, which
/// it then records.
fn tree_bytes(
    cx: &Cx,
    directory: &Path,
    depth: usize,
    counted: &mut HashSet<(u64, u64)>,
) -> SearchResult<u64> {
    checkpoint(cx)?;
    if depth > MAX_TREE_DEPTH {
        return Err(invalid(directory, "generation tree exceeds depth limit"));
    }
    let mut total = 0_u64;
    for entry in fs::read_dir(directory)? {
        checkpoint(cx)?;
        let entry = entry?;
        let metadata = fs::symlink_metadata(entry.path())?;
        if metadata.is_dir() {
            total = total.saturating_add(tree_bytes(cx, &entry.path(), depth + 1, counted)?);
        } else if metadata.is_file() {
            #[cfg(unix)]
            if metadata.nlink() > 1 && !counted.insert((metadata.dev(), metadata.ino())) {
                continue;
            }
            total = total.saturating_add(metadata.len());
        }
    }
    #[cfg(not(unix))]
    let _ = counted;
    Ok(total)
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct BundleManifest {
    schema_version: u16,
    generation: String,
    files: Vec<Artifact>,
}

#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Artifact {
    path: String,
    bytes: u64,
    sha256: String,
}

fn inventory(cx: &Cx, root: &Path, sealed: bool) -> SearchResult<Vec<Artifact>> {
    Ok(observed_inventory(cx, root, sealed, &ReceiptHints::new())?
        .into_iter()
        .map(|(artifact, _)| artifact)
        .collect())
}

/// One inventoried file, with the stamp a digest receipt may record for it
/// (see `hash_file_observed`).
type Observed = (Artifact, Option<digest_memo::Stamp>);

/// [`inventory`], also returning each file's recordable stamp. A file whose
/// generation-relative path has an entry in `hints` may be served from it.
fn observed_inventory(
    cx: &Cx,
    root: &Path,
    sealed: bool,
    hints: &ReceiptHints,
) -> SearchResult<Vec<Observed>> {
    observed_inventory_with(
        cx,
        root,
        sealed,
        hints,
        frankensearch_core::exp::enabled(frankensearch_core::exp::Switch::F1),
    )
}

/// `parallel` is experiment F1: walk the tree first, with every check the
/// serial walk makes, then hash the files on rayon's pool. The result, and
/// the error when there is one, are the serial walk's: files are collected in
/// walk order, a hashing error is reported for the first failing file in that
/// order, and a walk error only after every file the walk reached before it
/// hashed cleanly. Hashing only reads; nothing is written or flushed.
fn observed_inventory_with(
    cx: &Cx,
    root: &Path,
    sealed: bool,
    hints: &ReceiptHints,
    parallel: bool,
) -> SearchResult<Vec<Observed>> {
    let mut files = Vec::new();
    if parallel {
        use rayon::prelude::*;
        let mut found = Vec::new();
        let walked = walk_inventory_at(cx, root, root, sealed, 0, &mut found);
        let hashed: Vec<SearchResult<Observed>> = found
            .par_iter()
            .map(|(path, relative)| {
                checkpoint(cx)?;
                let (bytes, sha256, stamp) = hash_file_observed(cx, path, hints.get(relative))?;
                Ok((
                    Artifact {
                        path: relative.clone(),
                        bytes,
                        sha256,
                    },
                    stamp,
                ))
            })
            .collect();
        files.reserve_exact(hashed.len());
        for observed in hashed {
            files.push(observed?);
        }
        walked?;
    } else {
        inventory_at(cx, root, root, sealed, 0, hints, &mut files)?;
    }
    files.sort_unstable_by(|left, right| left.0.path.cmp(&right.0.path));
    Ok(files)
}

/// [`inventory_at`] without the hashing: the same checks, in the same order,
/// collecting each regular file's path and generation-relative name.
fn walk_inventory_at(
    cx: &Cx,
    root: &Path,
    directory: &Path,
    sealed: bool,
    depth: usize,
    found: &mut Vec<(PathBuf, String)>,
) -> SearchResult<()> {
    checkpoint(cx)?;
    if depth > MAX_TREE_DEPTH {
        return Err(invalid(directory, "bundle tree exceeds depth limit"));
    }
    require_directory(directory)?;
    for entry in fs::read_dir(directory)? {
        checkpoint(cx)?;
        let path = entry?.path();
        if sealed && path == root.join(COMPLETE_GENERATION_MANIFEST) {
            continue;
        }
        let metadata = fs::symlink_metadata(&path)?;
        if metadata.file_type().is_symlink() {
            return Err(invalid(&path, "symlinks are not bundle artifacts"));
        }
        if metadata.is_dir() {
            walk_inventory_at(cx, root, &path, sealed, depth + 1, found)?;
        } else if metadata.is_file() {
            if found.len() >= MAX_ARTIFACTS {
                return Err(invalid(root, "too many bundle artifacts"));
            }
            let relative = artifact_relative_path(root, &path)?;
            found.push((path, relative));
        } else {
            return Err(invalid(
                &path,
                "only regular files and directories may be published",
            ));
        }
    }
    Ok(())
}

/// The `/`-joined UTF-8 generation-relative name of `path`.
fn artifact_relative_path(root: &Path, path: &Path) -> SearchResult<String> {
    let relative = path
        .strip_prefix(root)
        .map_err(|_| invalid(path, "artifact escaped bundle root"))?;
    let mut components = Vec::new();
    for component in relative.components() {
        let Component::Normal(name) = component else {
            return Err(invalid(path, "invalid artifact path"));
        };
        components.push(
            name.to_str()
                .ok_or_else(|| invalid(path, "artifact path is not UTF-8"))?,
        );
    }
    Ok(components.join("/"))
}

fn same_artifacts(observed: &[Observed], expected: &[Artifact]) -> bool {
    observed.len() == expected.len()
        && observed
            .iter()
            .zip(expected)
            .all(|((artifact, _), expected)| artifact == expected)
}

fn inventory_at(
    cx: &Cx,
    root: &Path,
    directory: &Path,
    sealed: bool,
    depth: usize,
    hints: &ReceiptHints,
    files: &mut Vec<Observed>,
) -> SearchResult<()> {
    checkpoint(cx)?;
    if depth > MAX_TREE_DEPTH {
        return Err(invalid(directory, "bundle tree exceeds depth limit"));
    }
    require_directory(directory)?;
    for entry in fs::read_dir(directory)? {
        checkpoint(cx)?;
        let path = entry?.path();
        if sealed && path == root.join(COMPLETE_GENERATION_MANIFEST) {
            continue;
        }
        let metadata = fs::symlink_metadata(&path)?;
        if metadata.file_type().is_symlink() {
            return Err(invalid(&path, "symlinks are not bundle artifacts"));
        }
        if metadata.is_dir() {
            inventory_at(cx, root, &path, sealed, depth + 1, hints, files)?;
        } else if metadata.is_file() {
            if files.len() >= MAX_ARTIFACTS {
                return Err(invalid(root, "too many bundle artifacts"));
            }
            let relative = path
                .strip_prefix(root)
                .map_err(|_| invalid(&path, "artifact escaped bundle root"))?;
            let mut components = Vec::new();
            for component in relative.components() {
                let Component::Normal(name) = component else {
                    return Err(invalid(&path, "invalid artifact path"));
                };
                components.push(
                    name.to_str()
                        .ok_or_else(|| invalid(&path, "artifact path is not UTF-8"))?,
                );
            }
            let relative = components.join("/");
            let (bytes, sha256, stamp) = hash_file_observed(cx, &path, hints.get(&relative))?;
            files.push((
                Artifact {
                    path: relative,
                    bytes,
                    sha256,
                },
                stamp,
            ));
        } else {
            return Err(invalid(
                &path,
                "only regular files and directories may be published",
            ));
        }
    }
    Ok(())
}

/// The 32 bytes of a 64-digit lowercase hex SHA-256; `None` for anything else.
#[cfg(unix)]
fn sha256_from_hex(text: &str) -> Option<[u8; 32]> {
    let digits = text.as_bytes();
    if digits.len() != 64 {
        return None;
    }
    let nibble = |digit: u8| match digit {
        b'0'..=b'9' => Some(digit - b'0'),
        b'a'..=b'f' => Some(digit - b'a' + 10),
        _ => None,
    };
    let mut raw = [0_u8; 32];
    let (pairs, _) = digits.as_chunks::<2>();
    for (byte, [high, low]) in raw.iter_mut().zip(pairs) {
        *byte = (nibble(*high)? << 4) | nibble(*low)?;
    }
    Some(raw)
}

#[cfg(test)]
fn hash_file(cx: &Cx, path: &Path) -> SearchResult<(u64, String)> {
    let (bytes, sha256, _) = hash_file_observed(cx, path, None)?;
    Ok((bytes, sha256))
}

/// Length and SHA-256 hex of `path`, and the stamp under which that digest
/// holds for any file presenting it: `Some` only when no later write could
/// leave the stamp unchanged (a memo or receipt entry, or a read during which
/// the stamp held and whose start the stamp predates by the settling margin),
/// so a digest receipt may record it.
///
/// `hint` is a digest receipt entry for this path, already restricted to the
/// sealed inventory's expected digest and to the receipt trust window (see
/// `digest_receipt`). It is used without reading only when the open file
/// presents exactly its stamp and that stamp is settled now; otherwise the
/// file is hashed.
///
/// A receipt hit is NOT put in `digest_memo`: the memo holds only digests of
/// bytes this process read, because the checks that consult it (retention
/// verification, `resume_rebuild`, `require_shared_files_unchanged` before a
/// successor is sealed) rely on its digests being reads. Only admission,
/// which loads the receipt itself, may skip reading.
fn hash_file_observed(
    cx: &Cx,
    path: &Path,
    hint: Option<&ReceiptHint>,
) -> SearchResult<(u64, String, Option<digest_memo::Stamp>)> {
    let mut file = open_regular(path)?;
    #[cfg(unix)]
    let stamp = digest_memo::Stamp::of(&file.metadata()?);
    #[cfg(unix)]
    if let Some(hint) = hint
        && hint.stamp == stamp
        && stamp.settled_before(SystemTime::now())
        && sha256_from_hex(&hint.sha256).is_some()
    {
        return Ok((stamp.bytes(), hint.sha256.clone(), Some(stamp)));
    }
    #[cfg(not(unix))]
    let _ = hint;
    #[cfg(unix)]
    if let Some(sha256) = digest_memo::recall(&stamp) {
        return Ok((stamp.bytes(), ContentHasher::to_hex(&sha256), Some(stamp)));
    }
    let started = SystemTime::now();
    let mut hasher = Sha256::new();
    let mut total = 0_u64;
    let mut buffer = vec![0_u8; 64 * 1024].into_boxed_slice();
    loop {
        checkpoint(cx)?;
        let count = file.read(&mut buffer)?;
        if count == 0 {
            break;
        }
        total = total
            .checked_add(count as u64)
            .ok_or_else(|| invalid(path, "artifact length overflow"))?;
        hasher.update(&buffer[..count]);
    }
    frankensearch_core::exp::count_file();
    frankensearch_core::exp::count_read(total);
    let sha256: [u8; 32] = hasher.finalize().into();
    #[cfg(unix)]
    let recordable = (total == stamp.bytes() && digest_memo::Stamp::of(&file.metadata()?) == stamp)
        .then(|| {
            digest_memo::remember(stamp, started, sha256);
            stamp
        })
        .filter(|stamp| stamp.settled_before(started));
    #[cfg(not(unix))]
    let recordable = {
        let _ = started;
        None
    };
    Ok((total, ContentHasher::to_hex(&sha256), recordable))
}

/// Digests this process computed for bundle files, keyed by file identity and
/// change stamps.
///
/// Every inventory pass used to re-read and re-hash the whole bundle, and one
/// complete-generation watch edit made about nine of them over the same
/// sealed files: `begin`, the batch base, the seed copy before and after, two
/// at sealing, retention (bd-dnqgr). A pass now reuses a digest computed in
/// this process while the file's device, inode, length, mtime and ctime are
/// unchanged, as git's index does. Any write moves ctime, which no caller can
/// set, and a digest is remembered only for a file whose ctime predates the
/// hash by more than the timestamp granularity, so a write in the same clock
/// tick as the previous one cannot go unseen. A new process starts empty and
/// reads every byte, unless experiment switch C2 lets admission use a digest
/// receipt (see `digest_receipt`). What a memo gives up is noticing media corruption between
/// two passes in one process, which a re-read served from the page cache
/// rarely could; the seed copy still checks every byte it reads against the
/// sealed inventory, and sealing a successor checks every file it shares
/// with its predecessor against the predecessor's.
#[cfg(unix)]
mod digest_memo {
    use std::collections::HashMap;
    use std::fs::Metadata;
    use std::os::unix::fs::MetadataExt;
    use std::sync::{LazyLock, Mutex, PoisonError};
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    /// Far above the kernel's coarse timestamp tick (at most 10 ms).
    const SETTLED: Duration = Duration::from_millis(100);
    /// Whole-second timestamps (ext4 with 128-byte inodes, FAT) need more.
    const SETTLED_COARSE: Duration = Duration::from_secs(2);
    /// A bound, not a working-set estimate: a store keeps a few generations.
    const MAX_ENTRIES: usize = 1 << 18;

    /// Device and inode to the stamp a digest was computed under.
    type Memo = HashMap<(u64, u64), (Stamp, [u8; 32])>;

    static MEMO: LazyLock<Mutex<Memo>> = LazyLock::new(Mutex::default);

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub(super) struct Stamp {
        pub(super) device: u64,
        pub(super) inode: u64,
        pub(super) bytes: u64,
        pub(super) modified: (i64, i64),
        pub(super) changed: (i64, i64),
    }

    impl Stamp {
        pub(super) fn of(metadata: &Metadata) -> Self {
            Self {
                device: metadata.dev(),
                inode: metadata.ino(),
                bytes: metadata.size(),
                modified: (metadata.mtime(), metadata.mtime_nsec()),
                changed: (metadata.ctime(), metadata.ctime_nsec()),
            }
        }

        pub(super) const fn bytes(&self) -> u64 {
            self.bytes
        }

        /// Whether every write after `hashed_at` must change this stamp.
        pub(super) fn settled_before(&self, hashed_at: SystemTime) -> bool {
            let (Ok(seconds), Ok(nanos)) =
                (u64::try_from(self.changed.0), u32::try_from(self.changed.1))
            else {
                return false;
            };
            let margin = if self.changed.1 == 0 && self.modified.1 == 0 {
                SETTLED_COARSE
            } else {
                SETTLED
            };
            UNIX_EPOCH
                .checked_add(Duration::new(seconds, nanos))
                .and_then(|changed| changed.checked_add(margin))
                .is_some_and(|settled| settled < hashed_at)
        }
    }

    pub(super) fn recall(stamp: &Stamp) -> Option<[u8; 32]> {
        let memo = MEMO.lock().unwrap_or_else(PoisonError::into_inner);
        memo.get(&(stamp.device, stamp.inode))
            .filter(|(remembered, _)| remembered == stamp)
            .map(|(_, sha256)| *sha256)
    }

    /// Remember a digest of bytes read from `hashed_at` on, while `stamp`
    /// held throughout.
    pub(super) fn remember(stamp: Stamp, hashed_at: SystemTime, sha256: [u8; 32]) {
        if !stamp.settled_before(hashed_at) {
            return;
        }
        let mut memo = MEMO.lock().unwrap_or_else(PoisonError::into_inner);
        if memo.len() >= MAX_ENTRIES {
            memo.clear();
        }
        memo.insert((stamp.device, stamp.inode), (stamp, sha256));
    }
}

/// Without Unix stamps nothing is memoized or recorded.
#[cfg(not(unix))]
mod digest_memo {
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub(super) struct Stamp;
}

/// One usable digest receipt entry: the stamp a previous process hashed the
/// file under, the digest the sealed inventory expects for it, and when
/// (Unix seconds) its bytes were last actually read.
#[derive(Debug, Clone, PartialEq, Eq)]
struct ReceiptHint {
    stamp: digest_memo::Stamp,
    sha256: String,
    verified_unix_s: u64,
}

/// Digest receipt entries usable by one inventory pass, by
/// generation-relative path.
type ReceiptHints = std::collections::HashMap<String, ReceiptHint>;

/// Experiment switch C2: the `digest_memo` persisted across processes, one
/// receipt per generation at `<store root>/digest-receipts/<id>.v1`, outside
/// `generations/` so no bundle inventory ever sees it.
///
/// INVARIANT: a receipt is a hint about file content keyed by the file's
/// stamp; the sealed inventory stays the authority. An entry is used only
/// when (1) the whole receipt is well formed and names this generation id and
/// this sealed inventory digest, (2) its path is a plain relative path, (3)
/// its length and digest EQUAL the sealed inventory's for that path
/// (`load`), and (4) the opened file presents exactly its stamp (device,
/// inode, length, mtime and ctime to the nanosecond) and that stamp is
/// settled now (`hash_file_observed`). Anything else is ignored and the file
/// is read. A receipt therefore can only save reading a file whose stamp is
/// the one it had when a process hashed it to the expected digest; it can
/// never make a file pass with a digest the inventory does not expect. Only
/// stamps settled when their bytes were hashed are written (the memo's rule),
/// so a later write in the same timestamp tick cannot go unseen.
///
/// Same trust limit as the model folder's `.verified` file: a same-user
/// process can alter a file and its receipt together, and media decay under
/// an unchanged stamp is not noticed until the file is read again (repair
/// always reads). That window is bounded: (5) an entry is used only within
/// `MAX_TRUST` of the last time its bytes were actually read, and an entry
/// copied into a rewritten receipt keeps that time, so every file is re-read
/// at least once per `MAX_TRUST` of admissions. Any defect makes the receipt
/// (or entry) be ignored, never an error; writing is best effort and never
/// fails the command.
#[cfg(unix)]
mod digest_receipt {
    use std::collections::{HashMap, HashSet};
    use std::ffi::{OsStr, OsString};
    use std::fs::{self, OpenOptions};
    use std::io::{self, ErrorKind, Write};
    use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
    use std::os::unix::ffi::OsStrExt;
    use std::path::{Component, Path, PathBuf};
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    use rustix::fs::{AtFlags, Dir, FileType, Mode, OFlags, openat, statat, unlinkat};
    use rustix::io::Errno;

    use serde::{Deserialize, Serialize};

    use super::digest_memo::Stamp;
    use super::{Artifact, MAX_ARTIFACTS, Observed, ReceiptHint, ReceiptHints};

    pub(super) const FOLDER: &str = "digest-receipts";
    const MAGIC: &str = "FSFS-DIGEST-RECEIPT";
    /// 2 added `verified`; a version 1 receipt is ignored and rewritten.
    const SCHEMA_VERSION: u16 = 2;
    const MAX_BYTES: u64 = 16 * 1024 * 1024;
    /// How long after a real read an entry may stand in for reading again.
    pub(super) const MAX_TRUST: Duration = Duration::from_secs(7 * 24 * 60 * 60);

    #[derive(Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Receipt {
        magic: String,
        schema_version: u16,
        generation: String,
        manifest_sha256: String,
        entries: Vec<Entry>,
    }

    #[derive(Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Entry {
        path: String,
        device: u64,
        inode: u64,
        bytes: u64,
        modified: (i64, i64),
        changed: (i64, i64),
        sha256: String,
        /// Unix seconds of the last real read of these bytes.
        verified: u64,
    }

    fn unix_seconds(at: SystemTime) -> u64 {
        at.duration_since(UNIX_EPOCH)
            .map_or(0, |elapsed| elapsed.as_secs())
    }

    /// Whether an entry last read at `verified` may still stand in for a
    /// read at `now`. A time ahead of `now` (a clock stepped back) is not
    /// trusted.
    fn within_trust(verified: u64, now: SystemTime) -> bool {
        unix_seconds(now)
            .checked_sub(verified)
            .is_some_and(|age| age <= MAX_TRUST.as_secs())
    }

    pub(super) fn location(root: &Path, generation: &str) -> PathBuf {
        root.join(FOLDER).join(format!("{generation}.v1"))
    }

    /// The usable entries of `generation`'s receipt; empty when it is absent
    /// or defective in any way.
    pub(super) fn load(
        root: &Path,
        generation: &str,
        manifest_sha256: &str,
        expected: &[Artifact],
    ) -> ReceiptHints {
        load_checked(
            root,
            generation,
            manifest_sha256,
            expected,
            SystemTime::now(),
        )
        .unwrap_or_default()
    }

    fn load_checked(
        root: &Path,
        generation: &str,
        manifest_sha256: &str,
        expected: &[Artifact],
        now: SystemTime,
    ) -> Option<ReceiptHints> {
        let bytes = super::read_bounded_regular(&location(root, generation), MAX_BYTES).ok()?;
        let receipt: Receipt = serde_json::from_slice(&bytes).ok()?;
        if receipt.magic != MAGIC
            || receipt.schema_version != SCHEMA_VERSION
            || receipt.generation != generation
            || receipt.manifest_sha256 != manifest_sha256
            || receipt.entries.len() > MAX_ARTIFACTS
        {
            return None;
        }
        let expected: HashMap<&str, (u64, &str)> = expected
            .iter()
            .map(|artifact| {
                (
                    artifact.path.as_str(),
                    (artifact.bytes, artifact.sha256.as_str()),
                )
            })
            .collect();
        let mut hints = ReceiptHints::new();
        for entry in receipt.entries {
            let stamp = Stamp {
                device: entry.device,
                inode: entry.inode,
                bytes: entry.bytes,
                modified: entry.modified,
                changed: entry.changed,
            };
            // The invariant: only an entry agreeing with the sealed inventory
            // can stand in for reading the file.
            let agrees = expected
                .get(entry.path.as_str())
                .is_some_and(|(bytes, sha256)| *bytes == entry.bytes && *sha256 == entry.sha256);
            if agrees
                && plain_relative(&entry.path)
                && stamp.settled_before(now)
                && within_trust(entry.verified, now)
            {
                hints.insert(
                    entry.path,
                    ReceiptHint {
                        stamp,
                        sha256: entry.sha256,
                        verified_unix_s: entry.verified,
                    },
                );
            }
        }
        Some(hints)
    }

    fn plain_relative(path: &str) -> bool {
        !path.is_empty()
            && !path.contains('\\')
            && path.split('/').all(|part| {
                let mut components = Path::new(part).components();
                matches!(
                    (components.next(), components.next()),
                    (Some(Component::Normal(_)), None)
                ) && part != "."
                    && part != ".."
            })
    }

    /// Record the recordable stamps of an inventory that matched the sealed
    /// inventory of `generation`. `served` are the hints the pass used: a
    /// file observed under its hint's stamp may have been served without a
    /// read, so it keeps the hint's read time; every other file was read by
    /// this pass and is recorded as read now. Failure is logged at debug
    /// level only.
    pub(super) fn write(
        root: &Path,
        generation: &str,
        manifest_sha256: &str,
        files: &[Observed],
        served: &ReceiptHints,
    ) {
        if let Err(error) = write_checked(
            root,
            generation,
            manifest_sha256,
            files,
            served,
            SystemTime::now(),
        ) {
            tracing::debug!(%error, generation, "digest receipt not written");
        }
    }

    fn write_checked(
        root: &Path,
        generation: &str,
        manifest_sha256: &str,
        files: &[Observed],
        served: &ReceiptHints,
        now: SystemTime,
    ) -> io::Result<()> {
        let entries = files
            .iter()
            .filter_map(|(artifact, stamp)| {
                stamp.map(|stamp| Entry {
                    path: artifact.path.clone(),
                    device: stamp.device,
                    inode: stamp.inode,
                    bytes: stamp.bytes,
                    modified: stamp.modified,
                    changed: stamp.changed,
                    sha256: artifact.sha256.clone(),
                    verified: served
                        .get(&artifact.path)
                        .filter(|hint| hint.stamp == stamp)
                        .map_or_else(|| unix_seconds(now), |hint| hint.verified_unix_s),
                })
            })
            .collect();
        let bytes = serde_json::to_vec(&Receipt {
            magic: MAGIC.to_owned(),
            schema_version: SCHEMA_VERSION,
            generation: generation.to_owned(),
            manifest_sha256: manifest_sha256.to_owned(),
            entries,
        })
        .map_err(io::Error::other)?;
        if bytes.len() as u64 > MAX_BYTES {
            return Err(io::Error::other("digest receipt exceeds its size bound"));
        }
        let folder = root.join(FOLDER);
        match fs::create_dir(&folder) {
            Ok(()) => {}
            Err(error) if error.kind() == ErrorKind::AlreadyExists => {}
            Err(error) => return Err(error),
        }
        if !fs::symlink_metadata(&folder)?.is_dir() {
            return Err(io::Error::other("digest receipt folder is not a directory"));
        }
        // Temporary file and rename: a reader sees a whole receipt or none,
        // and concurrent writers resolve to the last rename. Not synced: a
        // receipt lost or emptied by a crash only costs a re-hash.
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |elapsed| elapsed.as_nanos());
        let temporary = folder.join(format!(".{generation}.{}.{nanos}.tmp", std::process::id()));
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temporary)?;
        file.write_all(&bytes)?;
        drop(file);
        fs::rename(&temporary, location(root, generation))
    }

    /// A temporary file older than this is abandoned: a live writer holds
    /// one only between `create_new` and `rename`, milliseconds. A writer
    /// paused for longer loses its temporary file; its rename then fails and
    /// is swallowed (`write`), so the cost is one receipt not written.
    const ABANDONED_TEMPORARY: Duration = Duration::from_secs(10 * 60);

    /// One entry directly inside the receipt folder, as `sweep` saw it. Its
    /// metadata is the entry's own (`AT_SYMLINK_NOFOLLOW`), never a target's.
    struct Listed {
        name: OsString,
        regular_file: bool,
        modified: Option<SystemTime>,
    }

    /// The generation a receipt name names: exactly `<generation id>.v1`.
    fn receipt_generation(name: &str) -> Option<&str> {
        name.strip_suffix(".v1")
            .filter(|id| super::is_generation_id(id))
    }

    /// Whether `name` is exactly what `write_checked` names its temporary
    /// file: `.<generation id>.<pid>.<nanos>.tmp`, both numbers decimal.
    fn is_temporary(name: &str) -> bool {
        let decimal =
            |part: &str| !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_digit());
        let Some(inner) = name
            .strip_prefix('.')
            .and_then(|rest| rest.strip_suffix(".tmp"))
        else {
            return false;
        };
        let mut parts = inner.split('.');
        parts.next().is_some_and(super::is_generation_id)
            && parts.next().is_some_and(decimal)
            && parts.next().is_some_and(decimal)
            && parts.next().is_none()
    }

    /// The pure decision: the names in `listing` to unlink. A regular file
    /// named `<id>.v1` goes when `id` is not in `existing`; a regular file
    /// named like a writer's temporary goes when its mtime is more than
    /// `ABANDONED_TEMPORARY` before `now`. Everything else stays.
    fn unusable(listing: &[Listed], existing: &HashSet<&str>, now: SystemTime) -> Vec<String> {
        listing
            .iter()
            .filter(|entry| entry.regular_file)
            .filter_map(|entry| {
                let name = entry.name.to_str()?;
                let abandoned = || {
                    is_temporary(name)
                        && entry
                            .modified
                            .and_then(|modified| now.duration_since(modified).ok())
                            .is_some_and(|age| age > ABANDONED_TEMPORARY)
                };
                let remove =
                    receipt_generation(name).map_or_else(abandoned, |id| !existing.contains(id));
                remove.then(|| name.to_owned())
            })
            .collect()
    }

    /// Switch C2: unlink the receipts of generations that no longer exist
    /// and abandoned temporary files. Runs only after a successful retention
    /// collection in a mutating command. Best effort: any failure is one debug line,
    /// and a concurrent sweep or receipt writer is harmless (see
    /// `sweep_checked`). With `enabled` false it does nothing at all.
    pub(super) fn sweep(root: &Path, enabled: bool) {
        if !enabled {
            return;
        }
        if let Err(error) = sweep_checked(root, SystemTime::now()) {
            tracing::debug!(%error, "digest receipt cleanup incomplete");
        }
    }

    /// Open `name` directly under the directory `parent` as a directory,
    /// refusing a symlink (`O_NOFOLLOW`) or any non-directory. `None` when
    /// it does not exist.
    fn open_directory(parent: BorrowedFd<'_>, name: &str) -> io::Result<Option<OwnedFd>> {
        let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        match openat(parent, name, flags, Mode::empty()) {
            Ok(directory) => Ok(Some(directory)),
            Err(Errno::NOENT) => Ok(None),
            Err(error) => Err(error.into()),
        }
    }

    /// The entry's own type and mtime (`AT_SYMLINK_NOFOLLOW`); `None` when it
    /// cannot be examined (for example it vanished).
    fn examine(directory: BorrowedFd<'_>, name: &OsStr) -> Option<(bool, Option<SystemTime>)> {
        let stat = statat(directory, name, AtFlags::SYMLINK_NOFOLLOW).ok()?;
        let regular = FileType::from_raw_mode(stat.st_mode) == FileType::RegularFile;
        let modified = u64::try_from(stat.st_mtime)
            .ok()
            .zip(u32::try_from(stat.st_mtime_nsec).ok())
            .and_then(|(seconds, nanos)| {
                UNIX_EPOCH.checked_add(Duration::new(seconds, nanos.min(999_999_999)))
            });
        Some((regular, modified))
    }

    /// Returns how many entries were unlinked.
    ///
    /// Every step goes through descriptors: the store root is opened once,
    /// `digest-receipts` and `generations` are opened beneath it with
    /// `O_NOFOLLOW | O_DIRECTORY`, entries are listed and examined through the
    /// receipt folder's descriptor (`statat` with `AT_SYMLINK_NOFOLLOW`) and
    /// unlinked with `unlinkat` on that same descriptor. Swapping either
    /// folder for a symlink after the open cannot redirect any lookup or
    /// unlink. A symlinked or non-directory folder fails the open, so nothing
    /// is removed.
    fn sweep_checked(root: &Path, now: SystemTime) -> io::Result<usize> {
        let root = match rustix::fs::open(
            root,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        ) {
            Ok(root) => root,
            Err(Errno::NOENT) => return Ok(0),
            Err(error) => return Err(error.into()),
        };
        let Some(folder) = open_directory(root.as_fd(), FOLDER)? else {
            return Ok(0);
        };
        // A store without a `generations` directory, or one that cannot be
        // opened, is not one to judge receipts by: remove nothing.
        let Some(generations) = open_directory(root.as_fd(), super::GENERATIONS)? else {
            return Ok(0);
        };
        // The one listing; never recursive.
        let mut listing = Vec::new();
        let mut entries = Dir::read_from(&folder)?;
        while let Some(entry) = entries.read() {
            let entry = entry?;
            let name = OsStr::from_bytes(entry.file_name().to_bytes());
            if name == "." || name == ".." {
                continue;
            }
            // An entry that cannot be examined stays.
            let (regular_file, modified) = examine(folder.as_fd(), name).unwrap_or((false, None));
            listing.push(Listed {
                name: name.to_owned(),
                regular_file,
                modified,
            });
        }
        // A generation exists unless the lookup of exactly its name in the
        // open `generations` directory fails cleanly with ENOENT. Any entry
        // of any kind, or any other error, keeps its receipt.
        let existing: HashSet<&str> = listing
            .iter()
            .filter_map(|entry| entry.name.to_str().and_then(receipt_generation))
            .filter(|id| {
                !matches!(
                    statat(&generations, *id, AtFlags::SYMLINK_NOFOLLOW),
                    Err(Errno::NOENT)
                )
            })
            .collect();
        let doomed = unusable(&listing, &existing, now);
        remove_names(folder.as_fd(), &doomed)
    }

    /// Unlink each of `names` directly inside the open directory `folder`.
    /// `unlinkat` without `AT_REMOVEDIR` removes the entry itself, never a
    /// symlink's target, and refuses a directory. An entry already gone (a
    /// concurrent sweep) is not an error; the first other error is returned
    /// after every name has been tried.
    fn remove_names(folder: BorrowedFd<'_>, names: &[String]) -> io::Result<usize> {
        let mut removed = 0;
        let mut first_error = None;
        for name in names {
            match unlinkat(folder, name.as_str(), AtFlags::empty()) {
                Ok(()) => removed += 1,
                Err(Errno::NOENT) => {}
                Err(error) => {
                    first_error.get_or_insert_with(|| io::Error::from(error));
                }
            }
        }
        first_error.map_or(Ok(removed), Err)
    }

    #[cfg(test)]
    pub(super) fn load_at(
        root: &Path,
        generation: &str,
        manifest_sha256: &str,
        expected: &[Artifact],
        now: SystemTime,
    ) -> ReceiptHints {
        load_checked(root, generation, manifest_sha256, expected, now).unwrap_or_default()
    }

    #[cfg(test)]
    pub(super) fn plain_relative_for_test(path: &str) -> bool {
        plain_relative(path)
    }

    #[cfg(test)]
    mod sweep_tests {
        use super::*;

        const KEPT: &str = "g-0123456789abcdef0123456789abcdef-01234567-0123456789abcdef";
        const GONE: &str = "g-fedcba9876543210fedcba9876543210-76543210-fedcba9876543210";

        fn now() -> SystemTime {
            UNIX_EPOCH + Duration::from_secs(1_800_000_000)
        }

        fn file(name: &str, age_secs: u64) -> Listed {
            Listed {
                name: OsString::from(name),
                regular_file: true,
                modified: Some(now() - Duration::from_secs(age_secs)),
            }
        }

        fn decide(listing: &[Listed]) -> Vec<String> {
            unusable(listing, &HashSet::from([KEPT]), now())
        }

        fn temporary(id: &str) -> String {
            format!(".{id}.4242.1765000000123456789.tmp")
        }

        #[test]
        fn receipt_of_an_existing_generation_is_kept_and_of_a_missing_one_removed() {
            let listing = [
                file(&format!("{KEPT}.v1"), 0),
                file(&format!("{GONE}.v1"), 0),
            ];
            assert_eq!(decide(&listing), [format!("{GONE}.v1")]);
            assert!(decide(&[]).is_empty(), "empty listing");
        }

        #[test]
        fn every_name_off_the_exact_patterns_is_kept() {
            let names = [
                "foo.v1".to_owned(),
                "notes.txt".to_owned(),
                format!("{GONE}.v2"),
                format!("{GONE}.v1.bak"),
                format!(".{GONE}.v1"),
                format!("{GONE}.V1"),
                format!("{GONE}v1"),
                format!("x{GONE}.v1"),
                format!("{}.v1", GONE.to_uppercase()),
                format!("{}.v1", &GONE[..59]),
                "..".to_owned(),
                "...v1".to_owned(),
                "..v1".to_owned(),
                ".v1".to_owned(),
                ".hidden".to_owned(),
                format!(".{GONE}.tmp"),
                format!(".{GONE}.4242.tmp"),
                format!(".{GONE}.42a.7.tmp"),
                format!(".{GONE}..7.tmp"),
                format!(".{GONE}.1.2.3.tmp"),
                format!("{GONE}.1.2.tmp"),
                format!(".{GONE}.1.2.tmp.bak"),
                ".foo.1.2.tmp".to_owned(),
            ];
            // Very old, as old as the clock allows: only the name protects them.
            let listing: Vec<Listed> = names.iter().map(|name| file(name, 1_000_000)).collect();
            assert!(decide(&listing).is_empty(), "{:?}", decide(&listing));
        }

        #[test]
        fn temporary_files_go_only_when_abandoned() {
            let fresh = file(&temporary(GONE), 5);
            let edge = file(&temporary(GONE), 600);
            let old = file(&temporary(KEPT), 11 * 60);
            let future = file(&temporary(GONE), 0);
            let future = Listed {
                modified: Some(now() + Duration::from_secs(3600)),
                ..future
            };
            let unknown = Listed {
                modified: None,
                ..file(&temporary(GONE), 0)
            };
            assert_eq!(
                decide(&[fresh, edge, old, future, unknown]),
                [temporary(KEPT)],
                "an old temporary goes even for an existing generation"
            );
        }

        #[test]
        fn non_regular_entries_are_never_chosen() {
            let mut receipt = file(&format!("{GONE}.v1"), 0);
            receipt.regular_file = false;
            let mut old = file(&temporary(GONE), 3600);
            old.regular_file = false;
            assert!(decide(&[receipt, old]).is_empty());
        }

        #[cfg(unix)]
        #[test]
        fn sweep_touches_only_exact_regular_files_directly_inside_the_folder() {
            let fixture = tempfile::tempdir().unwrap();
            let root = fixture.path();
            let folder = root.join(FOLDER);
            fs::create_dir_all(root.join(super::super::GENERATIONS).join(KEPT)).unwrap();
            fs::create_dir(&folder).unwrap();
            let outside = root.join("outside.json");
            fs::write(&outside, b"precious").unwrap();
            fs::write(folder.join(format!("{KEPT}.v1")), b"kept").unwrap();
            fs::write(folder.join(format!("{GONE}.v1")), b"gone").unwrap();
            fs::write(folder.join(temporary(KEPT)), b"temp").unwrap();
            fs::write(folder.join("notes.txt"), b"user").unwrap();
            let third = "g-1111111111111111111111111111111a-22222222-333333333333333a";
            std::os::unix::fs::symlink(&outside, folder.join(format!("{third}.v1"))).unwrap();
            let fourth = "g-1111111111111111111111111111111b-22222222-333333333333333b";
            let subdirectory = folder.join(format!("{fourth}.v1"));
            fs::create_dir(&subdirectory).unwrap();
            fs::write(subdirectory.join(format!("{GONE}.v1")), b"nested").unwrap();

            // Now: the temporary is fresh.
            assert_eq!(sweep_checked(root, SystemTime::now()).unwrap(), 1);
            assert!(!folder.join(format!("{GONE}.v1")).exists());
            assert!(folder.join(format!("{KEPT}.v1")).is_file());
            assert!(folder.join(temporary(KEPT)).is_file());
            assert!(folder.join("notes.txt").is_file());
            // The link itself is still there and still resolves to its target.
            assert_eq!(
                fs::read(folder.join(format!("{third}.v1"))).unwrap(),
                b"precious"
            );
            assert!(
                subdirectory.join(format!("{GONE}.v1")).is_file(),
                "no recursion"
            );

            // Eleven minutes later the temporary is abandoned.
            let later = SystemTime::now() + Duration::from_secs(11 * 60);
            assert_eq!(sweep_checked(root, later).unwrap(), 1);
            assert!(!folder.join(temporary(KEPT)).exists());
            assert!(folder.join(format!("{KEPT}.v1")).is_file());
            assert!(fs::symlink_metadata(folder.join(format!("{third}.v1"))).is_ok());
            assert!(subdirectory.is_dir());
            assert!(folder.join("notes.txt").is_file());

            // A generation directory removed after its receipt was written.
            fs::remove_dir(root.join(super::super::GENERATIONS).join(KEPT)).unwrap();
            assert_eq!(sweep_checked(root, SystemTime::now()).unwrap(), 1);
            assert!(!folder.join(format!("{KEPT}.v1")).exists());
        }

        #[cfg(unix)]
        #[test]
        fn sweep_does_nothing_through_a_symlinked_or_missing_folder() {
            let fixture = tempfile::tempdir().unwrap();
            let root = fixture.path().join("store");
            let elsewhere = fixture.path().join("elsewhere");
            fs::create_dir_all(root.join(super::super::GENERATIONS)).unwrap();
            fs::create_dir(&elsewhere).unwrap();
            fs::write(elsewhere.join(format!("{GONE}.v1")), b"gone").unwrap();
            assert_eq!(
                sweep_checked(&root, SystemTime::now()).unwrap(),
                0,
                "absent"
            );
            // A symlinked folder: the O_NOFOLLOW open itself refuses it, so
            // the sweep fails before listing anything (ELOOP on Linux;
            // macOS reports ENOTDIR for O_DIRECTORY | O_NOFOLLOW on a link).
            std::os::unix::fs::symlink(&elsewhere, root.join(FOLDER)).unwrap();
            let refused = sweep_checked(&root, SystemTime::now()).unwrap_err();
            assert!(
                [Errno::LOOP, Errno::NOTDIR]
                    .map(|errno| Some(errno.raw_os_error()))
                    .contains(&refused.raw_os_error()),
                "{refused}"
            );
            assert!(elsewhere.join(format!("{GONE}.v1")).is_file());
            assert!(
                open_directory(
                    rustix::fs::open(&root, OFlags::RDONLY | OFlags::DIRECTORY, Mode::empty())
                        .unwrap()
                        .as_fd(),
                    FOLDER
                )
                .is_err()
            );

            // A regular file where the folder should be.
            let plain = fixture.path().join("plain");
            fs::create_dir_all(plain.join(super::super::GENERATIONS)).unwrap();
            fs::write(plain.join(FOLDER), b"not a folder").unwrap();
            assert!(sweep_checked(&plain, SystemTime::now()).is_err());
            assert_eq!(fs::read(plain.join(FOLDER)).unwrap(), b"not a folder");

            // No generations directory: no receipt can be judged.
            let bare = fixture.path().join("bare");
            fs::create_dir_all(bare.join(FOLDER)).unwrap();
            fs::write(bare.join(FOLDER).join(format!("{GONE}.v1")), b"gone").unwrap();
            assert_eq!(sweep_checked(&bare, SystemTime::now()).unwrap(), 0);
            assert!(bare.join(FOLDER).join(format!("{GONE}.v1")).is_file());

            // `generations` is a symlink to a real, empty directory: refused,
            // nothing removed.
            let linked = fixture.path().join("linked");
            let real_generations = fixture.path().join("real-generations");
            fs::create_dir(&real_generations).unwrap();
            fs::create_dir_all(linked.join(FOLDER)).unwrap();
            std::os::unix::fs::symlink(&real_generations, linked.join(super::super::GENERATIONS))
                .unwrap();
            fs::write(linked.join(FOLDER).join(format!("{GONE}.v1")), b"gone").unwrap();
            assert!(sweep_checked(&linked, SystemTime::now()).is_err());
            assert!(linked.join(FOLDER).join(format!("{GONE}.v1")).is_file());
        }

        #[cfg(unix)]
        #[test]
        fn sweep_keeps_links_and_receipts_of_any_generation_entry() {
            let fixture = tempfile::tempdir().unwrap();
            let root = fixture.path();
            let folder = root.join(FOLDER);
            let generations = root.join(super::super::GENERATIONS);
            fs::create_dir_all(&generations).unwrap();
            fs::create_dir(&folder).unwrap();
            // A regular file (not a directory) named like a generation still
            // counts as an existing entry: its receipt is kept.
            fs::write(generations.join(GONE), b"not a directory").unwrap();
            fs::write(folder.join(format!("{GONE}.v1")), b"receipt").unwrap();
            // A symlink named like a temporary file, pointing at a regular
            // file outside: the link is kept (it is not a regular file) and
            // the target is neither followed nor touched.
            let target = root.join("target.tmp");
            fs::write(&target, b"precious").unwrap();
            let link = folder.join(temporary(KEPT));
            std::os::unix::fs::symlink(&target, &link).unwrap();
            let later = SystemTime::now() + Duration::from_secs(3600);
            assert_eq!(sweep_checked(root, later).unwrap(), 0);
            assert!(folder.join(format!("{GONE}.v1")).is_file());
            assert!(
                fs::symlink_metadata(&link)
                    .unwrap()
                    .file_type()
                    .is_symlink()
            );
            assert_eq!(
                fs::read(&link).unwrap(),
                b"precious",
                "the link still resolves"
            );
        }

        /// Restores a directory's mode on drop, so a failed assertion still
        /// leaves the temp dir removable.
        struct RestoreMode(PathBuf, u32);

        impl Drop for RestoreMode {
            fn drop(&mut self) {
                use std::os::unix::fs::PermissionsExt;
                let _ = fs::set_permissions(&self.0, fs::Permissions::from_mode(self.1));
            }
        }

        #[cfg(unix)]
        #[test]
        fn sweep_keeps_a_receipt_when_its_generation_lookup_fails_otherwise() {
            use std::os::unix::fs::PermissionsExt;
            if rustix::process::getuid().is_root() {
                eprintln!("skipped: permissions do not apply to root");
                return;
            }
            let fixture = tempfile::tempdir().unwrap();
            let root = fixture.path();
            let folder = root.join(FOLDER);
            let generations = root.join(super::super::GENERATIONS);
            fs::create_dir_all(&generations).unwrap();
            fs::create_dir(&folder).unwrap();
            fs::write(folder.join(format!("{GONE}.v1")), b"orphan?").unwrap();
            // Readable but not searchable: the open succeeds, `statat` of the
            // id fails with EACCES rather than ENOENT.
            let _restore = RestoreMode(generations.clone(), 0o755);
            fs::set_permissions(&generations, fs::Permissions::from_mode(0o444)).unwrap();
            let directory = rustix::fs::open(
                &generations,
                OFlags::RDONLY | OFlags::DIRECTORY,
                Mode::empty(),
            )
            .unwrap();
            assert_eq!(
                statat(&directory, GONE, AtFlags::SYMLINK_NOFOLLOW).unwrap_err(),
                Errno::ACCESS
            );
            assert_eq!(sweep_checked(root, SystemTime::now()).unwrap(), 0);
            assert!(folder.join(format!("{GONE}.v1")).is_file());
        }

        #[cfg(unix)]
        #[test]
        fn sweep_disabled_touches_nothing_and_vanished_entries_are_not_errors() {
            let fixture = tempfile::tempdir().unwrap();
            let root = fixture.path();
            let folder = root.join(FOLDER);
            fs::create_dir_all(root.join(super::super::GENERATIONS)).unwrap();
            fs::create_dir(&folder).unwrap();
            fs::write(folder.join(format!("{GONE}.v1")), b"gone").unwrap();
            sweep(root, false);
            assert!(folder.join(format!("{GONE}.v1")).is_file(), "switch off");

            // A name chosen but removed by someone else before the unlink.
            let directory =
                rustix::fs::open(&folder, OFlags::RDONLY | OFlags::DIRECTORY, Mode::empty())
                    .unwrap();
            let names = [format!("{GONE}.v1"), format!("{KEPT}.v1")];
            assert_eq!(remove_names(directory.as_fd(), &names).unwrap(), 1);
            assert!(!folder.join(format!("{GONE}.v1")).exists());
            assert_eq!(remove_names(directory.as_fd(), &names).unwrap(), 0);
        }
    }
}

/// Without Unix stamps there is nothing to record or trust.
#[cfg(not(unix))]
mod digest_receipt {
    use std::path::Path;

    use super::{Artifact, Observed, ReceiptHints};

    pub(super) fn load(_: &Path, _: &str, _: &str, _: &[Artifact]) -> ReceiptHints {
        ReceiptHints::new()
    }

    pub(super) fn write(_: &Path, _: &str, _: &str, _: &[Observed], _: &ReceiptHints) {}

    pub(super) fn sweep(_: &Path, _: bool) {}
}

impl CompleteGenerationStore {
    /// Switch C2 (`receipts`): after a retention collection, unlink the
    /// digest receipts of generations that no longer exist and abandoned
    /// receipt temporary files. Best effort, never an error; with
    /// `receipts` false nothing is touched.
    pub(crate) fn remove_unusable_digest_receipts(&self, receipts: bool) {
        digest_receipt::sweep(&self.root, receipts);
    }
}

impl CompleteGenerationStore {
    /// Admission's whole-bundle check of the sealed generation `id` at `path`
    /// against its sealed inventory `expected`. With `receipts` (switch C2) a
    /// digest receipt may stand in for reading files whose stamps it vouches
    /// for (see `digest_receipt` for the invariant), and a successful check
    /// that had to read anything records a fresh receipt. Returns whether
    /// every file matches, and how many files the receipt served.
    fn admit_inventory(
        &self,
        cx: &Cx,
        id: &str,
        manifest_sha256: &str,
        path: &Path,
        expected: &[Artifact],
        receipts: bool,
    ) -> SearchResult<(bool, usize)> {
        if !receipts {
            return Ok((inventory(cx, path, true)? == expected, 0));
        }
        let hints = digest_receipt::load(&self.root, id, manifest_sha256, expected);
        let observed = observed_inventory(cx, path, true, &hints)?;
        let served = observed
            .iter()
            .filter(|(artifact, stamp)| {
                hints
                    .get(&artifact.path)
                    .is_some_and(|hint| Some(hint.stamp) == *stamp)
            })
            .count();
        let matches = same_artifacts(&observed, expected);
        // Every profile records, ReadOnlyUnanchored included: `fsfs search`
        // admits under it (and already writes `explain/` and `query_cache/`
        // beside the generations). A receipt is a cache, not publication,
        // repair, rollback or collection; an unwritable root only skips it.
        if matches && served < observed.len() {
            digest_receipt::write(&self.root, id, manifest_sha256, &observed, &hints);
        }
        Ok((matches, served))
    }
}

/// Make this process remember `remembered`'s digest for `path` as it is now,
/// standing in for bytes that decayed on disk without a write.
#[cfg(all(test, unix))]
pub(crate) fn remember_digest_for_test(path: &Path, remembered: &[u8]) {
    let stamp = digest_memo::Stamp::of(&fs::metadata(path).unwrap());
    let later = SystemTime::now() + std::time::Duration::from_secs(60);
    digest_memo::remember(stamp, later, Sha256::digest(remembered).into());
}

fn sync_tree(cx: &Cx, root: &Path, depth: usize) -> SearchResult<()> {
    sync_tree_with(cx, root, depth, &TreeFlush::default())
}

fn sync_tree_with(cx: &Cx, root: &Path, depth: usize, flush: &TreeFlush) -> SearchResult<()> {
    checkpoint(cx)?;
    if depth > MAX_TREE_DEPTH {
        return Err(invalid(root, "bundle tree exceeds depth limit"));
    }
    require_directory(root)?;
    for entry in fs::read_dir(root)? {
        checkpoint(cx)?;
        let path = entry?.path();
        let metadata = fs::symlink_metadata(&path)?;
        if metadata.is_dir() {
            sync_tree_with(cx, &path, depth + 1, flush)?;
        } else if metadata.is_file() {
            if !flush.skips(&metadata) {
                let plain = flush.plain_for(&metadata);
                flush.record(&path, plain);
                sync_candidate_counted(&open_regular(&path)?, plain)?;
            }
        } else {
            return Err(invalid(
                &path,
                "non-regular artifact encountered during sync",
            ));
        }
    }
    let directory = File::open(root)?;
    let plain = flush.plain_for_open(&directory)?;
    flush.record(root, plain);
    sync_candidate_counted(&directory, plain)?;
    Ok(())
}

/// The seal's plain flushes rely on one `F_FULLFSYNC` making every earlier plain
/// `fsync(2)` on the same device durable. Apple documents that for APFS and
/// HFS+ only, so on any other filesystem (exFAT, SMB, NFS, FUSE, ...) the
/// seal keeps the full flush per object. An unreadable filesystem type
/// counts as undocumented.
#[cfg(target_vendor = "apple")]
fn full_flush_orders_plain_fsyncs(candidate: &Path) -> bool {
    rustix::fs::statfs(candidate)
        .is_ok_and(|stat| documented_barrier_filesystem(&stat.f_fstypename))
}

/// Off Apple targets a plain `fsync(2)` and `sync_all` are the same call, so
/// plain flushes give up nothing there.
#[cfg(all(unix, not(target_vendor = "apple")))]
fn full_flush_orders_plain_fsyncs(_candidate: &Path) -> bool {
    true
}

/// Whether a `statfs` filesystem type name (NUL-terminated) is one whose
/// `F_FULLFSYNC` Apple documents as a device-wide barrier.
#[cfg(any(test, target_vendor = "apple"))]
fn documented_barrier_filesystem(name: &[std::ffi::c_char]) -> bool {
    let name: Vec<u8> = name
        .iter()
        .map(|byte| byte.to_ne_bytes()[0])
        .take_while(|byte| *byte != 0)
        .collect();
    matches!(name.as_slice(), b"apfs" | b"hfs")
}

/// `(device, inode)` of candidate files shared with the sealed predecessor.
pub(crate) type SharedInodes = HashSet<(u64, u64)>;

/// Whether writes into an unpublished candidate are flushed with a plain
/// `fsync(2)` instead of a full flush (`sync_all`, `F_FULLFSYNC` on Apple
/// targets). The candidate's seal flushes every one of its objects again
/// (see [`TreeFlush::for_seal`]) and ends with one full flush, so this
/// gives up nothing. Off on targets without `rustix`'s plain `fsync`.
pub(crate) const fn candidate_plain_flush() -> bool {
    cfg!(unix)
}

/// How [`sync_tree_with`] flushes. The default is the full flush of every
/// file and directory: what a seal uses where plain flushes are not
/// documented to be covered by the final full flush.
#[derive(Debug, Default)]
struct TreeFlush {
    /// Plain `fsync(2)` for objects on `device`; a full flush follows them all.
    plain: bool,
    /// Device of the candidate directory. An object on another device gets a
    /// full flush, since the final full flush drains only its own device.
    device: u64,
    /// Files shared with the sealed predecessor, which are not flushed again.
    shared: SharedInodes,
    /// Every object flushed, with whether its flush was plain (tests only).
    #[cfg(test)]
    flushed: std::sync::Mutex<Vec<(PathBuf, bool)>>,
}

impl TreeFlush {
    /// Plain flushes, skipping the predecessor's shared files, where the
    /// final full flush is documented to cover them (see
    /// [`full_flush_orders_plain_fsyncs`]); otherwise the full flush of
    /// every object ([`Self::default`]).
    #[cfg(unix)]
    // The struct update fills the test-only `flushed` record.
    #[cfg_attr(not(test), allow(clippy::needless_update))]
    fn for_seal(shared: SharedInodes, candidate: &Path) -> SearchResult<Self> {
        if !full_flush_orders_plain_fsyncs(candidate) {
            return Ok(Self::default());
        }
        Ok(Self {
            plain: true,
            device: fs::symlink_metadata(candidate)?.dev(),
            shared,
            ..Self::default()
        })
    }

    #[cfg(test)]
    fn record(&self, path: &Path, plain: bool) {
        self.flushed
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push((path.to_path_buf(), plain));
    }

    #[cfg(not(test))]
    #[allow(clippy::unused_self)]
    const fn record(&self, _path: &Path, _plain: bool) {}

    #[cfg(not(unix))]
    fn for_seal(_shared: SharedInodes, _candidate: &Path) -> SearchResult<Self> {
        Ok(Self::default())
    }

    /// Only with plain flushes: a file that is the predecessor's own sealed inode.
    #[cfg(unix)]
    fn skips(&self, metadata: &fs::Metadata) -> bool {
        self.plain && self.shared.contains(&(metadata.dev(), metadata.ino()))
    }

    #[cfg(not(unix))]
    fn skips(&self, _metadata: &fs::Metadata) -> bool {
        false
    }

    #[cfg(unix)]
    fn plain_for(&self, metadata: &fs::Metadata) -> bool {
        self.plain && metadata.dev() == self.device
    }

    #[cfg(not(unix))]
    fn plain_for(&self, _metadata: &fs::Metadata) -> bool {
        false
    }

    fn plain_for_open(&self, file: &File) -> SearchResult<bool> {
        if !self.plain {
            return Ok(false);
        }
        Ok(self.plain_for(&file.metadata()?))
    }
}

/// Flush a file or directory of an unpublished candidate: `sync_all` (a full
/// flush) when `plain` is false, else a plain `fsync(2)` that hands the data
/// to the device without draining its cache. Counts nothing.
pub(crate) fn sync_candidate(file: &File, plain: bool) -> std::io::Result<()> {
    if plain {
        plain_fsync(file)
    } else {
        file.sync_all()
    }
}

/// [`sync_candidate`] that counts a full flush in the experiment counters;
/// a plain `fsync` is not counted.
pub(crate) fn sync_candidate_counted(file: &File, plain: bool) -> std::io::Result<()> {
    sync_candidate(file, plain)?;
    if !plain {
        frankensearch_core::exp::count_sync();
    }
    Ok(())
}

#[cfg(unix)]
fn plain_fsync(file: &File) -> std::io::Result<()> {
    rustix::fs::fsync(file).map_err(std::io::Error::from)
}

#[cfg(not(unix))]
fn plain_fsync(file: &File) -> std::io::Result<()> {
    file.sync_all()
}

/// One full flush, counted: `F_FULLFSYNC` on Apple targets, which fcntl(2)
/// documents as draining the device's queue so that "data that had been
/// fsync'd on the same device before is guaranteed to be persisted when this
/// call returns"; `sync_all` elsewhere.
fn full_flush(file: &File) -> std::io::Result<()> {
    #[cfg(target_vendor = "apple")]
    rustix::fs::fcntl_fullfsync(file)?;
    #[cfg(not(target_vendor = "apple"))]
    file.sync_all()?;
    frankensearch_core::exp::count_sync();
    Ok(())
}

fn entry_is_absent(path: &Path) -> SearchResult<bool> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(false),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(true),
        Err(error) => Err(error.into()),
    }
}

fn has_legacy_migration_marker(root: &Path) -> SearchResult<bool> {
    match read_bounded_regular(&root.join(LEGACY_MIGRATION), MAX_POINTER_BYTES) {
        Ok(bytes) => Ok(bytes == LEGACY_MIGRATION_PENDING),
        Err(SearchError::IndexCorrupted { .. }) => Ok(false),
        Err(SearchError::Io(error)) if error.kind() == ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error),
    }
}

// Runs under the root's publication lease, after predecessor, consumer and
// durability admission. Consume the pending marker with the selection rename.
// A crash between renames leaves descriptor bytes where the marker was; those
// bytes cannot authorize legacy reads. The caller syncs the common directory.
fn install_selection(root: &Path, temporary: &Path) -> SearchResult<()> {
    let destination = root.join(COMPLETE_GENERATION_POINTER);
    if has_legacy_migration_marker(root)? {
        let marker = root.join(LEGACY_MIGRATION);
        fs::rename(temporary, &marker)?;
        fs::rename(marker, destination)?;
    } else {
        fs::rename(temporary, destination)?;
    }
    Ok(())
}

fn read_pointer(root: &Path) -> SearchResult<Option<Vec<u8>>> {
    let path = root.join(COMPLETE_GENERATION_POINTER);
    match fs::symlink_metadata(&path) {
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.into()),
        Ok(_) => {}
    }
    let bytes = read_bounded_regular(&path, MAX_POINTER_BYTES)?;
    let _decoded = decode_pointer(&bytes, root)?;
    Ok(Some(bytes))
}

#[cfg(unix)]
fn read_pointer_at(directory: &File, root: &Path) -> SearchResult<Option<Vec<u8>>> {
    use rustix::fs::{Mode, OFlags, openat};

    let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
    let file = match openat(directory, COMPLETE_GENERATION_POINTER, flags, Mode::empty()) {
        Ok(fd) => File::from(fd),
        Err(rustix::io::Errno::NOENT) => return Ok(None),
        Err(error) => return Err(std::io::Error::from(error).into()),
    };
    let path = root.join(COMPLETE_GENERATION_POINTER);
    let file = validate_regular_file(&path, file)?;
    read_bounded_file(&path, file, MAX_POINTER_BYTES).map(Some)
}

#[cfg(not(unix))]
fn read_pointer_at(_directory: &File, _root: &Path) -> SearchResult<Option<Vec<u8>>> {
    Err(std::io::Error::new(
        ErrorKind::Unsupported,
        "directory-relative selection requires Unix",
    )
    .into())
}

fn decode_pointer(bytes: &[u8], root: &Path) -> SearchResult<GenerationSelection> {
    if bytes.len() as u64 > MAX_POINTER_BYTES {
        return Err(invalid(
            root,
            "complete-generation pointer exceeds its size bound",
        ));
    }
    let text = std::str::from_utf8(bytes).map_err(|_| invalid(root, "selection is not UTF-8"))?;
    let fields = text.split('\n').collect::<Vec<_>>();
    let activation_sha256 = match fields.as_slice() {
        [POINTER_MAGIC, _, _, ""] => None,
        [HISTORY_POINTER_MAGIC, _, _, activation, ""] if hex(activation, 64) => {
            Some((*activation).to_owned())
        }
        _ => return Err(invalid(root, "invalid complete-generation pointer framing")),
    };
    let id = fields[1];
    if !is_generation_id(id) || !hex(fields[2], 64) {
        return Err(invalid(
            root,
            "invalid complete-generation identity or digest",
        ));
    }
    Ok(GenerationSelection {
        id: id.to_owned(),
        manifest_sha256: fields[2].to_owned(),
        activation_sha256,
    })
}

fn retention_history_error(root: &Path, reason: &str) -> SearchError {
    SearchError::InvalidConfig {
        field: "generation_retention_history".to_owned(),
        value: root.display().to_string(),
        reason: format!(
            "{reason}; retain the store and recover the required activation history before collection, or use retention=off"
        ),
    }
}

fn activation_path(root: &Path, sha256: &str) -> PathBuf {
    root.join(ACTIVATION_HISTORY).join(format!("{sha256}.json"))
}

/// Activation records can survive a missing selection or bundle directory.
/// Their presence identifies this protocol without choosing a generation.
pub(crate) fn history_has_objects(root: &Path) -> SearchResult<bool> {
    let directory = root.join(ACTIVATION_HISTORY);
    match fs::symlink_metadata(&directory) {
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(false),
        Err(error) => return Err(error.into()),
        Ok(_) => require_directory(&directory)?,
    }
    Ok(fs::read_dir(directory)?.next().transpose()?.is_some())
}

/// Absence of CURRENT alone cannot prove an empty history. Only a new build may
/// exclude its own fresh directory, never an already retained restore target.
fn first_build_origin(cx: &Cx, root: &Path, candidate: &str) -> SearchResult<bool> {
    checkpoint(cx)?;
    // A pending legacy conversion proves no complete generation was selected:
    // the marker predates staging, and every publisher creates the persistent
    // pin namespace before activation. Sealed attempts and staged history from
    // an aborted precommit are therefore not unknown selected predecessors.
    // A lost CURRENT or even an unselected preview leaves pins and cannot take
    // this path. Keep the same conservative witness used by foreground reads.
    if CompleteGenerationStore::legacy_migration_pending(root)? {
        return Ok(true);
    }
    if history_has_objects(root)? {
        return Ok(false);
    }
    Ok(!has_sealed_generation_except(cx, root, Some(candidate))?)
}

/// With no selected pointer, distinguish an unsealed first build from a store
/// with surviving activation records or sealed bundles, including v1 bundles
/// that predate activation history. This never opens or selects a candidate.
pub(crate) fn has_unselected_generation_evidence(cx: &Cx, root: &Path) -> SearchResult<bool> {
    checkpoint(cx)?;
    if history_has_objects(root)? {
        return Ok(true);
    }
    if entry_is_absent(&root.join(GENERATIONS))? {
        return Ok(false);
    }
    has_sealed_generation_except(cx, root, None)
}

fn has_sealed_generation_except(cx: &Cx, root: &Path, except: Option<&str>) -> SearchResult<bool> {
    let parent = root.join(GENERATIONS);
    require_directory(&parent)?;
    for (ordinal, entry) in fs::read_dir(&parent)?.enumerate() {
        checkpoint(cx)?;
        if ordinal >= MAX_ARTIFACTS {
            return Err(retention_history_error(
                root,
                "generation inventory exceeds its entry bound",
            ));
        }
        let entry = entry?;
        let Some(id) = entry.file_name().to_str().map(str::to_owned) else {
            continue;
        };
        if is_generation_id(&id)
            && Some(id.as_str()) != except
            && (!fs::symlink_metadata(entry.path())?.is_dir() || is_sealed(&entry.path())?)
        {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Stage a create-new immutable record and sync its directory before the caller
/// can publish the v2 pointer. A failed/cancelled publication leaves only inert
/// history objects; directory inventory never adopts one as an active record.
fn stage_activation_pointer(
    cx: &Cx,
    root: &Path,
    id: &str,
    manifest_sha256: &str,
    predecessor: Option<&[u8]>,
    allow_genesis: bool,
) -> SearchResult<Vec<u8>> {
    checkpoint(cx)?;
    let target = format!("{POINTER_MAGIC}\n{id}\n{manifest_sha256}\n");
    decode_pointer(target.as_bytes(), root)?;
    let predecessor = match predecessor {
        Some(bytes) if decode_pointer(bytes, root).is_ok() => ActivationPredecessor::Selected {
            pointer: std::str::from_utf8(bytes)
                .map_err(|_| invalid(root, "selection is not UTF-8"))?
                .to_owned(),
        },
        Some(bytes) => ActivationPredecessor::Unresolved {
            selection_sha256: Some(digest(bytes)),
        },
        None if allow_genesis && first_build_origin(cx, root, id)? => {
            ActivationPredecessor::Genesis
        }
        None => ActivationPredecessor::Unresolved {
            selection_sha256: None,
        },
    };
    let record = ActivationRecord {
        schema_version: 1,
        generation: id.to_owned(),
        manifest_sha256: manifest_sha256.to_owned(),
        predecessor,
    };
    let bytes = serde_json::to_vec(&record)
        .map_err(|_| invalid(root, "cannot encode complete-generation activation record"))?;
    if bytes.len() as u64 > MAX_ACTIVATION_RECORD_BYTES {
        return Err(invalid(root, "activation record exceeds its size bound"));
    }
    let directory = root.join(ACTIVATION_HISTORY);
    match fs::create_dir(&directory) {
        Ok(()) => {}
        Err(error) if error.kind() == ErrorKind::AlreadyExists => {}
        Err(error) => return Err(error.into()),
    }
    require_directory(&directory)?;
    let sha256 = digest(&bytes);
    let path = activation_path(root, &sha256);
    match write_new_synced(&path, &bytes) {
        Ok(()) => {}
        Err(SearchError::Io(error)) if error.kind() == ErrorKind::AlreadyExists => {
            // An exact retry may find its own already-staged record. Compare
            // every bounded byte; never overwrite or trust a filename alone.
            if read_bounded_regular(&path, MAX_ACTIVATION_RECORD_BYTES)? != bytes {
                return Err(invalid(
                    &path,
                    "existing activation record differs from the exact attempt",
                ));
            }
            open_regular(&path)?.sync_all()?;
            frankensearch_core::exp::count_sync();
        }
        Err(error) => return Err(error),
    }
    File::open(&directory)?.sync_all()?;
    frankensearch_core::exp::count_sync();
    // The directory itself may have been created by this first activation.
    File::open(root)?.sync_all()?;
    frankensearch_core::exp::count_sync();
    checkpoint(cx)?;
    Ok(format!("{HISTORY_POINTER_MAGIC}\n{id}\n{manifest_sha256}\n{sha256}\n").into_bytes())
}

fn read_activation_record(
    root: &Path,
    selection: &GenerationSelection,
) -> SearchResult<ActivationRecord> {
    let sha256 = selection.activation_sha256.as_deref().ok_or_else(|| {
        retention_history_error(
            root,
            "legacy selection has no authenticated activation ancestry",
        )
    })?;
    require_directory(&root.join(ACTIVATION_HISTORY)).map_err(|_| {
        retention_history_error(root, "activation history directory is missing or unsafe")
    })?;
    let bytes = read_bounded_regular(&activation_path(root, sha256), MAX_ACTIVATION_RECORD_BYTES)
        .map_err(|_| {
        retention_history_error(
            root,
            "a required activation record is missing, unreadable, unsafe or oversized",
        )
    })?;
    if digest(&bytes) != sha256 {
        return Err(retention_history_error(
            root,
            "a required activation record does not match its authenticated digest",
        ));
    }
    let record: ActivationRecord = serde_json::from_slice(&bytes).map_err(|_| {
        retention_history_error(root, "a required activation record has invalid framing")
    })?;
    if record.schema_version != 1
        || record.generation != selection.id
        || record.manifest_sha256 != selection.manifest_sha256
    {
        return Err(retention_history_error(
            root,
            "activation schema or target differs from the selected bundle",
        ));
    }
    match &record.predecessor {
        ActivationPredecessor::Selected { pointer } => {
            decode_pointer(pointer.as_bytes(), root).map_err(|_| {
                retention_history_error(root, "activation predecessor descriptor is invalid")
            })?;
        }
        ActivationPredecessor::Unresolved {
            selection_sha256: Some(sha256),
        } if !hex(sha256, 64) => {
            return Err(retention_history_error(
                root,
                "unresolved activation evidence has an invalid digest",
            ));
        }
        ActivationPredecessor::Genesis | ActivationPredecessor::Unresolved { .. } => {}
    }
    Ok(record)
}

fn sync_selected_activation(root: &Path, pointer: &[u8]) -> SearchResult<()> {
    let selection = decode_pointer(pointer, root)?;
    if let Some(sha256) = &selection.activation_sha256 {
        read_activation_record(root, &selection)?;
        open_regular(&activation_path(root, sha256))?.sync_all()?;
        File::open(root.join(ACTIVATION_HISTORY))?.sync_all()?;
    }
    Ok(())
}

fn hex(value: &str, length: usize) -> bool {
    value.len() == length
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn read_bounded_regular(path: &Path, limit: u64) -> SearchResult<Vec<u8>> {
    read_bounded_file(path, open_regular(path)?, limit)
}

fn read_bounded_file(path: &Path, file: File, limit: u64) -> SearchResult<Vec<u8>> {
    if file.metadata()?.len() > limit {
        return Err(invalid(path, "descriptor is not a bounded regular file"));
    }
    let mut bytes = Vec::new();
    file.take(limit + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > limit {
        return Err(invalid(path, "descriptor grew beyond its size bound"));
    }
    Ok(bytes)
}

fn write_new_synced(path: &Path, bytes: &[u8]) -> SearchResult<()> {
    let mut file = OpenOptions::new().write(true).create_new(true).open(path)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    frankensearch_core::exp::count_sync();
    Ok(())
}

/// [`write_new_synced`] with a plain `fsync(2)` (inside a candidate whose
/// seal ends with a full flush).
fn write_new_plain_synced(path: &Path, bytes: &[u8]) -> SearchResult<()> {
    let mut file = OpenOptions::new().write(true).create_new(true).open(path)?;
    file.write_all(bytes)?;
    plain_fsync(&file)?;
    Ok(())
}

fn open_regular(path: &Path) -> SearchResult<File> {
    if !fs::symlink_metadata(path)?.is_file() {
        return Err(invalid(path, "expected a non-symlink regular file"));
    }
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        let flags =
            i32::try_from((rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::NONBLOCK).bits())
                .map_err(|_| {
                    std::io::Error::new(
                        ErrorKind::Unsupported,
                        "no-follow file flags do not fit this target's open flag word",
                    )
                })?;
        options.custom_flags(flags);
    }
    validate_regular_file(path, options.open(path)?)
}

fn validate_regular_file(path: &Path, file: File) -> SearchResult<File> {
    let metadata = file.metadata()?;
    if !metadata.is_file() {
        return Err(invalid(path, "expected a regular file"));
    }
    // Never admit a generation whose bytes alias a mutable external file or
    // another generation through a hard link. A Quill segment is the one
    // exception: Quill writes it once and afterwards only renames or unlinks
    // it, so a successor seeded from its predecessor shares it (bd-dnqgr),
    // and every inventory pass still authenticates its bytes.
    #[cfg(unix)]
    if metadata.nlink() != 1 && !path.file_name().is_some_and(is_quill_segment_name) {
        return Err(invalid(
            path,
            "hard-linked bundle artifacts are unsupported",
        ));
    }
    Ok(file)
}

/// Whether `name` is a published Quill segment, `seg-<16 lowercase hex>.fslx`.
pub(crate) fn is_quill_segment_name(name: &std::ffi::OsStr) -> bool {
    name.to_str()
        .and_then(|name| name.strip_prefix("seg-"))
        .and_then(|name| name.strip_suffix(".fslx"))
        .is_some_and(|id| hex(id, 16))
}

fn require_directory(path: &Path) -> SearchResult<()> {
    if !fs::symlink_metadata(path)?.is_dir() {
        return Err(invalid(path, "expected a non-symlink directory"));
    }
    Ok(())
}

fn reject_symlink_if_present(path: &Path) -> SearchResult<()> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_symlink() => {
            Err(invalid(path, "symlinked store roots are unsupported"))
        }
        Ok(_) => Ok(()),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error.into()),
    }
}

fn checkpoint(cx: &Cx) -> SearchResult<()> {
    cx.checkpoint().map_err(|error| SearchError::Cancelled {
        phase: "fsfs.complete_generation".to_owned(),
        reason: error.to_string(),
    })
}

fn require_supported_platform() -> SearchResult<()> {
    if !cfg!(unix) {
        return Err(SearchError::Io(std::io::Error::new(
            ErrorKind::Unsupported,
            "complete-generation publication requires Unix directory fsync semantics",
        )));
    }
    Ok(())
}

fn require_store_profile_admissible(
    root: &Path,
    profile: GenerationRootSecurityProfileV1,
) -> SearchResult<()> {
    match profile {
        GenerationRootSecurityProfileV1::RequiredExternal => Err(invalid(
            root,
            &format!(
                "{}: CompleteGenerationStore uses cooperative local FSFS-CURRENT selection without an external anti-rollback floor; use QualifiedGenerationRoot::open_generation_snapshot or AuthorityPublisherV1 with an external floor provider",
                GenerationAuthorityErrorV1::ExternalFloorRequired,
            ),
        )),
        GenerationRootSecurityProfileV1::CooperativeLocal
        | GenerationRootSecurityProfileV1::ReadOnlyUnanchored => Ok(()),
    }
}

fn require_store_mutation_authorized(
    root: &Path,
    profile: GenerationRootSecurityProfileV1,
) -> SearchResult<()> {
    profile.require_mutation_authorized().map_err(|error| {
        invalid(
            root,
            &format!(
                "{error}: CompleteGenerationStore opened with {} profile permits inspection only",
                profile.as_str(),
            ),
        )
    })
}

fn digest(bytes: &[u8]) -> String {
    ContentHasher::to_hex(&Sha256::digest(bytes).into())
}

fn invalid(path: &Path, detail: &str) -> SearchError {
    SearchError::IndexCorrupted {
        path: path.to_path_buf(),
        detail: detail.to_owned(),
    }
}

#[cfg(all(test, unix))]
mod c3_tests {
    use super::*;
    use asupersync::test_utils::run_test_with_cx;

    #[test]
    fn c3_full_flush_fallback_skips_nothing() {
        let root = tempfile::tempdir().unwrap();
        let file = root.path().join("segment");
        fs::write(&file, b"bytes").unwrap();
        let metadata = fs::symlink_metadata(&file).unwrap();
        let mut shared = SharedInodes::new();
        shared.insert((metadata.dev(), metadata.ino()));
        // The fallback a seal uses where plain flushes are not covered.
        let fallback = TreeFlush::default();
        assert!(!fallback.plain);
        assert!(fallback.shared.is_empty());
        assert!(!fallback.skips(&metadata));
        assert!(!fallback.plain_for(&metadata));
        assert!(
            !fallback
                .plain_for_open(&File::open(root.path()).unwrap())
                .unwrap()
        );

        let on = TreeFlush::for_seal(shared, root.path()).unwrap();
        assert!(on.skips(&metadata));
        assert!(on.plain_for(&metadata));
        assert!(
            on.plain_for_open(&File::open(root.path()).unwrap())
                .unwrap()
        );
        let other = root.path().join("other");
        fs::write(&other, b"other").unwrap();
        assert!(!on.skips(&fs::symlink_metadata(&other).unwrap()));
    }

    #[test]
    fn c3_another_device_gets_a_full_flush() {
        let root = tempfile::tempdir().unwrap();
        let file = root.path().join("file");
        fs::write(&file, b"bytes").unwrap();
        let metadata = fs::symlink_metadata(&file).unwrap();
        let on = TreeFlush {
            plain: true,
            device: metadata.dev().wrapping_add(1),
            ..TreeFlush::default()
        };
        assert!(!on.plain_for(&metadata));
    }

    fn c_chars(name: &[u8]) -> Vec<std::ffi::c_char> {
        let mut out: Vec<std::ffi::c_char> = name
            .iter()
            .map(|byte| std::ffi::c_char::from_ne_bytes([*byte]))
            .collect();
        out.resize(16, 0);
        out
    }

    /// A seal uses plain flushes only where Apple documents `F_FULLFSYNC`
    /// as a device-wide barrier.
    #[test]
    fn c3_plain_flushes_only_on_documented_barrier_filesystems() {
        for name in [&b"apfs"[..], b"hfs"] {
            assert!(documented_barrier_filesystem(&c_chars(name)), "{name:?}");
        }
        for name in [
            &b"exfat"[..],
            b"msdos",
            b"smbfs",
            b"nfs",
            b"devfs",
            b"apfsx",
            b"",
        ] {
            assert!(!documented_barrier_filesystem(&c_chars(name)), "{name:?}");
        }
        #[cfg(target_vendor = "apple")]
        {
            // The test temp folder is on APFS on this Mac; /dev is devfs.
            let root = tempfile::tempdir().unwrap();
            assert!(full_flush_orders_plain_fsyncs(root.path()));
            assert!(
                TreeFlush::for_seal(SharedInodes::new(), root.path())
                    .unwrap()
                    .plain
            );
            let dev = Path::new("/dev");
            assert!(!full_flush_orders_plain_fsyncs(dev));
            let refused = TreeFlush::for_seal(SharedInodes::new(), dev).unwrap();
            assert!(
                !refused.plain,
                "a non-APFS candidate must keep the full flushes"
            );
        }
    }

    /// Every file and directory of the candidate is flushed, plainly where
    /// the seal may and fully in the fallback, except (plain only) the
    /// predecessor's shared files: removing any flush from `sync_tree_with`
    /// fails this test.
    #[test]
    fn c3_tree_flush_covers_every_object_but_shared_files() {
        run_test_with_cx(|cx| async move {
            let root = tempfile::tempdir().unwrap();
            let root = root.path().canonicalize().unwrap();
            fs::create_dir(root.join("nested")).unwrap();
            fs::write(root.join("nested").join("a"), b"a").unwrap();
            fs::write(root.join("b"), b"b").unwrap();
            fs::write(root.join("shared"), b"s").unwrap();
            let shared_metadata = fs::symlink_metadata(root.join("shared")).unwrap();
            let mut shared = SharedInodes::new();
            shared.insert((shared_metadata.dev(), shared_metadata.ino()));
            let sorted = |flush: &TreeFlush| {
                let mut flushed = flush.flushed.lock().unwrap().clone();
                flushed.sort();
                flushed
            };

            let on = TreeFlush::for_seal(shared.clone(), &root).unwrap();
            assert!(on.plain, "the test temp folder must take the plain path");
            sync_tree_with(&cx, &root, 0, &on).unwrap();
            let mut expected = vec![
                (root.clone(), true),
                (root.join("b"), true),
                (root.join("nested"), true),
                (root.join("nested").join("a"), true),
            ];
            expected.sort();
            assert_eq!(sorted(&on), expected);

            let off = TreeFlush::default();
            sync_tree_with(&cx, &root, 0, &off).unwrap();
            let mut expected = vec![
                (root.clone(), false),
                (root.join("b"), false),
                (root.join("nested"), false),
                (root.join("nested").join("a"), false),
                (root.join("shared"), false),
            ];
            expected.sort();
            assert_eq!(sorted(&off), expected);
        });
    }

    #[test]
    fn c3_plain_tree_flush_and_full_flush_succeed() {
        run_test_with_cx(|cx| async move {
            let root = tempfile::tempdir().unwrap();
            fs::create_dir(root.path().join("nested")).unwrap();
            fs::write(root.path().join("nested").join("a"), b"a").unwrap();
            fs::write(root.path().join("b"), b"b").unwrap();
            let flush = TreeFlush::for_seal(SharedInodes::new(), root.path()).unwrap();
            sync_tree_with(&cx, root.path(), 0, &flush).unwrap();
            write_new_plain_synced(&root.path().join("manifest"), b"m").unwrap();
            full_flush(&open_regular(&root.path().join("manifest")).unwrap()).unwrap();
            assert!(write_new_plain_synced(&root.path().join("manifest"), b"m").is_err());
        });
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use asupersync::test_utils::run_test_with_cx;

    #[test]
    fn collection_receipt_refuses_reselection_and_preserves_pinned_readers() {
        run_test_with_cx(|cx| async move {
            let root = tempfile::tempdir().unwrap();
            let store = CompleteGenerationStore::create(&cx, root.path()).unwrap();
            let pinned = publish(&store, &cx, "still in use");
            let first = publish(&store, &cx, "restore target");
            let second = publish(&store, &cx, "superseded").id().to_owned();
            let before = generation_names(root.path());
            assert!(store.collect_after_publication(&cx, &first, 0).is_err());
            let GenerationPublication::Durable(restored) = store
                .prepare_restore(&cx, &first)
                .unwrap()
                .restore(&cx, |_, _| Ok(()))
                .unwrap()
            else {
                panic!("expected durable restore")
            };
            assert_eq!(restored, first);
            assert!(store.collect_after_publication(&cx, &first, 0).is_err());
            let reader = store
                .open_retained(&cx, restored.id(), restored.manifest_sha256())
                .unwrap();
            assert!(store.collect_after_publication(&cx, &reader, 0).is_err());
            assert_eq!(generation_names(root.path()), before);
            let report = store.collect_after_publication(&cx, &restored, 0).unwrap();
            assert_eq!(report.removed, [second]);
            assert_eq!(report.pinned, [pinned.id()]);
        });
    }

    #[test]
    fn collection_receipt_requires_the_original_pin_even_for_the_same_descriptor() {
        run_test_with_cx(|cx| async move {
            let root = tempfile::tempdir().unwrap();
            let store = CompleteGenerationStore::create(&cx, root.path()).unwrap();
            drop(publish(&store, &cx, "preserve this candidate"));
            let selected = publish(&store, &cx, "selected");
            let pin = root.path().join(READER_PINS).join(pin_name(selected.id()));
            fs::rename(&pin, root.path().join("original-pin")).unwrap();
            drop(open_pin_file(root.path(), selected.id()).unwrap());
            let before = generation_names(root.path());
            assert!(store.collect_after_publication(&cx, &selected, 0).is_err());
            assert_eq!(generation_names(root.path()), before);
        });
    }

    #[test]
    fn live_admission_pins_the_original_store_during_path_replacement() {
        run_test_with_cx(|cx| async move {
            let workspace = tempfile::tempdir().unwrap();
            let root = workspace.path().join("store");
            let relocated = workspace.path().join("original");
            let copy = workspace.path().join("copy");
            let store = CompleteGenerationStore::create(&cx, &root).unwrap();
            let id = publish(&store, &cx, "first").id().to_owned();
            let held = File::open(&root).unwrap();
            let live = CompleteGenerationStore::open_with_profile(
                &cx,
                &root,
                GenerationRootSecurityProfileV1::ReadOnlyUnanchored,
            )
            .unwrap();

            // Give the replacement identical bundle bytes and an independent
            // pin inode. Digest verification alone cannot tell them apart.
            fs::rename(&root, &relocated).unwrap();
            let bundle = root.join(GENERATIONS).join(&id);
            fs::create_dir_all(&bundle).unwrap();
            write_bundle(&bundle, "first");
            fs::copy(
                relocated
                    .join(GENERATIONS)
                    .join(&id)
                    .join(COMPLETE_GENERATION_MANIFEST),
                bundle.join(COMPLETE_GENERATION_MANIFEST),
            )
            .unwrap();
            drop(open_pin_file(&root, &id).unwrap());
            let reader = live
                .active_for_live_reader(&cx, &held, None)
                .unwrap()
                .unwrap();
            assert_eq!(reader.id(), id);
            assert!(exclusive_pin(&root, &id).unwrap().is_some());

            fs::rename(&root, &copy).unwrap();
            fs::rename(&relocated, &root).unwrap();
            drop(publish(&store, &cx, "successor"));
            assert!(store.collect_retained(&cx, 0).unwrap().removed.is_empty());
            assert_eq!(
                fs::read(reader.path().join("content.txt")).unwrap(),
                b"first"
            );
            drop(reader);
            assert_eq!(store.collect_retained(&cx, 0).unwrap().removed, [id]);
        });
    }

    #[test]
    fn active_retries_when_publication_and_collection_win_before_the_pin() {
        run_test_with_cx(|cx| async move {
            let root = tempfile::tempdir().unwrap();
            let store = CompleteGenerationStore::create(&cx, root.path()).unwrap();
            let retired = publish(&store, &cx, "old").id().to_owned();
            let mut attempts = 0;
            let reader = store
                .active_with_opener(&cx, |store, cx, id, digest| {
                    attempts += 1;
                    if attempts == 1 {
                        assert_eq!(id, retired);
                        drop(publish(store, cx, "new"));
                        assert_eq!(
                            store.collect_retained(cx, 0)?.removed,
                            std::slice::from_ref(&retired)
                        );
                    }
                    store.open_retained(cx, id, digest)
                })
                .unwrap()
                .unwrap();
            assert_eq!(attempts, 2);
            assert_eq!(store.active(&cx).unwrap(), Some(reader.clone()));
            assert_eq!(
                fs::read_to_string(reader.path().join("content.txt")).unwrap(),
                "new"
            );
            assert!(!root.path().join(GENERATIONS).join(retired).exists());
        });
    }

    #[test]
    fn active_keeps_a_successfully_pinned_predecessor_during_publication() {
        run_test_with_cx(|cx| async move {
            let root = tempfile::tempdir().unwrap();
            let store = CompleteGenerationStore::create(&cx, root.path()).unwrap();
            let old = publish(&store, &cx, "old");
            let mut attempts = 0;
            let reader = store
                .active_with_opener(&cx, |store, cx, id, digest| {
                    attempts += 1;
                    let pinned = store.open_retained(cx, id, digest)?;
                    drop(publish(store, cx, "new"));
                    assert!(store.collect_retained(cx, 0)?.removed.is_empty());
                    Ok(pinned)
                })
                .unwrap()
                .unwrap();
            assert_eq!(attempts, 1);
            assert_eq!(reader, old);
            assert!(!store.is_selected(&cx, &reader).unwrap());
            assert_eq!(
                fs::read_to_string(reader.path().join("content.txt")).unwrap(),
                "old"
            );
        });
    }

    #[test]
    fn active_never_retries_corruption_against_a_healthy_successor() {
        run_test_with_cx(|cx| async move {
            let root = tempfile::tempdir().unwrap();
            let store = CompleteGenerationStore::create(&cx, root.path()).unwrap();
            let old = publish(&store, &cx, "old");
            let mut attempts = 0;
            let error = store
                .active_with_opener(&cx, |store, cx, id, digest| {
                    attempts += 1;
                    drop(publish(store, cx, "new"));
                    fs::write(old.path().join("vector.idx"), "corrupt")?;
                    store.open_retained(cx, id, digest)
                })
                .unwrap_err();
            assert_eq!(attempts, 1);
            assert!(matches!(error, SearchError::IndexCorrupted { .. }));
            assert!(store.active(&cx).unwrap().is_some());
        });
    }

    #[test]
    fn active_does_not_retry_io_failures_without_a_different_selection() {
        run_test_with_cx(|cx| async move {
            let root = tempfile::tempdir().unwrap();
            let store = CompleteGenerationStore::create(&cx, root.path()).unwrap();
            drop(publish(&store, &cx, "selected"));
            for kind in [
                ErrorKind::NotFound,
                ErrorKind::WouldBlock,
                ErrorKind::PermissionDenied,
            ] {
                let mut attempts = 0;
                let error = store
                    .active_with_opener(&cx, |_, _, _, _| {
                        attempts += 1;
                        Err(SearchError::Io(std::io::Error::new(
                            kind,
                            "injected I/O failure",
                        )))
                    })
                    .unwrap_err();
                assert_eq!(attempts, 1);
                assert!(matches!(error, SearchError::Io(error) if error.kind() == kind));
            }
        });
    }

    #[test]
    fn active_does_not_turn_a_lost_selection_into_an_empty_store() {
        run_test_with_cx(|cx| async move {
            let root = tempfile::tempdir().unwrap();
            let store = CompleteGenerationStore::create(&cx, root.path()).unwrap();
            drop(publish(&store, &cx, "old"));
            let mut attempts = 0;
            let error = store
                .active_with_opener(&cx, |store, cx, id, digest| {
                    attempts += 1;
                    drop(publish(store, cx, "new"));
                    store.collect_retained(cx, 0)?;
                    fs::rename(
                        root.path().join(COMPLETE_GENERATION_POINTER),
                        root.path().join("saved-selection"),
                    )?;
                    store.open_retained(cx, id, digest)
                })
                .unwrap_err();
            assert_eq!(attempts, 1);
            assert!(matches!(error, SearchError::Io(error) if error.kind() == ErrorKind::NotFound));
        });
    }

    #[test]
    fn active_retries_are_bounded_even_when_every_selected_bundle_is_collected() {
        run_test_with_cx(|cx| async move {
            let root = tempfile::tempdir().unwrap();
            let store = CompleteGenerationStore::create(&cx, root.path()).unwrap();
            drop(publish(&store, &cx, "initial"));
            let mut attempts = 0;
            let error = store
                .active_with_opener(&cx, |store, cx, id, digest| {
                    attempts += 1;
                    drop(publish(store, cx, "successor"));
                    store.collect_retained(cx, 0)?;
                    store.open_retained(cx, id, digest)
                })
                .unwrap_err();
            assert_eq!(attempts, MAX_ACTIVE_OPEN_ATTEMPTS);
            assert!(
                matches!(error, SearchError::Io(error) if error.kind() == ErrorKind::WouldBlock)
            );
            assert!(store.active(&cx).unwrap().is_some());
            assert_eq!(generation_names(root.path()).len(), 1);
        });
    }

    #[test]
    fn active_checks_cancellation_before_retrying_a_new_selection() {
        run_test_with_cx(|cx| async move {
            let root = tempfile::tempdir().unwrap();
            let store = CompleteGenerationStore::create(&cx, root.path()).unwrap();
            drop(publish(&store, &cx, "old"));
            let mut attempts = 0;
            let error = store
                .active_with_opener(&cx, |store, cx, id, digest| {
                    attempts += 1;
                    drop(publish(store, cx, "new"));
                    store.collect_retained(cx, 0)?;
                    let result = store.open_retained(cx, id, digest);
                    cx.set_cancel_requested(true);
                    result
                })
                .unwrap_err();
            cx.set_cancel_requested(false);
            assert_eq!(attempts, 1);
            assert!(matches!(error, SearchError::Cancelled { .. }));
            assert!(store.active(&cx).unwrap().is_some());
        });
    }

    #[test]
    fn a_collectors_exclusive_pin_does_not_block_reader_admission() {
        const ISOLATED: &str = "FSFS_TEST_ISOLATED_COLLECTOR_PIN";
        if std::env::var_os(ISOLATED).is_none() {
            // Parallel tests fork. They can legitimately inherit the shared
            // reader pin returned by publish before this fixture drops it.
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "generation_store::tests::a_collectors_exclusive_pin_does_not_block_reader_admission",
                ])
                .env(ISOLATED, "1")
                .output()
                .unwrap();
            let stdout = String::from_utf8_lossy(&output.stdout);
            assert!(
                output.status.success() && stdout.contains("1 passed;"),
                "{stdout}\n{}",
                String::from_utf8_lossy(&output.stderr)
            );
            return;
        }
        run_test_with_cx(|cx| async move {
            let root = tempfile::tempdir().unwrap();
            let store = CompleteGenerationStore::create(&cx, root.path()).unwrap();
            let id = publish(&store, &cx, "selected").id().to_owned();
            let exclusive = exclusive_pin(root.path(), &id).unwrap().unwrap();
            // A fork before exec can retain the same open file description.
            let inherited_file = exclusive.file.try_clone().unwrap();
            // Dropping a child-side guard must not release the parent's lock.
            drop(CollectorPin {
                file: inherited_file.try_clone().unwrap(),
                creator_pid: std::process::id().wrapping_add(1),
            });
            std::thread::scope(|scope| {
                let (sender, receiver) = std::sync::mpsc::channel();
                let pin_root = root.path();
                let pin_id = id.as_str();
                let reader = scope.spawn(move || {
                    let refused = matches!(pin_generation(pin_root, pin_id),
                        Err(SearchError::Io(error)) if error.kind() == ErrorKind::WouldBlock);
                    sender.send(refused).unwrap();
                });
                let refusal = receiver.recv_timeout(std::time::Duration::from_secs(5));
                // Release even on timeout so reverting to blocking flock makes
                // the assertion fail instead of hanging the entire test suite.
                drop(exclusive);
                // Check reopening while the independent alias still lives. If
                // the reader timed out, release the alias before joining it.
                if matches!(refusal, Ok(true)) {
                    assert_eq!(store.active(&cx).unwrap().unwrap().id(), id);
                }
                drop(inherited_file);
                reader.join().unwrap();
                assert!(refusal.expect("reader admission waited for the exclusive pin"));
            });
        });
    }

    #[test]
    fn collection_preserves_recovery_candidates_when_selection_is_not_admissible() {
        run_test_with_cx(|cx| async move {
            for fault in [
                "artifact",
                "manifest",
                "bundle",
                "selection",
                "framing",
                "digest",
            ] {
                let root = tempfile::tempdir().unwrap();
                let store = CompleteGenerationStore::create(&cx, root.path()).unwrap();
                let old = publish(&store, &cx, "recoverable");
                let old_id = old.id().to_owned();
                let old_digest = old.manifest_sha256().to_owned();
                let old_path = old.path().to_path_buf();
                drop(old);
                let current = publish(&store, &cx, "current");
                let current_path = current.path().to_path_buf();
                let current_id = current.id().to_owned();
                drop(current);
                let pointer = root.path().join(COMPLETE_GENERATION_POINTER);
                match fault {
                    "artifact" => fs::write(current_path.join("vector.idx"), "corrupt").unwrap(),
                    "manifest" => {
                        fs::write(current_path.join(COMPLETE_GENERATION_MANIFEST), "corrupt")
                            .unwrap();
                    }
                    "bundle" => {
                        fs::rename(&current_path, root.path().join("saved-bundle")).unwrap();
                    }
                    "selection" => {
                        fs::rename(&pointer, root.path().join("saved-selection")).unwrap();
                    }
                    "framing" => fs::write(&pointer, "not a selection").unwrap(),
                    "digest" => {
                        fs::write(
                            &pointer,
                            format!("{POINTER_MAGIC}\n{current_id}\n{}\n", "0".repeat(64)),
                        )
                        .unwrap();
                    }
                    _ => unreachable!("fixture fault"), // ubs:ignore — cfg(test) fixture assertion.
                }
                let before = generation_names(root.path());
                for keep in [0, 2] {
                    assert!(
                        store.collect_retained(&cx, keep).is_err(),
                        "{fault}, keep={keep}"
                    );
                    assert_eq!(
                        generation_names(root.path()),
                        before,
                        "{fault}, keep={keep}"
                    );
                    assert_eq!(
                        fs::read_to_string(old_path.join("content.txt")).unwrap(),
                        "recoverable"
                    );
                }
                assert!(store.open_retained(&cx, &old_id, &old_digest).is_ok());
                drop(PublicationLease::acquire(root.path()).unwrap());
            }
        });
    }

    #[test]
    fn collection_can_still_remove_abandoned_unsealed_first_builds() {
        run_test_with_cx(|cx| async move {
            let root = tempfile::tempdir().unwrap();
            let store = CompleteGenerationStore::create(&cx, root.path()).unwrap();
            assert!(store.collect_retained(&cx, 0).unwrap().removed.is_empty());
            let build = store.begin(&cx).unwrap();
            let abandoned = build.id.clone();
            write_bundle(build.path(), "never published");
            drop(build);
            assert!(store.active(&cx).unwrap().is_none());
            assert_eq!(store.collect_retained(&cx, 0).unwrap().removed, [abandoned]);
            assert!(generation_names(root.path()).is_empty());
            assert!(!root.path().join(READER_PINS).exists());
        });
    }

    #[test]
    fn complete_watch_precommit_refusal_preserves_current_and_releases_the_lease() {
        run_test_with_cx(|cx| async move {
            let root = tempfile::tempdir().unwrap();
            let store = CompleteGenerationStore::create(&cx, root.path()).unwrap();
            let first = publish(&store, &cx, "first");
            let pointer = root.path().join(COMPLETE_GENERATION_POINTER);
            let before = fs::read(&pointer).unwrap();
            let build = store.begin(&cx).unwrap();
            let candidate = build.path().to_path_buf();
            write_bundle(&candidate, "successor");
            let error = build
                .publish_with_precommit(
                    &cx,
                    |_, _| Ok(()),
                    |_| {
                        assert!(candidate.join(COMPLETE_GENERATION_MANIFEST).is_file());
                        assert_eq!(fs::read(&pointer).unwrap(), before);
                        Err(SearchError::InvalidConfig {
                            field: "test.source_authority".to_owned(),
                            value: String::new(),
                            reason: "source changed after sealing".to_owned(),
                        })
                    },
                )
                .unwrap_err();
            assert!(matches!(error, SearchError::InvalidConfig { field, .. }
                if field == "test.source_authority"));
            assert_eq!(fs::read(&pointer).unwrap(), before);
            assert_eq!(store.active(&cx).unwrap(), Some(first));
            assert!(candidate.join(COMPLETE_GENERATION_MANIFEST).is_file());
            drop(
                store
                    .begin(&cx)
                    .expect("failed precommit released the writer lease"),
            );
        });
    }

    #[test]
    fn complete_watch_cancellation_in_precommit_is_checked_before_the_rename() {
        run_test_with_cx(|cx| async move {
            let root = tempfile::tempdir().unwrap();
            let store = CompleteGenerationStore::create(&cx, root.path()).unwrap();
            let first = publish(&store, &cx, "first");
            let build = store.begin(&cx).unwrap();
            write_bundle(build.path(), "successor");
            let error = build
                .publish_with_precommit(
                    &cx,
                    |_, _| Ok(()),
                    |cx| {
                        cx.set_cancel_requested(true);
                        Ok(())
                    },
                )
                .unwrap_err();
            assert!(matches!(error, SearchError::Cancelled { .. }));
            cx.set_cancel_requested(false);
            assert_eq!(store.active(&cx).unwrap(), Some(first));
            drop(store.begin(&cx).unwrap());
        });
    }

    #[test]
    fn complete_watch_failed_engine_admission_never_reaches_precommit() {
        run_test_with_cx(|cx| async move {
            let root = tempfile::tempdir().unwrap();
            let store = CompleteGenerationStore::create(&cx, root.path()).unwrap();
            let first = publish(&store, &cx, "first");
            let build = store.begin(&cx).unwrap();
            write_bundle(build.path(), "invalid successor");
            let mut invoked = false;
            let error = build
                .publish_with_precommit(
                    &cx,
                    |_, path| Err(invalid(path, "real admission refused the candidate")),
                    |_| {
                        invoked = true;
                        Ok(())
                    },
                )
                .unwrap_err();
            assert!(matches!(error, SearchError::IndexCorrupted { .. }));
            assert!(!invoked);
            assert_eq!(store.active(&cx).unwrap(), Some(first));
        });
    }

    #[test]
    fn complete_watch_successful_precommit_retains_the_complete_predecessor() {
        run_test_with_cx(|cx| async move {
            let root = tempfile::tempdir().unwrap();
            let store = CompleteGenerationStore::create(&cx, root.path()).unwrap();
            let first = publish(&store, &cx, "first");
            let build = store.begin(&cx).unwrap();
            write_bundle(build.path(), "successor");
            let candidate = build.path().to_path_buf();
            let mut checked = false;
            let publication = build
                .publish_with_precommit(
                    &cx,
                    |_, _| Ok(()),
                    |_| {
                        assert!(candidate.join(COMPLETE_GENERATION_MANIFEST).is_file());
                        checked = true;
                        Ok(())
                    },
                )
                .unwrap();
            assert!(checked);
            let GenerationPublication::Durable(second) = publication else {
                panic!("publication was not durable"); // ubs:ignore — cfg(test) assertion.
            };
            assert_eq!(store.active(&cx).unwrap(), Some(second));
            assert!(first.path().is_dir());
        });
    }

    #[test]
    fn complete_watch_predecessor_is_rechecked_after_precommit() {
        run_test_with_cx(|cx| async move {
            let root = tempfile::tempdir().unwrap();
            let store = CompleteGenerationStore::create(&cx, root.path()).unwrap();
            let first = publish(&store, &cx, "first");
            let pointer = root.path().join(COMPLETE_GENERATION_POINTER);
            let first_pointer = fs::read(&pointer).unwrap();
            let second = publish(&store, &cx, "second");
            let build = store.begin(&cx).unwrap();
            write_bundle(build.path(), "third");
            let error = build
                .publish_with_precommit(
                    &cx,
                    |_, _| Ok(()),
                    |_| {
                        // Fault injection: simulate out-of-protocol replacement
                        // exactly between the source check and selection commit.
                        fs::write(&pointer, &first_pointer)?;
                        Ok(())
                    },
                )
                .unwrap_err();
            assert!(matches!(error, SearchError::IndexCorrupted { detail, .. }
                if detail.contains("predecessor changed")));
            assert_eq!(store.active(&cx).unwrap(), Some(first));
            assert!(second.path().is_dir());
            drop(store.begin(&cx).unwrap());
        });
    }

    #[test]
    fn bundle_digests_preserve_standard_sha256_hex() {
        run_test_with_cx(|cx| async move {
            let directory = tempfile::tempdir().unwrap();
            let path = directory.path().join("artifact");
            for (bytes, expected) in [
                (
                    b"".as_slice(),
                    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
                ),
                (
                    b"abc".as_slice(),
                    "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
                ),
            ] {
                fs::write(&path, bytes).unwrap();
                assert_eq!(digest(bytes), expected);
                assert_eq!(
                    hash_file(&cx, &path).unwrap(),
                    (bytes.len() as u64, expected.to_owned())
                );
            }
            // Standard million-'a' vector spans multiple file-read buffers.
            let bytes = vec![b'a'; 1_000_000];
            let expected = "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0";
            fs::write(&path, &bytes).unwrap();
            assert_eq!(digest(&bytes), expected);
            assert_eq!(
                hash_file(&cx, &path).unwrap(),
                (1_000_000, expected.to_owned())
            );
        });
    }

    #[test]
    fn hashing_reuses_a_settled_digest_until_the_file_changes() {
        run_test_with_cx(|cx| async move {
            let directory = tempfile::tempdir().unwrap();
            let path = directory.path().join("artifact");
            fs::write(&path, b"abc").unwrap();
            std::thread::sleep(std::time::Duration::from_millis(150));
            assert_eq!(hash_file(&cx, &path).unwrap(), (3, digest(b"abc")));
            let stamp = digest_memo::Stamp::of(&fs::metadata(&path).unwrap());
            assert_eq!(
                digest_memo::recall(&stamp).map(|sha256| ContentHasher::to_hex(&sha256)),
                Some(digest(b"abc")),
                "a settled file's digest is remembered"
            );
            // Same length, new bytes: the write moves ctime.
            fs::write(&path, b"xyz").unwrap();
            assert_eq!(hash_file(&cx, &path).unwrap(), (3, digest(b"xyz")));
        });
    }

    #[test]
    fn digest_memo_keeps_only_stamps_a_later_write_must_change() {
        use std::time::Duration;
        let stamp = |seconds, nanos| digest_memo::Stamp {
            device: 1,
            inode: 2,
            bytes: 3,
            modified: (seconds, nanos),
            changed: (seconds, nanos),
        };
        let fine = UNIX_EPOCH + Duration::new(1_800_000_000, 500_000_000);
        assert!(
            !stamp(1_800_000_000, 500_000_000).settled_before(fine + Duration::from_millis(50))
        );
        assert!(
            stamp(1_800_000_000, 500_000_000).settled_before(fine + Duration::from_millis(150))
        );
        // Whole-second timestamps come from filesystems that store no more.
        let coarse = UNIX_EPOCH + Duration::from_secs(1_800_000_000);
        assert!(!stamp(1_800_000_000, 0).settled_before(coarse + Duration::from_secs(1)));
        assert!(stamp(1_800_000_000, 0).settled_before(coarse + Duration::from_secs(3)));
        assert!(!stamp(-1, 0).settled_before(SystemTime::now()));
    }

    /// Longer than `digest_memo`'s fine-grained settling margin (100 ms).
    #[cfg(unix)]
    const SETTLE: std::time::Duration = std::time::Duration::from_millis(150);

    #[cfg(unix)]
    fn sealed_files(generation: &PublishedGeneration) -> Vec<Artifact> {
        let bytes = fs::read(generation.path().join(COMPLETE_GENERATION_MANIFEST)).unwrap();
        serde_json::from_slice::<BundleManifest>(&bytes)
            .unwrap()
            .files
    }

    /// (matches, files served by the receipt)
    #[cfg(unix)]
    fn admit_c2(
        store: &CompleteGenerationStore,
        cx: &Cx,
        generation: &PublishedGeneration,
        receipts: bool,
    ) -> (bool, usize) {
        store
            .admit_inventory(
                cx,
                generation.id(),
                generation.manifest_sha256(),
                generation.path(),
                &sealed_files(generation),
                receipts,
            )
            .unwrap()
    }

    /// A store with one published generation whose files are settled, and
    /// whose receipt a switch-on admission has written.
    #[cfg(unix)]
    fn receipted_store(
        cx: &Cx,
        root: &Path,
    ) -> (CompleteGenerationStore, PublishedGeneration, usize) {
        let store = CompleteGenerationStore::create(cx, root).unwrap();
        let generation = publish(&store, cx, "v1");
        let files = sealed_files(&generation).len();
        std::thread::sleep(SETTLE);
        assert_eq!(admit_c2(&store, cx, &generation, true), (true, 0));
        assert!(digest_receipt::location(root, generation.id()).is_file());
        (store, generation, files)
    }

    #[cfg(unix)]
    #[test]
    fn c2_matching_receipt_serves_every_file_and_switch_off_ignores_it() {
        run_test_with_cx(|cx| async move {
            let fixture = tempfile::tempdir().unwrap();
            let root = fixture.path().join("store");
            let store = CompleteGenerationStore::create(&cx, &root).unwrap();
            let generation = publish(&store, &cx, "v1");
            let files = sealed_files(&generation).len();
            std::thread::sleep(SETTLE);
            // Switch off: nothing read from or written to the receipts folder.
            assert_eq!(admit_c2(&store, &cx, &generation, false), (true, 0));
            assert!(!root.join(digest_receipt::FOLDER).exists());
            assert_eq!(admit_c2(&store, &cx, &generation, true), (true, 0));
            let receipt = digest_receipt::location(&root, generation.id());
            let written = fs::read(&receipt).unwrap();
            assert_eq!(admit_c2(&store, &cx, &generation, true), (true, files));
            assert_eq!(
                fs::read(&receipt).unwrap(),
                written,
                "a fully served admission does not rewrite its receipt"
            );
            assert_eq!(admit_c2(&store, &cx, &generation, false), (true, 0));
        });
    }

    #[cfg(unix)]
    #[test]
    fn c2_unwritable_store_root_admits_without_a_receipt() {
        use std::os::unix::fs::PermissionsExt;
        run_test_with_cx(|cx| async move {
            let fixture = tempfile::tempdir().unwrap();
            let root = fixture.path().join("store");
            let store = CompleteGenerationStore::create(&cx, &root).unwrap();
            let generation = publish(&store, &cx, "v1");
            std::thread::sleep(SETTLE);
            let writable = fs::metadata(&root).unwrap().permissions();
            fs::set_permissions(&root, fs::Permissions::from_mode(0o555)).unwrap();
            let admitted = admit_c2(&store, &cx, &generation, true);
            fs::set_permissions(&root, writable).unwrap();
            assert_eq!(admitted, (true, 0));
            assert!(!root.join(digest_receipt::FOLDER).exists());
        });
    }

    /// A receipt hint for `stamp` and `sha256`, last read now.
    #[cfg(unix)]
    fn c2_hint(stamp: digest_memo::Stamp, sha256: &str) -> ReceiptHint {
        ReceiptHint {
            stamp,
            sha256: sha256.to_owned(),
            verified_unix_s: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_secs(),
        }
    }

    #[cfg(unix)]
    #[test]
    fn c2_hint_is_used_without_reading_only_under_its_exact_settled_stamp() {
        run_test_with_cx(|cx| async move {
            let directory = tempfile::tempdir().unwrap();
            let path = directory.path().join("artifact");
            fs::write(&path, b"abc").unwrap();
            std::thread::sleep(SETTLE);
            let stamp = digest_memo::Stamp::of(&fs::metadata(&path).unwrap());
            // A digest the bytes do not have: returning it proves no read.
            let vouched = "f".repeat(64);
            assert_eq!(
                hash_file_observed(&cx, &path, Some(&c2_hint(stamp, &vouched))).unwrap(),
                (3, vouched.clone(), Some(stamp))
            );
            // The hit is not put in this process's memo: a later plain pass
            // (retention verification, the shared-file check before a
            // successor seal) reads the real bytes.
            assert_eq!(hash_file(&cx, &path).unwrap(), (3, digest(b"abc")));
            // Rewritten (new ctime): the old hint no longer applies, so the
            // bytes are read.
            fs::write(&path, b"abc").unwrap();
            std::thread::sleep(SETTLE);
            let (bytes, sha256, _) =
                hash_file_observed(&cx, &path, Some(&c2_hint(stamp, &vouched))).unwrap();
            assert_eq!((bytes, sha256), (3, digest(b"abc")));
            let mut other = digest_memo::Stamp::of(&fs::metadata(&path).unwrap());
            other.changed.1 = other.changed.1.wrapping_add(1);
            let (bytes, sha256, _) =
                hash_file_observed(&cx, &path, Some(&c2_hint(other, &vouched))).unwrap();
            assert_eq!((bytes, sha256), (3, digest(b"abc")));

            // A file changed within the settling margin is hashed, and its
            // stamp is not recordable.
            let abc = digest(b"abc");
            assert_eq!(
                sha256_from_hex(&abc).map(|raw| ContentHasher::to_hex(&raw)),
                Some(abc.clone())
            );
            assert_eq!(sha256_from_hex(&abc.to_uppercase()), None);
            assert_eq!(sha256_from_hex(&abc[1..]), None);

            // (Checked only when this host got there well inside the margin.)
            let fresh = directory.path().join("fresh");
            let written = std::time::Instant::now();
            fs::write(&fresh, b"xyz").unwrap();
            let stamp = digest_memo::Stamp::of(&fs::metadata(&fresh).unwrap());
            let observed =
                hash_file_observed(&cx, &fresh, Some(&c2_hint(stamp, &vouched))).unwrap();
            if written.elapsed() < std::time::Duration::from_millis(50) {
                assert_eq!(observed, (3, digest(b"xyz"), None));
            }
        });
    }

    #[cfg(unix)]
    #[test]
    fn c2_changed_stamps_are_rehashed_and_tampering_fails_admission_as_without_receipt() {
        run_test_with_cx(|cx| async move {
            let fixture = tempfile::tempdir().unwrap();
            let root = fixture.path().join("store");
            let (store, generation, files) = receipted_store(&cx, &root);
            // Same bytes rewritten: a new ctime, so re-hashed, still admitted.
            let target = generation.path().join("content.txt");
            fs::write(&target, "v1").unwrap();
            std::thread::sleep(SETTLE);
            assert_eq!(admit_c2(&store, &cx, &generation, true), (true, files - 1));
            assert_eq!(admit_c2(&store, &cx, &generation, true), (true, files));

            // Same length, new bytes, and the old mtime restored: ctime still
            // moves, so the receipt never vouches for the tampered file.
            let modified = fs::metadata(&target).unwrap().modified().unwrap();
            let file = OpenOptions::new().write(true).open(&target).unwrap();
            (&file).write_all(b"v9").unwrap();
            file.set_modified(modified).unwrap();
            drop(file);
            std::thread::sleep(SETTLE);
            assert_eq!(fs::metadata(&target).unwrap().modified().unwrap(), modified);
            assert_eq!(admit_c2(&store, &cx, &generation, true), (false, files - 1));
            assert_eq!(admit_c2(&store, &cx, &generation, false), (false, 0));
            assert!(
                store
                    .open_retained(&cx, generation.id(), generation.manifest_sha256())
                    .is_err()
            );
        });
    }

    #[cfg(unix)]
    #[test]
    fn c2_defective_receipts_are_ignored_and_every_file_is_hashed() {
        run_test_with_cx(|cx| async move {
            let fixture = tempfile::tempdir().unwrap();
            let root = fixture.path().join("store");
            let (store, generation, files) = receipted_store(&cx, &root);
            let receipt = digest_receipt::location(&root, generation.id());
            let good = fs::read(&receipt).unwrap();
            let value: serde_json::Value = serde_json::from_slice(&good).unwrap();
            let edited = |edit: &dyn Fn(&mut serde_json::Value)| {
                let mut copy = value.clone();
                edit(&mut copy);
                serde_json::to_vec(&copy).unwrap()
            };
            let whole: Vec<(&str, Vec<u8>)> = vec![
                ("truncated", good[..good.len() / 2].to_vec()),
                ("empty", Vec::new()),
                ("garbage", b"\x00\xffnot a receipt".to_vec()),
                (
                    "other generation id",
                    edited(&|v| v["generation"] = "0".repeat(60).into()),
                ),
                (
                    "other inventory digest",
                    edited(&|v| v["manifest_sha256"] = "0".repeat(64).into()),
                ),
                ("wrong magic", edited(&|v| v["magic"] = "FSFS-OTHER".into())),
                ("newer version", edited(&|v| v["schema_version"] = 3.into())),
                (
                    "version 1, without read times",
                    edited(&|v| {
                        v["schema_version"] = 1.into();
                        for entry in v["entries"].as_array_mut().unwrap() {
                            entry.as_object_mut().unwrap().remove("verified");
                        }
                    }),
                ),
                ("unknown field", edited(&|v| v["extra"] = 1.into())),
            ];
            for (case, bytes) in whole {
                fs::write(&receipt, &bytes).unwrap();
                assert_eq!(
                    admit_c2(&store, &cx, &generation, true),
                    (true, 0),
                    "{case}"
                );
            }
            let entry_cases: Vec<(&str, Vec<u8>)> = vec![
                (
                    "parent path",
                    edited(&|v| v["entries"][0]["path"] = "../content.txt".into()),
                ),
                (
                    "absolute path",
                    edited(&|v| v["entries"][0]["path"] = "/content.txt".into()),
                ),
                (
                    "digest the inventory does not expect",
                    edited(&|v| v["entries"][0]["sha256"] = digest(b"other").into()),
                ),
                (
                    "other length",
                    edited(&|v| v["entries"][0]["bytes"] = 99.into()),
                ),
            ];
            for (case, bytes) in entry_cases {
                fs::write(&receipt, &bytes).unwrap();
                assert_eq!(
                    admit_c2(&store, &cx, &generation, true),
                    (true, files - 1),
                    "{case}"
                );
            }

            // Another generation's receipt under this generation's name.
            let second = publish(&store, &cx, "v2");
            std::thread::sleep(SETTLE);
            fs::write(digest_receipt::location(&root, second.id()), &good).unwrap();
            assert_eq!(admit_c2(&store, &cx, &second, true), (true, 0));
            assert_eq!(admit_c2(&store, &cx, &second, true), (true, files));
        });
    }

    #[cfg(unix)]
    #[test]
    fn c2_receipt_entries_are_honored_only_once_settled() {
        run_test_with_cx(|cx| async move {
            let fixture = tempfile::tempdir().unwrap();
            let root = fixture.path().join("store");
            let store = CompleteGenerationStore::create(&cx, &root).unwrap();
            let generation = publish(&store, &cx, "v1");
            let expected = sealed_files(&generation);
            // Recorded with stamps not yet settled (no writer does this).
            let observed: Vec<Observed> = expected
                .iter()
                .map(|artifact| {
                    let path = generation.path().join(&artifact.path);
                    let stamp = digest_memo::Stamp::of(&fs::metadata(path).unwrap());
                    (
                        Artifact {
                            path: artifact.path.clone(),
                            bytes: artifact.bytes,
                            sha256: artifact.sha256.clone(),
                        },
                        Some(stamp),
                    )
                })
                .collect();
            digest_receipt::write(
                &root,
                generation.id(),
                generation.manifest_sha256(),
                &observed,
                &ReceiptHints::new(),
            );
            // "Now" as the last file's change time, so a slow host cannot let
            // the margin pass before the first load.
            let now = observed
                .iter()
                .filter_map(|(_, stamp)| stamp.map(|stamp| stamp.changed))
                .max()
                .map(|(seconds, nanos)| {
                    UNIX_EPOCH
                        + std::time::Duration::new(
                            u64::try_from(seconds).unwrap(),
                            u32::try_from(nanos).unwrap(),
                        )
                })
                .unwrap();
            let load = |at| {
                digest_receipt::load_at(
                    &root,
                    generation.id(),
                    generation.manifest_sha256(),
                    &expected,
                    at,
                )
                .len()
            };
            assert_eq!(load(now), 0);
            assert_eq!(
                load(now + std::time::Duration::from_secs(1)),
                expected.len()
            );

            for path in ["a", "a/b", "lexical/quill-v1/MANIFEST"] {
                assert!(digest_receipt::plain_relative_for_test(path), "{path}");
            }
        });
    }

    /// Write `generation`'s receipt from `stamps_of`'s files as they are
    /// now, vouching for `generation`'s sealed digests, last read now.
    #[cfg(unix)]
    fn c2_vouch(root: &Path, generation: &PublishedGeneration, stamps_of: &Path) {
        let observed: Vec<Observed> = sealed_files(generation)
            .into_iter()
            .map(|artifact| {
                let stamp =
                    digest_memo::Stamp::of(&fs::metadata(stamps_of.join(&artifact.path)).unwrap());
                (artifact, Some(stamp))
            })
            .collect();
        digest_receipt::write(
            root,
            generation.id(),
            generation.manifest_sha256(),
            &observed,
            &ReceiptHints::new(),
        );
    }

    #[cfg(unix)]
    fn c2_load_at(root: &Path, generation: &PublishedGeneration, at: SystemTime) -> ReceiptHints {
        digest_receipt::load_at(
            root,
            generation.id(),
            generation.manifest_sha256(),
            &sealed_files(generation),
            at,
        )
    }

    /// The reviewers' blocker, bounded: bytes that change without a write
    /// leave the stamp alone (decay, a block-level restore). Admission may
    /// trust a receipt for them inside the trust window (the accepted
    /// trade-off), but nothing else in the process does, and the receipt
    /// stops vouching once the window has passed.
    #[cfg(unix)]
    #[test]
    fn c2_stamp_preserving_damage_is_caught_by_the_next_read_and_after_the_window() {
        run_test_with_cx(|cx| async move {
            let fixture = tempfile::tempdir().unwrap();
            let root = fixture.path().join("store");
            let store = CompleteGenerationStore::create(&cx, &root).unwrap();
            let generation = publish(&store, &cx, "v1");
            let files = sealed_files(&generation).len();
            // Damage first, then a receipt vouching for the damaged file's
            // stamp: exactly what decay after a receipt was written leaves.
            fs::write(generation.path().join("content.txt"), "v9").unwrap();
            std::thread::sleep(SETTLE);
            c2_vouch(&root, &generation, generation.path());

            assert_eq!(
                admit_c2(&store, &cx, &generation, true),
                (true, files),
                "inside the window admission trusts the receipt (documented trade-off)"
            );
            // The served digest did not enter this process's memo: the
            // next plain inventory (retention verification, the shared-file
            // check before a successor seal) reads the bytes and sees it.
            assert_ne!(
                inventory(&cx, generation.path(), true).unwrap(),
                sealed_files(&generation)
            );
            assert_eq!(admit_c2(&store, &cx, &generation, false), (false, 0));
            assert!(
                store
                    .open_retained(&cx, generation.id(), generation.manifest_sha256())
                    .is_err()
            );
            // Past the window the receipt vouches for nothing.
            let later =
                SystemTime::now() + digest_receipt::MAX_TRUST + std::time::Duration::from_secs(60);
            assert!(c2_load_at(&root, &generation, later).is_empty());
        });
    }

    /// Switch C2's seven-day window: an entry stands in for reading only
    /// within `MAX_TRUST` of its last real read, and a rewritten receipt
    /// keeps the read time of every entry it did not re-read, so rewriting
    /// never extends trust.
    #[cfg(unix)]
    #[test]
    fn c2_receipt_trust_expires_and_rewrites_keep_each_read_time() {
        run_test_with_cx(|cx| async move {
            let fixture = tempfile::tempdir().unwrap();
            let root = fixture.path().join("store");
            let (store, generation, files) = receipted_store(&cx, &root);
            let now = SystemTime::now();
            let minute = std::time::Duration::from_secs(60);
            assert_eq!(
                c2_load_at(&root, &generation, now + digest_receipt::MAX_TRUST - minute).len(),
                files
            );
            assert!(
                c2_load_at(&root, &generation, now + digest_receipt::MAX_TRUST + minute).is_empty()
            );
            // A read time ahead of the clock (a clock stepped back) is not trusted.
            assert!(c2_load_at(&root, &generation, now - 2 * minute).is_empty());

            // Every entry last read six days ago.
            let receipt = digest_receipt::location(&root, generation.id());
            let six_days_ago = now.duration_since(UNIX_EPOCH).unwrap().as_secs() - 6 * 24 * 60 * 60;
            let mut value: serde_json::Value =
                serde_json::from_slice(&fs::read(&receipt).unwrap()).unwrap();
            for entry in value["entries"].as_array_mut().unwrap() {
                entry["verified"] = six_days_ago.into();
            }
            fs::write(&receipt, serde_json::to_vec(&value).unwrap()).unwrap();
            assert_eq!(admit_c2(&store, &cx, &generation, true), (true, files));

            // Re-read one file (new ctime); the rewrite keeps the others' time.
            fs::write(generation.path().join("content.txt"), "v1").unwrap();
            std::thread::sleep(SETTLE);
            assert_eq!(admit_c2(&store, &cx, &generation, true), (true, files - 1));
            let value: serde_json::Value =
                serde_json::from_slice(&fs::read(&receipt).unwrap()).unwrap();
            let entries = value["entries"].as_array().unwrap();
            assert_eq!(entries.len(), files);
            for entry in entries {
                let verified = entry["verified"].as_u64().unwrap();
                if entry["path"] == "content.txt" {
                    assert!(
                        verified > six_days_ago,
                        "the re-read file is recorded as read now"
                    );
                } else {
                    assert_eq!(verified, six_days_ago, "{}", entry["path"]);
                }
            }
            // Two days on, only the re-read file is still vouched for.
            let hints = c2_load_at(&root, &generation, now + 2 * 24 * 60 * minute);
            assert_eq!(hints.keys().collect::<Vec<_>>(), vec!["content.txt"]);
        });
    }

    /// A receipt carrying another generation's entries under this
    /// generation's id and inventory digest, every digest and length agreeing
    /// (the two bundles hold the same bytes): it passes the whole-receipt and
    /// per-entry inventory checks, and only the per-entry stamp check, run
    /// against the opened file, stops it from serving anything.
    #[cfg(unix)]
    #[test]
    fn c2_cross_generation_entries_with_matching_digests_are_stopped_by_their_stamps() {
        run_test_with_cx(|cx| async move {
            let fixture = tempfile::tempdir().unwrap();
            let root = fixture.path().join("store");
            let store = CompleteGenerationStore::create(&cx, &root).unwrap();
            let first = publish(&store, &cx, "same");
            let second = publish(&store, &cx, "same");
            let files = sealed_files(&second).len();
            assert_eq!(
                sealed_files(&first)
                    .iter()
                    .map(|artifact| (&artifact.path, &artifact.sha256))
                    .collect::<Vec<_>>(),
                sealed_files(&second)
                    .iter()
                    .map(|artifact| (&artifact.path, &artifact.sha256))
                    .collect::<Vec<_>>(),
                "the fixture needs bundles with identical bytes"
            );
            std::thread::sleep(SETTLE);
            c2_vouch(&root, &second, first.path());
            assert_eq!(
                c2_load_at(&root, &second, SystemTime::now()).len(),
                files,
                "every entry passes the receipt-level and inventory checks"
            );
            assert_eq!(admit_c2(&store, &cx, &second, true), (true, 0));
            // The admission re-read every file and rewrote the receipt with
            // the second generation's own stamps.
            assert_eq!(admit_c2(&store, &cx, &second, true), (true, files));
        });
    }

    #[cfg(unix)]
    #[test]
    fn c2_plain_relative_rejects_every_unsafe_spelling() {
        run_test_with_cx(|_cx| async move {
            for path in ["", "/a", "a/../b", "..", "./a", "a//b", "a/", "a\\b"] {
                assert!(!digest_receipt::plain_relative_for_test(path), "{path}");
            }
        });
    }

    fn write_bundle(path: &Path, value: &str) {
        fs::create_dir(path.join("lexical")).unwrap();
        for relative in [
            "lexical/MANIFEST",
            "vector.idx",
            "catalog.db",
            "content.txt",
        ] {
            fs::write(path.join(relative), value).unwrap();
        }
    }

    fn publish(store: &CompleteGenerationStore, cx: &Cx, value: &str) -> PublishedGeneration {
        let build = store.begin(cx).unwrap();
        write_bundle(build.path(), value);
        match build.publish(cx, |_, _| Ok(())).unwrap() {
            GenerationPublication::Durable(generation) => generation,
            GenerationPublication::VisibleButDurabilityUncertain { source, .. } => {
                panic!("sync: {source}"); // ubs:ignore — cfg(test) assertion: uncertain durability must fail the test.
            }
        }
    }

    #[test]
    fn pending_legacy_migration_is_consumed_by_restore_and_cannot_be_reissued() {
        run_test_with_cx(|cx| async move {
            let fixture = tempfile::tempdir().unwrap();
            let root = fixture.path().join("store");
            let store = CompleteGenerationStore::create(&cx, &root).unwrap();
            let build = store.admit_build(&cx).unwrap().allocate(&cx, true).unwrap();
            assert!(CompleteGenerationStore::legacy_migration_pending(&root).unwrap());
            let alias = fixture.path().join("alias");
            std::os::unix::fs::symlink(&root, &alias).unwrap();
            assert!(CompleteGenerationStore::legacy_migration_pending(&alias).is_err());
            write_bundle(build.path(), "first candidate");

            let prepared = build.prepare(&cx, |_, _| Ok(())).unwrap();
            assert!(!CompleteGenerationStore::legacy_migration_pending(&root).unwrap());
            assert!(has_legacy_migration_marker(&root).unwrap());
            assert!(matches!(
                prepared.restore(&cx, |_, _| Ok(())).unwrap(),
                GenerationPublication::Durable(_)
            ));
            assert!(entry_is_absent(&root.join(LEGACY_MIGRATION)).unwrap());

            // A malformed marker cannot hide an ordinary selected generation.
            fs::create_dir(root.join(LEGACY_MIGRATION)).unwrap();
            assert!(!CompleteGenerationStore::legacy_migration_pending(&root).unwrap());
            let successor = publish(&store, &cx, "ordinary successor");
            assert_eq!(store.active(&cx).unwrap(), Some(successor));
            fs::rename(root.join(LEGACY_MIGRATION), root.join("malformed-marker")).unwrap();

            fs::rename(
                root.join(COMPLETE_GENERATION_POINTER),
                root.join("saved-selection"),
            )
            .unwrap();
            // An older writer would keep the marker but still leave the pin
            // namespace. It suppresses legacy reads even with CURRENT lost.
            write_new_synced(&root.join(LEGACY_MIGRATION), LEGACY_MIGRATION_PENDING).unwrap();
            assert!(!CompleteGenerationStore::legacy_migration_pending(&root).unwrap());
            fs::rename(root.join(LEGACY_MIGRATION), root.join("obsolete-marker")).unwrap();
            let _retry = store.admit_build(&cx).unwrap().allocate(&cx, true).unwrap();
            assert!(entry_is_absent(&root.join(LEGACY_MIGRATION)).unwrap());
        });
    }

    #[test]
    fn aborted_legacy_migrations_preserve_first_activation_retention() {
        run_test_with_cx(|cx| async move {
            let root = tempfile::tempdir().unwrap();
            let store = CompleteGenerationStore::create(&cx, root.path()).unwrap();
            let mut abandoned = Vec::new();
            for cancel in [false, true] {
                let build = store.admit_build(&cx).unwrap().allocate(&cx, true).unwrap();
                abandoned.push(build.id.clone());
                write_bundle(build.path(), "abandoned legacy conversion");
                let mut reached_precommit = false;
                let error = build
                    .publish_with_precommit(
                        &cx,
                        |_, _| Ok(()),
                        |cx| {
                            reached_precommit = true;
                            if cancel {
                                cx.set_cancel_requested(true);
                                Ok(())
                            } else {
                                Err(std::io::Error::other("injected precommit failure").into())
                            }
                        },
                    )
                    .unwrap_err();
                cx.set_cancel_requested(false);
                assert!(reached_precommit);
                if cancel {
                    assert!(matches!(error, SearchError::Cancelled { .. }));
                } else {
                    assert!(matches!(
                        error,
                        SearchError::Io(error) if error.kind() == ErrorKind::Other
                    ));
                }
                assert!(store.active(&cx).unwrap().is_none());
                assert!(history_has_objects(root.path()).unwrap());
                assert!(CompleteGenerationStore::legacy_migration_pending(root.path()).unwrap());
            }
            abandoned.sort_unstable();
            let reopened = CompleteGenerationStore::open(&cx, root.path()).unwrap();
            let first = publish(&reopened, &cx, "first selected generation");
            for keep in [0, 1, 3] {
                let plan = reopened.plan_retention(&cx, keep).unwrap();
                assert_eq!(plan.active.as_deref(), Some(first.id()));
                assert!(plan.retained.is_empty());
                assert!(plan.reclaimable.iter().all(|candidate| candidate.sealed));
                assert_eq!(
                    plan.reclaimable
                        .iter()
                        .map(|candidate| candidate.id.clone())
                        .collect::<Vec<_>>(),
                    abandoned
                );
            }
            let successor = publish(&reopened, &cx, "successor");
            let plan = reopened.plan_retention(&cx, 2).unwrap();
            assert_eq!(plan.active.as_deref(), Some(successor.id()));
            assert_eq!(plan.retained, [first.id().to_owned()]);
            for id in abandoned {
                assert!(
                    root.path().join(GENERATIONS).join(id).is_dir(),
                    "planning deletes nothing"
                );
            }
        });
    }

    #[test]
    fn legacy_marker_cannot_erase_published_or_preview_ancestry() {
        run_test_with_cx(|cx| async move {
            for activated in [false, true] {
                let root = tempfile::tempdir().unwrap();
                let store = CompleteGenerationStore::create(&cx, root.path()).unwrap();
                let build = store.admit_build(&cx).unwrap().allocate(&cx, true).unwrap();
                write_bundle(build.path(), "prior bundle");
                if activated {
                    drop(build.publish(&cx, |_, _| Ok(())).unwrap());
                    fs::rename(
                        root.path().join(COMPLETE_GENERATION_POINTER),
                        root.path().join("saved-selection"),
                    )
                    .unwrap();
                    // An older publisher can leave this marker behind. Its
                    // persistent pin namespace still proves activation risk.
                    write_new_synced(
                        &root.path().join(LEGACY_MIGRATION),
                        LEGACY_MIGRATION_PENDING,
                    )
                    .unwrap();
                } else {
                    drop(build.prepare(&cx, |_, _| Ok(())).unwrap());
                }
                assert!(!CompleteGenerationStore::legacy_migration_pending(root.path()).unwrap());
                let rebuilt = publish(&store, &cx, "independently rebuilt generation");
                assert_eq!(store.active(&cx).unwrap(), Some(rebuilt));
                for keep in [0, 2] {
                    assert!(
                        matches!(
                            store.plan_retention(&cx, keep),
                            Err(SearchError::InvalidConfig { field, .. })
                                if field == "generation_retention_history"
                        ),
                        "activated={activated}"
                    );
                }
            }
        });
    }

    fn generation_names(root: &Path) -> Vec<String> {
        let mut names = fs::read_dir(root.join(GENERATIONS))
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .collect::<Vec<_>>();
        names.sort_unstable();
        names
    }

    /// bd-2op1d: retention keeps the selection and the actual predecessors,
    /// reclaims older sealed generations and abandoned builds, and leaves
    /// anything not named like a generation alone. Planning changes nothing.
    #[test]
    fn retention_keeps_the_newest_predecessors_and_reclaims_the_rest() {
        run_test_with_cx(|cx| async move {
            let root = tempfile::tempdir().unwrap();
            let store = CompleteGenerationStore::create(&cx, root.path()).unwrap();
            let ids = (0..5)
                .map(|ordinal| publish(&store, &cx, &format!("v{ordinal}")).id().to_owned())
                .collect::<Vec<_>>();
            let abandoned = {
                let build = store.begin(&cx).unwrap();
                write_bundle(build.path(), "never sealed");
                build
                    .path()
                    .file_name()
                    .unwrap()
                    .to_string_lossy()
                    .into_owned()
            };
            fs::create_dir(root.path().join(GENERATIONS).join("operator-notes")).unwrap();
            let before = generation_names(root.path());

            let plan = store.plan_retention(&cx, 2).unwrap();
            assert_eq!(plan.active.as_deref(), Some(ids[4].as_str()));
            assert_eq!(plan.retained, [ids[3].clone(), ids[2].clone()]);
            let reclaimable = plan
                .reclaimable
                .iter()
                .map(|generation| (generation.id.clone(), generation.sealed))
                .collect::<Vec<_>>();
            assert_eq!(
                reclaimable,
                [
                    (ids[0].clone(), true),
                    (ids[1].clone(), true),
                    (abandoned.clone(), false)
                ]
            );
            assert!(
                plan.reclaimable
                    .iter()
                    .all(|generation| generation.bytes > 0)
            );
            assert_eq!(
                generation_names(root.path()),
                before,
                "planning is a dry run"
            );

            let report = store.collect_retained(&cx, 2).unwrap();
            assert_eq!(report.removed, [ids[0].clone(), ids[1].clone(), abandoned]);
            assert!(report.pinned.is_empty());
            assert_eq!(
                report.reclaimed_bytes,
                plan.reclaimable
                    .iter()
                    .map(|generation| generation.bytes)
                    .sum::<u64>()
            );
            let mut kept = vec![
                ids[2].clone(),
                ids[3].clone(),
                ids[4].clone(),
                "operator-notes".to_owned(),
            ];
            kept.sort_unstable();
            assert_eq!(generation_names(root.path()), kept);
            assert_eq!(store.active(&cx).unwrap().unwrap().id(), ids[4]);
            assert!(store.plan_retention(&cx, 2).unwrap().reclaimable.is_empty());
        });
    }

    #[test]
    fn retention_keeps_the_actual_predecessor_instead_of_a_rejected_sealed_preview() {
        run_test_with_cx(|cx| async move {
            let root = tempfile::tempdir().unwrap();
            let store = CompleteGenerationStore::create(&cx, root.path()).unwrap();
            let first = publish(&store, &cx, "first").id().to_owned();
            let previous = publish(&store, &cx, "previous");
            let previous_id = previous.id().to_owned();
            let previous_digest = previous.manifest_sha256().to_owned();
            drop(previous);
            let build = store.begin(&cx).unwrap();
            write_bundle(build.path(), "rejected preview");
            let preview = build.prepare(&cx, |_, _| Ok(())).unwrap();
            let preview_id = preview.target().id().to_owned();
            drop(preview);
            let current = publish(&store, &cx, "current").id().to_owned();

            // Reopening cannot depend on process-local publication order.
            let reopened = CompleteGenerationStore::open(&cx, root.path()).unwrap();
            let plan = reopened.plan_retention(&cx, 1).unwrap();
            assert_eq!(plan.active.as_deref(), Some(current.as_str()));
            assert_eq!(plan.retained.as_slice(), std::slice::from_ref(&previous_id));
            let mut expected_removed = vec![first, preview_id];
            expected_removed.sort_unstable();
            assert_eq!(
                plan.reclaimable
                    .iter()
                    .map(|entry| entry.id.clone())
                    .collect::<Vec<_>>(),
                expected_removed
            );
            let history_before = fs::read_dir(root.path().join(ACTIVATION_HISTORY))
                .unwrap()
                .count();
            assert_eq!(
                reopened.collect_retained(&cx, 1).unwrap().removed,
                expected_removed
            );
            let rollback = reopened
                .open_retained(&cx, &previous_id, &previous_digest)
                .unwrap();
            assert_eq!(
                fs::read_to_string(rollback.path().join("content.txt")).unwrap(),
                "previous"
            );
            assert_eq!(
                fs::read_dir(root.path().join(ACTIVATION_HISTORY))
                    .unwrap()
                    .count(),
                history_before
            );
        });
    }

    #[test]
    fn retention_follows_restore_order_and_counts_each_bundle_once() {
        run_test_with_cx(|cx| async move {
            let root = tempfile::tempdir().unwrap();
            let store = CompleteGenerationStore::create(&cx, root.path()).unwrap();
            let oldest = publish(&store, &cx, "oldest");
            let middle = publish(&store, &cx, "middle").id().to_owned();
            let latest = publish(&store, &cx, "latest").id().to_owned();
            drop(
                store
                    .prepare_restore(&cx, &oldest)
                    .unwrap()
                    .restore(&cx, |_, _| Ok(()))
                    .unwrap(),
            );
            let first_restore = read_pointer(root.path()).unwrap().unwrap();
            // Re-selecting the active bundle advances history too. Neither this
            // duplicate nor the later duplicate may consume a retention slot.
            drop(
                store
                    .prepare_restore(&cx, &oldest)
                    .unwrap()
                    .restore(&cx, |_, _| Ok(()))
                    .unwrap(),
            );
            assert_ne!(read_pointer(root.path()).unwrap().unwrap(), first_restore);
            let oldest_id = oldest.id().to_owned();
            drop(oldest);
            drop(publish(&store, &cx, "successor"));

            let reopened = CompleteGenerationStore::open(&cx, root.path()).unwrap();
            assert_eq!(
                reopened.plan_retention(&cx, 1).unwrap().retained.as_slice(),
                std::slice::from_ref(&oldest_id)
            );
            assert_eq!(
                reopened.plan_retention(&cx, 2).unwrap().retained,
                [oldest_id, latest]
            );
            assert_eq!(reopened.collect_retained(&cx, 2).unwrap().removed, [middle]);
            // A future pass need not traverse the already collected, older
            // generation or reinterpret a missing old bundle as a new ancestor.
            assert!(
                reopened
                    .plan_retention(&cx, 2)
                    .unwrap()
                    .reclaimable
                    .is_empty()
            );
        });
    }

    #[test]
    fn legacy_selection_remains_readable_but_cannot_invent_required_history() {
        run_test_with_cx(|cx| async move {
            let root = tempfile::tempdir().unwrap();
            let store = CompleteGenerationStore::create(&cx, root.path()).unwrap();
            drop(publish(&store, &cx, "first"));
            let current = publish(&store, &cx, "legacy selected");
            fs::write(
                root.path().join(COMPLETE_GENERATION_POINTER),
                format!(
                    "{POINTER_MAGIC}\n{}\n{}\n",
                    current.id(),
                    current.manifest_sha256()
                ),
            )
            .unwrap();
            assert_eq!(store.active(&cx).unwrap(), Some(current.clone()));
            let before = generation_names(root.path());
            for keep in [0, 1, 2] {
                assert!(matches!(
                    store.plan_retention(&cx, keep),
                    Err(SearchError::InvalidConfig { field, .. }) if field == "generation_retention_history"
                ));
                assert!(store.collect_retained(&cx, keep).is_err());
                assert_eq!(generation_names(root.path()), before);
            }
            // A new activation can prove this one exact predecessor, without
            // pretending to reconstruct anything before the legacy selection.
            drop(publish(&store, &cx, "known successor"));
            assert_eq!(
                store.plan_retention(&cx, 1).unwrap().retained,
                [current.id().to_owned()]
            );
            assert!(store.plan_retention(&cx, 2).is_err());
        });
    }

    #[test]
    fn missing_or_corrupt_activation_history_blocks_collection_but_not_current_reads() {
        run_test_with_cx(|cx| async move {
            for fault in [
                "missing",
                "digest",
                "oversized",
                "record_symlink",
                "directory_symlink",
            ] {
                let root = tempfile::tempdir().unwrap();
                let store = CompleteGenerationStore::create(&cx, root.path()).unwrap();
                drop(publish(&store, &cx, "old"));
                let current = publish(&store, &cx, "current");
                let selection =
                    decode_pointer(&read_pointer(root.path()).unwrap().unwrap(), root.path())
                        .unwrap();
                let record_path =
                    activation_path(root.path(), selection.activation_sha256.as_deref().unwrap());
                match fault {
                    "missing" => {
                        fs::rename(&record_path, root.path().join("saved-record")).unwrap();
                    }
                    "digest" => fs::write(&record_path, b"damaged activation record").unwrap(),
                    "oversized" => fs::write(
                        &record_path,
                        vec![b'x'; usize::try_from(MAX_ACTIVATION_RECORD_BYTES).unwrap() + 1],
                    )
                    .unwrap(),
                    "record_symlink" => {
                        let saved = root.path().join("saved-record");
                        fs::rename(&record_path, &saved).unwrap();
                        std::os::unix::fs::symlink(saved, &record_path).unwrap();
                    }
                    "directory_symlink" => {
                        let saved = root.path().join("saved-history");
                        fs::rename(root.path().join(ACTIVATION_HISTORY), &saved).unwrap();
                        std::os::unix::fs::symlink(saved, root.path().join(ACTIVATION_HISTORY))
                            .unwrap();
                    }
                    _ => unreachable!("fixture fault"), // ubs:ignore — cfg(test) fixture assertion.
                }
                let before = generation_names(root.path());
                for keep in [0, 1] {
                    assert!(store.plan_retention(&cx, keep).is_err(), "{fault}");
                    assert!(store.collect_retained(&cx, keep).is_err(), "{fault}");
                    assert_eq!(generation_names(root.path()), before, "{fault}");
                }
                assert_eq!(store.active(&cx).unwrap(), Some(current), "{fault}");
            }
        });
    }

    #[test]
    fn activation_schema_target_and_predecessor_are_authenticated_before_collection() {
        run_test_with_cx(|cx| async move {
            for fault in ["schema", "target", "predecessor"] {
                let root = tempfile::tempdir().unwrap();
                let store = CompleteGenerationStore::create(&cx, root.path()).unwrap();
                let old_id = publish(&store, &cx, "old").id().to_owned();
                let current = publish(&store, &cx, "current");
                let selection =
                    decode_pointer(&read_pointer(root.path()).unwrap().unwrap(), root.path())
                        .unwrap();
                let mut record = read_activation_record(root.path(), &selection).unwrap();
                match fault {
                    "schema" => record.schema_version = 2,
                    "target" => record.generation = old_id,
                    "predecessor" => {
                        record.predecessor = ActivationPredecessor::Selected {
                            pointer: "invalid predecessor".to_owned(),
                        }
                    }
                    _ => unreachable!("fixture fault"), // ubs:ignore — cfg(test) fixture assertion.
                }
                let bytes = serde_json::to_vec(&record).unwrap();
                let sha256 = digest(&bytes);
                // Authenticate the malformed record's bytes so each check
                // exercises its semantic refusal, not just a digest mismatch.
                write_new_synced(&activation_path(root.path(), &sha256), &bytes).unwrap();
                fs::write(
                    root.path().join(COMPLETE_GENERATION_POINTER),
                    format!(
                        "{HISTORY_POINTER_MAGIC}\n{}\n{}\n{sha256}\n",
                        current.id(),
                        current.manifest_sha256()
                    ),
                )
                .unwrap();
                let before = generation_names(root.path());
                assert!(store.collect_retained(&cx, 0).is_err(), "{fault}");
                assert_eq!(generation_names(root.path()), before, "{fault}");
                assert_eq!(store.active(&cx).unwrap(), Some(current), "{fault}");
            }
        });
    }

    #[test]
    fn retention_needs_only_the_history_prefix_that_protects_its_distinct_predecessors() {
        run_test_with_cx(|cx| async move {
            let root = tempfile::tempdir().unwrap();
            let store = CompleteGenerationStore::create(&cx, root.path()).unwrap();
            drop(publish(&store, &cx, "first"));
            let previous = publish(&store, &cx, "previous").id().to_owned();
            let selection =
                decode_pointer(&read_pointer(root.path()).unwrap().unwrap(), root.path()).unwrap();
            let record =
                activation_path(root.path(), selection.activation_sha256.as_deref().unwrap());
            drop(publish(&store, &cx, "current"));
            fs::rename(record, root.path().join("saved-older-history")).unwrap();
            let reopened = CompleteGenerationStore::open(&cx, root.path()).unwrap();
            assert_eq!(
                reopened.plan_retention(&cx, 1).unwrap().retained,
                [previous]
            );
            // The current record still proves its predecessor exactly; asking
            // for another predecessor requires the missing older link.
            assert!(reopened.plan_retention(&cx, 2).is_err());
            let before = generation_names(root.path());
            assert!(reopened.collect_retained(&cx, 2).is_err());
            assert_eq!(generation_names(root.path()), before);
        });
    }

    #[test]
    fn a_missing_or_corrupt_required_predecessor_freezes_collection_before_any_removal() {
        run_test_with_cx(|cx| async move {
            for missing in [true, false] {
                let root = tempfile::tempdir().unwrap();
                let store = CompleteGenerationStore::create(&cx, root.path()).unwrap();
                drop(publish(&store, &cx, "older recovery source"));
                let previous = publish(&store, &cx, "required predecessor");
                let previous_path = previous.path().to_path_buf();
                drop(previous);
                let current = publish(&store, &cx, "current");
                let build = store.begin(&cx).unwrap();
                write_bundle(build.path(), "unselected preview");
                drop(build.prepare(&cx, |_, _| Ok(())).unwrap());
                if missing {
                    fs::rename(&previous_path, root.path().join("saved-predecessor")).unwrap();
                } else {
                    fs::write(previous_path.join("vector.idx"), b"corrupt predecessor").unwrap();
                }
                let before = generation_names(root.path());
                assert_eq!(store.active(&cx).unwrap(), Some(current));
                assert!(store.plan_retention(&cx, 1).is_err());
                assert!(store.collect_retained(&cx, 1).is_err());
                assert_eq!(generation_names(root.path()), before);
                assert!(store.plan_retention(&cx, 0).is_ok());
            }
        });
    }

    #[test]
    fn a_symlinked_history_directory_refuses_publication_before_switching_selection() {
        run_test_with_cx(|cx| async move {
            let root = tempfile::tempdir().unwrap();
            let store = CompleteGenerationStore::create(&cx, root.path()).unwrap();
            let current = publish(&store, &cx, "current");
            let pointer = read_pointer(root.path()).unwrap();
            let saved = root.path().join("saved-history");
            fs::rename(root.path().join(ACTIVATION_HISTORY), &saved).unwrap();
            std::os::unix::fs::symlink(saved, root.path().join(ACTIVATION_HISTORY)).unwrap();
            let build = store.begin(&cx).unwrap();
            write_bundle(build.path(), "candidate");
            assert!(build.publish(&cx, |_, _| Ok(())).is_err());
            assert_eq!(read_pointer(root.path()).unwrap(), pointer);
            assert_eq!(store.active(&cx).unwrap(), Some(current));
        });
    }

    #[test]
    fn retention_preserves_live_readers_and_prepared_previews_outside_the_history_allowance() {
        run_test_with_cx(|cx| async move {
            let root = tempfile::tempdir().unwrap();
            let store = CompleteGenerationStore::create(&cx, root.path()).unwrap();
            let reader = publish(&store, &cx, "live reader");
            let predecessor = publish(&store, &cx, "actual predecessor").id().to_owned();
            let build = store.begin(&cx).unwrap();
            write_bundle(build.path(), "pinned preview");
            let preview = build.prepare(&cx, |_, _| Ok(())).unwrap();
            let preview_id = preview.target().id().to_owned();
            drop(publish(&store, &cx, "current"));
            assert_eq!(
                store.plan_retention(&cx, 1).unwrap().retained,
                [predecessor]
            );
            let mut pinned = vec![reader.id().to_owned(), preview_id];
            pinned.sort_unstable();
            let report = store.collect_retained(&cx, 1).unwrap();
            assert!(report.removed.is_empty());
            assert_eq!(report.pinned, pinned);
            assert_eq!(
                fs::read_to_string(reader.path().join("content.txt")).unwrap(),
                "live reader"
            );
            assert_eq!(
                fs::read_to_string(preview.target().path().join("content.txt")).unwrap(),
                "pinned preview"
            );
            drop(reader);
            drop(preview);
            assert_eq!(store.collect_retained(&cx, 1).unwrap().removed, pinned);
        });
    }

    /// bd-2op1d: a generation a live reader holds is never removed, and it
    /// becomes reclaimable as soon as that reader is gone.
    #[test]
    fn retention_never_removes_a_generation_a_live_reader_pins() {
        run_test_with_cx(|cx| async move {
            let root = tempfile::tempdir().unwrap();
            let store = CompleteGenerationStore::create(&cx, root.path()).unwrap();
            drop(publish(&store, &cx, "first"));
            let reader = store.active(&cx).unwrap().unwrap();
            let pinned = reader.id().to_owned();
            let second = publish(&store, &cx, "second").id().to_owned();
            drop(publish(&store, &cx, "third"));

            let report = store.collect_retained(&cx, 0).unwrap();
            assert_eq!(report.removed, [second]);
            assert_eq!(report.pinned, std::slice::from_ref(&pinned));
            assert!(reader.path().join(COMPLETE_GENERATION_MANIFEST).is_file());

            drop(reader);
            let report = store.collect_retained(&cx, 0).unwrap();
            assert_eq!(report.removed, [pinned]);
            assert!(report.pinned.is_empty());
        });
    }

    #[test]
    fn retention_preserves_a_pinned_generation_after_its_manifest_is_lost() {
        run_test_with_cx(|cx| async move {
            let root = tempfile::tempdir().unwrap();
            let store = CompleteGenerationStore::create(&cx, root.path()).unwrap();
            drop(publish(&store, &cx, "reader still needs these bytes"));
            let reader = store.active(&cx).unwrap().unwrap();
            let id = reader.id().to_owned();
            let pin_path = root.path().join(READER_PINS).join(pin_name(&id));
            drop(publish(&store, &cx, "predecessor"));
            let current = publish(&store, &cx, "current");
            fs::rename(
                reader.path().join(COMPLETE_GENERATION_MANIFEST),
                root.path().join("saved-manifest"),
            )
            .unwrap();

            let report = store.collect_retained(&cx, RETAINED_PREDECESSORS).unwrap();
            assert!(report.removed.is_empty());
            assert_eq!(report.pinned, std::slice::from_ref(&id));
            assert!(pin_path.is_file());
            assert_eq!(
                fs::read_to_string(reader.path().join("content.txt")).unwrap(),
                "reader still needs these bytes"
            );
            drop(reader);
            let report = store.collect_retained(&cx, RETAINED_PREDECESSORS).unwrap();
            assert_eq!(report.removed, [id]);
            assert!(report.pinned.is_empty());
            assert!(!pin_path.exists());
            assert_eq!(store.active(&cx).unwrap(), Some(current));
        });
    }

    /// GH #60: a reader without write access to its pin file (another user, a
    /// read-only mount) still pins with a read-only handle, so a writable
    /// collector keeps G0 through the publication of G1 and G2.
    #[test]
    fn a_reader_without_pin_write_access_still_blocks_retention() {
        use std::os::unix::fs::PermissionsExt;
        run_test_with_cx(|cx| async move {
            let root = tempfile::tempdir().unwrap();
            let store = CompleteGenerationStore::create(&cx, root.path()).unwrap();
            let pinned = publish(&store, &cx, "first").id().to_owned();
            let pin_path = root.path().join(READER_PINS).join(pin_name(&pinned));
            fs::set_permissions(&pin_path, fs::Permissions::from_mode(0o444)).unwrap();
            if !rustix::process::geteuid().is_root() {
                assert_eq!(
                    open_pin_file(root.path(), &pinned).unwrap_err().kind(),
                    ErrorKind::PermissionDenied,
                    "the reader below must take the read-only path"
                );
            }
            let reader = store.active(&cx).unwrap().unwrap();
            assert_eq!(reader.id(), pinned);
            let second = publish(&store, &cx, "second").id().to_owned();
            drop(publish(&store, &cx, "third"));

            let report = store.collect_retained(&cx, 1).unwrap();
            assert!(report.removed.is_empty());
            assert_eq!(report.pinned, std::slice::from_ref(&pinned));
            assert!(reader.path().join(COMPLETE_GENERATION_MANIFEST).is_file());
            let readmitted = store
                .open_retained(&cx, &pinned, reader.manifest_sha256())
                .unwrap();
            assert_eq!(readmitted, reader);
            drop(readmitted);

            drop(reader);
            let report = store.collect_retained(&cx, 1).unwrap();
            assert_eq!(report.removed, [pinned]);
            assert!(report.pinned.is_empty());
            assert!(generation_names(root.path()).contains(&second));
        });
    }

    /// GH #60: a reader that cannot open the pin file at all is refused with
    /// a typed error, never admitted unpinned.
    #[test]
    fn a_reader_that_cannot_open_its_pin_is_refused_not_admitted_unpinned() {
        use std::os::unix::fs::PermissionsExt;
        if rustix::process::geteuid().is_root() {
            // Root opens a mode-0000 file, so the refusal is unreachable here.
            return;
        }
        run_test_with_cx(|cx| async move {
            let root = tempfile::tempdir().unwrap();
            let store = CompleteGenerationStore::create(&cx, root.path()).unwrap();
            let id = publish(&store, &cx, "first").id().to_owned();
            let pin_path = root.path().join(READER_PINS).join(pin_name(&id));
            fs::set_permissions(&pin_path, fs::Permissions::from_mode(0o000)).unwrap();

            let error = store.active(&cx).unwrap_err();
            assert!(
                matches!(
                    &error,
                    SearchError::Io(io)
                        if io.kind() == ErrorKind::PermissionDenied
                            && io.to_string().contains("cannot pin complete generation")
                ),
                "{error:?}"
            );

            fs::set_permissions(&pin_path, fs::Permissions::from_mode(0o644)).unwrap();
            assert_eq!(store.active(&cx).unwrap().unwrap().id(), id);
        });
    }

    #[test]
    fn retention_refuses_to_run_while_a_build_holds_the_lease() {
        run_test_with_cx(|cx| async move {
            let root = tempfile::tempdir().unwrap();
            let store = CompleteGenerationStore::create(&cx, root.path()).unwrap();
            drop(publish(&store, &cx, "first"));
            drop(publish(&store, &cx, "second"));
            let build = store.begin(&cx).unwrap();
            let before = generation_names(root.path());
            assert!(store.collect_retained(&cx, 0).is_err());
            assert_eq!(generation_names(root.path()), before);
            drop(build);
        });
    }

    #[test]
    fn failed_validation_and_dropped_build_preserve_complete_predecessor() {
        run_test_with_cx(|cx| async move {
            let root = tempfile::tempdir().unwrap();
            let store = CompleteGenerationStore::create(&cx, root.path()).unwrap();
            let first = publish(&store, &cx, "first");
            let failed = store.begin(&cx).unwrap();
            let abandoned = failed.path().to_path_buf();
            write_bundle(&abandoned, "partial");
            assert!(
                failed
                    .publish(&cx, |_, path| Err(invalid(
                        path,
                        "injected admission failure"
                    )))
                    .is_err()
            );
            assert_eq!(store.active(&cx).unwrap(), Some(first.clone()));
            assert!(abandoned.is_dir());
            let dropped = store.begin(&cx).unwrap();
            let dropped_path = dropped.path().to_path_buf();
            drop(dropped);
            assert!(dropped_path.is_dir());
            assert_eq!(store.active(&cx).unwrap(), Some(first));
        });
    }

    #[test]
    fn successful_successor_preserves_old_pinned_artifacts() {
        run_test_with_cx(|cx| async move {
            let root = tempfile::tempdir().unwrap();
            let store = CompleteGenerationStore::create(&cx, root.path()).unwrap();
            let first = publish(&store, &cx, "old");
            let second = publish(&store, &cx, "new");
            assert_ne!(first.id(), second.id());
            assert_eq!(store.active(&cx).unwrap(), Some(second.clone()));
            for relative in [
                "lexical/MANIFEST",
                "vector.idx",
                "catalog.db",
                "content.txt",
            ] {
                assert_eq!(
                    fs::read_to_string(first.path().join(relative)).unwrap(),
                    "old"
                );
                assert_eq!(
                    fs::read_to_string(second.path().join(relative)).unwrap(),
                    "new"
                );
            }
        });
    }

    #[test]
    fn cancellation_before_publication_leaves_pointer_unchanged() {
        run_test_with_cx(|cx| async move {
            let root = tempfile::tempdir().unwrap();
            let store = CompleteGenerationStore::create(&cx, root.path()).unwrap();
            let first = publish(&store, &cx, "old");
            let build = store.begin(&cx).unwrap();
            write_bundle(build.path(), "new");
            cx.set_cancel_requested(true);
            assert!(matches!(
                build.publish(&cx, |_, _| Ok(())),
                Err(SearchError::Cancelled { .. })
            ));
            cx.set_cancel_requested(false);
            assert_eq!(store.active(&cx).unwrap(), Some(first));
        });
    }

    #[test]
    fn changed_predecessor_refuses_lost_update() {
        run_test_with_cx(|cx| async move {
            let root = tempfile::tempdir().unwrap();
            let store = CompleteGenerationStore::create(&cx, root.path()).unwrap();
            let first = publish(&store, &cx, "old");
            let first_pointer = fs::read(root.path().join(COMPLETE_GENERATION_POINTER)).unwrap();
            let second = publish(&store, &cx, "second");
            let build = store.begin(&cx).unwrap();
            write_bundle(build.path(), "third");
            // Simulate an out-of-protocol replacement, not another admitted writer.
            fs::write(root.path().join(COMPLETE_GENERATION_POINTER), first_pointer).unwrap();
            assert!(build.publish(&cx, |_, _| Ok(())).is_err());
            assert_eq!(store.active(&cx).unwrap(), Some(first));
            assert!(second.path().is_dir());
        });
    }

    #[test]
    fn corrupt_or_extra_artifacts_fail_closed_without_fallback() {
        run_test_with_cx(|cx| async move {
            let root = tempfile::tempdir().unwrap();
            let store = CompleteGenerationStore::create(&cx, root.path()).unwrap();
            let _old = publish(&store, &cx, "old");
            let active = publish(&store, &cx, "new");
            fs::write(active.path().join("vector.idx"), "bad").unwrap();
            assert!(store.active(&cx).is_err());
            fs::write(active.path().join("vector.idx"), "new").unwrap();
            fs::write(active.path().join("unexpected.idx"), "extra").unwrap();
            assert!(store.active(&cx).is_err());
        });
    }

    #[test]
    fn empty_bundle_and_symlinked_artifact_are_not_publishable() {
        run_test_with_cx(|cx| async move {
            let root = tempfile::tempdir().unwrap();
            let store = CompleteGenerationStore::create(&cx, root.path()).unwrap();
            let empty = store.begin(&cx).unwrap();
            assert!(empty.publish(&cx, |_, _| Ok(())).is_err());
            assert!(store.active(&cx).unwrap().is_none());
            let build = store.begin(&cx).unwrap();
            std::os::unix::fs::symlink("/dev/null", build.path().join("vector.idx")).unwrap();
            assert!(build.publish(&cx, |_, _| Ok(())).is_err());
            assert!(store.active(&cx).unwrap().is_none());
        });
    }

    #[test]
    fn pointer_traversal_wrong_version_and_trailing_data_are_rejected() {
        let root = Path::new("/unused");
        let id = format!("g-{}-{}-{}", "0".repeat(32), "0".repeat(8), "0".repeat(16));
        let hash = "0".repeat(64);
        assert!(
            decode_pointer(format!("{POINTER_MAGIC}\n{id}\n{hash}\n").as_bytes(), root).is_ok()
        );
        for text in [
            format!("{POINTER_MAGIC}\n../outside\n{hash}\n"),
            format!("{POINTER_MAGIC}\n/absolute\n{hash}\n"),
            format!("FSFS-COMPLETE-GENERATION-v2\n{id}\n{hash}\n"),
            format!("{POINTER_MAGIC}\n{id}\n{hash}\ntrailing"),
        ] {
            assert!(decode_pointer(text.as_bytes(), root).is_err());
        }
    }

    #[test]
    fn sealed_generation_refuses_reopening_as_writable_store() {
        run_test_with_cx(|cx| async move {
            let root = tempfile::tempdir().unwrap();
            let store = CompleteGenerationStore::create(&cx, root.path()).unwrap();
            let generation = publish(&store, &cx, "published");
            assert!(reject_published_write(generation.path()).is_err());
            assert!(CompleteGenerationStore::open(&cx, generation.path()).is_err());
            assert!(PublicationLease::acquire(generation.path()).is_err());
            assert_eq!(store.active(&cx).unwrap(), Some(generation));
        });
    }

    #[test]
    fn store_creation_refuses_retained_descendants_before_mkdir() {
        run_test_with_cx(|cx| async move {
            let root = tempfile::tempdir().unwrap();
            let store = CompleteGenerationStore::create(&cx, root.path()).unwrap();
            let generation = publish(&store, &cx, "retained");
            let pointer = fs::read(root.path().join(COMPLETE_GENERATION_POINTER)).unwrap();
            let before = inventory(&cx, generation.path(), true).unwrap();

            for parent in [
                generation.path().to_path_buf(),
                generation.path().join("lexical"),
            ] {
                let nested = parent.join("new-store");
                let error = CompleteGenerationStore::create(&cx, &nested)
                    .expect_err("retained descendants are immutable");
                assert!(matches!(error, SearchError::IndexCorrupted { .. }));
                assert!(!nested.exists(), "refusal must precede directory creation");
            }

            assert_eq!(inventory(&cx, generation.path(), true).unwrap(), before);
            assert_eq!(
                fs::read(root.path().join(COMPLETE_GENERATION_POINTER)).unwrap(),
                pointer
            );
            assert_eq!(store.active(&cx).unwrap(), Some(generation));
        });
    }

    #[test]
    fn store_open_and_create_refuse_existing_retained_descendants() {
        run_test_with_cx(|cx| async move {
            let root = tempfile::tempdir().unwrap();
            let store = CompleteGenerationStore::create(&cx, root.path()).unwrap();
            let generation = publish(&store, &cx, "retained");
            let nested = generation.path().join("lexical");
            let before = inventory(&cx, generation.path(), true).unwrap();

            assert!(CompleteGenerationStore::open(&cx, &nested).is_err());
            assert!(CompleteGenerationStore::create(&cx, &nested).is_err());
            assert!(
                !nested
                    .join(crate::lifecycle::PUBLICATION_LOCK_FILE_NAME)
                    .exists()
            );
            assert_eq!(inventory(&cx, generation.path(), true).unwrap(), before);
            assert_eq!(store.active(&cx).unwrap(), Some(generation));
        });
    }

    #[test]
    fn store_parent_alias_cannot_hide_a_retained_ancestor() {
        run_test_with_cx(|cx| async move {
            let root = tempfile::tempdir().unwrap();
            let store = CompleteGenerationStore::create(&cx, root.path()).unwrap();
            let generation = publish(&store, &cx, "retained");
            let alias = root.path().join("alias");
            std::os::unix::fs::symlink(generation.path(), &alias).unwrap();
            let nested = alias.join("lexical");
            let before = inventory(&cx, generation.path(), true).unwrap();

            assert!(CompleteGenerationStore::open(&cx, &nested).is_err());
            assert!(CompleteGenerationStore::create(&cx, &nested.join("new-store")).is_err());
            assert!(!generation.path().join("lexical/new-store").exists());
            assert_eq!(inventory(&cx, generation.path(), true).unwrap(), before);
            assert_eq!(store.active(&cx).unwrap(), Some(generation));
        });
    }

    #[test]
    fn store_opened_before_ancestor_sealing_cannot_start_a_writer() {
        run_test_with_cx(|cx| async move {
            let root = tempfile::tempdir().unwrap();
            let store = CompleteGenerationStore::create(&cx, root.path()).unwrap();
            let build = store.begin(&cx).unwrap();
            write_bundle(build.path(), "retained");
            let nested = build.path().join("lexical");
            let opened = CompleteGenerationStore::open(&cx, &nested).unwrap();
            let publication = build.publish(&cx, |_, _| Ok(())).unwrap();
            let GenerationPublication::Durable(generation) = publication else {
                panic!("publication was not durable"); // ubs:ignore — cfg(test) assertion.
            };
            let before = inventory(&cx, generation.path(), true).unwrap();

            assert!(opened.begin(&cx).is_err());
            assert!(
                !nested
                    .join(crate::lifecycle::PUBLICATION_LOCK_FILE_NAME)
                    .exists()
            );
            assert!(!nested.join(GENERATIONS).exists());
            assert_eq!(inventory(&cx, generation.path(), true).unwrap(), before);
            assert_eq!(store.active(&cx).unwrap(), Some(generation));
        });
    }

    #[test]
    fn store_creation_through_a_mutable_parent_alias_still_publishes() {
        run_test_with_cx(|cx| async move {
            let root = tempfile::tempdir().unwrap();
            let parent = root.path().join("mutable");
            fs::create_dir(&parent).unwrap();
            let alias = root.path().join("alias");
            std::os::unix::fs::symlink(&parent, &alias).unwrap();
            let store = CompleteGenerationStore::create(&cx, &alias.join("store")).unwrap();
            assert_eq!(
                store.root(),
                fs::canonicalize(parent.join("store")).unwrap().as_path()
            );

            let first = publish(&store, &cx, "first");
            let second = publish(&store, &cx, "second");
            assert_eq!(store.active(&cx).unwrap(), Some(second));
            assert_eq!(
                fs::read_to_string(first.path().join("content.txt")).unwrap(),
                "first"
            );
        });
    }

    #[test]
    fn hard_links_cannot_import_mutable_external_backing() {
        run_test_with_cx(|cx| async move {
            let root = tempfile::tempdir().unwrap();
            let outside = tempfile::tempdir().unwrap();
            let external = outside.path().join("external.idx");
            fs::write(&external, "mutable").unwrap();
            let store = CompleteGenerationStore::create(&cx, root.path()).unwrap();
            let build = store.begin(&cx).unwrap();
            fs::hard_link(&external, build.path().join("vector.idx")).unwrap();
            assert!(build.publish(&cx, |_, _| Ok(())).is_err());
            assert!(store.active(&cx).unwrap().is_none());
            assert_eq!(fs::read_to_string(external).unwrap(), "mutable");
        });
    }

    #[test]
    fn a_shared_file_rewritten_in_place_is_refused_at_publication() {
        run_test_with_cx(|cx| async move {
            let root = tempfile::tempdir().unwrap();
            let store = CompleteGenerationStore::create(&cx, root.path()).unwrap();
            let segment = "lexical/quill-v1/seg-0000000000000001.fslx";
            let first = store.begin(&cx).unwrap();
            fs::create_dir_all(first.path().join("lexical/quill-v1")).unwrap();
            fs::write(first.path().join(segment), "sealed").unwrap();
            let GenerationPublication::Durable(predecessor) =
                first.publish(&cx, |_, _| Ok(())).unwrap()
            else {
                panic!("fixture publication must be durable"); // ubs:ignore — cfg(test) assertion.
            };
            let second = store.begin(&cx).unwrap();
            fs::create_dir_all(second.path().join("lexical/quill-v1")).unwrap();
            fs::hard_link(
                predecessor.path().join(segment),
                second.path().join(segment),
            )
            .unwrap();
            // Same length, new bytes, one inode: both generations hold them.
            fs::write(predecessor.path().join(segment), "SEALED").unwrap();
            let error = second.publish(&cx, |_, _| Ok(())).unwrap_err();
            assert!(
                matches!(&error, SearchError::IndexCorrupted { detail, .. }
                if detail == "a file shared with the predecessor differs from its sealed inventory"),
                "{error}"
            );
            assert!(
                store.active(&cx).is_err(),
                "the rewritten predecessor no longer admits either"
            );
        });
    }

    #[test]
    fn generations_share_only_quill_segments_and_retention_counts_each_once() {
        run_test_with_cx(|cx| async move {
            let root = tempfile::tempdir().unwrap();
            let store = CompleteGenerationStore::create(&cx, root.path()).unwrap();
            let segment = |id: u64| format!("lexical/quill-v1/seg-{id:016x}.fslx");
            // Each build shares its predecessor's newest segment, as a seed does.
            let mut generations: Vec<PublishedGeneration> = Vec::new();
            for (id, length) in [(1_u64, 100_usize), (2, 1000), (3, 0)] {
                let build = store.begin(&cx).unwrap();
                fs::create_dir_all(build.path().join("lexical/quill-v1")).unwrap();
                fs::write(build.path().join("content.txt"), [b'c'; 10]).unwrap();
                if let Some(previous) = generations.last() {
                    let shared = segment(id - 1);
                    fs::hard_link(previous.path().join(&shared), build.path().join(&shared))
                        .unwrap();
                }
                if length > 0 {
                    fs::write(build.path().join(segment(id)), vec![b's'; length]).unwrap();
                }
                let GenerationPublication::Durable(generation) =
                    build.publish(&cx, |_, _| Ok(())).unwrap()
                else {
                    panic!("fixture publication must be durable"); // ubs:ignore — cfg(test) assertion.
                };
                generations.push(generation);
            }
            let oldest = &generations[0];
            store
                .open_retained(&cx, oldest.id(), oldest.manifest_sha256())
                .unwrap();
            let inventory_bytes = |generation: &PublishedGeneration| {
                fs::metadata(generation.path().join(COMPLETE_GENERATION_MANIFEST))
                    .unwrap()
                    .len()
            };
            // The oldest frees its share of the first segment; the second
            // frees neither segment, since the selection keeps the newer one.
            let expected = [
                (
                    generations[0].id().to_owned(),
                    inventory_bytes(&generations[0]) + 110,
                ),
                (
                    generations[1].id().to_owned(),
                    inventory_bytes(&generations[1]) + 10,
                ),
            ];
            let active = generations.pop().unwrap();
            drop(generations);
            let plan = store.plan_retention(&cx, 0).unwrap();
            let planned = plan
                .reclaimable
                .iter()
                .map(|generation| (generation.id.clone(), generation.bytes))
                .collect::<Vec<_>>();
            assert_eq!(planned, expected);
            let report = store.collect_retained(&cx, 0).unwrap();
            assert_eq!(
                report.reclaimed_bytes,
                expected.iter().map(|(_, bytes)| bytes).sum::<u64>()
            );
            assert_eq!(store.active(&cx).unwrap(), Some(active.clone()));
            assert_eq!(
                fs::metadata(active.path().join(segment(2)))
                    .unwrap()
                    .nlink(),
                1
            );

            // Any other shared artifact is still refused.
            let build = store.begin(&cx).unwrap();
            fs::hard_link(
                active.path().join("content.txt"),
                build.path().join("content.txt"),
            )
            .unwrap();
            assert!(build.publish(&cx, |_, _| Ok(())).is_err());
            for (name, is_segment) in [
                ("seg-0123456789abcdef.fslx", true),
                ("seg-0123456789ABCDEF.fslx", false),
                ("seg-0123.fslx", false),
                ("seg-0123456789abcdef.fslx.fec", false),
                ("MANIFEST", false),
            ] {
                assert_eq!(
                    is_quill_segment_name(std::ffi::OsStr::new(name)),
                    is_segment,
                    "{name}"
                );
            }
        });
    }

    #[test]
    fn readers_keep_the_complete_bundle_while_a_successor_is_being_built() {
        run_test_with_cx(|cx| async move {
            let root = tempfile::tempdir().unwrap();
            let store = CompleteGenerationStore::create(&cx, root.path()).unwrap();
            let first = publish(&store, &cx, "complete");
            let pending = store.begin(&cx).unwrap();
            fs::write(pending.path().join("vector.idx"), "incomplete").unwrap();
            for _ in 0..4 {
                assert_eq!(store.active(&cx).unwrap(), Some(first.clone()));
                assert_eq!(
                    fs::read_to_string(first.path().join("catalog.db")).unwrap(),
                    "complete"
                );
            }
            drop(pending);
            assert_eq!(store.active(&cx).unwrap(), Some(first));
        });
    }

    #[test]
    fn occupied_pointer_temporary_is_not_overwritten() {
        run_test_with_cx(|cx| async move {
            let root = tempfile::tempdir().unwrap();
            let store = CompleteGenerationStore::create(&cx, root.path()).unwrap();
            let first = publish(&store, &cx, "old");
            let build = store.begin(&cx).unwrap();
            write_bundle(build.path(), "new");
            let temporary = root.path().join(format!(".FSFS-CURRENT-{}", build.id));
            fs::write(&temporary, "retain this evidence").unwrap();
            assert!(build.publish(&cx, |_, _| Ok(())).is_err());
            assert_eq!(
                fs::read_to_string(temporary).unwrap(),
                "retain this evidence"
            );
            assert_eq!(store.active(&cx).unwrap(), Some(first));
        });
    }

    #[test]
    fn dropping_suspended_rebuild_releases_lease_without_publishing() {
        use std::future::Future;
        use std::task::{Context, Poll, Waker};

        run_test_with_cx(|cx| async move {
            let root = tempfile::tempdir().unwrap();
            let store = CompleteGenerationStore::create(&cx, root.path()).unwrap();
            let first = publish(&store, &cx, "old");
            let mut future = Box::pin(async {
                let build = store.begin(&cx).unwrap();
                fs::write(build.path().join("partial.idx"), "partial").unwrap();
                std::future::pending::<()>().await;
                drop(build);
            });
            let mut context = Context::from_waker(Waker::noop());
            assert!(matches!(future.as_mut().poll(&mut context), Poll::Pending));
            drop(future);
            assert_eq!(store.active(&cx).unwrap(), Some(first));
            let retry = store
                .begin(&cx)
                .expect("abandoned future released its lease");
            drop(retry);
        });
    }

    #[test]
    fn selection_probe_ignores_staging_and_detects_publication() {
        run_test_with_cx(|cx| async move {
            let root = tempfile::tempdir().unwrap();
            let store = CompleteGenerationStore::create(&cx, root.path()).unwrap();
            let first = publish(&store, &cx, "old");
            assert!(store.is_selected(&cx, &first).unwrap());
            let pending = store.begin(&cx).unwrap();
            fs::write(pending.path().join("partial.idx"), "partial").unwrap();
            assert!(store.is_selected(&cx, &first).unwrap());
            drop(pending);
            let second = publish(&store, &cx, "new");
            assert!(!store.is_selected(&cx, &first).unwrap());
            assert!(store.is_selected(&cx, &second).unwrap());
            assert_eq!(
                fs::read_to_string(first.path().join("content.txt")).unwrap(),
                "old"
            );
        });
    }

    #[test]
    fn selection_probe_binds_root_identity_and_manifest_digest() {
        run_test_with_cx(|cx| async move {
            let root = tempfile::tempdir().unwrap();
            let store = CompleteGenerationStore::create(&cx, root.path()).unwrap();
            let generation = publish(&store, &cx, "complete");
            let other_root = tempfile::tempdir().unwrap();
            let other = CompleteGenerationStore::create(&cx, other_root.path()).unwrap();
            // Even an identical descriptor in another root cannot identify the
            // first store's retained reader as that other store's selection.
            fs::copy(
                store.root().join(COMPLETE_GENERATION_POINTER),
                other.root().join(COMPLETE_GENERATION_POINTER),
            )
            .unwrap();
            assert!(!other.is_selected(&cx, &generation).unwrap());
            let mut wrong_digest = generation.clone();
            wrong_digest.manifest_sha256 = "0".repeat(64);
            assert!(!store.is_selected(&cx, &wrong_digest).unwrap());
            assert!(store.is_selected(&cx, &generation).unwrap());
        });
    }

    #[test]
    fn selection_probe_distinguishes_absence_corruption_and_cancellation() {
        run_test_with_cx(|cx| async move {
            let root = tempfile::tempdir().unwrap();
            let store = CompleteGenerationStore::create(&cx, root.path()).unwrap();
            let generation = publish(&store, &cx, "complete");
            let pointer = root.path().join(COMPLETE_GENERATION_POINTER);
            let saved = root.path().join("saved-pointer");
            fs::rename(&pointer, &saved).unwrap();
            assert!(!store.is_selected(&cx, &generation).unwrap());
            fs::write(&pointer, "not a complete-generation pointer").unwrap();
            assert!(store.is_selected(&cx, &generation).is_err());
            fs::rename(&saved, &pointer).unwrap();
            cx.set_cancel_requested(true);
            assert!(matches!(
                store.is_selected(&cx, &generation),
                Err(SearchError::Cancelled { .. })
            ));
            cx.set_cancel_requested(false);
            assert!(store.is_selected(&cx, &generation).unwrap());
        });
    }

    #[test]
    fn selection_probe_is_not_a_substitute_for_bundle_admission() {
        run_test_with_cx(|cx| async move {
            let root = tempfile::tempdir().unwrap();
            let store = CompleteGenerationStore::create(&cx, root.path()).unwrap();
            let generation = publish(&store, &cx, "complete");
            // Deliberately violate immutability to distinguish the cheap
            // selection probe from the full integrity gate used on new opens.
            fs::write(generation.path().join("vector.idx"), "tampered").unwrap();
            assert!(store.is_selected(&cx, &generation).unwrap());
            assert!(store.active(&cx).is_err());
        });
    }

    #[test]
    fn security_profiles_enforce_external_floor_refusal_and_read_only_inspection() {
        run_test_with_cx(|cx| async move {
            let root = tempfile::tempdir().unwrap();
            let missing = root.path().join("missing-store");

            // RequiredExternal must fail closed on CompleteGenerationStore and
            // never silently downgrade to CooperativeLocal.
            let err = CompleteGenerationStore::create_with_profile(
                &cx,
                &missing,
                GenerationRootSecurityProfileV1::RequiredExternal,
            )
            .unwrap_err();
            assert!(
                err.to_string()
                    .contains(&GenerationAuthorityErrorV1::ExternalFloorRequired.to_string()),
                "expected ExternalFloorRequired error, got: {err}",
            );
            assert!(!missing.exists());

            // ReadOnlyUnanchored must not create a missing store directory.
            let err = CompleteGenerationStore::create_with_profile(
                &cx,
                &missing,
                GenerationRootSecurityProfileV1::ReadOnlyUnanchored,
            )
            .unwrap_err();
            assert!(
                err.to_string()
                    .contains(&GenerationAuthorityErrorV1::ReadOnlyProfile.to_string()),
                "expected ReadOnlyProfile error when creating missing store, got: {err}",
            );
            assert!(!missing.exists());

            // CooperativeLocal is the explicit default for create/open and permits
            // the full build/publish/retention lifecycle.
            let cooperative = CompleteGenerationStore::create(&cx, root.path()).unwrap();
            assert_eq!(
                cooperative.security_profile(),
                GenerationRootSecurityProfileV1::CooperativeLocal,
            );
            let first = publish(&cooperative, &cx, "first");
            let second = publish(&cooperative, &cx, "second");

            // Opening an existing store with RequiredExternal still fails closed.
            let err = CompleteGenerationStore::open_with_profile(
                &cx,
                root.path(),
                GenerationRootSecurityProfileV1::RequiredExternal,
            )
            .unwrap_err();
            assert!(
                err.to_string()
                    .contains(&GenerationAuthorityErrorV1::ExternalFloorRequired.to_string()),
                "expected ExternalFloorRequired error on open_with_profile, got: {err}",
            );
            let rebound_external = cooperative
                .clone()
                .with_security_profile(GenerationRootSecurityProfileV1::RequiredExternal);
            assert!(rebound_external.active(&cx).is_err());
            assert!(rebound_external.is_selected(&cx, &second).is_err());
            assert!(rebound_external.begin(&cx).is_err());

            // ReadOnlyUnanchored permits inspection (open_with_profile, active,
            // is_selected, open_retained, plan_retention) and refuses every
            // mutation, repair, restore, flush, and collection path.
            let read_only = CompleteGenerationStore::open_with_profile(
                &cx,
                root.path(),
                GenerationRootSecurityProfileV1::ReadOnlyUnanchored,
            )
            .unwrap();
            assert_eq!(
                read_only.security_profile(),
                GenerationRootSecurityProfileV1::ReadOnlyUnanchored,
            );
            assert_eq!(read_only.active(&cx).unwrap(), Some(second.clone()));
            assert!(read_only.is_selected(&cx, &second).unwrap());
            assert!(!read_only.is_selected(&cx, &first).unwrap());
            assert_eq!(
                read_only
                    .open_retained(&cx, first.id(), first.manifest_sha256())
                    .unwrap(),
                first,
            );
            let plan = read_only.plan_retention(&cx, 0).unwrap();
            assert_eq!(plan.active.as_deref(), Some(second.id()));
            assert_eq!(plan.reclaimable.len(), 1);

            for err in [
                read_only.begin(&cx).unwrap_err(),
                read_only.prepare_restore(&cx, &first).unwrap_err(),
                read_only.flush_selected(&cx).unwrap_err(),
                read_only
                    .confirm_retained_durability(&cx, &second)
                    .unwrap_err(),
                read_only.collect_retained(&cx, 0).unwrap_err(),
            ] {
                assert!(
                    err.to_string()
                        .contains(&GenerationAuthorityErrorV1::ReadOnlyProfile.to_string()),
                    "expected ReadOnlyProfile error, got: {err}",
                );
            }

            // Preparing a restore through CooperativeLocal and rebinding the store
            // handle will not bypass ReadOnlyUnanchored if prepared on a read-only
            // store, and the selected generation remains unchanged.
            assert_eq!(cooperative.active(&cx).unwrap(), Some(second));
        });
    }

    /// Experiment F1: the parallel inventory equals the serial one on trees of
    /// 1, 2 and 200 files, and fails with the same error as the serial walk
    /// for an unreadable file and for a symlink.
    #[test]
    fn f1_parallel_inventory_matches_serial() {
        use std::os::unix::fs::PermissionsExt as _;

        type Outcome = Result<Vec<(String, u64, String)>, String>;
        fn both(cx: &Cx, root: &Path) -> (Outcome, Outcome) {
            let run = |parallel| -> Outcome {
                observed_inventory_with(cx, root, false, &ReceiptHints::new(), parallel)
                    .map(|files| {
                        files
                            .into_iter()
                            .map(|(artifact, _)| (artifact.path, artifact.bytes, artifact.sha256))
                            .collect()
                    })
                    .map_err(|error| error.to_string())
            };
            (run(false), run(true))
        }

        run_test_with_cx(|cx| async move {
            for count in [1_usize, 2, 200] {
                let temp = tempfile::tempdir().unwrap();
                for n in 0..count {
                    let path = if n % 40 == 39 {
                        temp.path().join(format!("dir-{}/file-{n:03}", n / 100))
                    } else {
                        temp.path().join(format!("file-{n:03}"))
                    };
                    fs::create_dir_all(path.parent().unwrap()).unwrap();
                    fs::write(&path, format!("content {n}").repeat(n + 1)).unwrap();
                }
                let (serial, parallel) = both(&cx, temp.path());
                assert_eq!(serial.as_ref().map(Vec::len), Ok(count));
                assert_eq!(parallel, serial, "{count} files");
            }

            // Two unreadable files: both walks report the same one.
            let temp = tempfile::tempdir().unwrap();
            for n in 0..30 {
                fs::write(temp.path().join(format!("file-{n:02}")), [n]).unwrap();
            }
            for name in ["file-05", "file-20"] {
                fs::set_permissions(temp.path().join(name), fs::Permissions::from_mode(0o000))
                    .unwrap();
            }
            let (serial, parallel) = both(&cx, temp.path());
            assert!(serial.is_err(), "{serial:?}");
            assert_eq!(parallel, serial);
            for name in ["file-05", "file-20"] {
                fs::set_permissions(temp.path().join(name), fs::Permissions::from_mode(0o644))
                    .unwrap();
            }

            // A symlink is a walk error in both.
            std::os::unix::fs::symlink(temp.path().join("file-01"), temp.path().join("link"))
                .unwrap();
            let (serial, parallel) = both(&cx, temp.path());
            assert!(
                serial
                    .as_ref()
                    .is_err_and(|error| error.contains("symlinks are not bundle artifacts")),
                "{serial:?}"
            );
            assert_eq!(parallel, serial);
        });
    }
}
