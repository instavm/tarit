//! Provider-neutral persistent-volume preparation.
//!
//! This crate deliberately contains no product, tenant, billing, HTTP, or VMM
//! policy. The orchestrator persists and fences desired attachments; providers
//! turn an opaque volume identity into a verified host resource.

use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use thiserror::Error;
use uuid::Uuid;

mod attached_block;
mod nfs;
mod object;

pub use attached_block::{
    AttachedBlockKind, AttachedBlockProvider, BlockDeviceIdentity, BlockDeviceRegistration,
};
pub use nfs::{
    NfsBackedBlockProvider, NfsDialect, NfsMountSpec, NfsProvider, NfsSecurityFlavor,
    PreparedFilesystemAttachment, SystemNfsMounter,
};
pub use object::{
    ImmutableObject, ImmutableObjectProvider, LocalImmutableObjectProvider, ObjectDigest,
};

pub const MIN_BLOCK_VOLUME_BYTES: u64 = 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StorageClass {
    Block,
    Filesystem,
    Object,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DurabilityClass {
    HostLocal,
    Zonal,
    Regional,
    MultiZone,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AttachmentTransport {
    BlockDescriptor,
    PremountedFilesystem,
    ImmutableObject,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LifecycleCapabilities {
    pub hibernate: bool,
    pub cross_node_resume: bool,
    pub live_migration: bool,
    pub atomic_fork_clone: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProviderProfile {
    pub capabilities: VolumeCapabilities,
    pub durability: DurabilityClass,
    pub transport: AttachmentTransport,
    pub lifecycle: LifecycleCapabilities,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AccessMode {
    ReadOnlyMany,
    ReadWriteOnce,
    ReadWriteMany,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VolumeCapabilities {
    pub storage_class: StorageClass,
    pub read_only_many: bool,
    pub read_write_once: bool,
    pub read_write_many: bool,
    pub snapshots: bool,
    pub clones: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlacementConstraint {
    pub host_id: Option<String>,
    pub region: Option<String>,
    pub zone: Option<String>,
}

impl PlacementConstraint {
    pub fn local_host(host_id: impl Into<String>) -> Self {
        Self {
            host_id: Some(host_id.into()),
            region: None,
            zone: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProviderVolume {
    pub volume_id: Uuid,
    pub size_bytes: u64,
    pub constraint: PlacementConstraint,
}

/// A securely opened block attachment. Keeping the descriptor open prevents a
/// path replacement from changing the object selected during admission.
pub struct PreparedBlockAttachment {
    pub volume_id: Uuid,
    pub size_bytes: u64,
    pub read_only: bool,
    pub generation: u64,
    pub file: File,
    private_path: PathBuf,
}

impl fmt::Debug for PreparedBlockAttachment {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PreparedBlockAttachment")
            .field("volume_id", &self.volume_id)
            .field("size_bytes", &self.size_bytes)
            .field("read_only", &self.read_only)
            .field("generation", &self.generation)
            .field("private_path", &"<private>")
            .finish()
    }
}

impl PreparedBlockAttachment {
    /// Private provider locator for orchestrator/VMM plumbing. Never include it
    /// in a public record, error, audit event, or metric label.
    pub fn private_path(&self) -> &Path {
        &self.private_path
    }
}

#[derive(Debug, Error)]
pub enum VolumeError {
    #[error("invalid volume request: {0}")]
    Invalid(String),
    #[error("volume not found")]
    NotFound,
    #[error("volume already exists with different immutable properties")]
    Conflict,
    #[error("unsafe volume storage object")]
    UnsafeObject,
    #[error("unsupported volume operation: {0}")]
    Unsupported(String),
    #[error("volume attachment identity or generation mismatch")]
    IdentityMismatch,
    #[error("volume attachment is busy")]
    Busy,
    #[error("volume provider operation timed out")]
    Timeout,
    #[error("volume provider I/O failed: {0}")]
    Io(#[from] io::Error),
}

/// The storage of one disk incarnation. A disk recorded with a backing key
/// lives in `{id}.{key}.block`, a name no earlier disk with the same id can
/// have used; a disk recorded before keys existed keeps `{id}.block`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct BackingName {
    pub id: Uuid,
    pub key: Option<Uuid>,
}

impl BackingName {
    /// A disk recorded before backing keys existed.
    pub const fn legacy(id: Uuid) -> Self {
        Self { id, key: None }
    }

    pub fn file_name(&self) -> String {
        match self.key {
            Some(key) => format!("{}.{key}.block", self.id),
            None => format!("{}.block", self.id),
        }
    }
}

pub trait BlockVolumeProvider: Send + Sync {
    fn provider_name(&self) -> &'static str;
    fn capabilities(&self) -> VolumeCapabilities;
    fn create(&self, volume: BackingName, size_bytes: u64) -> Result<ProviderVolume, VolumeError>;
    fn delete(&self, volume: BackingName) -> Result<(), VolumeError>;
    fn prepare(
        &self,
        volume: BackingName,
        size_bytes: u64,
        mode: AccessMode,
        generation: u64,
    ) -> Result<PreparedBlockAttachment, VolumeError>;
    /// Look up the backing device without requesting another attachment.
    fn backing_metadata(
        &self,
        _volume: BackingName,
        _size_bytes: u64,
    ) -> Result<fs::Metadata, VolumeError> {
        Err(VolumeError::Unsupported(
            "no backing device metadata".into(),
        ))
    }

    /// Replace one detached disk atomically, retaining its identity.
    fn rollback(
        &self,
        _source: BackingName,
        _target: BackingName,
        _size_bytes: u64,
    ) -> Result<(), VolumeError> {
        Err(VolumeError::Unsupported(
            "provider cannot roll back disks".into(),
        ))
    }

    /// Publish a complete boot disk from a verified, already open image.
    fn import_image(
        &self,
        _image: &File,
        _target: BackingName,
        _size_bytes: u64,
    ) -> Result<ProviderVolume, VolumeError> {
        Err(VolumeError::Unsupported(
            "provider cannot import images".into(),
        ))
    }

    /// Copy an attached disk while its owning VM is paused under the operation gate.
    fn checkpoint_volume(
        &self,
        _source: BackingName,
        _target: BackingName,
        _size_bytes: u64,
    ) -> Result<ProviderVolume, VolumeError> {
        Err(VolumeError::Unsupported(
            "provider cannot checkpoint an attached disk".into(),
        ))
    }

    /// Create `target` with the contents of `source`. The caller makes sure
    /// nothing writes to `source` meanwhile.
    fn clone_volume(
        &self,
        _source: BackingName,
        _target: BackingName,
        _size_bytes: u64,
    ) -> Result<ProviderVolume, VolumeError> {
        Err(VolumeError::Unsupported(format!(
            "{} volumes cannot be cloned",
            self.provider_name()
        )))
    }
}

/// A single-host provider useful for development, bare-metal installations,
/// and the same attachment path used after a cloud block device is attached.
/// Cluster placement must honor the returned exact-host constraint.
#[derive(Debug, Clone)]
pub struct LocalBlockProvider {
    root: PathBuf,
    host_id: String,
    max_size_bytes: u64,
}

impl LocalBlockProvider {
    pub fn open(
        root: impl Into<PathBuf>,
        host_id: impl Into<String>,
        max_size_bytes: u64,
    ) -> Result<Self, VolumeError> {
        if max_size_bytes < MIN_BLOCK_VOLUME_BYTES {
            return Err(VolumeError::Invalid(
                "maximum local volume size is below one MiB".into(),
            ));
        }
        let host_id = host_id.into();
        if host_id.is_empty() {
            return Err(VolumeError::Invalid("host_id is empty".into()));
        }
        let root = root.into();
        ensure_private_root(&root)?;
        Ok(Self {
            root,
            host_id,
            max_size_bytes,
        })
    }

    fn path(&self, volume: BackingName) -> PathBuf {
        self.root.join(volume.file_name())
    }

    fn validate_size(&self, size_bytes: u64) -> Result<(), VolumeError> {
        if !(MIN_BLOCK_VOLUME_BYTES..=self.max_size_bytes).contains(&size_bytes) {
            return Err(VolumeError::Invalid(format!(
                "block volume size must be between {MIN_BLOCK_VOLUME_BYTES} and {} bytes",
                self.max_size_bytes
            )));
        }
        Ok(())
    }

    fn open_existing(
        &self,
        path: &Path,
        read_only: bool,
        expected_size: Option<u64>,
    ) -> Result<File, VolumeError> {
        let mut options = OpenOptions::new();
        options
            .read(true)
            .write(!read_only)
            .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW);
        let file = match options.open(path) {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                return Err(VolumeError::NotFound)
            }
            Err(error) if error.raw_os_error() == Some(libc::ELOOP) => {
                return Err(VolumeError::UnsafeObject)
            }
            Err(error) => return Err(error.into()),
        };
        validate_owned_file(&file, expected_size)?;
        Ok(file)
    }
}

impl BlockVolumeProvider for LocalBlockProvider {
    fn provider_name(&self) -> &'static str {
        "local_block"
    }

    fn capabilities(&self) -> VolumeCapabilities {
        VolumeCapabilities {
            storage_class: StorageClass::Block,
            read_only_many: true,
            read_write_once: true,
            read_write_many: false,
            snapshots: true,
            clones: true,
        }
    }

    fn create(&self, volume: BackingName, size_bytes: u64) -> Result<ProviderVolume, VolumeError> {
        self.validate_size(size_bytes)?;
        let volume_id = volume.id;
        let path = self.path(volume);
        let mut options = OpenOptions::new();
        options
            .read(true)
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW);
        let file = match options.open(&path) {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                let existing = self.open_existing(&path, false, Some(size_bytes));
                return match existing {
                    Ok(_) => Ok(ProviderVolume {
                        volume_id,
                        size_bytes,
                        constraint: PlacementConstraint::local_host(self.host_id.clone()),
                    }),
                    Err(VolumeError::UnsafeObject) => Err(VolumeError::UnsafeObject),
                    Err(_) => Err(VolumeError::Conflict),
                };
            }
            Err(error) => return Err(error.into()),
        };
        if let Err(error) = (|| -> io::Result<()> {
            file.set_len(size_bytes)?;
            file.sync_all()?;
            sync_directory(&self.root)
        })() {
            drop(file);
            let _ = fs::remove_file(&path);
            return Err(error.into());
        }
        validate_owned_file(&file, Some(size_bytes))?;
        Ok(ProviderVolume {
            volume_id,
            size_bytes,
            constraint: PlacementConstraint::local_host(self.host_id.clone()),
        })
    }

    fn clone_volume(
        &self,
        source: BackingName,
        target: BackingName,
        size_bytes: u64,
    ) -> Result<ProviderVolume, VolumeError> {
        let from = self.open_existing(&self.path(source), true, Some(size_bytes))?;
        lock_attachment(&from, true)?;
        ensure_current_file(&self.path(source), &from)?;
        self.import_image(&from, target, size_bytes)
    }

    fn checkpoint_volume(
        &self,
        source: BackingName,
        target: BackingName,
        size_bytes: u64,
    ) -> Result<ProviderVolume, VolumeError> {
        let from = self.open_existing(&self.path(source), true, Some(size_bytes))?;
        self.import_image(&from, target, size_bytes)
    }

    fn import_image(
        &self,
        from: &File,
        target: BackingName,
        size_bytes: u64,
    ) -> Result<ProviderVolume, VolumeError> {
        let metadata = from.metadata()?;
        if !metadata.is_file() || metadata.len() != size_bytes {
            return Err(VolumeError::IdentityMismatch);
        }
        self.validate_size(size_bytes)?;
        let path = self.path(target);
        let done = ProviderVolume {
            volume_id: target.id,
            size_bytes,
            constraint: PlacementConstraint::local_host(self.host_id.clone()),
        };
        // A replay after the clone landed finds it in place.
        match self.open_existing(&path, true, Some(size_bytes)) {
            Ok(_) => return Ok(done),
            Err(VolumeError::NotFound) => {}
            Err(error) => return Err(error),
        }
        // One copy into a destination at a time in this process; the
        // no-replace publish below also settles a race between processes.
        let _serial = clone_lock(target.id);
        match self.open_existing(&path, true, Some(size_bytes)) {
            Ok(_) => return Ok(done),
            Err(VolumeError::NotFound) => {}
            Err(error) => return Err(error),
        }

        // A name of its own, so no other copy can remove or publish it.
        let staging = self.root.join(format!(
            "{}.cloning-{}",
            target.file_name(),
            Uuid::new_v4().simple()
        ));
        let mut options = OpenOptions::new();
        options
            .read(true)
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW);
        let to = options.open(&staging)?;
        let copied = (|| -> io::Result<()> {
            copy_sparse(from, &to, size_bytes)?;
            to.sync_all()?;
            // NFS can retain a hidden link when unlinking an open staging file.
            drop(to);
            // Publish only a complete copy, and never over an existing one:
            // link fails if the destination exists.
            fs::hard_link(&staging, &path)?;
            fs::remove_file(&staging)?;
            sync_directory(&self.root)
        })();
        if let Err(error) = copied {
            let _ = fs::remove_file(&staging);
            if error.kind() == io::ErrorKind::AlreadyExists {
                // Another copy published first; it is a complete copy.
                return self
                    .open_existing(&path, true, Some(size_bytes))
                    .map(|_| done);
            }
            return Err(error.into());
        }
        self.open_existing(&path, true, Some(size_bytes))?;
        Ok(done)
    }

    fn backing_metadata(
        &self,
        volume: BackingName,
        size_bytes: u64,
    ) -> Result<fs::Metadata, VolumeError> {
        Ok(self
            .open_existing(&self.path(volume), true, Some(size_bytes))?
            .metadata()?)
    }

    fn rollback(
        &self,
        source: BackingName,
        target: BackingName,
        size_bytes: u64,
    ) -> Result<(), VolumeError> {
        if source.id == target.id {
            return Err(VolumeError::Conflict);
        }
        self.validate_size(size_bytes)?;
        let _guard = clone_lock(target.id);
        let from = self.open_existing(&self.path(source), true, Some(size_bytes))?;
        lock_attachment(&from, true)?;
        let path = self.path(target);
        let current = self.open_existing(&path, false, Some(size_bytes))?;
        lock_attachment(&current, false)?;
        let staging = self.root.join(format!(
            "{}.rollback-{}",
            target.file_name(),
            Uuid::new_v4()
        ));
        let replacement = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW)
            .open(&staging)?;
        let result = (|| -> Result<(), VolumeError> {
            copy_sparse(&from, &replacement, size_bytes)?;
            replacement.sync_all()?;
            validate_owned_file(&replacement, Some(size_bytes))?;
            ensure_current_file(&path, &current)?;
            fs::rename(&staging, &path)?;
            sync_directory(&self.root)?;
            Ok(())
        })();
        if result.is_err() {
            let _ = fs::remove_file(staging);
        }
        result
    }

    fn delete(&self, volume: BackingName) -> Result<(), VolumeError> {
        let path = self.path(volume);
        let file = self.open_existing(&path, false, None)?;
        lock_attachment(&file, false)?;
        ensure_current_file(&path, &file)?;
        fs::remove_file(&path)?;
        sync_directory(&self.root)?;
        Ok(())
    }

    fn prepare(
        &self,
        volume: BackingName,
        size_bytes: u64,
        mode: AccessMode,
        generation: u64,
    ) -> Result<PreparedBlockAttachment, VolumeError> {
        self.validate_size(size_bytes)?;
        let volume_id = volume.id;
        if generation == 0 {
            return Err(VolumeError::Invalid(
                "attachment generation must be positive".into(),
            ));
        }
        if mode == AccessMode::ReadWriteMany {
            return Err(VolumeError::Invalid(
                "local block volumes do not support read-write-many".into(),
            ));
        }
        let read_only = mode == AccessMode::ReadOnlyMany;
        let path = self.path(volume);
        let file = self.open_existing(&path, read_only, Some(size_bytes))?;
        lock_attachment(&file, read_only)?;
        ensure_current_file(&path, &file)?;
        Ok(PreparedBlockAttachment {
            volume_id,
            size_bytes,
            read_only,
            generation,
            file,
            private_path: path,
        })
    }
}

fn ensure_current_file(path: &Path, file: &File) -> Result<(), VolumeError> {
    let opened = file.metadata()?;
    let current = fs::symlink_metadata(path).map_err(|error| {
        if error.kind() == io::ErrorKind::NotFound {
            VolumeError::NotFound
        } else {
            VolumeError::Io(error)
        }
    })?;
    if !current.file_type().is_file()
        || current.dev() != opened.dev()
        || current.ino() != opened.ino()
    {
        return Err(VolumeError::UnsafeObject);
    }
    Ok(())
}

// The lock follows the open file description passed to the VMM. A daemon
// restart must not release an active writer's lease.
fn lock_attachment(file: &File, read_only: bool) -> Result<(), VolumeError> {
    let result = if read_only {
        file.try_lock_shared()
    } else {
        file.try_lock()
    };
    result.map_err(|error| match error {
        std::fs::TryLockError::WouldBlock => VolumeError::Busy,
        std::fs::TryLockError::Error(error) => VolumeError::Io(error),
    })
}

fn ensure_private_root(root: &Path) -> Result<(), VolumeError> {
    match fs::symlink_metadata(root) {
        Ok(metadata) => {
            if !metadata.file_type().is_dir()
                || metadata.file_type().is_symlink()
                || metadata.uid() != unsafe { libc::geteuid() }
                || metadata.mode() & 0o077 != 0
            {
                return Err(VolumeError::UnsafeObject);
            }
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            let parent = root.parent().ok_or_else(|| {
                VolumeError::Invalid("volume root must have a parent directory".into())
            })?;
            fs::create_dir_all(parent)?;
            // Private from the start: a request that finds the folder just
            // made by another one must not see it open to other users.
            match fs::DirBuilder::new().mode(0o700).create(root) {
                Err(error) if error.kind() != io::ErrorKind::AlreadyExists => {
                    return Err(error.into())
                }
                _ => {}
            }
            let metadata = fs::symlink_metadata(root)?;
            if !metadata.file_type().is_dir()
                || metadata.file_type().is_symlink()
                || metadata.uid() != unsafe { libc::geteuid() }
                || metadata.mode() & 0o077 != 0
            {
                return Err(VolumeError::UnsafeObject);
            }
            sync_directory(parent)?;
        }
        Err(error) => return Err(error.into()),
    }
    Ok(())
}

fn validate_owned_file(file: &File, expected_size: Option<u64>) -> Result<(), VolumeError> {
    let metadata = file.metadata()?;
    if !metadata.file_type().is_file()
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.nlink() != 1
        || metadata.mode() & 0o177 != 0
    {
        return Err(VolumeError::UnsafeObject);
    }
    if expected_size.is_some_and(|size| metadata.len() != size) {
        return Err(VolumeError::Conflict);
    }
    Ok(())
}

/// Serializes copies into one destination within this process.
fn clone_lock(target: Uuid) -> CloneGuard {
    let mut active = CLONES_ACTIVE
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    while active.contains(&target) {
        active = CLONES_RELEASED
            .wait(active)
            .unwrap_or_else(|poisoned| poisoned.into_inner());
    }
    active.push(target);
    CloneGuard { target }
}

static CLONES_ACTIVE: std::sync::Mutex<Vec<Uuid>> = std::sync::Mutex::new(Vec::new());
static CLONES_RELEASED: std::sync::Condvar = std::sync::Condvar::new();

struct CloneGuard {
    target: Uuid,
}

impl Drop for CloneGuard {
    fn drop(&mut self) {
        let mut active = CLONES_ACTIVE
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        active.retain(|target| *target != self.target);
        CLONES_RELEASED.notify_all();
    }
}

#[cfg(test)]
thread_local! {
    /// A reflink made on this thread reports success after this many bytes.
    static TEST_REFLINK_ENDS_AFTER: std::cell::Cell<Option<usize>> = const { std::cell::Cell::new(None) };
}

/// Make `to` share all extents of `from`, on btrfs and XFS. Returns whether the
/// kernel says it did.
fn reflink(from: &File, to: &File) -> io::Result<bool> {
    #[cfg(test)]
    if let Some(bytes) = TEST_REFLINK_ENDS_AFTER.with(std::cell::Cell::get) {
        use std::os::unix::fs::FileExt as _;

        let mut begin = vec![0u8; bytes];
        from.read_exact_at(&mut begin, 0)?;
        to.write_all_at(&begin, 0)?;
        return Ok(true);
    }
    #[cfg(target_os = "linux")]
    {
        use std::os::fd::AsRawFd;

        // The request type is c_ulong on glibc and c_int on musl.
        const FICLONE: libc::Ioctl = 0x4004_9409;
        // SAFETY: both descriptors are open files this function borrows.
        Ok(unsafe { libc::ioctl(to.as_raw_fd(), FICLONE, from.as_raw_fd()) } == 0)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (from, to);
        Ok(false)
    }
}

/// Copy `len` bytes, all of `from`, into the new file `to`, sharing extents
/// where the filesystem can (a reflink) and otherwise copying only the data
/// regions, so a sparse volume stays sparse.
fn copy_sparse(from: &File, to: &File, len: u64) -> io::Result<()> {
    use std::os::fd::AsRawFd;
    if reflink(from, to)? {
        // Linux before 6.13, and stable releases without that fix, report
        // success for a reflink on XFS that an error, such as a full disk,
        // ended halfway. A volume never changes its length.
        let cloned = to.metadata()?.len();
        if cloned != len {
            return Err(io::Error::other(format!(
                "the reflink ended after {cloned} of {len} bytes"
            )));
        }
        return Ok(());
    }
    to.set_len(len)?;
    let mut buffer = vec![0u8; 1024 * 1024];
    let mut at: i64 = 0;
    let end = i64::try_from(len).map_err(|_| io::Error::other("volume too large"))?;
    while at < end {
        // SAFETY: lseek on a descriptor this function borrows.
        let data = unsafe { libc::lseek(from.as_raw_fd(), at, libc::SEEK_DATA) };
        if data < 0 {
            let error = io::Error::last_os_error();
            // ENXIO: no data after `at`.
            if error.raw_os_error() == Some(libc::ENXIO) {
                break;
            }
            return Err(error);
        }
        // SAFETY: as above.
        let hole = unsafe { libc::lseek(from.as_raw_fd(), data, libc::SEEK_HOLE) };
        if hole < 0 {
            return Err(io::Error::last_os_error());
        }
        if hole <= data {
            return Err(io::Error::other("invalid volume extent"));
        }
        let hole = hole.min(end);
        let mut offset = data;
        while offset < hole {
            let want =
                usize::try_from((hole - offset).min(buffer.len() as i64)).unwrap_or(buffer.len());
            let read =
                std::os::unix::fs::FileExt::read_at(from, &mut buffer[..want], offset as u64)?;
            if read == 0 {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
            std::os::unix::fs::FileExt::write_all_at(to, &buffer[..read], offset as u64)?;
            offset += read as i64;
        }
        at = hole;
    }
    Ok(())
}

fn sync_directory(path: &Path) -> io::Result<()> {
    OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_CLOEXEC | libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(path)?
        .sync_all()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Seek, SeekFrom, Write};
    use std::os::unix::fs::{symlink, PermissionsExt};

    fn test_root(name: &str) -> PathBuf {
        let root = std::env::temp_dir().join(format!(
            "tarit-volume-{name}-{}-{}",
            std::process::id(),
            Uuid::new_v4()
        ));
        fs::create_dir(&root).unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        root
    }

    /// Requests that arrive together on a new node all find a usable folder,
    /// whichever of them creates it.
    #[test]
    fn concurrent_first_opens_share_a_new_private_root() {
        let dir = test_root("first");
        for round in 0..200 {
            let root = dir.join(format!("{round}/volumes"));
            let start = std::sync::Barrier::new(8);
            std::thread::scope(|scope| {
                for _ in 0..8 {
                    scope.spawn(|| {
                        start.wait();
                        LocalBlockProvider::open(&root, "host-a", MIN_BLOCK_VOLUME_BYTES).unwrap();
                    });
                }
            });
            assert_eq!(fs::metadata(&root).unwrap().mode() & 0o777, 0o700);
        }
        fs::remove_dir_all(dir).unwrap();
    }

    /// A keyed disk lives in its own file for every operation; a file at the
    /// legacy name for the same id is never read, written or removed.
    #[test]
    fn keyed_disks_use_only_their_own_file() {
        let root = test_root("keyed");
        let provider =
            LocalBlockProvider::open(&root, "host-a", 8 * MIN_BLOCK_VOLUME_BYTES).unwrap();
        let size = MIN_BLOCK_VOLUME_BYTES;
        let other = b"another file at the legacy name";
        let plant = |id: Uuid| {
            let path = root.join(format!("{id}.block"));
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&path)
                .unwrap();
            file.set_len(size).unwrap();
            file.write_all(other).unwrap();
            path
        };
        let keyed = |id: Uuid| BackingName {
            id,
            key: Some(Uuid::new_v4()),
        };
        let starts = |name: BackingName, bytes: &[u8]| {
            let path = root.join(name.file_name());
            assert_eq!(
                path.file_name().unwrap().to_str().unwrap(),
                format!("{}.{}.block", name.id, name.key.unwrap())
            );
            assert!(fs::read(path).unwrap().starts_with(bytes));
        };
        let source = keyed(Uuid::new_v4());
        let source_planted = plant(source.id);
        provider.create(source, size).unwrap();
        starts(source, &[0; 31]);
        OpenOptions::new()
            .write(true)
            .open(root.join(source.file_name()))
            .unwrap()
            .write_all(b"the keyed source's own contents")
            .unwrap();
        let copy = keyed(Uuid::new_v4());
        let copy_planted = plant(copy.id);
        provider.clone_volume(source, copy, size).unwrap();
        starts(copy, b"the keyed source's own contents");
        let checkpoint = keyed(Uuid::new_v4());
        let checkpoint_planted = plant(checkpoint.id);
        provider
            .checkpoint_volume(source, checkpoint, size)
            .unwrap();
        starts(checkpoint, b"the keyed source's own contents");
        let image_file = root.join("image.raw");
        fs::write(&image_file, vec![7u8; size as usize]).unwrap();
        let image = keyed(Uuid::new_v4());
        let image_planted = plant(image.id);
        provider
            .import_image(&File::open(&image_file).unwrap(), image, size)
            .unwrap();
        starts(image, &[7; 31]);
        provider.backing_metadata(image, size).unwrap();
        drop(
            provider
                .prepare(copy, size, AccessMode::ReadWriteOnce, 1)
                .unwrap(),
        );
        provider.rollback(image, copy, size).unwrap();
        starts(copy, &[7; 31]);
        for name in [source, copy, checkpoint, image] {
            provider.delete(name).unwrap();
            assert!(!root.join(name.file_name()).exists());
        }
        for planted in [
            source_planted,
            copy_planted,
            checkpoint_planted,
            image_planted,
        ] {
            assert!(fs::read(&planted).unwrap().starts_with(other));
        }
        // A keyed name that was never written is missing, not the legacy file.
        assert!(matches!(
            provider.backing_metadata(keyed(Uuid::new_v4()), size),
            Err(VolumeError::NotFound)
        ));
        // Staging files carry the final name.
        assert!(fs::read_dir(&root).unwrap().all(|entry| !entry
            .unwrap()
            .file_name()
            .to_string_lossy()
            .contains("cloning")));
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn a_local_clone_holds_the_source_contents_and_stays_sparse() {
        let root = test_root("clone");
        let provider =
            LocalBlockProvider::open(&root, "host-a", 64 * MIN_BLOCK_VOLUME_BYTES).unwrap();
        let size = 32 * MIN_BLOCK_VOLUME_BYTES;
        let (source, target) = (Uuid::new_v4(), Uuid::new_v4());
        provider.create(BackingName::legacy(source), size).unwrap();
        {
            let mut file = OpenOptions::new()
                .write(true)
                .open(provider.path(BackingName::legacy(source)))
                .unwrap();
            file.seek(SeekFrom::Start(5)).unwrap();
            file.write_all(b"head").unwrap();
            file.seek(SeekFrom::Start(size - 4)).unwrap();
            file.write_all(b"tail").unwrap();
        }
        let cloned = provider
            .clone_volume(
                BackingName::legacy(source),
                BackingName::legacy(target),
                size,
            )
            .unwrap();
        assert_eq!((cloned.volume_id, cloned.size_bytes), (target, size));
        let mut copy = Vec::new();
        File::open(provider.path(BackingName::legacy(target)))
            .unwrap()
            .read_to_end(&mut copy)
            .unwrap();
        assert_eq!(copy.len() as u64, size);
        assert_eq!(&copy[5..9], b"head");
        assert_eq!(&copy[copy.len() - 4..], b"tail");
        assert!(copy[9..copy.len() - 4].iter().all(|byte| *byte == 0));
        let metadata = fs::metadata(provider.path(BackingName::legacy(target))).unwrap();
        assert!(metadata.blocks() * 512 < size / 2, "the clone is sparse");
        assert_eq!(metadata.mode() & 0o777, 0o600);
        // A replay finds the clone; a clone of a missing volume fails cleanly.
        provider
            .clone_volume(
                BackingName::legacy(source),
                BackingName::legacy(target),
                size,
            )
            .unwrap();
        assert!(matches!(
            provider.clone_volume(
                BackingName::legacy(Uuid::new_v4()),
                BackingName::legacy(Uuid::new_v4()),
                size
            ),
            Err(VolumeError::NotFound)
        ));
        assert!(fs::read_dir(&root).unwrap().all(|entry| !entry
            .unwrap()
            .file_name()
            .to_string_lossy()
            .contains(".cloning")));
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn concurrent_copies_into_one_destination_publish_one_complete_copy() {
        let root = test_root("clone-race");
        let provider =
            LocalBlockProvider::open(&root, "host-a", 64 * MIN_BLOCK_VOLUME_BYTES).unwrap();
        let size = 16 * MIN_BLOCK_VOLUME_BYTES;
        let (source, target) = (Uuid::new_v4(), Uuid::new_v4());
        provider.create(BackingName::legacy(source), size).unwrap();
        {
            let mut file = OpenOptions::new()
                .write(true)
                .open(provider.path(BackingName::legacy(source)))
                .unwrap();
            for block in 0..16u64 {
                file.seek(SeekFrom::Start(block * MIN_BLOCK_VOLUME_BYTES))
                    .unwrap();
                file.write_all(&[block as u8 + 1; 4096]).unwrap();
            }
        }
        let results = std::thread::scope(|scope| {
            let workers = (0..6)
                .map(|_| {
                    scope.spawn(|| {
                        provider.clone_volume(
                            BackingName::legacy(source),
                            BackingName::legacy(target),
                            size,
                        )
                    })
                })
                .collect::<Vec<_>>();
            workers
                .into_iter()
                .map(|worker| worker.join().unwrap())
                .collect::<Vec<_>>()
        });
        assert!(results.iter().all(Result::is_ok), "{results:?}");
        let mut copy = Vec::new();
        File::open(provider.path(BackingName::legacy(target)))
            .unwrap()
            .read_to_end(&mut copy)
            .unwrap();
        for block in 0..16u64 {
            let at = (block * MIN_BLOCK_VOLUME_BYTES) as usize;
            assert!(
                copy[at..at + 4096]
                    .iter()
                    .all(|byte| *byte == block as u8 + 1),
                "block {block}"
            );
        }
        assert!(fs::read_dir(&root).unwrap().all(|entry| !entry
            .unwrap()
            .file_name()
            .to_string_lossy()
            .contains(".cloning")));
        fs::remove_dir_all(root).unwrap();
    }

    /// Older kernels report success for a reflink a full disk ended halfway.
    #[test]
    fn a_reflink_that_ended_halfway_is_no_copy_of_a_volume() {
        let root = test_root("short-reflink");
        let size = MIN_BLOCK_VOLUME_BYTES;
        let provider = LocalBlockProvider::open(&root, "a", 8 * size).unwrap();
        let name = || BackingName::legacy(Uuid::new_v4());
        let (source, current) = (name(), name());
        provider.create(source, size).unwrap();
        provider.create(current, size).unwrap();
        let before = vec![7u8; size as usize];
        fs::write(provider.path(current), &before).unwrap();
        let names = || {
            let mut names = fs::read_dir(&root)
                .unwrap()
                .map(|entry| entry.unwrap().file_name())
                .collect::<Vec<_>>();
            names.sort();
            names
        };
        let existing = names();
        let copies: [&dyn Fn() -> Result<(), VolumeError>; 3] = [
            &|| provider.clone_volume(source, name(), size).map(|_| ()),
            &|| provider.checkpoint_volume(source, name(), size).map(|_| ()),
            &|| provider.rollback(source, current, size),
        ];
        for copy in copies {
            for bytes in [0, size / 2, size - 1] {
                TEST_REFLINK_ENDS_AFTER.with(|end| end.set(Some(bytes as usize)));
                let result = copy();
                TEST_REFLINK_ENDS_AFTER.with(|end| end.set(None));
                let error = result.unwrap_err();
                assert!(
                    matches!(&error, VolumeError::Io(io) if io.to_string().contains("the reflink ended after")),
                    "{error:?}"
                );
                assert_eq!(names(), existing);
                assert!(fs::read(provider.path(current)).unwrap() == before);
            }
        }
        TEST_REFLINK_ENDS_AFTER.with(|end| end.set(Some(size as usize)));
        provider.rollback(source, current, size).unwrap();
        TEST_REFLINK_ENDS_AFTER.with(|end| end.set(None));
        assert!(fs::read(provider.path(current)).unwrap() == vec![0; size as usize]);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn writer_descriptor_fences_delete_rollback_and_concurrent_attach() {
        let root = test_root("rollback");
        let size = MIN_BLOCK_VOLUME_BYTES;
        let provider = LocalBlockProvider::open(&root, "a", size).unwrap();
        let id = Uuid::new_v4();
        let checkpoint = Uuid::new_v4();
        provider.create(BackingName::legacy(id), size).unwrap();
        provider
            .clone_volume(
                BackingName::legacy(id),
                BackingName::legacy(checkpoint),
                size,
            )
            .unwrap();
        let writer = provider
            .prepare(BackingName::legacy(id), size, AccessMode::ReadWriteOnce, 1)
            .unwrap();
        let mut inherited = writer.file.try_clone().unwrap();
        drop(writer);
        inherited.write_all(b"later").unwrap();
        inherited.sync_all().unwrap();
        assert!(matches!(
            provider.clone_volume(
                BackingName::legacy(id),
                BackingName::legacy(Uuid::new_v4()),
                size
            ),
            Err(VolumeError::Busy)
        ));
        for mode in [AccessMode::ReadOnlyMany, AccessMode::ReadWriteOnce] {
            assert!(matches!(
                provider.prepare(BackingName::legacy(id), size, mode, 1),
                Err(VolumeError::Busy)
            ));
        }
        assert!(matches!(
            provider.delete(BackingName::legacy(id)),
            Err(VolumeError::Busy)
        ));
        assert!(matches!(
            provider.rollback(
                BackingName::legacy(checkpoint),
                BackingName::legacy(id),
                size
            ),
            Err(VolumeError::Busy)
        ));
        drop(inherited);
        provider
            .rollback(
                BackingName::legacy(checkpoint),
                BackingName::legacy(id),
                size,
            )
            .unwrap();
        assert_eq!(
            fs::read(provider.path(BackingName::legacy(id))).unwrap(),
            vec![0; size as usize]
        );
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn local_block_is_idempotent_private_sparse_and_durable() {
        let root = test_root("create");
        let provider = LocalBlockProvider::open(&root, "host-a", 8 * MIN_BLOCK_VOLUME_BYTES)
            .expect("provider");
        let id = Uuid::new_v4();
        let size = 4 * MIN_BLOCK_VOLUME_BYTES;
        let first = provider
            .create(BackingName::legacy(id), size)
            .expect("create");
        let replay = provider
            .create(BackingName::legacy(id), size)
            .expect("idempotent replay");
        assert_eq!(first, replay);
        assert_eq!(first.constraint.host_id.as_deref(), Some("host-a"));
        let metadata = fs::metadata(provider.path(BackingName::legacy(id))).unwrap();
        assert_eq!(metadata.len(), size);
        assert_eq!(metadata.mode() & 0o777, 0o600);

        let mut attachment = provider
            .prepare(BackingName::legacy(id), size, AccessMode::ReadWriteOnce, 7)
            .expect("prepare");
        attachment.file.write_all(b"durable-data").unwrap();
        attachment.file.sync_all().unwrap();
        attachment.file.seek(SeekFrom::Start(0)).unwrap();
        let mut bytes = vec![0; 12];
        attachment.file.read_exact(&mut bytes).unwrap();
        assert_eq!(&bytes, b"durable-data");
        assert!(!format!("{attachment:?}").contains(root.to_str().unwrap()));

        drop(attachment);
        provider.delete(BackingName::legacy(id)).expect("delete");
        assert!(!provider.path(BackingName::legacy(id)).exists());
        fs::remove_dir(root).unwrap();
    }

    #[test]
    fn local_block_rejects_wrong_size_rw_many_and_zero_generation() {
        let root = test_root("modes");
        let provider = LocalBlockProvider::open(&root, "host-a", 8 * MIN_BLOCK_VOLUME_BYTES)
            .expect("provider");
        let id = Uuid::new_v4();
        provider
            .create(BackingName::legacy(id), MIN_BLOCK_VOLUME_BYTES)
            .unwrap();
        assert!(matches!(
            provider.create(BackingName::legacy(id), 2 * MIN_BLOCK_VOLUME_BYTES),
            Err(VolumeError::Conflict)
        ));
        assert!(matches!(
            provider.prepare(
                BackingName::legacy(id),
                MIN_BLOCK_VOLUME_BYTES,
                AccessMode::ReadWriteMany,
                1
            ),
            Err(VolumeError::Invalid(_))
        ));
        assert!(matches!(
            provider.prepare(
                BackingName::legacy(id),
                MIN_BLOCK_VOLUME_BYTES,
                AccessMode::ReadWriteOnce,
                0
            ),
            Err(VolumeError::Invalid(_))
        ));
        provider.delete(BackingName::legacy(id)).unwrap();
        fs::remove_dir(root).unwrap();
    }

    #[test]
    fn local_block_rejects_symlink_and_hardlink_substitution() {
        let root = test_root("links");
        let provider = LocalBlockProvider::open(&root, "host-a", 8 * MIN_BLOCK_VOLUME_BYTES)
            .expect("provider");
        let symlink_id = Uuid::new_v4();
        let outside = root
            .parent()
            .unwrap()
            .join(format!("outside-{}", Uuid::new_v4()));
        fs::write(&outside, vec![0; MIN_BLOCK_VOLUME_BYTES as usize]).unwrap();
        fs::set_permissions(&outside, fs::Permissions::from_mode(0o600)).unwrap();
        symlink(&outside, provider.path(BackingName::legacy(symlink_id))).unwrap();
        assert!(matches!(
            provider.prepare(
                BackingName::legacy(symlink_id),
                MIN_BLOCK_VOLUME_BYTES,
                AccessMode::ReadOnlyMany,
                1
            ),
            Err(VolumeError::UnsafeObject)
        ));
        fs::remove_file(provider.path(BackingName::legacy(symlink_id))).unwrap();

        let hardlink_id = Uuid::new_v4();
        fs::hard_link(&outside, provider.path(BackingName::legacy(hardlink_id))).unwrap();
        assert!(matches!(
            provider.prepare(
                BackingName::legacy(hardlink_id),
                MIN_BLOCK_VOLUME_BYTES,
                AccessMode::ReadOnlyMany,
                1
            ),
            Err(VolumeError::UnsafeObject)
        ));
        fs::remove_file(provider.path(BackingName::legacy(hardlink_id))).unwrap();
        fs::remove_file(outside).unwrap();
        fs::remove_dir(root).unwrap();
    }

    #[test]
    fn provider_requires_a_private_owned_root() {
        let root = test_root("root-mode");
        fs::set_permissions(&root, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(matches!(
            LocalBlockProvider::open(&root, "host-a", MIN_BLOCK_VOLUME_BYTES),
            Err(VolumeError::UnsafeObject)
        ));
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        fs::remove_dir(root).unwrap();
    }
}
