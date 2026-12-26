//! What taritd has verified, kept while its process restarts.
//!
//! taritd reads an image, a kernel or the disk of a snapshot in full before it
//! uses the file for the first time, and again only when the file changes. It
//! forgot that with its process, so the first starts after a crash or an
//! upgrade waited until the same bytes had been read again.
//!
//! The record does not say that a file is good. It says which digest this very
//! file (device, inode, size, mtime, ctime) had, and it is used under the same
//! rule as what this process found out itself: every use compares the file
//! with it first, and the digest with the one that is expected. So a record
//! that is missing, damaged, not taritd's own, or of a file that is different
//! by now has one effect: the file is read, as without a record. Nothing here
//! can make a start fail.
//!
//! It holds for one boot of the machine. After a power failure a file can have
//! lost bytes that its times say it has.

use crate::image::FileIdentity;
use anyhow::{bail, ensure, Context, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::{mpsc, Arc, Mutex, OnceLock, PoisonError};
use std::time::Duration;

/// A taritd that does not know the version of a record ignores it.
const VERSION: u32 = 1;
const MAX_FILES: usize = 1280;
const MAX_BYTES: u64 = 8 * 1024 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Kind {
    /// The digest is that of the file's bytes.
    File,
    /// The digest is that of the integrity manifest the file's bytes matched.
    SnapshotDisk,
}

/// What was verified of which file, by device and inode.
type Key = (Kind, (u64, u64));

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Entry {
    pub(crate) kind: Kind,
    pub(crate) path: PathBuf,
    pub(crate) identity: FileIdentity,
    pub(crate) digest: String,
}

impl Entry {
    fn key(&self) -> Key {
        (self.kind, self.identity.inode())
    }

    /// Whether the file is still there as it was.
    fn holds(&self) -> bool {
        std::fs::symlink_metadata(&self.path).is_ok_and(|metadata| {
            metadata.file_type().is_file() && FileIdentity::of(&metadata) == self.identity
        })
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Document {
    version: u32,
    boot_id: String,
    files: Vec<Entry>,
    /// Of the rest. Against damage only: who can write the record can write this.
    checksum: String,
}

impl Document {
    fn new(boot_id: String, files: Vec<Entry>) -> Result<Self> {
        Ok(Self {
            version: VERSION,
            checksum: Self::checksum(&boot_id, &files)?,
            boot_id,
            files,
        })
    }

    fn checksum(boot_id: &str, files: &[Entry]) -> Result<String> {
        let bytes = serde_json::to_vec(&(VERSION, boot_id, files))?;
        Ok(format!("sha256:{:x}", Sha256::digest(bytes)))
    }
}

struct Record {
    path: PathBuf,
    boot_id: String,
    files: Mutex<BTreeMap<Key, Entry>>,
}

/// Set by the daemon only. The command line verifies files too, but keeps
/// nothing: it would overwrite what the daemon has.
static DAEMON: OnceLock<(Arc<Record>, mpsc::SyncSender<()>)> = OnceLock::new();

/// Next to the node's database, which needs the same protection.
pub(crate) fn path_beside(database: &Path) -> PathBuf {
    let mut name = database.as_os_str().to_owned();
    name.push(".verified.json");
    name.into()
}

/// This boot of the machine. `None` where the kernel does not tell.
pub(crate) fn boot_id() -> Option<String> {
    let id = std::fs::read_to_string("/proc/sys/kernel/random/boot_id").ok()?;
    let id = id.trim();
    (!id.is_empty()).then(|| id.to_string())
}

/// Return what an earlier taritd of this boot has verified and is unchanged,
/// and keep the record from now on. For the daemon, once.
pub(crate) fn start(path: PathBuf, boot_id: String) -> Vec<Entry> {
    let files = match load(&path, &boot_id, effective_uid()) {
        Ok(files) => files,
        Err(error) => {
            tracing::info!(path = %path.display(), error = %format!("{error:#}"),
                "no usable record of verified files; they are read again");
            Vec::new()
        }
    };
    let record = Arc::new(Record {
        path,
        boot_id,
        files: Mutex::new(files.iter().map(|e| (e.key(), e.clone())).collect()),
    });
    // Written by a thread of its own, so that no start waits for it.
    let (changed, changes) = mpsc::sync_channel(1);
    let writer = Arc::clone(&record);
    let spawned = std::thread::Builder::new()
        .name("verified-files".into())
        .spawn(move || {
            while changes.recv().is_ok() {
                if let Err(error) = writer.save() {
                    tracing::warn!(path = %writer.path.display(), error = %format!("{error:#}"),
                        "verified files are not recorded; they are read again after a restart of taritd");
                }
            }
        });
    if spawned.is_ok() {
        let _ = DAEMON.set((record, changed));
    }
    files
}

/// Record a file that was read to its end and did not change meanwhile.
pub(crate) fn remember(kind: Kind, path: &Path, identity: FileIdentity, digest: &str) {
    // Such a path cannot be written down.
    if let (Some((record, changed)), Some(_)) = (DAEMON.get(), path.to_str()) {
        record.add(Entry {
            kind,
            path: path.to_path_buf(),
            identity,
            digest: digest.to_string(),
        });
        // Full: the writer has yet to take a change up, and takes this one with it.
        let _ = changed.try_send(());
    }
}

impl Record {
    fn add(&self, entry: Entry) {
        let mut files = self.files.lock().unwrap_or_else(PoisonError::into_inner);
        files.insert(entry.key(), entry);
    }

    fn save(&self) -> Result<()> {
        let known: Vec<Entry> = {
            let files = self.files.lock().unwrap_or_else(PoisonError::into_inner);
            files.values().cloned().collect()
        };
        // Looked at without the lock, which a start may need.
        let (mut files, gone): (Vec<_>, Vec<_>) = known.into_iter().partition(Entry::holds);
        files.truncate(MAX_FILES);
        {
            let mut known = self.files.lock().unwrap_or_else(PoisonError::into_inner);
            for entry in gone {
                if known.get(&entry.key()) == Some(&entry) {
                    known.remove(&entry.key());
                }
            }
            while known.len() > MAX_FILES {
                known.pop_last();
            }
        }
        let document = Document::new(self.boot_id.clone(), files)?;
        check_folder(&self.path, effective_uid())?;
        let mut unfinished = self.path.as_os_str().to_owned();
        unfinished.push(".new");
        let unfinished = PathBuf::from(unfinished);
        match std::fs::remove_file(&unfinished) {
            Err(error) if error.kind() != std::io::ErrorKind::NotFound => {
                return Err(error).with_context(|| format!("remove {}", unfinished.display()))
            }
            _ => {}
        }
        // Not synced: after a crash of the machine it would not be used anyway.
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&unfinished)
            .and_then(|mut file| file.write_all(&serde_json::to_vec(&document)?))
            .and_then(|()| std::fs::rename(&unfinished, &self.path))
            .with_context(|| format!("write {}", self.path.display()))
    }
}

/// The entries that can be used: none unless the record is taritd's own, whole
/// and of this boot, and of those only the ones whose file is unchanged.
fn load(path: &Path, boot_id: &str, owner: u32) -> Result<Vec<Entry>> {
    check_folder(path, owner)?;
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(path)?;
    let metadata = file.metadata()?;
    ensure!(metadata.file_type().is_file(), "not a regular file");
    ensure!(
        metadata.uid() == owner && metadata.nlink() == 1 && metadata.mode() & 0o7777 == 0o600,
        "not a file that only taritd can write"
    );
    let mut bytes = Vec::new();
    file.take(MAX_BYTES + 1).read_to_end(&mut bytes)?;
    ensure!(bytes.len() as u64 <= MAX_BYTES, "too large");
    // Read before the rest is: another version may have other fields.
    let version = serde_json::from_slice::<serde_json::Value>(&bytes)?["version"].clone();
    if version != VERSION {
        bail!("written by another version of taritd ({version})");
    }
    let document: Document = serde_json::from_slice(&bytes)?;
    ensure!(
        document.checksum == Document::checksum(&document.boot_id, &document.files)?,
        "damaged"
    );
    ensure!(document.boot_id == boot_id, "from another boot");
    ensure!(document.files.len() <= MAX_FILES, "too many files");
    let mut files = document.files;
    files.retain(Entry::holds);
    Ok(files)
}

/// Nobody but taritd may put a file into the folder in place of the record.
fn check_folder(path: &Path, owner: u32) -> Result<()> {
    let folder = path
        .parent()
        .filter(|folder| !folder.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let metadata = std::fs::metadata(folder)?;
    ensure!(
        metadata.is_dir() && metadata.uid() == owner && metadata.mode() & 0o022 == 0,
        "{} is not a folder that only taritd can write",
        folder.display()
    );
    Ok(())
}

fn effective_uid() -> u32 {
    // SAFETY: geteuid has no preconditions and cannot fail.
    unsafe { libc::geteuid() }
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct Settings {
    /// Keep the record. Env TARIT_KEEP_VERIFIED_FILES.
    pub(crate) keep: bool,
    /// How long [`BackgroundReading`] waits in all, zero for never. Env
    /// TARIT_DIGEST_PREWARM_MAX_WAIT_SECS.
    pub(crate) max_wait: Duration,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            keep: true,
            max_wait: Duration::from_secs(600),
        }
    }
}

type Condition = Box<dyn Fn() -> bool + Send + Sync>;

/// For what reads files before anybody waits for them. On a disk that is kept
/// busy, a VM that is being restored gets its memory too slowly to answer in
/// time, so the reading waits while VMs are `starting`. For a limited time in
/// all: a node that is never quiet gets its files read too.
pub(crate) struct BackgroundReading {
    starting: Condition,
    stopping: Condition,
    left: Mutex<Duration>,
}

impl BackgroundReading {
    pub(crate) fn new(
        max_wait: Duration,
        starting: impl Fn() -> bool + Send + Sync + 'static,
        stopping: impl Fn() -> bool + Send + Sync + 'static,
    ) -> Arc<Self> {
        Arc::new(Self {
            starting: Box::new(starting),
            stopping: Box::new(stopping),
            left: Mutex::new(max_wait),
        })
    }

    /// Called before each step of the reading, on a thread that may block. An
    /// error ends the reading: taritd does not end before that thread does.
    pub(crate) fn step(&self) -> Result<()> {
        const LOOK_AGAIN: Duration = Duration::from_millis(50);
        while (self.starting)() && !(self.stopping)() {
            let wait = {
                let mut left = self.left.lock().unwrap_or_else(PoisonError::into_inner);
                let wait = LOOK_AGAIN.min(*left);
                *left -= wait;
                wait
            };
            if wait.is_zero() {
                break;
            }
            std::thread::sleep(wait);
        }
        ensure!(!(self.stopping)(), "taritd is stopping");
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    const BOOT: &str = "3f0c6a52-0000-4000-8000-000000000001";

    struct Folder(PathBuf);

    impl Folder {
        fn new() -> Self {
            let path =
                std::env::temp_dir().join(format!("tarit-verified-{}", uuid::Uuid::new_v4()));
            std::fs::create_dir(&path).unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
            Self(path)
        }

        fn record(&self) -> PathBuf {
            path_beside(&self.0.join("node.db"))
        }

        fn entry(&self, name: &str) -> Entry {
            let path = self.0.join(name);
            std::fs::write(&path, name).unwrap();
            let identity = FileIdentity::of(&std::fs::metadata(&path).unwrap());
            Entry {
                kind: Kind::File,
                path,
                identity,
                digest: format!("sha256:{}", "ab".repeat(32)),
            }
        }

        fn save(&self, files: &[Entry]) {
            let files = files.iter().map(|e| (e.key(), e.clone())).collect();
            Record {
                path: self.record(),
                boot_id: BOOT.into(),
                files: Mutex::new(files),
            }
            .save()
            .unwrap();
        }

        fn load(&self) -> Result<Vec<Entry>> {
            load(&self.record(), BOOT, effective_uid())
        }
    }

    impl Drop for Folder {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn what_one_process_writes_the_next_one_reads() {
        let folder = Folder::new();
        let files = [folder.entry("a"), folder.entry("b")];
        folder.save(&files);
        folder.save(&files); // over the first
        let mut read = folder.load().unwrap();
        read.sort_by_key(|entry| entry.path.clone());
        assert_eq!(read, files);
        let mode = std::fs::metadata(folder.record()).unwrap().mode();
        assert_eq!(mode & 0o7777, 0o600);
        assert!(!folder.0.join("node.db.verified.json.new").exists());
    }

    #[test]
    fn files_that_changed_or_went_are_dropped_when_read_and_when_written() {
        let folder = Folder::new();
        let names = ["kept", "rewritten", "replaced", "removed", "a link"];
        let files = names.map(|name| folder.entry(name));
        folder.save(&files);
        std::thread::sleep(Duration::from_millis(20));
        // The same size, and the old mtime put back.
        let modified = std::fs::metadata(&files[1].path)
            .unwrap()
            .modified()
            .unwrap();
        std::fs::write(&files[1].path, "REWRITTEN").unwrap();
        let file = std::fs::File::options()
            .write(true)
            .open(&files[1].path)
            .unwrap();
        file.set_modified(modified).unwrap();
        std::fs::copy(&files[2].path, folder.0.join("copy")).unwrap();
        std::fs::rename(folder.0.join("copy"), &files[2].path).unwrap();
        std::fs::remove_file(&files[3].path).unwrap();
        std::fs::rename(&files[4].path, folder.0.join("elsewhere")).unwrap();
        std::os::unix::fs::symlink(folder.0.join("elsewhere"), &files[4].path).unwrap();

        assert_eq!(folder.load().unwrap(), files[..1]);
        folder.save(&files);
        let text = std::fs::read_to_string(folder.record()).unwrap();
        let document: Document = serde_json::from_str(&text).unwrap();
        assert_eq!(document.files, files[..1]);
    }

    #[test]
    fn a_record_that_is_not_whole_is_not_used() {
        let folder = Folder::new();
        folder.save(&[folder.entry("a")]);
        let whole = std::fs::read(folder.record()).unwrap();
        for length in 0..whole.len() {
            std::fs::write(folder.record(), &whole[..length]).unwrap();
            assert!(folder.load().is_err(), "{length} bytes");
        }
        let text = String::from_utf8(whole).unwrap();
        for (from, to) in [
            ("\"version\":1", "\"version\":0"),
            ("\"version\":1", "\"version\":2"),
            ("\"version\":1", "\"version\":\"1\""),
            ("\"version\":1", "\"version\":1,\"more\":true"),
            ("\"ino\":", "\"ino\":-"),
            ("\"digest\":", "\"note\":\"\",\"digest\":"),
            ("\"kind\":\"file\"", "\"kind\":\"else\""),
            (BOOT, "3f0c6a52-0000-4000-8000-000000000002"),
            ("sha256:abab", "sha256:abac"),
        ] {
            assert!(text.contains(from), "{from}");
            std::fs::write(folder.record(), text.replacen(from, to, 1)).unwrap();
            assert!(folder.load().is_err(), "{to}");
        }
        std::fs::write(
            folder.record(),
            [b" ".repeat(MAX_BYTES as usize), text.clone().into()].concat(),
        )
        .unwrap();
        assert!(folder.load().unwrap_err().to_string().contains("too large"));
        std::fs::write(folder.record(), &text).unwrap();
        assert_eq!(folder.load().unwrap().len(), 1);
    }

    #[test]
    fn a_record_of_another_boot_is_not_used() {
        let folder = Folder::new();
        folder.save(&[folder.entry("a")]);
        assert_eq!(folder.load().unwrap().len(), 1);
        let error = load(&folder.record(), "another", effective_uid()).unwrap_err();
        assert!(error.to_string().contains("another boot"));
    }

    #[test]
    fn a_record_somebody_else_could_have_written_is_not_used() {
        let folder = Folder::new();
        assert!(folder.load().is_err()); // there is none
        folder.save(&[folder.entry("a")]);
        assert!(load(&folder.record(), BOOT, effective_uid() + 1).is_err());
        let mode = |path: &Path, mode| {
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
        };
        for other in [0o644, 0o640, 0o620, 0o602, 0o700, 0o400] {
            mode(&folder.record(), other);
            assert!(folder.load().is_err(), "{other:o}");
        }
        mode(&folder.record(), 0o600);
        for other in [0o775, 0o757, 0o1777] {
            mode(&folder.0, other);
            assert!(folder.load().is_err(), "folder {other:o}");
        }
        mode(&folder.0, 0o755);
        assert_eq!(folder.load().unwrap().len(), 1);

        let elsewhere = folder.0.join("elsewhere");
        std::fs::hard_link(folder.record(), &elsewhere).unwrap();
        assert!(folder.load().is_err());
        std::fs::remove_file(folder.record()).unwrap();
        std::os::unix::fs::symlink(&elsewhere, folder.record()).unwrap();
        assert!(folder.load().is_err());
        std::fs::remove_file(folder.record()).unwrap();
        std::fs::create_dir(folder.record()).unwrap();
        assert!(folder.load().is_err());
    }

    #[test]
    fn nothing_is_written_where_somebody_else_can_write() {
        let folder = Folder::new();
        let record = Record {
            path: folder.record(),
            boot_id: BOOT.into(),
            files: Mutex::default(),
        };
        std::fs::set_permissions(&folder.0, std::fs::Permissions::from_mode(0o777)).unwrap();
        assert!(record.save().is_err());
        assert!(!folder.record().exists());
        std::fs::set_permissions(&folder.0, std::fs::Permissions::from_mode(0o755)).unwrap();
        // A link left in the way is not followed.
        let target = folder.0.join("target");
        std::fs::write(&target, "untouched").unwrap();
        std::os::unix::fs::symlink(&target, folder.0.join("node.db.verified.json.new")).unwrap();
        record.save().unwrap();
        assert_eq!(std::fs::read(&target).unwrap(), b"untouched");
        assert!(folder.load().unwrap().is_empty());
    }

    #[test]
    fn the_record_is_bounded() {
        let folder = Folder::new();
        let files: Vec<_> = (0..MAX_FILES + 5)
            .map(|n| folder.entry(&n.to_string()))
            .collect();
        folder.save(&files);
        assert_eq!(folder.load().unwrap().len(), MAX_FILES);
        assert!(std::fs::metadata(folder.record()).unwrap().len() < MAX_BYTES / 4);
    }

    /// The only test that starts the daemon's record: a process has one.
    #[test]
    fn what_the_daemon_verifies_is_there_after_its_restart() {
        let folder = Folder::new();
        let file = folder.entry("image.ext4");
        std::thread::sleep(Duration::from_millis(3100)); // settled
        assert!(start(folder.record(), BOOT.into()).is_empty());
        let digest = crate::image::sha256_regular_file(&file.path).unwrap();
        let expected = Entry { digest, ..file };
        let end = std::time::Instant::now() + Duration::from_secs(20);
        // Other tests of this process verify files too.
        while !folder.load().is_ok_and(|files| files.contains(&expected)) {
            assert!(std::time::Instant::now() < end, "not recorded");
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    #[test]
    fn reading_in_the_background_waits_for_a_limited_time_and_ends_with_taritd() {
        let left = |reading: &BackgroundReading| *reading.left.lock().unwrap();
        let started = std::time::Instant::now();
        let always = BackgroundReading::new(Duration::from_millis(220), || true, || false);
        always.step().unwrap();
        assert!(started.elapsed() >= Duration::from_millis(220));
        assert!(left(&always).is_zero());
        always.step().unwrap(); // spent: no more waiting

        let quiet = BackgroundReading::new(Duration::from_secs(60), || false, || false);
        quiet.step().unwrap();
        assert_eq!(left(&quiet), Duration::from_secs(60));

        let ending = BackgroundReading::new(Duration::from_secs(60), || true, || true);
        assert!(ending.step().is_err());
        assert_eq!(left(&ending), Duration::from_secs(60));
    }
}
