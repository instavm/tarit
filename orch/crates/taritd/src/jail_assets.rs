//! Read-only boot files that jailed VMMs share.
//!
//! A jailed VMM reaches only files below its own root, so the kernel and the
//! disk image have to be there. Copying them for every VM made that copy most
//! of the time a pool VM took to start, and gave each VM its own share of disk
//! and page cache for bytes that are the same in all of them. Instead taritd
//! keeps one copy per source next to the jails and hard-links it into each.
//!
//! The copy belongs to taritd and nobody may write it, so a VMM can read its
//! link and remove it, but not change what other jails see. The VMM binary is
//! not linked: every jail gets its own, made from the shared copy.
//!
//! A VMM must not map such a file as guest memory: guests of different tenants
//! would then share physical pages. The memory image of a snapshot may come
//! from here only if the VMM reads it into memory of its own.

use std::collections::HashMap;
use std::fs::{File, OpenOptions, Permissions};
use std::io;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use uuid::Uuid;

use crate::image::FileIdentity;

const SHARED_DIR: &str = ".tarit-shared";

pub(crate) struct JailAssets {
    dir: PathBuf,
    /// One slot per version of a source file. A slot is locked while its copy
    /// is written, so concurrent launches wait for that copy.
    slots: Mutex<HashMap<FileIdentity, Arc<Mutex<Slot>>>>,
}

#[derive(Default)]
struct Slot {
    staged: Option<PathBuf>,
    /// When a sweep first saw the copy without a jail that links it.
    unused_since: Option<Instant>,
}

impl JailAssets {
    /// Copies left by an earlier taritd are dropped: they are not synced, so
    /// after a crash of the host they may be incomplete. Jails that are still
    /// in use keep their own links.
    pub(crate) fn open(jail_base: &Path) -> io::Result<Self> {
        let dir = jail_base.join(SHARED_DIR);
        match std::fs::symlink_metadata(&dir) {
            Ok(metadata) if metadata.is_dir() => std::fs::remove_dir_all(&dir)?,
            Ok(_) => std::fs::remove_file(&dir)?,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
        std::fs::create_dir(&dir)?;
        std::fs::set_permissions(&dir, Permissions::from_mode(0o700))?;
        Ok(Self {
            dir,
            slots: Mutex::default(),
        })
    }

    /// Link the shared copy of `source` at `destination`, first making the copy
    /// with `copy` if there is none. Returns false if this source cannot be
    /// shared now; the caller then needs a private copy. `immutable` says that
    /// taritd wrote the source and never changes it.
    pub(crate) fn link<E: From<io::Error>>(
        &self,
        source: &Path,
        destination: &Path,
        immutable: bool,
        copy: impl FnOnce(&File, &File, u64) -> Result<(), E>,
    ) -> Result<bool, E> {
        let linked = self.with_copy(source, immutable, copy, |staged| {
            std::fs::hard_link(staged, destination)
        })?;
        Ok(linked.is_some())
    }

    /// Open the shared copy of `source` under the same conditions as `link`.
    /// It is known to be complete, so a copy made from it needs no check.
    pub(crate) fn open_copy<E: From<io::Error>>(
        &self,
        source: &Path,
        copy: impl FnOnce(&File, &File, u64) -> Result<(), E>,
    ) -> Result<Option<File>, E> {
        self.with_copy(source, false, copy, |staged| File::open(staged))
    }

    fn with_copy<T, E: From<io::Error>>(
        &self,
        source: &Path,
        immutable: bool,
        copy: impl FnOnce(&File, &File, u64) -> Result<(), E>,
        use_copy: impl Fn(&Path) -> io::Result<T>,
    ) -> Result<Option<T>, E> {
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
            .open(source)?;
        let metadata = file.metadata()?;
        let identity = FileIdentity::of(&metadata);
        // The identity of a file changed a moment ago can also be that of its
        // next version.
        if !metadata.is_file() || !(immutable || identity.settled()) {
            return Ok(None);
        }
        let slot = Arc::clone(
            self.slots
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .entry(identity)
                .or_default(),
        );
        let mut slot = slot.lock().unwrap_or_else(PoisonError::into_inner);
        slot.unused_since = None;
        if let Some(staged) = &slot.staged {
            match use_copy(staged) {
                Ok(used) => return Ok(Some(used)),
                // Something else removed the copy: make another.
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                // Such as the file system's limit of links to one file.
                Err(_) => return Ok(None),
            }
        }
        slot.staged = None;
        let staged = self.dir.join(Uuid::new_v4().to_string());
        let made = Self::copy(&file, &staged, metadata.len(), copy).and_then(|()| {
            let unchanged = FileIdentity::of(&file.metadata()?) == identity;
            Ok(unchanged.then(|| use_copy(&staged).ok()).flatten())
        });
        if let Ok(Some(_)) = made {
            slot.staged = Some(staged);
        } else {
            let _ = std::fs::remove_file(&staged);
        }
        made
    }

    fn copy<E: From<io::Error>>(
        source: &File,
        staged: &Path,
        length: u64,
        copy: impl FnOnce(&File, &File, u64) -> Result<(), E>,
    ) -> Result<(), E> {
        let destination = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(staged)?;
        copy(source, &destination, length)?;
        // Every jail has a user of its own, and each has to read this.
        destination.set_permissions(Permissions::from_mode(0o444))?;
        Ok(())
    }

    /// Remove the copies that no jail has linked, and none was made from, for
    /// `idle`.
    pub(crate) fn sweep(&self, idle: Duration) {
        let mut slots = self.slots.lock().unwrap_or_else(PoisonError::into_inner);
        slots.retain(|_, slot| {
            // Another holder is about to link this copy, or is writing it.
            let Some(slot) = Arc::get_mut(slot) else {
                return true;
            };
            let slot = slot.get_mut().unwrap_or_else(PoisonError::into_inner);
            let Some(staged) = &slot.staged else {
                return false;
            };
            if std::fs::symlink_metadata(staged).is_ok_and(|metadata| metadata.nlink() > 1) {
                slot.unused_since = None;
                return true;
            }
            if slot.unused_since.get_or_insert_with(Instant::now).elapsed() < idle {
                return true;
            }
            match std::fs::remove_file(staged) {
                Err(error) if error.kind() != io::ErrorKind::NotFound => {
                    tracing::warn!(path = %staged.display(), %error, "could not remove an unused jail file");
                    true
                }
                _ => false,
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct Base {
        root: PathBuf,
        assets: JailAssets,
        copies: AtomicUsize,
    }

    impl Base {
        fn new() -> Self {
            let root = std::env::current_dir()
                .unwrap()
                .join(format!("target/jail-assets-{}", Uuid::new_v4()));
            std::fs::create_dir_all(&root).unwrap();
            Self {
                assets: JailAssets::open(&root).unwrap(),
                root,
                copies: AtomicUsize::new(0),
            }
        }

        /// A source last changed long enough ago to be shared.
        fn source(&self, name: &str, contents: &[u8]) -> PathBuf {
            let path = self.root.join(name);
            std::fs::write(&path, contents).unwrap();
            self.settle(&path);
            path
        }

        fn settle(&self, path: &Path) {
            let identity = || FileIdentity::of(&std::fs::metadata(path).unwrap());
            while !identity().settled() {
                std::thread::sleep(Duration::from_millis(50));
            }
        }

        fn link(&self, source: &Path, name: &str) -> io::Result<bool> {
            self.assets.link(
                source,
                &self.root.join(name),
                false,
                |mut from, mut to, _| {
                    self.copies.fetch_add(1, Ordering::SeqCst);
                    io::copy(&mut from, &mut to).map(|_| ())
                },
            )
        }

        fn inode(&self, name: &str) -> u64 {
            std::fs::metadata(self.root.join(name)).unwrap().ino()
        }

        fn stored(&self) -> usize {
            std::fs::read_dir(self.root.join(SHARED_DIR))
                .unwrap()
                .count()
        }
    }

    impl Drop for Base {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.root);
        }
    }

    #[test]
    fn jails_share_one_copy_that_none_of_them_can_write() {
        let base = Base::new();
        let source = base.source("image", b"disk image");
        std::thread::scope(|scope| {
            for n in 0..8 {
                let (base, source) = (&base, &source);
                scope.spawn(move || assert!(base.link(source, &format!("jail-{n}")).unwrap()));
            }
        });
        assert_eq!(base.copies.load(Ordering::SeqCst), 1);
        let shared = std::fs::metadata(base.root.join("jail-0")).unwrap();
        assert_eq!(shared.mode() & 0o7777, 0o444);
        // SAFETY: geteuid has no preconditions.
        assert_eq!(shared.uid(), unsafe { libc::geteuid() });
        assert_ne!(shared.ino(), base.inode("image"));
        for n in 1..8 {
            assert_eq!(base.inode(&format!("jail-{n}")), shared.ino());
        }
        // A VMM that removes its link takes nothing from the others.
        std::fs::remove_file(base.root.join("jail-0")).unwrap();
        assert_eq!(
            std::fs::read(base.root.join("jail-1")).unwrap(),
            b"disk image"
        );
    }

    #[test]
    fn a_replaced_or_rewritten_source_is_never_served_from_the_old_copy() {
        let base = Base::new();
        let source = base.source("image", b"version 1");
        assert!(base.link(&source, "a").unwrap());
        // Written in place, with the same size: until the change is old enough
        // to be told from a later one, only a private copy will do.
        std::fs::write(&source, b"version 2").unwrap();
        assert!(!base.link(&source, "b").unwrap());
        assert!(!base.root.join("b").exists());
        base.settle(&source);
        assert!(base.link(&source, "b").unwrap());
        // Replaced by rename.
        let next = base.source("next", b"version 3");
        std::fs::rename(next, &source).unwrap();
        base.settle(&source);
        assert!(base.link(&source, "c").unwrap());
        for (jail, contents) in [("a", "version 1"), ("b", "version 2"), ("c", "version 3")] {
            assert_eq!(
                std::fs::read_to_string(base.root.join(jail)).unwrap(),
                contents
            );
        }
    }

    #[test]
    fn a_file_taritd_never_changes_is_shared_at_once() {
        let base = Base::new();
        let golden = base.root.join("golden.ram");
        std::fs::write(&golden, b"memory").unwrap();
        for jail in ["a", "b"] {
            assert!(base
                .assets
                .link(
                    &golden,
                    &base.root.join(jail),
                    true,
                    |mut from, mut to, _| { io::copy(&mut from, &mut to).map(|_| ()) }
                )
                .unwrap());
        }
        assert_eq!(base.inode("a"), base.inode("b"));
        assert_eq!(base.stored(), 1);
    }

    #[test]
    fn a_copy_that_is_opened_is_made_once_and_kept_while_it_is_used() {
        let base = Base::new();
        let source = base.source("vmm", b"program");
        let open = || {
            base.assets.open_copy(&source, |mut from, mut to, _| {
                base.copies.fetch_add(1, Ordering::SeqCst);
                io::copy(&mut from, &mut to).map(|_| ())
            })
        };
        for _ in 0..3 {
            let copy = open().unwrap().unwrap();
            assert_eq!(io::read_to_string(&copy).unwrap(), "program");
            assert_eq!(copy.metadata().unwrap().mode() & 0o7777, 0o444);
            base.assets.sweep(Duration::from_secs(600));
        }
        assert_eq!(base.copies.load(Ordering::SeqCst), 1);
        // One that was just replaced has to be checked by the caller.
        std::fs::write(&source, b"upgrade").unwrap();
        assert!(open().unwrap().is_none());
        base.settle(&source);
        assert_eq!(
            io::read_to_string(open().unwrap().unwrap()).unwrap(),
            "upgrade"
        );
        base.assets.sweep(Duration::ZERO);
        assert_eq!(base.stored(), 0);
    }

    #[test]
    fn a_failed_copy_leaves_nothing_and_the_next_launch_tries_again() {
        let base = Base::new();
        let source = base.source("image", b"disk image");
        let full = base
            .assets
            .link(
                &source,
                &base.root.join("a"),
                false,
                |_, mut to: &File, _| {
                    io::Write::write_all(&mut to, b"disk").unwrap();
                    Err(io::Error::from_raw_os_error(libc::ENOSPC))
                },
            )
            .unwrap_err();
        assert_eq!(full.raw_os_error(), Some(libc::ENOSPC));
        assert!(!base.root.join("a").exists());
        assert_eq!(base.stored(), 0);
        // A source that changes while it is read is not shared either.
        let changed = base
            .assets
            .link(&source, &base.root.join("a"), false, |_, _, _| {
                std::fs::write(&source, b"other image")
            })
            .unwrap();
        assert!(!changed);
        assert!(!base.root.join("a").exists());
        assert_eq!(base.stored(), 0);
        base.settle(&source);
        assert!(base.link(&source, "a").unwrap());
        assert_eq!(std::fs::read(base.root.join("a")).unwrap(), b"other image");
    }

    #[test]
    fn a_link_or_directory_as_source_is_refused() {
        let base = Base::new();
        let source = base.source("image", b"disk image");
        let link = base.root.join("link");
        std::os::unix::fs::symlink(&source, &link).unwrap();
        assert!(base.link(&link, "a").is_err());
        assert!(!base.link(&base.root.clone(), "a").unwrap());
        assert!(!base.root.join("a").exists());
    }

    #[test]
    fn only_a_copy_no_jail_has_linked_for_a_while_is_removed() {
        let base = Base::new();
        let source = base.source("image", b"disk image");
        assert!(base.link(&source, "a").unwrap());
        base.assets.sweep(Duration::ZERO);
        assert_eq!(base.stored(), 1);
        std::fs::remove_file(base.root.join("a")).unwrap();
        // The next VM of the class usually comes soon.
        base.assets.sweep(Duration::from_secs(600));
        assert_eq!(base.stored(), 1);
        assert!(base.link(&source, "b").unwrap());
        assert_eq!(base.copies.load(Ordering::SeqCst), 1);
        std::fs::remove_file(base.root.join("b")).unwrap();
        base.assets.sweep(Duration::ZERO);
        assert_eq!(base.stored(), 0);
        assert!(base.link(&source, "c").unwrap());
        assert_eq!(base.copies.load(Ordering::SeqCst), 2);
        // Lost behind taritd's back.
        for entry in std::fs::read_dir(base.root.join(SHARED_DIR)).unwrap() {
            std::fs::remove_file(entry.unwrap().path()).unwrap();
        }
        assert!(base.link(&source, "d").unwrap());
        assert_eq!(std::fs::read(base.root.join("d")).unwrap(), b"disk image");
    }

    #[test]
    fn a_restart_drops_the_copies_and_leaves_the_jails_their_files() {
        let base = Base::new();
        let source = base.source("image", b"disk image");
        assert!(base.link(&source, "a").unwrap());
        let reopened = JailAssets::open(&base.root).unwrap();
        assert_eq!(base.stored(), 0);
        assert_eq!(std::fs::read(base.root.join("a")).unwrap(), b"disk image");
        drop(reopened);
    }
}
