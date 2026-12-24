//! Keeps WAL fsyncs off the connection that serves requests.
//!
//! With `journal_mode = WAL` and `synchronous = NORMAL` a commit does not
//! fsync. Two things still do, on whichever connection triggers them:
//!
//! - a checkpoint, which syncs the WAL and then the database file. SQLite runs
//!   one inside a commit every 1000 pages unless `wal_autocheckpoint` is 0;
//! - a WAL reset. Once a checkpoint has copied every frame and no reader holds
//!   a WAL read mark, the next writer starts the WAL over and syncs its new
//!   header before it commits.
//!
//! An ext4 fsync waits for the filesystem's journal commit, which can take
//! seconds while the filesystem has a lot of dirty data (VM disks, snapshots).
//! taritd's store connection is shared behind one mutex, so a sync inside one
//! commit holds up every create and exec.
//!
//! [`WalKeeper`] owns two extra connections. One checkpoints. The other holds a
//! read transaction, which keeps a WAL read mark and so stops any other
//! connection from resetting the WAL; it moves its snapshot forward before each
//! checkpoint so checkpoints still make progress. The keeper resets the WAL
//! itself, with a write of its own, only after the WAL has stopped growing for
//! a while. The store connection must have `wal_autocheckpoint = 0`
//! ([`crate::Store::set_wal_autocheckpoint`]).

use crate::StoreError;
use rusqlite::Connection;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use tarit_types::Timestamp;

/// What one [`WalKeeper::tick`] did.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct WalKeeperTick {
    /// New frames were checkpointed.
    pub checkpointed: bool,
    /// The WAL was started over by the keeper.
    pub reset: bool,
}

pub struct WalKeeper {
    checkpointer: Connection,
    pin: Connection,
    pinned: bool,
    wal_path: PathBuf,
    /// WAL file length when the last checkpoint started. The WAL only grows
    /// while the keeper holds its read mark, so a longer file means new frames.
    checkpointed_len: u64,
    /// When the WAL was last seen growing.
    last_growth: Instant,
}

impl WalKeeper {
    pub fn open(path: impl AsRef<Path>) -> Result<Self, StoreError> {
        let path = path.as_ref();
        let open = || -> Result<Connection, StoreError> {
            let conn = Connection::open(path)?;
            conn.busy_timeout(Duration::from_secs(5))?;
            // journal_size_limit = 0 truncates the WAL when this connection
            // starts it over, so its length tracks the frames written since.
            conn.execute_batch(
                "PRAGMA synchronous = NORMAL;
                 PRAGMA wal_autocheckpoint = 0;
                 PRAGMA journal_size_limit = 0;",
            )?;
            Ok(conn)
        };
        let checkpointer = open()?;
        let mode: String = checkpointer.query_row("PRAGMA journal_mode", [], |row| row.get(0))?;
        if !mode.eq_ignore_ascii_case("wal") {
            return Err(StoreError::Conflict(format!(
                "WAL keeper needs journal_mode = WAL, database uses {mode}"
            )));
        }
        checkpointer.execute_batch(
            "CREATE TABLE IF NOT EXISTS wal_keeper (
               id INTEGER PRIMARY KEY CHECK (id = 1),
               reset_at TEXT NOT NULL
             );",
        )?;
        let mut wal_path = path.as_os_str().to_owned();
        wal_path.push("-wal");
        let mut keeper = Self {
            checkpointer,
            pin: open()?,
            pinned: false,
            wal_path: PathBuf::from(wal_path),
            checkpointed_len: 0,
            last_growth: Instant::now(),
        };
        // Start from a WAL whose header this connection wrote and synced.
        keeper.reset()?;
        Ok(keeper)
    }

    fn wal_len(&self) -> u64 {
        std::fs::metadata(&self.wal_path).map_or(0, |metadata| metadata.len())
    }

    /// Hold a read transaction at the newest snapshot.
    fn repin(&mut self) -> Result<(), StoreError> {
        self.unpin()?;
        self.pin.execute_batch("BEGIN")?;
        self.pin
            .query_row("SELECT count(*) FROM wal_keeper", [], |_| Ok(()))?;
        self.pinned = true;
        Ok(())
    }

    fn unpin(&mut self) -> Result<(), StoreError> {
        if self.pinned {
            self.pinned = false;
            self.pin.execute_batch("COMMIT")?;
        }
        Ok(())
    }

    fn checkpoint(&self) -> Result<(), StoreError> {
        // PASSIVE never waits for or blocks a writer; it copies what no
        // reader still needs and syncs the WAL and database on this connection.
        self.checkpointer
            .query_row("PRAGMA wal_checkpoint(PASSIVE)", [], |_| Ok(()))?;
        Ok(())
    }

    /// Start the WAL over with a write on this connection, so the header sync
    /// of the reset happens here. If a reader still holds a WAL read mark the
    /// write appends instead, and a later reset tries again.
    fn reset(&mut self) -> Result<(), StoreError> {
        self.unpin()?;
        let result = (|| -> Result<(), StoreError> {
            self.checkpoint()?;
            self.checkpointer.execute(
                "INSERT INTO wal_keeper (id, reset_at) VALUES (1, ?1)
                 ON CONFLICT(id) DO UPDATE SET reset_at = excluded.reset_at",
                [Timestamp::now().to_rfc3339()],
            )?;
            Ok(())
        })();
        // Re-pin even when the reset failed: an unpinned keeper would let the
        // next request's commit reset the WAL.
        self.repin()?;
        result?;
        self.checkpointed_len = self.wal_len();
        Ok(())
    }

    /// Checkpoint new WAL frames, or start the WAL over once it is at least
    /// `reset_after_bytes` long and has not grown for `quiet`. A WAL of
    /// `max_bytes` or more is started over without waiting for quiet, because
    /// on a node that is never quiet it would grow until the disk is full; a
    /// store commit may then pay for the reset's sync. A store write that lands
    /// during the reset leaves the WAL as it is, and the next tick tries again.
    /// Call it about once a second from a thread that may block on disk.
    pub fn tick(
        &mut self,
        quiet: Duration,
        reset_after_bytes: u64,
        max_bytes: u64,
    ) -> Result<WalKeeperTick, StoreError> {
        let len = self.wal_len();
        if len >= max_bytes {
            // Copy most frames while the WAL is still pinned, so the reset has
            // little left to do.
            self.repin()?;
            self.checkpoint()?;
            self.reset()?;
            self.last_growth = Instant::now();
            return Ok(WalKeeperTick {
                checkpointed: true,
                reset: self.checkpointed_len < len,
            });
        }
        if len > self.checkpointed_len {
            self.last_growth = Instant::now();
            // Frames past the last checkpoint exist, so the new snapshot is
            // ahead of what has been copied and keeps a WAL read mark: no
            // other connection can reset the WAL while it is held.
            self.repin()?;
            self.checkpoint()?;
            self.checkpointed_len = len;
            return Ok(WalKeeperTick {
                checkpointed: true,
                reset: false,
            });
        }
        if len >= reset_after_bytes && self.last_growth.elapsed() >= quiet {
            self.reset()?;
            self.last_growth = Instant::now();
            return Ok(WalKeeperTick {
                checkpointed: false,
                reset: true,
            });
        }
        Ok(WalKeeperTick::default())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Store;

    fn temp_db() -> PathBuf {
        let dir = std::env::temp_dir().join(format!("tarit-wal-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        dir.join("store.db")
    }

    fn write(store: &Store, n: usize) {
        for _ in 0..n {
            store
                .conn
                .execute(
                    "INSERT INTO kv (v) VALUES (?1)",
                    [String::from_utf8(vec![b'x'; 2000]).unwrap()],
                )
                .unwrap();
        }
    }

    fn wal_salt(path: &Path) -> Vec<u8> {
        let mut wal = path.as_os_str().to_owned();
        wal.push("-wal");
        std::fs::read(wal).unwrap()[16..24].to_vec()
    }

    #[test]
    fn store_commits_never_reset_the_wal_while_the_keeper_runs() {
        let path = temp_db();
        let store = Store::open(&path).unwrap();
        store.set_wal_autocheckpoint(0).unwrap();
        store
            .conn
            .execute_batch("CREATE TABLE kv (id INTEGER PRIMARY KEY, v TEXT)")
            .unwrap();
        let mut keeper = WalKeeper::open(&path).unwrap();
        // A WAL reset writes a new salt into the WAL header.
        let salt = wal_salt(&path);
        let mut checkpoints = 0;
        for _ in 0..5 {
            write(&store, 200);
            let tick = keeper.tick(Duration::from_secs(3600), 0, u64::MAX).unwrap();
            assert!(tick.checkpointed && !tick.reset);
            checkpoints += 1;
            // Every frame so far has been copied; with no keeper this is
            // where the store's next commit would reset the WAL.
            write(&store, 1);
            assert_eq!(wal_salt(&path), salt, "a store commit reset the WAL");
        }
        assert_eq!(checkpoints, 5);
        assert_eq!(
            store
                .conn
                .query_row("SELECT count(*) FROM kv", [], |row| row.get::<_, i64>(0))
                .unwrap(),
            1005
        );
    }

    #[test]
    fn without_the_pin_a_store_commit_resets_the_wal() {
        // Control for the test above: a checkpoint alone leaves the reset,
        // and its header sync, to the store's next commit.
        let path = temp_db();
        let store = Store::open(&path).unwrap();
        store.set_wal_autocheckpoint(0).unwrap();
        store
            .conn
            .execute_batch("CREATE TABLE kv (id INTEGER PRIMARY KEY, v TEXT)")
            .unwrap();
        write(&store, 200);
        let checkpointer = Connection::open(&path).unwrap();
        checkpointer
            .query_row("PRAGMA wal_checkpoint(PASSIVE)", [], |_| Ok(()))
            .unwrap();
        let salt = wal_salt(&path);
        write(&store, 1);
        assert_ne!(wal_salt(&path), salt);
    }

    #[test]
    fn the_keeper_resets_a_quiet_wal_itself() {
        let path = temp_db();
        let store = Store::open(&path).unwrap();
        store.set_wal_autocheckpoint(0).unwrap();
        store
            .conn
            .execute_batch("CREATE TABLE kv (id INTEGER PRIMARY KEY, v TEXT)")
            .unwrap();
        let mut keeper = WalKeeper::open(&path).unwrap();
        write(&store, 500);
        assert!(
            keeper
                .tick(Duration::ZERO, 1, u64::MAX)
                .unwrap()
                .checkpointed
        );
        let before = keeper.wal_len();
        let salt = wal_salt(&path);
        let tick = keeper.tick(Duration::ZERO, 1, u64::MAX).unwrap();
        assert!(tick.reset);
        assert_ne!(wal_salt(&path), salt, "the keeper started the WAL over");
        assert!(keeper.wal_len() < before, "the reset truncated the WAL");
        // The store keeps working after the reset, without resetting itself.
        let salt = wal_salt(&path);
        write(&store, 10);
        assert_eq!(wal_salt(&path), salt);
    }

    #[test]
    fn a_wal_that_never_stops_growing_is_still_bounded() {
        let path = temp_db();
        let store = Store::open(&path).unwrap();
        store.set_wal_autocheckpoint(0).unwrap();
        store
            .conn
            .execute_batch("CREATE TABLE kv (id INTEGER PRIMARY KEY, v TEXT)")
            .unwrap();
        let mut keeper = WalKeeper::open(&path).unwrap();
        // Every tick sees new frames, so the WAL is never quiet.
        let quiet = Duration::from_secs(3600);
        let max = 512 * 1024;
        let mut resets = 0;
        for _ in 0..12 {
            write(&store, 100);
            resets += u32::from(keeper.tick(quiet, 1, max).unwrap().reset);
            assert!(keeper.wal_len() < max, "WAL is {} bytes", keeper.wal_len());
        }
        assert!(resets >= 2, "{resets} resets");
        assert_eq!(
            store
                .conn
                .query_row("SELECT count(*) FROM kv", [], |row| row.get::<_, i64>(0))
                .unwrap(),
            1200
        );
    }
}
