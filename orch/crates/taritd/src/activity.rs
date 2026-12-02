//! What each VM is being used for right now, and when it was last used.
//!
//! A command or file transfer holds an [`ActivityGuard`] for as long as it
//! lasts. That bounds how many guest agent sessions one VM serves at once,
//! and it dates the VM's last use, which is what an idle timeout acts on.
//! PTY connections and share traffic are counted where they already are (the
//! PTY registry and the supervisor's network leases); see `crate::idle`.
//! Work inside the guest that the control plane cannot see, such as a process
//! left running in the background, is not use.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tarit_types::OrchError;
use uuid::Uuid;

#[derive(Debug)]
struct Entry {
    /// Operations in progress, of any kind.
    in_use: usize,
    /// Of those, guest agent sessions, which have a per-VM bound.
    sessions: usize,
    last_used: Instant,
}

/// Tracks use of every VM this node runs.
#[derive(Debug)]
pub(crate) struct VmActivity {
    sessions_per_vm: usize,
    vms: Mutex<HashMap<Uuid, Entry>>,
}

impl Default for VmActivity {
    fn default() -> Self {
        Self::new(crate::config::AgentLimits::default().sessions_per_vm)
    }
}

impl VmActivity {
    pub(crate) fn new(sessions_per_vm: usize) -> Self {
        Self {
            sessions_per_vm: sessions_per_vm.max(1),
            vms: Mutex::new(HashMap::new()),
        }
    }

    fn with_entry<T>(&self, vm_id: Uuid, update: impl FnOnce(&mut Entry) -> T) -> T {
        let mut vms = self.vms.lock().unwrap_or_else(|error| error.into_inner());
        let entry = vms.entry(vm_id).or_insert_with(|| Entry {
            in_use: 0,
            sessions: 0,
            last_used: Instant::now(),
        });
        update(entry)
    }

    /// Record a use that has no duration of its own.
    pub(crate) fn touch(&self, vm_id: Uuid) {
        self.with_entry(vm_id, |entry| entry.last_used = Instant::now());
    }

    /// Start the idle clock of a VM seen running, if it is not already
    /// running. Unlike [`Self::touch`] this never moves the clock forward.
    pub(crate) fn observe(&self, vm_id: Uuid) {
        self.with_entry(vm_id, |_| ());
    }

    /// Mark the VM in use until the guard is dropped.
    pub(crate) fn begin(self: &Arc<Self>, vm_id: Uuid) -> ActivityGuard {
        self.with_entry(vm_id, |entry| {
            entry.in_use += 1;
            entry.last_used = Instant::now();
        });
        ActivityGuard {
            activity: Arc::clone(self),
            vm_id,
            session: false,
        }
    }

    /// Like [`Self::begin`], for a guest agent session. Refused when the VM
    /// already serves as many as it may.
    pub(crate) fn begin_session(self: &Arc<Self>, vm_id: Uuid) -> Result<ActivityGuard, OrchError> {
        let limit = self.sessions_per_vm;
        let admitted = self.with_entry(vm_id, |entry| {
            if entry.sessions >= limit {
                return false;
            }
            entry.sessions += 1;
            entry.in_use += 1;
            entry.last_used = Instant::now();
            true
        });
        if !admitted {
            return Err(OrchError::Overloaded {
                message: format!(
                    "VM {vm_id} already runs {limit} commands or file transfers at once"
                ),
                retry_after_secs: 1,
            });
        }
        Ok(ActivityGuard {
            activity: Arc::clone(self),
            vm_id,
            session: true,
        })
    }

    /// Whether a command, file transfer or exec is in progress on the VM.
    pub(crate) fn in_use(&self, vm_id: Uuid) -> bool {
        let vms = self.vms.lock().unwrap_or_else(|error| error.into_inner());
        vms.get(&vm_id).is_some_and(|entry| entry.in_use > 0)
    }

    /// How long the VM has gone unused. `None` while it is in use, and for a
    /// VM that has not been seen yet.
    pub(crate) fn idle_for(&self, vm_id: Uuid) -> Option<Duration> {
        let vms = self.vms.lock().unwrap_or_else(|error| error.into_inner());
        vms.get(&vm_id)
            .filter(|entry| entry.in_use == 0)
            .map(|entry| entry.last_used.elapsed())
    }

    /// Drop a VM that is gone or no longer running, unless something still
    /// uses it. Its idle clock starts afresh when it is next seen.
    pub(crate) fn forget(&self, vm_id: Uuid) {
        let mut vms = self.vms.lock().unwrap_or_else(|error| error.into_inner());
        if vms.get(&vm_id).is_some_and(|entry| entry.in_use == 0) {
            vms.remove(&vm_id);
        }
    }

    /// Move every idle clock back, as if `by` had passed with no use.
    #[cfg(test)]
    pub(crate) fn age_for_test(&self, by: Duration) {
        let mut vms = self.vms.lock().unwrap();
        for entry in vms.values_mut() {
            entry.last_used = entry.last_used.checked_sub(by).unwrap();
        }
    }

    /// Ids with an entry, so entries of VMs that no longer exist can be pruned.
    pub(crate) fn tracked(&self) -> Vec<Uuid> {
        let vms = self.vms.lock().unwrap_or_else(|error| error.into_inner());
        vms.keys().copied().collect()
    }
}

/// Keeps a VM counted as in use. Dropping it stamps the time of last use.
#[derive(Debug)]
pub(crate) struct ActivityGuard {
    activity: Arc<VmActivity>,
    vm_id: Uuid,
    session: bool,
}

impl Drop for ActivityGuard {
    fn drop(&mut self) {
        let session = self.session;
        self.activity.with_entry(self.vm_id, |entry| {
            entry.in_use = entry.in_use.saturating_sub(1);
            if session {
                entry.sessions = entry.sessions.saturating_sub(1);
            }
            entry.last_used = Instant::now();
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_vm_in_use_is_never_idle_and_idles_from_its_last_use() {
        let activity = Arc::new(VmActivity::default());
        let vm = Uuid::new_v4();
        // Nothing is known about a VM until it is seen.
        assert_eq!(activity.idle_for(vm), None);
        activity.observe(vm);
        std::thread::sleep(Duration::from_millis(30));
        // Seeing it again does not restart its clock; using it does.
        activity.observe(vm);
        assert!(activity.idle_for(vm).unwrap() >= Duration::from_millis(30));
        activity.touch(vm);
        assert!(activity.idle_for(vm).unwrap() < Duration::from_millis(30));

        let first = activity.begin(vm);
        let second = activity.begin_session(vm).unwrap();
        assert!(activity.in_use(vm));
        assert_eq!(activity.idle_for(vm), None);
        drop(first);
        assert_eq!(activity.idle_for(vm), None);
        std::thread::sleep(Duration::from_millis(30));
        drop(second);
        // The idle clock restarts when the last use ends, not when it began.
        assert!(!activity.in_use(vm));
        assert!(activity.idle_for(vm).unwrap() < Duration::from_millis(30));
    }

    #[test]
    fn sessions_are_bounded_per_vm_and_released_on_drop() {
        let activity = Arc::new(VmActivity::new(2));
        let vm = Uuid::new_v4();
        let other = Uuid::new_v4();
        let first = activity.begin_session(vm).unwrap();
        let _second = activity.begin_session(vm).unwrap();
        let refused = activity.begin_session(vm).unwrap_err();
        assert!(matches!(refused, OrchError::Overloaded { .. }));
        // Another VM, and uses that are not sessions, are unaffected.
        let _other = activity.begin_session(other).unwrap();
        let _exec = activity.begin(vm);
        drop(first);
        let _third = activity.begin_session(vm).unwrap();
    }

    #[test]
    fn forget_keeps_a_vm_that_is_still_in_use() {
        let activity = Arc::new(VmActivity::default());
        let vm = Uuid::new_v4();
        let guard = activity.begin(vm);
        activity.forget(vm);
        assert_eq!(activity.tracked(), vec![vm]);
        drop(guard);
        activity.forget(vm);
        assert!(activity.tracked().is_empty());
    }
}
