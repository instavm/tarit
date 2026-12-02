//! Guest agent sessions in progress on each VM.
//!
//! A command or file transfer holds an [`ActivityGuard`] for as long as it
//! lasts, which bounds how many one VM serves at once.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use tarit_types::OrchError;
use uuid::Uuid;

/// Tracks use of every VM this node runs.
#[derive(Debug)]
pub(crate) struct VmActivity {
    sessions_per_vm: usize,
    sessions: Mutex<HashMap<Uuid, usize>>,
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
            sessions: Mutex::new(HashMap::new()),
        }
    }

    /// Count a guest agent session on the VM until the guard is dropped.
    /// Refused when the VM already serves as many as it may.
    pub(crate) fn begin_session(self: &Arc<Self>, vm_id: Uuid) -> Result<ActivityGuard, OrchError> {
        let limit = self.sessions_per_vm;
        let mut sessions = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
        let count = sessions.entry(vm_id).or_insert(0);
        if *count >= limit {
            return Err(OrchError::Overloaded {
                message: format!(
                    "VM {vm_id} already runs {limit} commands or file transfers at once"
                ),
                retry_after_secs: 1,
            });
        }
        *count += 1;
        Ok(ActivityGuard {
            activity: Arc::clone(self),
            vm_id,
        })
    }
}

/// Keeps one session counted against its VM.
#[derive(Debug)]
pub(crate) struct ActivityGuard {
    activity: Arc<VmActivity>,
    vm_id: Uuid,
}

impl Drop for ActivityGuard {
    fn drop(&mut self) {
        let mut sessions = self
            .activity
            .sessions
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(count) = sessions.get_mut(&self.vm_id) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                sessions.remove(&self.vm_id);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sessions_are_bounded_per_vm_and_released_on_drop() {
        let activity = Arc::new(VmActivity::new(2));
        let vm = Uuid::new_v4();
        let other = Uuid::new_v4();
        let first = activity.begin_session(vm).unwrap();
        let second = activity.begin_session(vm).unwrap();
        let refused = activity.begin_session(vm).unwrap_err();
        assert!(matches!(refused, OrchError::Overloaded { .. }));
        // Another VM is unaffected.
        let _other = activity.begin_session(other).unwrap();
        drop(first);
        let third = activity.begin_session(vm).unwrap();
        // The last guard dropped leaves no entry behind.
        drop((second, third));
        assert!(!activity.sessions.lock().unwrap().contains_key(&vm));
    }
}
