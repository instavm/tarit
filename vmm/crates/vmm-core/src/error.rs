use thiserror::Error;

#[derive(Debug, Error)]
pub enum VmmError {
    #[error("invalid configuration: {0}")]
    InvalidConfig(String),
    /// The request needs a running VM, and this one is paused or suspended.
    #[error("the VM is not running: {0}")]
    NotRunning(String),
    #[error("kvm error: {0}")]
    Kvm(String),
    #[error("memory error: {0}")]
    Memory(String),
    #[error("loader error: {0}")]
    Loader(String),
    #[error("device error: {0}")]
    Device(String),
    #[error("device error: {message}")]
    IoQuiescence {
        message: String,
        /// Whether every partially parked worker was confirmed running again.
        /// A false value requires callers to keep vCPUs paused.
        vcpus_may_resume: bool,
        /// A healthy worker was still busy with backing I/O when the budget
        /// ran out, and everything was released again: the VM is unchanged
        /// and the same request can succeed later.
        retryable: bool,
    },
    #[error("snapshot error: {0}")]
    Snapshot(String),
    #[error("snapshot error: {0}")]
    ReflinkRequired(String),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    /// A VM is migrating into this VMM; none of its vCPUs has run here.
    #[error("migration: {0}")]
    MigrationInProgress(String),
    /// A migrated VM's vCPUs were released here: it ran here, even if it no
    /// longer does, and may have written its shared disk.
    #[error("migration: {0}")]
    MigrationRanHere(String),
    /// This VM's state went to a destination that did not answer.
    #[error("migration: {0}")]
    MigrationOutcomeUnknown(String),
}

pub type Result<T> = std::result::Result<T, VmmError>;

impl VmmError {
    /// Whether the request failed without changing the VM and may be sent
    /// again, typically once the host is less loaded.
    pub fn is_retryable(&self) -> bool {
        matches!(
            self,
            Self::IoQuiescence {
                retryable: true,
                ..
            }
        )
    }

    #[cfg(all(target_arch = "x86_64", target_os = "linux", feature = "kvm"))]
    pub(crate) fn vcpus_may_resume_after_io_error(&self) -> bool {
        match self {
            Self::IoQuiescence {
                vcpus_may_resume, ..
            } => *vcpus_may_resume,
            _ => true,
        }
    }
}

impl From<tarit_proto::config::ConfigError> for VmmError {
    fn from(e: tarit_proto::config::ConfigError) -> Self {
        VmmError::InvalidConfig(e.to_string())
    }
}
