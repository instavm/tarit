//! Mounting a VM's volumes in the guest after the VM starts, so a caller
//! gets a filesystem at a path instead of a raw block device.
//!
//! The boot disk is /dev/vda, whether it comes from an image or a volume.
//! Data disks start at /dev/vdb in request order. taritd runs one shell
//! command per data mount through the guest
//! agent; with `format`, a volume on which `blkid` finds no filesystem gets
//! one first. The mount lives in the guest, so a hibernated VM has it again
//! when it wakes. A read-only mount of an ext4 volume whose journal still
//! needs replaying (its last VM stopped without unmounting it) reads the
//! volume as of its last journal commit.

use crate::agent_session::{spawn_exec, AgentSession, ExecEvent, ExecSpec};
use crate::api::AppState;
use std::time::Duration;
use tarit_types::{OrchError, VmRecord, VmVolumeAttachmentRequest, VolumeAttachmentMode};

const MOUNT_TIMEOUT: Duration = Duration::from_secs(120);
const FORMATS: &[&str] = &["ext4"];

const MOUNT_SCRIPT: &str = r#"set -eu
[ -b "$TARIT_DEVICE" ] || { echo "no block device $TARIT_DEVICE" >&2; exit 1; }
if [ -n "$TARIT_FORMAT" ] && ! blkid "$TARIT_DEVICE" >/dev/null 2>&1; then
  "mkfs.$TARIT_FORMAT" -q "$TARIT_DEVICE"
fi
mkdir -p "$TARIT_MOUNT_PATH"
if ! mount -o "$TARIT_MOUNT_OPTIONS" "$TARIT_DEVICE" "$TARIT_MOUNT_PATH"; then
  # An ext4 volume last used by a VM that stopped without unmounting has a
  # journal to replay, which a read-only device cannot do. Read it as of
  # its last commit instead.
  [ "$TARIT_MOUNT_OPTIONS" = ro ] || exit 1
  mount -o ro,noload "$TARIT_DEVICE" "$TARIT_MOUNT_PATH"
fi
"#;

/// A mount path in one spelling: absolute, without empty or `.` parts, and
/// not `/` itself. `None` for a relative path, one with `..` or NUL, or one
/// that names the root (`/.`, `//`).
pub(crate) fn normalize_mount_path(path: &str) -> Option<String> {
    if !path.starts_with('/') || path.len() > 4096 || path.contains('\0') {
        return None;
    }
    let parts = path
        .split('/')
        .filter(|part| !part.is_empty() && *part != ".")
        .collect::<Vec<_>>();
    if parts.is_empty() || parts.contains(&"..") {
        return None;
    }
    Some(format!("/{}", parts.join("/")))
}

pub(crate) fn has_root(volumes: &[VmVolumeAttachmentRequest]) -> bool {
    volumes.first().and_then(|v| v.mount_path.as_deref()) == Some("/")
}

/// Check what a create asks to mount before anything is created.
pub(crate) fn validate(volumes: &[VmVolumeAttachmentRequest]) -> Result<(), OrchError> {
    let mut paths = Vec::new();
    for (index, volume) in volumes.iter().enumerate() {
        if volume.mount_path.as_deref() == Some("/") {
            if index != 0
                || volume.mode != VolumeAttachmentMode::ReadWrite
                || volume.format.is_some()
            {
                return Err(OrchError::BadRequest(
                    "the boot disk must be first, read_write, and already formatted".into(),
                ));
            }
            continue;
        }
        if let Some(format) = &volume.format {
            if !FORMATS.contains(&format.as_str()) {
                return Err(OrchError::BadRequest(format!(
                    "volume format must be one of {FORMATS:?}"
                )));
            }
            if volume.mount_path.is_none() {
                return Err(OrchError::BadRequest(
                    "a volume format needs a mount_path".into(),
                ));
            }
            if volume.mode == VolumeAttachmentMode::ReadOnly {
                return Err(OrchError::BadRequest(
                    "a read-only volume cannot be formatted".into(),
                ));
            }
        }
        if let Some(path) = &volume.mount_path {
            let Some(normal) = normalize_mount_path(path) else {
                return Err(OrchError::BadRequest(format!(
                    "bad mount_path {path:?}: give an absolute path other than /, without '..'"
                )));
            };
            if paths.contains(&normal) {
                return Err(OrchError::BadRequest(format!(
                    "two volumes ask for mount_path {normal:?}"
                )));
            }
            paths.push(normal);
        }
    }
    Ok(())
}

/// The guest device of the volume at `index` in the create request.
pub(crate) fn device(index: usize) -> Option<String> {
    let letter = u8::try_from(index)
        .ok()
        .and_then(|index| b'b'.checked_add(index))?;
    (letter <= b'z').then(|| format!("/dev/vd{}", letter as char))
}

/// Mount every volume that asks for it, in order.
pub(crate) async fn mount_all(
    state: &AppState,
    vm: &VmRecord,
    volumes: &[VmVolumeAttachmentRequest],
) -> Result<(), OrchError> {
    // The boot disk is already /dev/vda. Data devices still start at /dev/vdb.
    for (index, volume) in volumes
        .iter()
        .skip(usize::from(has_root(volumes)))
        .enumerate()
    {
        let Some(path) = volume.mount_path.as_deref() else {
            continue;
        };
        let path = normalize_mount_path(path)
            .ok_or_else(|| OrchError::BadRequest(format!("bad mount_path {path:?}")))?;
        let device = device(index)
            .ok_or_else(|| OrchError::BadRequest("too many volumes to mount".into()))?;
        let options = match volume.mode {
            VolumeAttachmentMode::ReadOnly => "ro",
            VolumeAttachmentMode::ReadWrite => "rw",
        };
        let spec = ExecSpec {
            argv: vec!["/bin/sh".into(), "-c".into(), MOUNT_SCRIPT.into()],
            env: vec![
                ("TARIT_DEVICE".into(), device.clone()),
                ("TARIT_MOUNT_PATH".into(), path.clone()),
                (
                    "TARIT_FORMAT".into(),
                    volume.format.clone().unwrap_or_default(),
                ),
                ("TARIT_MOUNT_OPTIONS".into(), options.into()),
                ("PATH".into(), "/usr/sbin:/usr/bin:/sbin:/bin".into()),
            ],
            ..ExecSpec::default()
        };
        let session = AgentSession::open(state, vm, spec.to_open()).await?;
        let mut events = spawn_exec(session, &spec, MOUNT_TIMEOUT);
        let mut stderr = Vec::new();
        let mut result = Err(OrchError::Vmm(
            "the guest agent ended the mount early".into(),
        ));
        while let Some(event) = events.recv().await {
            match event {
                ExecEvent::Exited { exit_code: 0, .. } => {
                    result = Ok(());
                    break;
                }
                ExecEvent::Exited { exit_code, .. } => {
                    result = Err(OrchError::Unprocessable(format!(
                        "mounting {device} at {path} failed (exit {exit_code}): {}",
                        String::from_utf8_lossy(&stderr).trim()
                    )));
                    break;
                }
                ExecEvent::Stderr(bytes) if stderr.len() < 4096 => stderr.extend(bytes),
                ExecEvent::TimedOut { .. } => {
                    result = Err(OrchError::Unprocessable(format!(
                        "mounting {device} at {path} timed out"
                    )));
                    break;
                }
                ExecEvent::Failed(error) => {
                    result = Err(error);
                    break;
                }
                _ => {}
            }
        }
        result?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use uuid::Uuid;

    fn attachment(
        mode: VolumeAttachmentMode,
        path: Option<&str>,
        format: Option<&str>,
    ) -> VmVolumeAttachmentRequest {
        VmVolumeAttachmentRequest {
            volume_id: Uuid::new_v4(),
            mode,
            mount_path: path.map(Into::into),
            format: format.map(Into::into),
        }
    }

    #[test]
    fn mounts_are_checked_before_a_create() {
        use VolumeAttachmentMode::{ReadOnly, ReadWrite};
        assert!(validate(&[
            attachment(ReadWrite, Some("/workspace"), Some("ext4")),
            attachment(ReadOnly, Some("/data"), None),
            attachment(ReadOnly, None, None),
        ])
        .is_ok());
        assert!(validate(&[
            attachment(ReadWrite, Some("/"), None),
            attachment(ReadWrite, Some("/data"), None)
        ])
        .is_ok());
        for bad in [
            vec![attachment(ReadWrite, Some("relative"), None)],
            vec![attachment(ReadOnly, Some("/"), None)],
            vec![attachment(ReadWrite, Some("/"), Some("ext4"))],
            vec![
                attachment(ReadWrite, None, None),
                attachment(ReadWrite, Some("/"), None),
            ],
            vec![attachment(ReadWrite, Some("/."), None)],
            vec![attachment(ReadWrite, Some("///"), None)],
            vec![attachment(ReadWrite, Some("/./."), None)],
            vec![attachment(ReadWrite, Some("/a/../etc"), None)],
            vec![attachment(ReadWrite, None, Some("ext4"))],
            vec![attachment(ReadWrite, Some("/w"), Some("ntfs"))],
            vec![attachment(ReadOnly, Some("/w"), Some("ext4"))],
            vec![
                attachment(ReadWrite, Some("/w"), None),
                attachment(ReadOnly, Some("/w"), None),
            ],
            vec![
                attachment(ReadWrite, Some("/workspace"), None),
                attachment(ReadOnly, Some("/workspace/"), None),
            ],
            vec![
                attachment(ReadWrite, Some("/a/./b"), None),
                attachment(ReadOnly, Some("//a//b"), None),
            ],
        ] {
            assert!(validate(&bad).is_err(), "{bad:?}");
        }
        assert_eq!(
            normalize_mount_path("//workspace/./src/").as_deref(),
            Some("/workspace/src")
        );
    }

    #[test]
    fn volumes_follow_the_root_disk_in_request_order() {
        assert_eq!(device(0).as_deref(), Some("/dev/vdb"));
        assert_eq!(device(14).as_deref(), Some("/dev/vdp"));
        assert_eq!(device(25), None);
    }
}
