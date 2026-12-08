use super::*;

use crate::hostcmd::HostCommand;

pub(crate) fn mount_disk_image_if_needed(workspace: &WorkspaceMetadata) -> Result<()> {
    let mountpoint = Path::new(&workspace.filesystem_path);
    if crate::fsutil::is_mountpoint(mountpoint)? {
        return Ok(());
    }
    fs::create_dir_all(mountpoint)
        .with_context(|| format!("failed to create {}", mountpoint.display()))?;
    let image = workspace_disk_image_path(workspace);
    // The image was formatted by this module, so the filesystem type is known.
    // Naming it skips util-linux's content probe, which reads the superblock and
    // consults libblkid before mounting. Measured on this host that probe is about
    // a fifth of the mount's wall time (56 ms to 45 ms median, p90 82 ms to 58 ms
    // over 25 interleaved samples), and it is pure overhead for an image Enclave
    // created itself. An image replaced with a different filesystem now fails with
    // a mount error naming the type rather than being silently probed.
    HostCommand::new("mount")
        .args(["-t", "ext4", "-o", "loop"])
        .arg(&image)
        .arg(mountpoint)
        .run_checked()
        .with_context(|| {
            format!(
                "failed to mount quota-backed workspace image {} on {}",
                image.display(),
                mountpoint.display()
            )
        })?;
    Ok(())
}

/// Whether an existing image carries an ext4 superblock (magic 0xEF53 at
/// file offset 1080). A truncate-only leftover has zeroes there.
fn image_looks_formatted(image: &Path) -> bool {
    use std::io::{Read, Seek, SeekFrom};
    let Ok(mut file) = fs::File::open(image) else {
        return false;
    };
    if file.seek(SeekFrom::Start(1080)).is_err() {
        return false;
    }
    let mut magic = [0u8; 2];
    file.read_exact(&mut magic).is_ok() && magic == [0x53, 0xEF]
}

pub(crate) fn initialize_disk_image(workspace: &WorkspaceMetadata) -> Result<()> {
    let image = workspace_disk_image_path(workspace);
    if image.exists() {
        if image_looks_formatted(&image) {
            return Ok(());
        }
        // A previous attempt died between truncate and mkfs.ext4, leaving a
        // sparse unformatted file that every retry would accept as-is and
        // then fail to mount. Remove it and fall through to recreation.
        tracing::warn!(
            "removing unformatted disk image {} left by an interrupted create",
            image.display()
        );
        fs::remove_file(&image).with_context(|| {
            format!(
                "failed to remove unformatted disk image {}",
                image.display()
            )
        })?;
    }
    let disk_bytes = workspace.limits.disk_bytes.ok_or_else(|| {
        anyhow::anyhow!("workspace '{}' has no disk quota configured", workspace.id)
    })?;
    if let Some(parent) = image.parent() {
        fs::create_dir_all(parent)
            .with_context(|| format!("failed to create {}", parent.display()))?;
    }
    // A quota-backed image is large, so the filesystem tools get a longer
    // deadline than the default while still being bounded.
    let tool_timeout = Duration::from_secs(120);
    HostCommand::new("truncate")
        .args(["-s", &disk_bytes.to_string()])
        .arg(&image)
        .timeout(tool_timeout)
        .run_checked()
        .with_context(|| format!("failed to create sparse disk image {}", image.display()))?;
    HostCommand::new("mkfs.ext4")
        .args(["-F", "-q"])
        .arg(&image)
        .timeout(tool_timeout)
        .run_checked()
        .with_context(|| format!("failed to format ext4 disk image {}", image.display()))?;
    Ok(())
}

/// The host programs a quota-backed workspace needs, checked once per process.
const DISK_BACKEND_TOOLS: &[&str] = &[
    "truncate",
    "mkfs.ext4",
    "resize2fs",
    "e2fsck",
    "mount",
    "losetup",
];

pub(crate) fn ensure_disk_backend_available() -> Result<()> {
    let result = DISK_BACKEND_CHECK.get_or_init(|| {
        for tool in DISK_BACKEND_TOOLS {
            if crate::hostcmd::command_on_path(tool).is_none() {
                return Err(format!(
                    "workspace disk quota requires '{tool}' to be available on the host"
                ));
            }
        }
        Ok(())
    });
    result
        .as_ref()
        .map_err(|error| crate::error::coded(crate::error::ErrorCode::Unsupported, error.clone()))
        .copied()
}

pub(crate) fn workspace_disk_image_path(workspace: &WorkspaceMetadata) -> PathBuf {
    PathBuf::from(&workspace.workspace_path).join(DISK_IMAGE_NAME)
}

pub(crate) fn workspace_uses_disk_image(workspace: &WorkspaceMetadata) -> bool {
    workspace.limits.disk_bytes.is_some() && workspace.home_mount_source_path.is_none()
}
