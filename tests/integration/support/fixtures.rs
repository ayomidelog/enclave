//! Building the state a privileged test needs: a cached rootfs, a state
//! directory, and a cleanup guard.

use std::fs;
use std::path::{Path, PathBuf};

use enclave::sandbox::destroy_sandbox;

pub(crate) fn prepare_cached_rootfs(state_dir: &Path, suite: &str) {
    let cache = state_dir.join("sandboxes").join("rootfs-cache").join(suite);
    for directory in ["bin", "etc", "opt", "tmp", "usr/bin"] {
        fs::create_dir_all(cache.join(directory)).expect("create rootfs directory");
    }
    fs::copy(busybox_path(), cache.join("bin").join("busybox")).expect("copy busybox");
    // Relative links, so the fixture does not depend on the workspace root being
    // the process root when an applet is resolved.
    for (link, target) in [
        ("bin/sh", "busybox"),
        ("bin/cat", "busybox"),
        ("bin/dd", "busybox"),
        ("usr/bin/env", "../../bin/busybox"),
    ] {
        std::os::unix::fs::symlink(target, cache.join(link)).expect("link busybox applet");
    }
}

/// Where the static shell the fixture rootfs is built from lives.
///
/// The fixture needs a shell that runs inside a workspace with no shared
/// libraries, so it cannot use the host's `/bin/sh`: that one is dynamically
/// linked against libraries the workspace rootfs does not have. Busybox is the
/// smallest thing that provides one, and the search path covers the two places a
/// distribution puts it so the suite does not depend on which package a host
/// installed. A host without it is reported with what to install rather than as
/// a bare copy failure.
fn busybox_path() -> &'static Path {
    const CANDIDATES: [&str; 3] = ["/usr/bin/busybox", "/bin/busybox", "/usr/local/bin/busybox"];
    for candidate in CANDIDATES {
        let path = Path::new(candidate);
        if path.is_file() {
            return path;
        }
    }
    panic!(
        "the integration fixture builds a rootfs from busybox, and none of {CANDIDATES:?} exists. \
         Install it (Debian/Ubuntu: 'apt-get install busybox-static') and run the suite again."
    );
}

/// Build the static TLS probe (musl, so it runs in the fixture
/// rootfs) and install it into the cached rootfs's `/bin`. Only the
/// suites that speak TLS call this; the build no-ops fast when fresh.
/// Panics with install instructions when the musl target is missing.
pub(crate) fn ensure_tlsprobe(state_dir: &Path, suite: &str) {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let target = std::env::var("CARGO_TARGET_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|_| root.join("target"));
    let binary = target
        .join("x86_64-unknown-linux-musl")
        .join("debug")
        .join("tlsprobe");
    // A prebuilt probe wins: the suite runs privileged, where the
    // invoking toolchain (musl target included) may not exist, so
    // rebuilding unconditionally would fail a healthy checkout. Build
    // only when the binary is missing, then assert either way.
    if binary.is_file() {
        install_tlsprobe(state_dir, suite, &binary);
        return;
    }
    let status = std::process::Command::new("cargo")
        .args([
            "build",
            "-p",
            "enclave-tlsprobe",
            "--target",
            "x86_64-unknown-linux-musl",
        ])
        .current_dir(&root)
        .status()
        .expect("run cargo build for tlsprobe");
    assert!(
        status.success() && binary.is_file(),
        "building the static tlsprobe failed. Install the musl target \
         ('rustup target add x86_64-unknown-linux-musl' plus a musl libc, \
         Debian/Ubuntu: 'apt-get install musl-tools') and run the suite again."
    );
    install_tlsprobe(state_dir, suite, &binary);
}

fn install_tlsprobe(state_dir: &Path, suite: &str, binary: &Path) {
    let dest = state_dir
        .join("sandboxes")
        .join("rootfs-cache")
        .join(suite)
        .join("bin")
        .join("tlsprobe");
    fs::copy(binary, &dest).expect("install tlsprobe");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&dest, fs::Permissions::from_mode(0o755)).expect("chmod tlsprobe");
    }
}

pub(crate) fn state_dir(name: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("{}-{}", name, std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create state dir");
    dir
}

pub(crate) struct SandboxCleanup {
    state_dir: PathBuf,
    sandbox_id: Option<String>,
}

impl SandboxCleanup {
    pub(crate) fn new(state_dir: PathBuf) -> Self {
        Self {
            state_dir,
            sandbox_id: None,
        }
    }

    pub(crate) fn record(&mut self, sandbox_id: &str) {
        self.sandbox_id = Some(sandbox_id.to_string());
    }
}

impl Drop for SandboxCleanup {
    fn drop(&mut self) {
        if let Some(sandbox_id) = self.sandbox_id.as_deref() {
            let _ = destroy_sandbox(&self.state_dir, sandbox_id);
        }
        let _ = fs::remove_dir_all(&self.state_dir);
    }
}
