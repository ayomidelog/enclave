use std::collections::BTreeMap;
use std::ffi::CString;
use std::fs;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};

use super::manifest::PluginPermissions;

const ACCESS_EXECUTE: u64 = 1 << 0;
const ACCESS_WRITE_FILE: u64 = 1 << 1;
const ACCESS_READ_FILE: u64 = 1 << 2;
const ACCESS_READ_DIR: u64 = 1 << 3;
const ACCESS_REMOVE_DIR: u64 = 1 << 4;
const ACCESS_REMOVE_FILE: u64 = 1 << 5;
const ACCESS_MAKE_CHAR: u64 = 1 << 6;
const ACCESS_MAKE_DIR: u64 = 1 << 7;
const ACCESS_MAKE_REG: u64 = 1 << 8;
const ACCESS_MAKE_SOCK: u64 = 1 << 9;
const ACCESS_MAKE_FIFO: u64 = 1 << 10;
const ACCESS_MAKE_BLOCK: u64 = 1 << 11;
const ACCESS_MAKE_SYM: u64 = 1 << 12;
const ACCESS_REFER: u64 = 1 << 13;
const ACCESS_TRUNCATE: u64 = 1 << 14;

const CREATE_RULESET_VERSION: libc::c_uint = 1;
const RULE_PATH_BENEATH: libc::c_int = 1;

const SYSTEM_READ_PATHS: &[&str] = &[
    "/usr",
    "/bin",
    "/sbin",
    "/lib",
    "/lib64",
    "/etc/ld.so.cache",
    "/etc/localtime",
    "/etc/nsswitch.conf",
    "/etc/passwd",
    "/etc/group",
    "/etc/resolv.conf",
];

const SYSTEM_DEVICE_PATHS: &[&str] = &["/dev/null", "/dev/zero", "/dev/urandom", "/dev/random"];

pub(crate) struct FilesystemSandbox {
    ruleset: OwnedFd,
}

impl FilesystemSandbox {
    pub(crate) fn prepare(
        plugin_root: &Path,
        data_dir: &Path,
        permissions: &PluginPermissions,
    ) -> Result<Self> {
        let abi = abi_version()?;
        if abi < 3 {
            bail!(
                "Landlock ABI 3 or newer is required for plugin filesystem isolation (found ABI {abi})"
            );
        }
        let handled = handled_access(abi);
        let ruleset = create_ruleset(handled)?;

        let root = fs::canonicalize(plugin_root).with_context(|| {
            format!(
                "failed to resolve plugin directory {}",
                plugin_root.display()
            )
        })?;
        if root == Path::new("/") {
            bail!("a plugin artifact must not be the filesystem root");
        }
        let data_dir = fs::canonicalize(data_dir).with_context(|| {
            format!(
                "failed to resolve plugin data directory {}",
                data_dir.display()
            )
        })?;
        if data_dir == Path::new("/") {
            bail!("a plugin data directory must not be the filesystem root");
        }

        let mut rules = BTreeMap::new();
        for system in SYSTEM_READ_PATHS {
            let path = Path::new(system);
            if path.exists() {
                add_rule_path(&mut rules, path, read_access(handled), abi)?;
            }
        }
        for device in SYSTEM_DEVICE_PATHS {
            let path = Path::new(device);
            if path.exists() {
                add_rule_path(&mut rules, path, write_access(handled), abi)?;
            }
        }
        add_rule_path(&mut rules, &root, read_access(handled), abi)?;
        add_rule_path(&mut rules, &data_dir, write_access(handled), abi)?;
        for path in &permissions.filesystem_read {
            add_rule_path(&mut rules, path, read_access(handled), abi)?;
        }
        for path in &permissions.filesystem_write {
            add_rule_path(&mut rules, path, write_access(handled), abi)?;
        }

        for (path, access) in rules {
            add_rule(&ruleset, &path, access)?;
        }
        Ok(Self { ruleset })
    }

    pub(crate) fn apply(&self) -> std::io::Result<()> {
        if unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } != 0 {
            return Err(std::io::Error::last_os_error());
        }
        let result = unsafe {
            libc::syscall(
                libc::SYS_landlock_restrict_self,
                self.ruleset.as_raw_fd(),
                0,
            )
        };
        if result != 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(())
    }
}

fn handled_access(abi: u32) -> u64 {
    let mut access = ACCESS_EXECUTE
        | ACCESS_WRITE_FILE
        | ACCESS_READ_FILE
        | ACCESS_READ_DIR
        | ACCESS_REMOVE_DIR
        | ACCESS_REMOVE_FILE
        | ACCESS_MAKE_CHAR
        | ACCESS_MAKE_DIR
        | ACCESS_MAKE_REG
        | ACCESS_MAKE_SOCK
        | ACCESS_MAKE_FIFO
        | ACCESS_MAKE_BLOCK
        | ACCESS_MAKE_SYM;
    if abi >= 2 {
        access |= ACCESS_REFER;
    }
    if abi >= 3 {
        access |= ACCESS_TRUNCATE;
    }
    access
}

fn read_access(handled: u64) -> u64 {
    (ACCESS_EXECUTE | ACCESS_READ_FILE | ACCESS_READ_DIR) & handled
}

fn write_access(handled: u64) -> u64 {
    (ACCESS_READ_FILE
        | ACCESS_READ_DIR
        | ACCESS_WRITE_FILE
        | ACCESS_REMOVE_DIR
        | ACCESS_REMOVE_FILE
        | ACCESS_MAKE_DIR
        | ACCESS_MAKE_REG
        | ACCESS_MAKE_SOCK
        | ACCESS_MAKE_FIFO
        | ACCESS_MAKE_SYM
        | ACCESS_REFER
        | ACCESS_TRUNCATE)
        & handled
}

fn add_rule_path(
    rules: &mut BTreeMap<PathBuf, u64>,
    path: &Path,
    access: u64,
    _abi: u32,
) -> Result<()> {
    let resolved = fs::canonicalize(path).with_context(|| {
        format!(
            "failed to resolve plugin filesystem path {}",
            path.display()
        )
    })?;
    if resolved == Path::new("/") {
        bail!(
            "plugin filesystem path {} resolves to '/', which is not allowed",
            path.display()
        );
    }
    let metadata = fs::metadata(&resolved).with_context(|| {
        format!(
            "failed to inspect plugin filesystem path {}",
            path.display()
        )
    })?;
    let access = if metadata.is_dir() {
        access
    } else {
        access
            & !(ACCESS_READ_DIR
                | ACCESS_REMOVE_DIR
                | ACCESS_REMOVE_FILE
                | ACCESS_MAKE_CHAR
                | ACCESS_MAKE_DIR
                | ACCESS_MAKE_REG
                | ACCESS_MAKE_SOCK
                | ACCESS_MAKE_FIFO
                | ACCESS_MAKE_BLOCK
                | ACCESS_MAKE_SYM
                | ACCESS_REFER)
    };
    let entry = rules.entry(resolved).or_insert(0);
    *entry |= access;
    Ok(())
}

#[repr(C)]
struct RulesetAttr {
    handled_access_fs: u64,
}

#[repr(C, packed)]
struct PathBeneathAttr {
    allowed_access: u64,
    parent_fd: libc::c_int,
}

fn abi_version() -> Result<u32> {
    let result = unsafe {
        libc::syscall(
            libc::SYS_landlock_create_ruleset,
            std::ptr::null::<RulesetAttr>(),
            0usize,
            CREATE_RULESET_VERSION,
        )
    };
    if result < 0 {
        return Err(std::io::Error::last_os_error()).context(
            "Landlock is unavailable; plugin filesystem isolation requires Linux 5.13 or newer",
        );
    }
    Ok(result as u32)
}

fn create_ruleset(handled_access_fs: u64) -> Result<OwnedFd> {
    let attr = RulesetAttr { handled_access_fs };
    let result = unsafe {
        libc::syscall(
            libc::SYS_landlock_create_ruleset,
            &attr as *const RulesetAttr,
            std::mem::size_of::<RulesetAttr>(),
            0u32,
        )
    };
    if result < 0 {
        return Err(std::io::Error::last_os_error()).context("failed to create Landlock ruleset");
    }
    let fd = unsafe { OwnedFd::from_raw_fd(result as libc::c_int) };
    let flags = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_GETFD) };
    if flags < 0
        || unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_SETFD, flags | libc::FD_CLOEXEC) } < 0
    {
        return Err(std::io::Error::last_os_error())
            .context("failed to mark the Landlock ruleset close-on-exec");
    }
    Ok(fd)
}

fn add_rule(ruleset: &OwnedFd, path: &Path, allowed_access: u64) -> Result<()> {
    let file = open_path(path)
        .with_context(|| format!("failed to open plugin filesystem path {}", path.display()))?;
    let attr = PathBeneathAttr {
        allowed_access,
        parent_fd: file.as_raw_fd(),
    };
    let result = unsafe {
        libc::syscall(
            libc::SYS_landlock_add_rule,
            ruleset.as_raw_fd(),
            RULE_PATH_BENEATH,
            &attr as *const PathBeneathAttr,
            0u32,
        )
    };
    if result != 0 {
        let error = std::io::Error::last_os_error();
        if error.raw_os_error() == Some(libc::EINVAL) {
            bail!(
                "the kernel rejected a Landlock rule for {}; the path is not supported",
                path.display()
            );
        }
        return Err(error)
            .with_context(|| format!("failed to add a Landlock rule for {}", path.display()));
    }
    Ok(())
}

fn open_path(path: &Path) -> Result<OwnedFd> {
    let path = CString::new(path.as_os_str().as_bytes())
        .context("plugin filesystem path contains a NUL byte")?;
    let fd = unsafe {
        libc::open(
            path.as_ptr(),
            libc::O_PATH | libc::O_CLOEXEC | libc::O_NOFOLLOW,
        )
    };
    if fd < 0 {
        return Err(std::io::Error::last_os_error()).context("failed to open path");
    }
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}
