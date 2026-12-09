use std::collections::BTreeSet;
use std::path::Path;

use anyhow::anyhow;

use super::capabilities::{denied_syscalls, CAP_CHOWN, CAP_SETGID, CAP_SETUID, EXEC_CAPABILITIES};
use super::masking::{MASK_DIR_TARGETS, MASK_FILE_TARGETS};
use super::readonly::should_ignore_readonly_remount_error;

#[test]
fn denied_syscalls_include_escape_primitives() {
    let syscalls = denied_syscalls(false, false);
    assert!(syscalls.contains(&(libc::SYS_ptrace as u32)));
    assert!(syscalls.contains(&(libc::SYS_setns as u32)));
    assert!(syscalls.contains(&(libc::SYS_unshare as u32)));
    assert!(syscalls.contains(&(libc::SYS_mount as u32)));
    assert!(syscalls.contains(&(libc::SYS_bpf as u32)));
    assert!(syscalls.contains(&(libc::SYS_clone3 as u32)));
}

#[test]
fn exec_capabilities_cover_expected_subset() {
    let keep: BTreeSet<u32> = EXEC_CAPABILITIES.iter().copied().collect();
    assert!(keep.contains(&CAP_CHOWN));
    assert!(keep.contains(&CAP_SETUID));
    assert!(keep.contains(&CAP_SETGID));
    assert!(
        !keep.contains(&21),
        "CAP_SYS_ADMIN must not remain available"
    );
}

#[test]
fn masked_targets_cover_kernel_info_leaks() {
    assert!(MASK_FILE_TARGETS.contains(&"/proc/kallsyms"));
    assert!(MASK_FILE_TARGETS.contains(&"/proc/modules"));
    assert!(MASK_DIR_TARGETS.contains(&"/sys/module"));
}

#[test]
fn exec_seccomp_filter_allows_clone3_for_user_command_compatibility() {
    let syscalls = denied_syscalls(true, false);
    assert!(!syscalls.contains(&(libc::SYS_clone3 as u32)));
}

#[test]
fn readonly_remount_policy_ignores_eperm_for_sys_mounts() {
    let err = anyhow!(std::io::Error::from_raw_os_error(libc::EPERM));
    assert!(should_ignore_readonly_remount_error(
        Path::new("/sys"),
        &err
    ));
    assert!(should_ignore_readonly_remount_error(
        Path::new("/sys/fs/cgroup"),
        &err
    ));
}

#[test]
fn readonly_remount_policy_keeps_proc_sys_strict() {
    let err = anyhow!(std::io::Error::from_raw_os_error(libc::EPERM));
    assert!(!should_ignore_readonly_remount_error(
        Path::new("/proc/sys"),
        &err
    ));
}

#[test]
fn readonly_remount_policy_keeps_non_eperm_errors_strict() {
    let err = anyhow!(std::io::Error::from_raw_os_error(libc::EINVAL));
    assert!(!should_ignore_readonly_remount_error(
        Path::new("/sys"),
        &err
    ));
}

#[test]
fn plugin_filter_allows_plain_fork() {
    use std::os::unix::process::CommandExt;
    let mut filter = super::capabilities::build_deny_filter(true, true);
    let mut command = std::process::Command::new("/bin/sh");
    command
        .arg("-c")
        .arg("true && echo forked-ok")
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    unsafe {
        command.pre_exec(move || {
            if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            super::capabilities::install_raw_filter(&mut filter)
        });
    }
    let output = command.output().expect("spawn sh");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success() && stdout.contains("forked-ok"),
        "status={} stdout={stdout} stderr={stderr}",
        output.status
    );
}
