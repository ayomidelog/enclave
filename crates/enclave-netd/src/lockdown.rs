//! Privilege lockdown for the `netd` process.
//!
//! `netd` handles untrusted bytes, so after binding its sockets it
//! sheds everything it does not need: every capability leaves the
//! bounding and active sets, `no_new_privs` is set, and a seccomp
//! filter returns `EPERM` for the syscalls that could reach back
//! into the host (namespaces, mounts, modules, keys, tracing,
//! `io_uring`). What remains can answer DNS, proxy bytes, and talk
//! to the daemon over the control and fd channels — and nothing
//! else. Upstream dials and in-netns binds run in the daemon's
//! privileged helper for exactly this reason.
//!
//! A final self-check proves the confinement (`setns` and `SO_MARK`
//! must fail); any step failing aborts startup, so `netd` never
//! serves half-confined.

use anyhow::{Context, Result};

const CAP_HEADER_VERSION_3: u32 = 0x2008_0522;
const SECCOMP_RET_ALLOW: u32 = 0x7fff_0000;
const SECCOMP_RET_ERRNO: u32 = 0x0005_0000;
const SECCOMP_RET_KILL_PROCESS: u32 = 0x8000_0000;

#[cfg(target_arch = "x86_64")]
const AUDIT_ARCH_EXPECTED: u32 = 0xC000_003E;
#[cfg(target_arch = "aarch64")]
const AUDIT_ARCH_EXPECTED: u32 = 0xC000_00B7;
#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
compile_error!("netd lockdown supports x86_64 and aarch64 only");

#[repr(C)]
struct CapUserHeader {
    version: u32,
    pid: i32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct CapUserData {
    effective: u32,
    permitted: u32,
    inheritable: u32,
}

/// Drop all capabilities, set `no_new_privs`, install the seccomp
/// denylist, and prove the result. Call after binding and before
/// serving: every later thread inherits the confinement.
pub fn lockdown() -> Result<()> {
    drop_all_capabilities()?;
    set_no_new_privs()?;
    install_seccomp_filter()?;
    prove_confinement()?;
    Ok(())
}

fn drop_all_capabilities() -> Result<()> {
    let last_cap: u32 = std::fs::read_to_string("/proc/sys/kernel/cap_last_cap")
        .ok()
        .and_then(|text| text.trim().parse().ok())
        .unwrap_or(40);
    for cap in 0..=last_cap {
        let rc = unsafe { libc::prctl(libc::PR_CAPBSET_DROP, cap as libc::c_ulong, 0, 0, 0) };
        if rc != 0 {
            let error = std::io::Error::last_os_error();
            // Unprivileged processes hold no CAP_SETPCAP and cannot drop from
            // the bounding set at all (EPERM at cap 0) — but they also hold
            // no permitted capabilities to regain, and no_new_privs (set
            // next) closes the file-capability path. Skip the loop rather
            // than fail an otherwise confinable unprivileged netd.
            if error.raw_os_error() == Some(libc::EPERM) && unsafe { libc::geteuid() } != 0 {
                break;
            }
            return Err(error)
                .with_context(|| format!("failed to drop capability {cap} from bounding set"));
        }
    }
    // `capset` takes the two 32-bit words covering capabilities 0-63.
    let mut data = [
        CapUserData {
            effective: 0,
            permitted: 0,
            inheritable: 0,
        },
        CapUserData {
            effective: 0,
            permitted: 0,
            inheritable: 0,
        },
    ];
    let mut header = CapUserHeader {
        version: CAP_HEADER_VERSION_3,
        pid: 0,
    };
    let rc = unsafe {
        libc::syscall(
            libc::SYS_capset,
            &mut header as *mut CapUserHeader,
            data.as_mut_ptr(),
        )
    };
    if rc != 0 {
        return Err(std::io::Error::last_os_error()).context("capset failed");
    }
    Ok(())
}

fn set_no_new_privs() -> Result<()> {
    let rc = unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) };
    if rc != 0 {
        return Err(std::io::Error::last_os_error()).context("failed to set no_new_privs");
    }
    Ok(())
}

fn install_seccomp_filter() -> Result<()> {
    let deny_action = SECCOMP_RET_ERRNO | libc::EPERM as u32;
    let mut filter = vec![
        stmt((libc::BPF_LD | libc::BPF_W | libc::BPF_ABS) as u16, 4),
        jump(
            (libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K) as u16,
            AUDIT_ARCH_EXPECTED,
            1,
            0,
        ),
        stmt(
            (libc::BPF_RET | libc::BPF_K) as u16,
            SECCOMP_RET_KILL_PROCESS,
        ),
        stmt((libc::BPF_LD | libc::BPF_W | libc::BPF_ABS) as u16, 0),
    ];
    for syscall in denied_syscalls() {
        filter.push(jump(
            (libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K) as u16,
            syscall,
            0,
            1,
        ));
        filter.push(stmt((libc::BPF_RET | libc::BPF_K) as u16, deny_action));
    }
    filter.push(stmt(
        (libc::BPF_RET | libc::BPF_K) as u16,
        SECCOMP_RET_ALLOW,
    ));
    let prog = libc::sock_fprog {
        len: filter.len() as u16,
        filter: filter.as_mut_ptr(),
    };
    let rc = unsafe {
        libc::prctl(
            libc::PR_SET_SECCOMP,
            libc::SECCOMP_MODE_FILTER,
            &prog as *const libc::sock_fprog,
        )
    };
    if rc != 0 {
        return Err(std::io::Error::last_os_error()).context("failed to install seccomp filter");
    }
    Ok(())
}

/// Every entry is a way to reach outside the sandbox: namespaces,
/// mounts, kernel modules, keys, tracing, `io_uring`, and the
/// syslog. `clone3` stays allowed: thread creation tries it first
/// and treats anything but `ENOSYS` as fatal, so denying it would
/// break every spawn. Unprivileged `clone3` cannot create
/// namespaces without capabilities we already dropped.
fn denied_syscalls() -> Vec<u32> {
    // On aarch64 the conditional push below compiles out, leaving nothing mutable.
    #[allow(unused_mut)]
    let mut syscalls = vec![
        libc::SYS_acct as u32,
        libc::SYS_add_key as u32,
        libc::SYS_bpf as u32,
        libc::SYS_delete_module as u32,
        libc::SYS_finit_module as u32,
        libc::SYS_fsconfig as u32,
        libc::SYS_fsopen as u32,
        libc::SYS_fsmount as u32,
        libc::SYS_init_module as u32,
        libc::SYS_io_uring_enter as u32,
        libc::SYS_io_uring_register as u32,
        libc::SYS_io_uring_setup as u32,
        libc::SYS_kcmp as u32,
        libc::SYS_kexec_file_load as u32,
        libc::SYS_kexec_load as u32,
        libc::SYS_keyctl as u32,
        libc::SYS_mknodat as u32,
        libc::SYS_mount as u32,
        libc::SYS_mount_setattr as u32,
        libc::SYS_move_mount as u32,
        libc::SYS_name_to_handle_at as u32,
        libc::SYS_open_by_handle_at as u32,
        libc::SYS_open_tree as u32,
        libc::SYS_perf_event_open as u32,
        libc::SYS_personality as u32,
        libc::SYS_pivot_root as u32,
        libc::SYS_process_vm_readv as u32,
        libc::SYS_process_vm_writev as u32,
        libc::SYS_ptrace as u32,
        libc::SYS_quotactl as u32,
        libc::SYS_reboot as u32,
        libc::SYS_request_key as u32,
        libc::SYS_setns as u32,
        libc::SYS_swapoff as u32,
        libc::SYS_swapon as u32,
        libc::SYS_syslog as u32,
        libc::SYS_umount2 as u32,
        libc::SYS_unshare as u32,
        libc::SYS_userfaultfd as u32,
    ];
    // aarch64 has no mknod syscall (asm-generic provides mknodat only).
    #[cfg(not(target_arch = "aarch64"))]
    syscalls.push(libc::SYS_mknod as u32);
    syscalls
}

fn stmt(code: u16, k: u32) -> libc::sock_filter {
    libc::sock_filter {
        code,
        jt: 0,
        jf: 0,
        k,
    }
}

fn jump(code: u16, k: u32, jt: u8, jf: u8) -> libc::sock_filter {
    libc::sock_filter { code, jt, jf, k }
}

/// The confinement must actually hold: joining even our own netns
/// and marking a socket both require privilege we just dropped, so
/// either succeeding aborts startup instead of serving exposed.
fn prove_confinement() -> Result<()> {
    use std::os::unix::io::AsRawFd;
    // An unreadable self-netns skips the setns proof entirely, which
    // would let startup proceed half-proven: fail startup instead.
    let ns = std::fs::File::open("/proc/self/ns/net")
        .context("confinement self-check: cannot open /proc/self/ns/net")?;
    if unsafe { libc::setns(ns.as_raw_fd(), 0) } == 0 {
        anyhow::bail!("confinement broken: setns succeeded after lockdown");
    }
    let socket = socket2::Socket::new(
        socket2::Domain::IPV4,
        socket2::Type::STREAM,
        Some(socket2::Protocol::TCP),
    )
    .context("self-check socket failed")?;
    let mark: libc::c_uint = 1;
    let rc = unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_MARK,
            &mark as *const libc::c_uint as *const libc::c_void,
            std::mem::size_of::<libc::c_uint>() as libc::socklen_t,
        )
    };
    if rc == 0 {
        anyhow::bail!("confinement broken: SO_MARK succeeded after lockdown");
    }
    Ok(())
}
