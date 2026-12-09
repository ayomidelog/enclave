//! Pseudo-terminal allocation for interactive exec streams.

use std::fs::File;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, RawFd};

use anyhow::{Context, Result};

pub struct Pty {
    pub master: File,
    pub slave: File,
}

pub fn open(rows: u16, cols: u16) -> Result<Pty> {
    let mut master = -1;
    let mut slave = -1;
    let size = window_size(rows, cols);
    let result = unsafe {
        libc::openpty(
            &mut master,
            &mut slave,
            std::ptr::null_mut(),
            std::ptr::null(),
            &size,
        )
    };
    if result != 0 {
        return Err(io::Error::last_os_error()).context("failed to allocate a pseudo-terminal");
    }
    let master = unsafe { File::from_raw_fd(master) };
    let slave = unsafe { File::from_raw_fd(slave) };
    set_cloexec(master.as_raw_fd(), true)?;
    set_cloexec(slave.as_raw_fd(), false)?;
    Ok(Pty { master, slave })
}

pub fn inherit(file: &impl std::os::fd::AsRawFd) -> Result<()> {
    set_cloexec(file.as_raw_fd(), false)
}

pub fn resize(master: &File, cols: u16, rows: u16) -> Result<()> {
    let size = window_size(rows, cols);
    let result = unsafe { libc::ioctl(master.as_raw_fd(), libc::TIOCSWINSZ, &size) };
    if result != 0 {
        return Err(io::Error::last_os_error()).context("failed to resize the pseudo-terminal");
    }
    Ok(())
}

/// Make the calling process a session leader without a controlling terminal.
pub fn prepare_child_session() -> io::Result<()> {
    if unsafe { libc::setsid() } == -1 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Attach the slave to the current process as stdin, stdout, and stderr.
pub fn attach_slave(fd: RawFd) -> Result<()> {
    if fd < 0 {
        anyhow::bail!("invalid pty slave descriptor {fd}");
    }
    if unsafe { libc::getsid(0) } != unsafe { libc::getpid() } {
        prepare_child_session().context("failed to create the pty session")?;
    }
    if unsafe { libc::ioctl(fd, libc::TIOCSCTTY, 0) } != 0 {
        return Err(io::Error::last_os_error())
            .context("failed to attach the controlling terminal");
    }
    for target in [libc::STDIN_FILENO, libc::STDOUT_FILENO, libc::STDERR_FILENO] {
        if unsafe { libc::dup2(fd, target) } == -1 {
            return Err(io::Error::last_os_error()).context("failed to connect the pty slave");
        }
    }
    if fd > libc::STDERR_FILENO {
        unsafe {
            libc::close(fd);
        }
    }
    Ok(())
}

fn window_size(rows: u16, cols: u16) -> libc::winsize {
    libc::winsize {
        ws_row: rows.max(1),
        ws_col: cols.max(1),
        ws_xpixel: 0,
        ws_ypixel: 0,
    }
}

fn set_cloexec(fd: RawFd, enabled: bool) -> Result<()> {
    let flags = if enabled { libc::FD_CLOEXEC } else { 0 };
    if unsafe { libc::fcntl(fd, libc::F_SETFD, flags) } == -1 {
        return Err(io::Error::last_os_error()).context("failed to set pty descriptor flags");
    }
    Ok(())
}
