use std::os::unix::net::UnixDatagram;

pub(super) fn ready() {
    send("READY=1\nSTATUS=Serving workspaces\n");
}

pub(super) fn stopping() {
    send("STOPPING=1\nSTATUS=Stopping\n");
}

/// Ping the supervisor watchdog, when one is configured.
///
/// systemd sets `WATCHDOG_USEC` alongside `WatchdogSec=`; without it no pings
/// are expected and this is a no-op. The pings go out at half the configured
/// interval from a dedicated thread that dies with the process.
pub(super) fn spawn_watchdog() {
    let Some(every) = std::env::var("WATCHDOG_USEC")
        .ok()
        .and_then(|raw| raw.parse::<u64>().ok())
        .filter(|usec| *usec > 0)
        .map(|usec| std::time::Duration::from_micros(usec / 2))
    else {
        return;
    };
    if std::env::var_os("NOTIFY_SOCKET").is_none() {
        return;
    }
    if let Err(error) = std::thread::Builder::new()
        .name("enclave-watchdog".to_string())
        .spawn(move || loop {
            std::thread::sleep(every);
            send("WATCHDOG=1\n");
        })
    {
        tracing::warn!("watchdog thread failed to spawn, continuing without it: {error}");
    }
}

fn send(message: &str) {
    let Some(socket) = std::env::var_os("NOTIFY_SOCKET") else {
        return;
    };
    let Ok(datagram) = UnixDatagram::unbound() else {
        return;
    };
    let _ = datagram.send_to(message.as_bytes(), socket);
}
