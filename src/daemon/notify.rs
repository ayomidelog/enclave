use std::os::unix::net::UnixDatagram;

pub(super) fn ready() {
    send("READY=1\nSTATUS=Serving workspaces\n");
}

pub(super) fn stopping() {
    send("STOPPING=1\nSTATUS=Stopping\n");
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
