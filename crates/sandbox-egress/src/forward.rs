use crate::tunnel::tunnel;
use std::io;
use std::net::TcpStream;
use std::os::unix::net::UnixStream;
use std::path::Path;

/// Forwards one TCP connection from the guest to the relay's Unix socket at `socket`, in both
/// directions, until both directions end. The relay parses the `CONNECT` request, so the bridge
/// copies bytes without interpreting them.
///
/// # Errors
///
/// Returns an error when the relay socket cannot be reached, with the socket path in its message,
/// or when the tunnel fails.
pub fn forward_connection(client: TcpStream, socket: &Path) -> io::Result<()> {
    let upstream = UnixStream::connect(socket).map_err(|source| {
        io::Error::new(
            source.kind(),
            format!(
                "could not reach the egress relay at `{}`: {source}",
                socket.display()
            ),
        )
    })?;
    tunnel(&client, &upstream)
}
