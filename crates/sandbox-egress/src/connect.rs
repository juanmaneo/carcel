use crate::client_hello::{self, HelloError};
use crate::deadline::Deadline;
use crate::destination::{Destination, DestinationError, Host};
use crate::tunnel::{TUNNEL_IDLE, set_timeouts, tunnel};
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::os::unix::net::UnixStream;
use std::time::Duration;

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_HEAD_BYTES: usize = 8192;
const CONNECTED: &[u8] = b"HTTP/1.1 200 Connection established\r\n\r\n";

/// A rejected or failed CONNECT request.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ConnectionError {
    /// The request used a method other than CONNECT.
    #[error("only HTTP CONNECT is allowed")]
    NotConnect,
    /// The request head is invalid.
    #[error("invalid CONNECT request: {0}")]
    BadRequest(&'static str),
    /// The destination authority is invalid.
    #[error("invalid CONNECT destination")]
    InvalidAuthority(#[source] DestinationError),
    /// The destination is not on the allowlist.
    #[error("destination `{destination}` is not allowed")]
    NotAllowed { destination: Destination },
    /// The allowed destination could not be reached.
    #[error("destination `{destination}` is unreachable")]
    Unreachable {
        destination: Destination,
        #[source]
        source: io::Error,
    },
    /// The TLS ClientHello could not be read or parsed.
    #[error("invalid TLS ClientHello for `{destination}`")]
    Hello {
        destination: Destination,
        #[source]
        source: HelloError,
    },
    /// The ClientHello's server name differs from the CONNECT destination. The guest chose the name,
    /// so the message shows it escaped.
    #[error("server name {server_name:?} does not match `{destination}`")]
    ServerNameMismatch {
        destination: Destination,
        server_name: String,
    },
    /// Client-side I/O failed.
    #[error("client connection failed")]
    Client(#[source] io::Error),
    /// The established tunnel failed.
    #[error("tunnel to `{destination}` failed")]
    Tunnel {
        destination: Destination,
        #[source]
        source: io::Error,
    },
}

impl ConnectionError {
    fn response(&self) -> Option<&'static [u8]> {
        match self {
            Self::NotConnect => Some(
                b"HTTP/1.1 405 Method Not Allowed\r\nAllow: CONNECT\r\nConnection: close\r\n\r\n",
            ),
            Self::BadRequest(_) | Self::InvalidAuthority(_) => {
                Some(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")
            }
            Self::NotAllowed { .. } => Some(b"HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n"),
            Self::Unreachable { .. } => {
                Some(b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n")
            }
            Self::Hello { .. }
            | Self::ServerNameMismatch { .. }
            | Self::Client(_)
            | Self::Tunnel { .. } => None,
        }
    }
}

/// Accepts one CONNECT request, checks it against `allowed`, and tunnels the connection.
///
/// For name destinations, the relay checks that the first TLS ClientHello has a matching SNI.
/// IP-literal destinations have no name to compare and skip that check.
///
/// # Errors
///
/// Returns a typed error when the request is malformed, denied, unreachable, does not match its
/// TLS server name, or fails during client I/O or tunneling. Rejections with an HTTP status attempt
/// to write that status before returning.
pub fn serve_connection(
    mut client: UnixStream,
    allowed: &[Destination],
) -> Result<Destination, ConnectionError> {
    client_io(set_timeouts(&client, Some(HANDSHAKE_TIMEOUT)))?;
    let deadline = Deadline::after(HANDSHAKE_TIMEOUT);
    let admitted = admit(&mut client, allowed, &deadline);
    let (destination, mut upstream) = match admitted {
        Ok(value) => value,
        Err(error) => {
            reject(&mut client, &error);
            return Err(error);
        }
    };
    client_io(client.write_all(CONNECTED))?;
    if let Host::Name(name) = destination.host() {
        let hello = client_hello::read(&mut client, &deadline).map_err(|source| {
            ConnectionError::Hello {
                destination: destination.clone(),
                source,
            }
        })?;
        if !hello.server_name.eq_ignore_ascii_case(name) {
            return Err(ConnectionError::ServerNameMismatch {
                destination,
                server_name: hello.server_name,
            });
        }
        upstream
            .write_all(&hello.raw)
            .map_err(|source| ConnectionError::Tunnel {
                destination: destination.clone(),
                source,
            })?;
    }
    // Setting the idle limits is part of starting the tunnel, so its failure is a tunnel failure.
    set_timeouts(&client, Some(TUNNEL_IDLE))
        .and_then(|()| set_timeouts(&upstream, Some(TUNNEL_IDLE)))
        .and_then(|()| tunnel(&client, &upstream))
        .map_err(|source| ConnectionError::Tunnel {
            destination: destination.clone(),
            source,
        })?;
    Ok(destination)
}

fn admit(
    client: &mut UnixStream,
    allowed: &[Destination],
    deadline: &Deadline,
) -> Result<(Destination, TcpStream), ConnectionError> {
    let head = read_head(client, deadline)?;
    let destination = parse_request(&head)?;
    if !allowed.contains(&destination) {
        return Err(ConnectionError::NotAllowed { destination });
    }
    let upstream =
        connect_upstream(&destination).map_err(|source| ConnectionError::Unreachable {
            destination: destination.clone(),
            source,
        })?;
    Ok((destination, upstream))
}

fn read_head(client: &mut UnixStream, deadline: &Deadline) -> Result<Vec<u8>, ConnectionError> {
    let mut head = Vec::new();
    let mut byte = [0_u8; 1];
    loop {
        client_io(
            deadline
                .arm(client)
                .and_then(|()| client.read_exact(&mut byte)),
        )?;
        head.push(byte[0]);
        if head.len() > MAX_HEAD_BYTES {
            return Err(ConnectionError::BadRequest("request head is too large"));
        }
        if head.ends_with(b"\r\n\r\n") {
            return Ok(head);
        }
    }
}

fn parse_request(head: &[u8]) -> Result<Destination, ConnectionError> {
    let text = std::str::from_utf8(head)
        .map_err(|_| ConnectionError::BadRequest("request head is not UTF-8"))?;
    let request_line = text.split_once("\r\n").map_or("", |(line, _)| line);
    let fields: Vec<&str> = request_line.split(' ').collect();
    match fields.as_slice() {
        ["CONNECT", authority, version] if version.starts_with("HTTP/") => {
            Destination::parse(authority).map_err(ConnectionError::InvalidAuthority)
        }
        [method, _, _] if *method != "CONNECT" => Err(ConnectionError::NotConnect),
        _ => Err(ConnectionError::BadRequest("malformed request line")),
    }
}

fn connect_upstream(destination: &Destination) -> io::Result<TcpStream> {
    let port = destination.port().get();
    let addresses = match destination.host() {
        Host::Address(address) => vec![SocketAddr::new(*address, port)],
        Host::Name(name) => (name.as_str(), port).to_socket_addrs()?.collect(),
    };
    connect_any(addresses)
}

fn connect_any(addresses: Vec<SocketAddr>) -> io::Result<TcpStream> {
    let mut last_error = io::Error::new(
        io::ErrorKind::AddrNotAvailable,
        "destination resolved to no addresses",
    );
    for address in addresses {
        match TcpStream::connect_timeout(&address, CONNECT_TIMEOUT) {
            Ok(stream) => return Ok(stream),
            Err(error) => last_error = error,
        }
    }
    Err(last_error)
}

fn client_io<T>(result: io::Result<T>) -> Result<T, ConnectionError> {
    result.map_err(ConnectionError::Client)
}

fn reject(client: &mut UnixStream, error: &ConnectionError) {
    if let Some(response) = error.response() {
        // Best-effort response: the request's typed error is returned even if the peer has closed.
        drop(client.write_all(response));
    }
}
