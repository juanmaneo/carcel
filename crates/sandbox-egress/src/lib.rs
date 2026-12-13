//! Allowlisted egress for a jailed guest: an HTTP `CONNECT` relay that runs on the host, and the
//! TCP-to-Unix-socket bridge that the guest reaches through loopback.
//!
//! The relay admits a `CONNECT` request only when its `host:port` is on the allowlist. For a name
//! destination it also requires the TLS server name in the ClientHello that follows to be the same
//! name, so a client cannot use an allowed host to reach a different site behind the same address.
//! IP-literal destinations skip that check, because no name is in the request to compare with.
//!
//! The crate contains no `unsafe` code. It is Unix-only, because it relies on Unix domain sockets.

#![cfg(unix)]

mod client_hello;
mod connect;
mod deadline;
mod destination;
mod forward;
mod serve;
mod tunnel;

pub use client_hello::HelloError;
pub use connect::{ConnectionError, serve_connection};
pub use destination::{Destination, DestinationError, Host};
pub use forward::forward_connection;
pub use serve::{serve, wait_for_eof};
