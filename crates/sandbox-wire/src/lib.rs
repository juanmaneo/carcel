//! Bounded, versioned binary protocol in front of a [`Broker`].
//!
//! Request: `version, opcode, body`. Response: `version, status, body`. Integers are big-endian.
//! Opcodes: `1` open (`flags u8, path_len u16, path`), `2` read (`id u64, len u16`),
//! `3` write (`id u64, len u16, data`), `4` close (`id u64`). Open flags: `1` read, `2` write,
//! `4` create, `8` truncate. Statuses: `0` ok, `1` malformed, `2` invalid handle, `3` table full,
//! `4` too large, `5` denied, `6` not found, `7` other I/O or quota, `8` bad version, `9` bad opcode.
//! Success bodies: open returns the handle (`u64`), read returns the data, write returns the
//! accepted byte count (`u16`), and close returns nothing.
//!
//! On Unix, [`Server`] serves concurrent sessions over a [`Listener`] such as a
//! [`std::os::unix::net::UnixListener`], and [`connect_unix`] returns a [`Client`] for a socket path.

mod client;
#[cfg(unix)]
mod server;
#[cfg(unix)]
mod unix;

pub use client::{Client, ClientError};
use sandbox_broker::{Broker, BrokerError, HandleId};
use sandbox_pal::Pal;
use sandbox_types::OpenOptions;
#[cfg(unix)]
pub use server::{
    ConnectionError, Listener, Server, ServerConfig, ServerPanicked, SessionStream, ZeroTimeout,
};
use std::io::{self, ErrorKind, Read, Write};
#[cfg(unix)]
pub use unix::{UnixClient, connect_unix};

/// Protocol version carried in every frame.
pub const VERSION: u8 = 1;
/// Largest accepted request: a write header (`version, opcode, id u64, len u16`, 12 bytes) plus a
/// full `u16` payload. Other opcodes carry shorter headers or payloads.
pub const MAX_FRAME_BYTES: usize = 12 + 65_535;

const PREFIX_BYTES: usize = 4;

pub(crate) const FLAG_READ: u8 = 1;
pub(crate) const FLAG_WRITE: u8 = 2;
pub(crate) const FLAG_CREATE: u8 = 4;
pub(crate) const FLAG_TRUNCATE: u8 = 8;
const KNOWN_FLAGS: u8 = FLAG_READ | FLAG_WRITE | FLAG_CREATE | FLAG_TRUNCATE;

/// Stream framing failure.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum FrameError {
    /// The declared or supplied payload exceeds [`MAX_FRAME_BYTES`].
    #[error("frame too large")]
    TooLarge,
    /// The stream failed or ended inside a frame.
    #[error("frame stream I/O failed")]
    Io(#[from] io::Error),
}

/// Reads one `u32` big-endian length-prefixed frame.
///
/// Returns `Ok(None)` on a clean end of stream before any prefix byte. The declared length is
/// checked against [`MAX_FRAME_BYTES`] before the payload is read or allocated.
///
/// # Errors
/// [`FrameError::TooLarge`] for an oversized prefix; [`FrameError::Io`] for stream failures and
/// for EOF inside the prefix or payload (`UnexpectedEof`).
pub fn read_frame<R: Read>(reader: &mut R) -> Result<Option<Vec<u8>>, FrameError> {
    let mut prefix = [0_u8; PREFIX_BYTES];
    let filled = read_up_to(reader, &mut prefix)?;
    if filled == 0 {
        return Ok(None);
    }
    if filled < PREFIX_BYTES {
        return Err(io::Error::new(
            ErrorKind::UnexpectedEof,
            "stream ended inside a frame length",
        )
        .into());
    }
    let declared = u32::from_be_bytes(prefix);
    let len = match usize::try_from(declared) {
        Ok(len) if len <= MAX_FRAME_BYTES => len,
        _ => return Err(FrameError::TooLarge),
    };
    let mut payload = vec![0; len];
    reader.read_exact(&mut payload)?;
    Ok(Some(payload))
}

/// Writes `payload` as one `u32` big-endian length-prefixed frame.
///
/// # Errors
/// [`FrameError::TooLarge`] before anything is written; [`FrameError::Io`] for write failures.
pub fn write_frame<W: Write>(writer: &mut W, payload: &[u8]) -> Result<(), FrameError> {
    let prefix = match u32::try_from(payload.len()) {
        Ok(len) if payload.len() <= MAX_FRAME_BYTES => len,
        _ => return Err(FrameError::TooLarge),
    };
    writer.write_all(&prefix.to_be_bytes())?;
    writer.write_all(payload)?;
    Ok(())
}

/// Serves framed requests until clean EOF, releasing session handles on return.
///
/// # Errors
/// Returns [`FrameError`] for invalid framing or stream I/O failures. Policy failures
/// are returned to the peer as response status bytes.
pub fn serve<P: Pal, R: Read, W: Write>(
    mut broker: Broker<P>,
    reader: &mut R,
    writer: &mut W,
) -> Result<(), FrameError> {
    while let Some(request) = read_frame(reader)? {
        write_frame(writer, &handle_frame(&mut broker, &request))?;
        writer.flush()?;
    }
    Ok(())
}

fn read_up_to<R: Read>(reader: &mut R, buf: &mut [u8]) -> io::Result<usize> {
    let mut filled = 0;
    while filled < buf.len() {
        match reader.read(&mut buf[filled..]) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(error) if error.kind() == ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
    Ok(filled)
}

#[derive(Debug, thiserror::Error)]
enum WireError {
    #[error("unsupported protocol version")]
    Version,
    #[error("unknown opcode")]
    Opcode,
    #[error("malformed frame")]
    Malformed,
    #[error("frame too large")]
    FrameTooLarge,
    #[error(transparent)]
    Broker(#[from] BrokerError),
}

impl WireError {
    fn status(&self) -> u8 {
        match self {
            Self::Malformed => 1,
            Self::Broker(BrokerError::InvalidHandle) => 2,
            Self::Broker(BrokerError::TableFull) => 3,
            Self::FrameTooLarge | Self::Broker(BrokerError::TooLarge) => 4,
            Self::Broker(BrokerError::Io(source)) => match source.kind() {
                ErrorKind::PermissionDenied => 5,
                ErrorKind::NotFound => 6,
                _ => 7,
            },
            Self::Version => 8,
            Self::Opcode => 9,
        }
    }
}

/// Decodes one request frame, runs it on `broker`, and returns the response frame.
///
/// Every failure becomes a status byte; the typed cause stays inside the broker.
pub fn handle_frame<P: Pal>(broker: &mut Broker<P>, frame: &[u8]) -> Vec<u8> {
    match dispatch(broker, frame) {
        Ok(body) => [&[VERSION, 0][..], &body].concat(),
        Err(error) => vec![VERSION, error.status()],
    }
}

fn dispatch<P: Pal>(broker: &mut Broker<P>, frame: &[u8]) -> Result<Vec<u8>, WireError> {
    if frame.len() > MAX_FRAME_BYTES {
        return Err(WireError::FrameTooLarge);
    }
    let mut cursor = frame;
    if take_array::<1>(&mut cursor)?[0] != VERSION {
        return Err(WireError::Version);
    }
    let opcode = take_array::<1>(&mut cursor)?[0];
    let body = match opcode {
        1 => {
            let flags = take_array::<1>(&mut cursor)?[0];
            let path = take_str(&mut cursor)?;
            let options = options_from(flags)?;
            finish(cursor)?;
            broker.open(path, options)?.as_raw().to_be_bytes().to_vec()
        }
        2 => {
            let id = take_id(&mut cursor)?;
            let len = usize::from(take_u16(&mut cursor)?);
            finish(cursor)?;
            broker.read(id, len)?
        }
        3 => {
            let id = take_id(&mut cursor)?;
            let data = take_bytes(&mut cursor)?;
            finish(cursor)?;
            broker.write(id, data)?.to_be_bytes().to_vec()
        }
        4 => {
            let id = take_id(&mut cursor)?;
            finish(cursor)?;
            broker.close(id)?;
            Vec::new()
        }
        _ => return Err(WireError::Opcode),
    };
    Ok(body)
}

fn options_from(flags: u8) -> Result<OpenOptions, WireError> {
    if flags & !KNOWN_FLAGS != 0 {
        return Err(WireError::Malformed);
    }
    Ok(OpenOptions {
        read: flags & FLAG_READ != 0,
        write: flags & FLAG_WRITE != 0,
        create: flags & FLAG_CREATE != 0,
        truncate: flags & FLAG_TRUNCATE != 0,
    })
}

fn finish(cursor: &[u8]) -> Result<(), WireError> {
    if cursor.is_empty() {
        Ok(())
    } else {
        Err(WireError::Malformed)
    }
}

fn take_array<const N: usize>(cursor: &mut &[u8]) -> Result<[u8; N], WireError> {
    let (head, rest) = cursor
        .split_first_chunk::<N>()
        .ok_or(WireError::Malformed)?;
    *cursor = rest;
    Ok(*head)
}

fn take_u16(cursor: &mut &[u8]) -> Result<u16, WireError> {
    Ok(u16::from_be_bytes(take_array(cursor)?))
}

fn take_id(cursor: &mut &[u8]) -> Result<HandleId, WireError> {
    Ok(HandleId::from_raw(u64::from_be_bytes(take_array(cursor)?)))
}

fn take_bytes<'a>(cursor: &mut &'a [u8]) -> Result<&'a [u8], WireError> {
    let len = usize::from(take_u16(cursor)?);
    let (head, rest) = cursor.split_at_checked(len).ok_or(WireError::Malformed)?;
    *cursor = rest;
    Ok(head)
}

fn take_str<'a>(cursor: &mut &'a [u8]) -> Result<&'a str, WireError> {
    std::str::from_utf8(take_bytes(cursor)?).map_err(|_| WireError::Malformed)
}
