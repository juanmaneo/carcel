//! TLS ClientHello reader for the CONNECT relay.
//!
//! After a `CONNECT` is admitted, the relay reads the client's first TLS message and checks that
//! its server name is the name the client asked for. Records are reassembled into the first
//! handshake message, and every byte read is kept so the caller can replay it to the server.

use crate::deadline::Deadline;
use crate::destination::MAX_NAME_LEN;
use std::io::{self, Read};
use std::os::unix::net::UnixStream;

/// Content type of a TLS handshake record.
const HANDSHAKE: u8 = 22;
/// Handshake message type of a ClientHello.
const CLIENT_HELLO: u8 = 1;
/// Server-name extension type.
const SERVER_NAME: u16 = 0;
/// Encrypted ClientHello (ECH) extension type. Its inner server name cannot be checked by the
/// relay.
const ENCRYPTED_CLIENT_HELLO: u16 = 0xfe0d;
/// `encrypted_server_name` extension type from the pre-ECH draft. Like ECH, it hides a name the
/// relay cannot check, so it is refused.
const ENCRYPTED_SERVER_NAME: u16 = 0xffce;
/// `host_name` entry type inside a server-name list.
const HOST_NAME: u8 = 0;
/// Record header: content type, protocol version, and payload length.
const RECORD_HEADER: usize = 5;
/// Handshake message header: message type and three length octets.
const MESSAGE_HEADER: usize = 4;
/// Fixed part of a ClientHello before the session id: version and random.
const HELLO_FIXED: usize = 34;
/// Largest record payload, as the record protocol bounds it.
const MAX_RECORD: usize = 16384;
/// Largest handshake message the relay reassembles.
const MAX_MESSAGE: usize = 16384;
/// Largest total the relay buffers across records. A 16 KiB message can span two records, and the
/// slack keeps a client from growing the buffer without end by sending empty records.
const MAX_TOTAL: usize = 40960;

/// Failures while reading the TLS ClientHello of a CONNECTed client.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum HelloError {
    /// The first bytes are not a TLS handshake record.
    #[error("the connection does not start with a TLS handshake")]
    NotTls,
    /// The first TLS handshake message is not a ClientHello.
    #[error("the first TLS message is not a ClientHello")]
    NotClientHello,
    /// A record, the handshake message, or the buffered total is too large.
    #[error("the TLS ClientHello is too large")]
    TooLarge,
    /// The ClientHello cannot be parsed.
    #[error("the TLS ClientHello is malformed")]
    Malformed,
    /// The ClientHello carries no server name.
    #[error("the TLS ClientHello carries no server name")]
    NoServerName,
    /// The ClientHello carries more than one server name.
    #[error("the TLS ClientHello carries more than one server name")]
    AmbiguousServerName,
    /// The ClientHello uses ECH or the pre-ECH ESNI extension, so its inner server name cannot be
    /// checked.
    #[error("encrypted ClientHello is not allowed")]
    EncryptedClientHello,
    /// The server name is not one UTF-8 `host_name` entry of at most 253 octets.
    #[error("the TLS ClientHello server name is invalid")]
    InvalidServerName,
    /// Reading from the client failed.
    #[error("reading the TLS ClientHello failed")]
    Io(#[source] io::Error),
}

/// The first ClientHello of a CONNECTed client.
pub(crate) struct ClientHello {
    /// The single server name the client announced.
    pub(crate) server_name: String,
    /// Every byte read so far, replayed to the server the client wants to reach.
    pub(crate) raw: Vec<u8>,
}

/// Reads the first TLS message from `client` and extracts its server name. Every socket read is
/// bounded by `deadline`.
///
/// # Errors
///
/// Returns [`HelloError::Io`] when reading fails or the deadline passes, [`HelloError::NotTls`]
/// when the first record is not a TLS handshake record, [`HelloError::NotClientHello`] when the
/// first message is not a ClientHello, [`HelloError::TooLarge`] when a record or the message
/// exceeds its limit, and the parse errors of [`HelloError`] when the ClientHello does not carry
/// one valid server name or uses ECH or ESNI.
pub(crate) fn read(
    client: &mut UnixStream,
    deadline: &Deadline,
) -> Result<ClientHello, HelloError> {
    let mut raw = Vec::new();
    let mut message = Vec::new();
    let mut first = true;
    loop {
        let (content_type, record) = read_record(client, deadline, &mut raw)?;
        if content_type != HANDSHAKE {
            if first {
                return Err(HelloError::NotTls);
            }
            return Err(HelloError::Malformed);
        }
        first = false;
        message.extend_from_slice(&record);
        if raw.len() > MAX_TOTAL {
            return Err(HelloError::TooLarge);
        }
        if let Some(body) = message_body(&message)? {
            return Ok(ClientHello {
                server_name: parse(body)?,
                raw,
            });
        }
    }
}

/// Returns the ClientHello body once the buffered handshake message is complete.
fn message_body(message: &[u8]) -> Result<Option<&[u8]>, HelloError> {
    if message.len() < MESSAGE_HEADER {
        return Ok(None);
    }
    if message[0] != CLIENT_HELLO {
        return Err(HelloError::NotClientHello);
    }
    let length =
        usize::from(message[1]) << 16 | usize::from(message[2]) << 8 | usize::from(message[3]);
    if length > MAX_MESSAGE {
        return Err(HelloError::TooLarge);
    }
    Ok(message.get(MESSAGE_HEADER..MESSAGE_HEADER + length))
}

/// Socket reads for the ClientHello. The deadline is armed before every `read` call, not once per
/// record: the socket timeout applies to each call, so a client that sends one octet at a time
/// keeps every read inside its timeout and the deadline would never fire.
struct DeadlineReader<'a> {
    client: &'a mut UnixStream,
    deadline: &'a Deadline,
}

impl Read for DeadlineReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.deadline
            .arm(self.client)
            .and_then(|()| self.client.read(buf))
    }
}

/// Reads one record from `client`, appends its header and payload to `raw`, and returns the
/// content type with the payload.
fn read_record(
    client: &mut UnixStream,
    deadline: &Deadline,
    raw: &mut Vec<u8>,
) -> Result<(u8, Vec<u8>), HelloError> {
    let mut reader = DeadlineReader { client, deadline };
    let mut header = [0_u8; RECORD_HEADER];
    reader.read_exact(&mut header).map_err(HelloError::Io)?;
    let length = usize::from(header[3]) << 8 | usize::from(header[4]);
    if length > MAX_RECORD {
        return Err(HelloError::TooLarge);
    }
    let mut payload = vec![0_u8; length];
    reader.read_exact(&mut payload).map_err(HelloError::Io)?;
    raw.extend_from_slice(&header);
    raw.extend_from_slice(&payload);
    Ok((header[0], payload))
}

/// Extracts the single server name from a ClientHello body.
fn parse(body: &[u8]) -> Result<String, HelloError> {
    let mut reader = Reader::new(body);
    reader.take(HELLO_FIXED)?; // legacy_version and random
    reader.vector8()?; // session id
    reader.vector16()?; // cipher suites
    reader.vector8()?; // compression methods
    server_name(reader.vector16()?)
}

/// Collects the `host_name` entries of every server-name extension and demands exactly one.
fn server_name(extensions: &[u8]) -> Result<String, HelloError> {
    let mut reader = Reader::new(extensions);
    let mut names: Vec<String> = Vec::new();
    while !reader.is_empty() {
        let extension_type = reader.be_u16()?;
        let data = reader.vector16()?;
        if extension_type == ENCRYPTED_CLIENT_HELLO || extension_type == ENCRYPTED_SERVER_NAME {
            return Err(HelloError::EncryptedClientHello);
        }
        if extension_type == SERVER_NAME {
            host_names(data, &mut names)?;
        }
    }
    match names.as_slice() {
        [name] => Ok(name.clone()),
        [] => Err(HelloError::NoServerName),
        [..] => Err(HelloError::AmbiguousServerName),
    }
}

/// Reads the entries of one server-name extension. Any entry that is not a `host_name` entry is
/// refused, and bytes after the name list are ignored: the server parses them again if it cares.
fn host_names(data: &[u8], names: &mut Vec<String>) -> Result<(), HelloError> {
    let mut reader = Reader::new(data);
    let list = reader.vector16()?;
    let mut entries = Reader::new(list);
    while let Some((name_type, rest)) = entries.bytes.split_first() {
        let name_type = *name_type;
        entries.bytes = rest;
        let name = entries.vector16()?;
        if name_type != HOST_NAME {
            return Err(HelloError::InvalidServerName);
        }
        // No allowlisted name is longer than MAX_NAME_LEN, so a longer one can never match.
        if name.len() > MAX_NAME_LEN {
            return Err(HelloError::InvalidServerName);
        }
        let text = std::str::from_utf8(name).map_err(|_| HelloError::InvalidServerName)?;
        names.push(text.to_owned());
    }
    Ok(())
}

/// Bounds-checked reader over ClientHello bytes. Every read past the end is a malformed hello.
struct Reader<'a> {
    bytes: &'a [u8],
}

impl<'a> Reader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes }
    }

    fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    fn take(&mut self, count: usize) -> Result<&'a [u8], HelloError> {
        if self.bytes.len() < count {
            return Err(HelloError::Malformed);
        }
        let (prefix, rest) = self.bytes.split_at(count);
        self.bytes = rest;
        Ok(prefix)
    }

    fn u8(&mut self) -> Result<u8, HelloError> {
        Ok(self.take(1)?[0])
    }

    fn be_u16(&mut self) -> Result<u16, HelloError> {
        let bytes = self.take(2)?;
        Ok(u16::from_be_bytes([bytes[0], bytes[1]]))
    }

    /// Reads a vector with a one-octet length prefix.
    fn vector8(&mut self) -> Result<&'a [u8], HelloError> {
        let length = usize::from(self.u8()?);
        self.take(length)
    }

    /// Reads a vector with a two-octet length prefix.
    fn vector16(&mut self) -> Result<&'a [u8], HelloError> {
        let length = usize::from(self.be_u16()?);
        self.take(length)
    }
}
