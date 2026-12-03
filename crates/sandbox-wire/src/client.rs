//! Rust client for the frame protocol; the guest-side counterpart of [`crate::serve`].

use crate::{
    FLAG_CREATE, FLAG_READ, FLAG_TRUNCATE, FLAG_WRITE, FrameError, VERSION, read_frame, write_frame,
};
use sandbox_types::OpenOptions;
use std::io::{Read, Write};

const OP_OPEN: u8 = 1;
const OP_READ: u8 = 2;
const OP_WRITE: u8 = 3;
const OP_CLOSE: u8 = 4;
const MAX_STATUS: u8 = 9;

/// Client-side failure.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ClientError {
    /// Framing or transport failure.
    #[error("frame transport failed")]
    Frame(#[from] FrameError),
    /// The peer ended the stream before answering.
    #[error("stream closed before a response")]
    Closed,
    /// The response carried another protocol version.
    #[error("unsupported response version")]
    BadVersion,
    /// The response was too short or its body had the wrong size.
    #[error("malformed response")]
    Malformed,
    /// A path or payload does not fit the `u16` length field.
    #[error("request too large")]
    RequestTooLarge,
    /// The server answered with a non-zero status byte.
    #[error("server status {0}")]
    Status(u8),
    /// An earlier transport or protocol failure left the stream out of sync.
    #[error("session poisoned by an earlier failure")]
    Poisoned,
}

/// Request/response client over a reader and a writer.
#[derive(Debug)]
pub struct Client<R: Read, W: Write> {
    reader: R,
    writer: W,
    poisoned: bool,
}

impl<R: Read, W: Write> Client<R, W> {
    /// Wraps a transport.
    #[must_use]
    pub fn new(reader: R, writer: W) -> Self {
        Self {
            reader,
            writer,
            poisoned: false,
        }
    }

    /// Opens a virtual path and returns the session handle.
    ///
    /// # Errors
    /// [`ClientError`] for transport, protocol, or server-reported failures.
    pub fn open(&mut self, path: &str, options: OpenOptions) -> Result<u64, ClientError> {
        let flags = [
            (options.read, FLAG_READ),
            (options.write, FLAG_WRITE),
            (options.create, FLAG_CREATE),
            (options.truncate, FLAG_TRUNCATE),
        ]
        .into_iter()
        .filter(|(set, _)| *set)
        .fold(0, |acc, (_, flag)| acc | flag);
        let mut request = vec![VERSION, OP_OPEN, flags];
        push_bytes(&mut request, path.as_bytes())?;
        let body = self.call(&request)?;
        Ok(u64::from_be_bytes(self.sized(&body)?))
    }

    /// Reads up to `len` bytes.
    ///
    /// # Errors
    /// [`ClientError`] for transport, protocol, or server-reported failures.
    pub fn read(&mut self, id: u64, len: u16) -> Result<Vec<u8>, ClientError> {
        let mut request = vec![VERSION, OP_READ];
        request.extend(id.to_be_bytes());
        request.extend(len.to_be_bytes());
        let data = self.call(&request)?;
        if data.len() > usize::from(len) {
            self.poisoned = true;
            return Err(ClientError::Malformed);
        }
        Ok(data)
    }

    /// Writes `data` and returns the byte count the server accepted.
    ///
    /// # Errors
    /// [`ClientError`] for transport, protocol, or server-reported failures.
    pub fn write(&mut self, id: u64, data: &[u8]) -> Result<u16, ClientError> {
        let mut request = vec![VERSION, OP_WRITE];
        request.extend(id.to_be_bytes());
        push_bytes(&mut request, data)?;
        let body = self.call(&request)?;
        let count = u16::from_be_bytes(self.sized(&body)?);
        if usize::from(count) > data.len() {
            self.poisoned = true;
            return Err(ClientError::Malformed);
        }
        Ok(count)
    }

    /// Closes a handle.
    ///
    /// # Errors
    /// [`ClientError`] for transport, protocol, or server-reported failures.
    pub fn close(&mut self, id: u64) -> Result<(), ClientError> {
        let mut request = vec![VERSION, OP_CLOSE];
        request.extend(id.to_be_bytes());
        let body = self.call(&request)?;
        if body.is_empty() {
            Ok(())
        } else {
            self.poisoned = true;
            Err(ClientError::Malformed)
        }
    }

    fn sized<const N: usize>(&mut self, body: &[u8]) -> Result<[u8; N], ClientError> {
        body.try_into().map_err(|_| {
            self.poisoned = true;
            ClientError::Malformed
        })
    }

    fn call(&mut self, request: &[u8]) -> Result<Vec<u8>, ClientError> {
        if self.poisoned {
            return Err(ClientError::Poisoned);
        }
        let result = self.exchange(request);
        if matches!(result, Err(ref e) if !matches!(e, ClientError::Status(_))) {
            self.poisoned = true;
        }
        result
    }

    fn exchange(&mut self, request: &[u8]) -> Result<Vec<u8>, ClientError> {
        write_frame(&mut self.writer, request)?;
        self.writer.flush().map_err(FrameError::from)?;
        let response = read_frame(&mut self.reader)?.ok_or(ClientError::Closed)?;
        let (head, body) = response
            .split_first_chunk::<2>()
            .ok_or(ClientError::Malformed)?;
        if head[0] != VERSION {
            return Err(ClientError::BadVersion);
        }
        match head[1] {
            0 => Ok(body.to_vec()),
            status if body.is_empty() && status <= MAX_STATUS => Err(ClientError::Status(status)),
            _ => Err(ClientError::Malformed),
        }
    }
}

fn push_bytes(request: &mut Vec<u8>, bytes: &[u8]) -> Result<(), ClientError> {
    let len = u16::try_from(bytes.len()).map_err(|_| ClientError::RequestTooLarge)?;
    request.extend(len.to_be_bytes());
    request.extend(bytes);
    Ok(())
}
