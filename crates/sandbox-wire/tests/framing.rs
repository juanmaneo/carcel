use sandbox_wire::{FrameError, MAX_FRAME_BYTES, read_frame, write_frame};
use std::io::{self, Cursor, Read, Write};

struct Fragmented<R>(R);

impl<R: Read> Read for Fragmented<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let size = buf.len().min(1);
        self.0.read(&mut buf[..size])
    }
}

struct InterruptedOnce<R> {
    inner: R,
    interrupted: bool,
}

impl<R: Read> Read for InterruptedOnce<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if !self.interrupted {
            self.interrupted = true;
            return Err(io::Error::new(io::ErrorKind::Interrupted, "signal"));
        }
        self.inner.read(buf)
    }
}

#[test]
fn interrupted_prefix_read_is_retried() {
    let mut reader = InterruptedOnce {
        inner: Cursor::new([0, 0, 0, 1, 42]),
        interrupted: false,
    };
    assert_eq!(
        read_frame(&mut reader).expect("interrupted prefix read should be retried"),
        Some(vec![42]),
        "the complete frame should be returned after interruption"
    );
}

struct Failed;

impl Read for Failed {
    fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
        Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "read failed",
        ))
    }
}

impl Write for Failed {
    fn write(&mut self, _: &[u8]) -> io::Result<usize> {
        Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "write failed",
        ))
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[test]
fn fragmented_and_adjacent_frames_round_trip() {
    let mut bytes = Vec::new();
    write_frame(&mut bytes, b"hello").expect("first frame should be written");
    write_frame(&mut bytes, b"").expect("empty frame should be written");
    let mut reader = Fragmented(Cursor::new(bytes));
    assert_eq!(
        read_frame(&mut reader).expect("first frame"),
        Some(b"hello".to_vec())
    );
    assert_eq!(
        read_frame(&mut reader).expect("second frame"),
        Some(Vec::new())
    );
    assert_eq!(read_frame(&mut reader).expect("clean EOF"), None);
}

#[test]
fn incomplete_prefix_and_body_are_errors() {
    for bytes in [&[0, 0][..], &[0, 0, 0, 2, 1][..]] {
        let error = read_frame(&mut Cursor::new(bytes)).expect_err("truncated frame must fail");
        assert!(
            matches!(error, FrameError::Io(ref source) if source.kind() == io::ErrorKind::UnexpectedEof)
        );
    }
}

#[test]
fn size_limit_is_checked_before_reading_or_writing_payload() {
    let size = u32::try_from(MAX_FRAME_BYTES + 1).expect("limit fits u32");
    let error =
        read_frame(&mut Cursor::new(size.to_be_bytes())).expect_err("oversized prefix must fail");
    assert!(matches!(error, FrameError::TooLarge));
    let mut output = Vec::new();
    let error = write_frame(&mut output, &vec![0; MAX_FRAME_BYTES + 1])
        .expect_err("oversized payload must fail");
    assert!(matches!(error, FrameError::TooLarge));
    assert!(
        output.is_empty(),
        "oversized payload must not write a prefix"
    );
}

#[test]
fn maximum_size_frame_round_trips() {
    let payload = vec![7; MAX_FRAME_BYTES];
    let mut bytes = Vec::new();
    write_frame(&mut bytes, &payload).expect("maximum frame should write");
    assert_eq!(
        read_frame(&mut Cursor::new(bytes)).expect("maximum frame should read"),
        Some(payload)
    );
}

struct FailsAfterPrefix {
    accepted: bool,
}

impl Write for FailsAfterPrefix {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if self.accepted {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "payload write failed",
            ));
        }
        self.accepted = true;
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[test]
fn payload_write_failure_after_prefix_is_reported() {
    let error = write_frame(&mut FailsAfterPrefix { accepted: false }, b"x")
        .expect_err("payload write failure must propagate");
    assert!(
        matches!(error, FrameError::Io(ref source) if source.kind() == io::ErrorKind::BrokenPipe)
    );
}

#[test]
fn read_and_write_failures_preserve_io_errors() {
    let read_error = read_frame(&mut Failed).expect_err("read failure must propagate");
    assert!(
        matches!(read_error, FrameError::Io(ref source) if source.kind() == io::ErrorKind::PermissionDenied)
    );
    let write_error = write_frame(&mut Failed, b"x").expect_err("write failure must propagate");
    assert!(
        matches!(write_error, FrameError::Io(ref source) if source.kind() == io::ErrorKind::PermissionDenied)
    );
}
