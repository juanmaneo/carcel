use sandbox_broker::Broker;
use sandbox_fake_pal::FakePal;
use sandbox_jail::Limits;
use sandbox_types::{
    Credentials, Metadata, NodeKind, ObjectId, VirtualGid, VirtualMode, VirtualPath, VirtualUid,
};
use sandbox_view::Sandbox;
use sandbox_wire::{MAX_FRAME_BYTES, VERSION, handle_frame, read_frame, serve, write_frame};
use std::io::{self, Cursor, Write};

const OK: u8 = 0;
const MALFORMED: u8 = 1;
const INVALID_HANDLE: u8 = 2;
const TABLE_FULL: u8 = 3;
const TOO_LARGE: u8 = 4;
const DENIED: u8 = 5;
const NOT_FOUND: u8 = 6;
const IO: u8 = 7;
const BAD_VERSION: u8 = 8;
const BAD_OPCODE: u8 = 9;
const READ: u8 = 1;
const WRITE: u8 = 2;

fn meta() -> Metadata {
    Metadata {
        object_id: ObjectId(0),
        uid: VirtualUid(1000),
        gid: VirtualGid(1000),
        mode: VirtualMode::from_bits(0o600),
        acl: None,
        kind: NodeKind::File,
    }
}

fn setup(limits: Limits, max_handles: usize) -> (FakePal, Broker<FakePal>) {
    let pal = FakePal::new();
    pal.insert_file("file", b"hello").expect("fixture file");
    let mut view = Sandbox::new(
        pal.clone(),
        Credentials {
            uid: VirtualUid(1000),
            gid: VirtualGid(1000),
        },
        limits,
    )
    .expect("sandbox root");
    for name in ["/file", "/ghost", "/secret/token"] {
        view.set_metadata(VirtualPath::parse(name).expect("path"), meta());
    }
    view.hide(VirtualPath::parse("/secret").expect("path"));
    (pal, Broker::new(view, max_handles))
}

fn open(flags: u8, path: &str) -> Vec<u8> {
    let len = u16::try_from(path.len()).expect("short path");
    let mut frame = vec![VERSION, 1, flags];
    frame.extend(len.to_be_bytes());
    frame.extend(path.as_bytes());
    frame
}

fn read(id: u64, len: u16) -> Vec<u8> {
    let mut frame = vec![VERSION, 2];
    frame.extend(id.to_be_bytes());
    frame.extend(len.to_be_bytes());
    frame
}

fn write(id: u64, data: &[u8]) -> Vec<u8> {
    let mut frame = vec![VERSION, 3];
    frame.extend(id.to_be_bytes());
    frame.extend(u16::try_from(data.len()).expect("short data").to_be_bytes());
    frame.extend(data);
    frame
}

fn close(id: u64) -> Vec<u8> {
    let mut frame = vec![VERSION, 4];
    frame.extend(id.to_be_bytes());
    frame
}

fn status(broker: &mut Broker<FakePal>, frame: &[u8]) -> u8 {
    let response = handle_frame(broker, frame);
    assert_eq!(response[0], VERSION, "responses carry the version");
    response[1]
}

#[test]
fn stream_session_processes_multiple_requests() {
    let (_, broker) = setup(Limits::default(), 4);
    let mut requests = Vec::new();
    write_frame(&mut requests, &open(READ, "/file")).expect("open request should be framed");
    write_frame(&mut requests, &read(0, 16)).expect("read request should be framed");
    write_frame(&mut requests, &close(0)).expect("close request should be framed");
    let mut responses = Vec::new();
    serve(broker, &mut Cursor::new(requests), &mut responses)
        .expect("session should finish at EOF");
    let mut reader = Cursor::new(responses);
    assert_eq!(
        read_frame(&mut reader).expect("open response"),
        Some([&[VERSION, OK][..], &0_u64.to_be_bytes()].concat())
    );
    assert_eq!(
        read_frame(&mut reader).expect("read response"),
        Some([&[VERSION, OK][..], b"hello"].concat())
    );
    assert_eq!(
        read_frame(&mut reader).expect("close response"),
        Some(vec![VERSION, OK])
    );
    assert_eq!(read_frame(&mut reader).expect("response EOF"), None);
}

struct BrokenWriter;

impl Write for BrokenWriter {
    fn write(&mut self, _: &[u8]) -> io::Result<usize> {
        Err(io::Error::new(io::ErrorKind::BrokenPipe, "disconnected"))
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[test]
fn stream_session_propagates_output_error() {
    let (_, broker) = setup(Limits::default(), 4);
    let mut requests = Vec::new();
    write_frame(&mut requests, &open(READ, "/file")).expect("request should be framed");
    let error = serve(broker, &mut Cursor::new(requests), &mut BrokenWriter)
        .expect_err("disconnect should fail");
    assert!(
        matches!(error, sandbox_wire::FrameError::Io(ref source) if source.kind() == io::ErrorKind::BrokenPipe),
        "the output error should be preserved"
    );
}

struct FlushFails;

impl Write for FlushFails {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        Ok(buf.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Err(io::Error::new(io::ErrorKind::BrokenPipe, "flush failed"))
    }
}

#[test]
fn stream_session_flushes_each_response() {
    let (_, broker) = setup(Limits::default(), 4);
    let mut requests = Vec::new();
    write_frame(&mut requests, &open(READ, "/file")).expect("request should be framed");
    let error = serve(broker, &mut Cursor::new(requests), &mut FlushFails)
        .expect_err("a failed flush must end the session");
    assert!(
        matches!(error, sandbox_wire::FrameError::Io(ref source) if source.kind() == io::ErrorKind::BrokenPipe),
        "the flush error should be preserved"
    );
}

#[test]
fn stream_session_rejects_truncated_input() {
    let (_, broker) = setup(Limits::default(), 4);
    let error = serve(broker, &mut Cursor::new([0, 0]), &mut Vec::new())
        .expect_err("truncated prefix should fail");
    assert!(
        matches!(error, sandbox_wire::FrameError::Io(ref source) if source.kind() == io::ErrorKind::UnexpectedEof),
        "the truncation error should be preserved"
    );
}

#[test]
fn open_read_write_close_round_trip() {
    let (_, mut broker) = setup(Limits::default(), 4);
    let response = handle_frame(&mut broker, &open(READ | WRITE, "/file"));
    assert_eq!(&response[..2], &[VERSION, OK], "open should succeed");
    let id = u64::from_be_bytes(response[2..].try_into().expect("8-byte id"));
    assert_eq!(
        handle_frame(&mut broker, &read(id, 16)),
        [&[VERSION, OK][..], b"hello"].concat()
    );
    assert_eq!(
        handle_frame(&mut broker, &write(id, b"!!")),
        [VERSION, OK, 0, 2]
    );
    assert_eq!(handle_frame(&mut broker, &close(id)), [VERSION, OK]);
    assert_eq!(
        status(&mut broker, &close(id)),
        INVALID_HANDLE,
        "closed id is dead"
    );
}

#[test]
fn open_flags_create_and_truncate_are_accepted() {
    let (_, mut broker) = setup(Limits::default(), 4);
    assert_eq!(
        status(&mut broker, &open(WRITE | 4 | 8, "/file")),
        OK,
        "create+truncate"
    );
}

#[test]
fn denial_maps_to_denied_without_reaching_the_pal() {
    let (pal, mut broker) = setup(Limits::default(), 4);
    let before = pal.call_count();
    assert_eq!(status(&mut broker, &open(READ, "/secret/token")), DENIED);
    assert_eq!(
        status(&mut broker, &open(READ, "/a/../b")),
        IO,
        "traversal is invalid input"
    );
    assert_eq!(pal.call_count(), before, "denials must not reach the PAL");
}

#[test]
fn missing_backing_file_maps_to_not_found() {
    let (_, mut broker) = setup(Limits::default(), 4);
    assert_eq!(status(&mut broker, &open(READ, "/ghost")), NOT_FOUND);
}

#[test]
fn broker_limits_map_to_distinct_statuses() {
    let (_, mut broker) = setup(Limits::default(), 1);
    let response = handle_frame(&mut broker, &open(READ, "/file"));
    let id = u64::from_be_bytes(response[2..].try_into().expect("8-byte id"));
    assert_eq!(status(&mut broker, &open(READ, "/file")), TABLE_FULL);
    assert_eq!(status(&mut broker, &read(id, 40_000)), TOO_LARGE);
    assert_eq!(status(&mut broker, &read(id + 1, 1)), INVALID_HANDLE);
}

#[test]
fn quota_failure_maps_to_io() {
    let limits = Limits {
        max_operations: 1,
        ..Limits::default()
    };
    let (_, mut broker) = setup(limits, 2);
    let response = handle_frame(&mut broker, &open(READ, "/file"));
    let id = u64::from_be_bytes(response[2..].try_into().expect("8-byte id"));
    assert_eq!(status(&mut broker, &read(id, 1)), IO);
}

#[test]
fn malformed_frames_are_rejected() {
    let (_, mut broker) = setup(Limits::default(), 2);
    let mut trailing = close(0);
    trailing.push(0);
    let mut bad_utf8 = open(READ, "xx");
    let last = bad_utf8.len() - 1;
    bad_utf8[last] = 0xff;
    let cases: [(&str, Vec<u8>); 6] = [
        ("empty", vec![]),
        ("truncated id", vec![VERSION, 4, 0]),
        ("trailing bytes", trailing),
        ("bad utf-8 path", bad_utf8),
        ("unknown flag bits", open(0x80, "/file")),
        (
            "short data",
            vec![VERSION, 3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 9, 1],
        ),
    ];
    for (name, frame) in cases {
        assert_eq!(
            status(&mut broker, &frame),
            MALFORMED,
            "{name} must be malformed"
        );
    }
}

#[test]
fn truncated_frames_are_malformed_at_every_length() {
    let (pal, mut broker) = setup(Limits::default(), 2);
    let before = pal.call_count();
    for frame in [
        open(READ | WRITE, "/file"),
        read(0, 4),
        write(0, b"ab"),
        close(0),
    ] {
        for len in 0..frame.len() {
            assert_eq!(
                status(&mut broker, &frame[..len]),
                MALFORMED,
                "a {len}-byte prefix must be malformed"
            );
        }
    }
    assert_eq!(
        pal.call_count(),
        before,
        "truncated frames must not reach the PAL"
    );
}

#[test]
fn trailing_bytes_are_malformed_for_every_opcode() {
    let (pal, mut broker) = setup(Limits::default(), 2);
    let before = pal.call_count();
    for mut frame in [open(READ, "/file"), read(0, 4), write(0, b"ab"), close(0)] {
        frame.push(0);
        assert_eq!(
            status(&mut broker, &frame),
            MALFORMED,
            "trailing bytes must be malformed"
        );
    }
    assert_eq!(
        pal.call_count(),
        before,
        "trailing frames must not reach the PAL"
    );
}

#[test]
fn read_on_write_only_handle_maps_to_io() {
    let (_, mut broker) = setup(Limits::default(), 2);
    let response = handle_frame(&mut broker, &open(WRITE, "/file"));
    let id = u64::from_be_bytes(response[2..].try_into().expect("8-byte id"));
    assert_eq!(
        status(&mut broker, &read(id, 1)),
        DENIED,
        "reads need read access"
    );
}

#[test]
fn write_on_read_only_handle_maps_to_io() {
    let (_, mut broker) = setup(Limits::default(), 2);
    let response = handle_frame(&mut broker, &open(READ, "/file"));
    let id = u64::from_be_bytes(response[2..].try_into().expect("8-byte id"));
    assert_eq!(
        status(&mut broker, &write(id, b"x")),
        DENIED,
        "writes need write access"
    );
}

#[test]
fn largest_write_frame_decodes_and_hits_the_broker_cap() {
    let (_, mut broker) = setup(Limits::default(), 2);
    let response = handle_frame(&mut broker, &open(READ | WRITE, "/file"));
    let id = u64::from_be_bytes(response[2..].try_into().expect("8-byte id"));
    let frame = write(id, &vec![0; usize::from(u16::MAX)]);
    assert_eq!(
        frame.len(),
        MAX_FRAME_BYTES,
        "the largest write fills the frame bound"
    );
    assert_eq!(
        status(&mut broker, &frame),
        TOO_LARGE,
        "a full-size write must decode and then fail the broker's I/O cap"
    );
}

#[test]
fn version_opcode_and_size_are_checked() {
    let (_, mut broker) = setup(Limits::default(), 2);
    assert_eq!(status(&mut broker, &[VERSION + 1, 4]), BAD_VERSION);
    assert_eq!(status(&mut broker, &[VERSION, 99]), BAD_OPCODE);
    let mut exact = vec![0; MAX_FRAME_BYTES];
    exact[..2].copy_from_slice(&[VERSION, 99]);
    assert_eq!(
        status(&mut broker, &exact),
        BAD_OPCODE,
        "exact upper bound reaches decoding"
    );
    assert_eq!(
        status(&mut broker, &vec![0; MAX_FRAME_BYTES + 1]),
        TOO_LARGE
    );
}
