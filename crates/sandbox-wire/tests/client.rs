use sandbox_broker::Broker;
use sandbox_fake_pal::FakePal;
use sandbox_jail::Limits;
use sandbox_types::{
    Credentials, Metadata, NodeKind, ObjectId, OpenOptions, VirtualGid, VirtualMode, VirtualPath,
    VirtualUid,
};
use sandbox_view::Sandbox;
use sandbox_wire::{Client, ClientError, FrameError, VERSION, serve, write_frame};
use std::io::{self, Cursor, Write};
#[cfg(unix)]
use std::os::unix::net::UnixStream;

fn rw() -> OpenOptions {
    OpenOptions {
        read: true,
        write: true,
        ..OpenOptions::EMPTY
    }
}

fn broker() -> Broker<FakePal> {
    let pal = FakePal::new();
    pal.insert_file("file", b"hello").expect("fixture file");
    let mut view = Sandbox::new(
        pal,
        Credentials {
            uid: VirtualUid(1000),
            gid: VirtualGid(1000),
        },
        Limits::default(),
    )
    .expect("sandbox root");
    let meta = Metadata {
        object_id: ObjectId(0),
        uid: VirtualUid(1000),
        gid: VirtualGid(1000),
        mode: VirtualMode::from_bits(0o600),
        acl: None,
        kind: NodeKind::File,
    };
    view.set_metadata(VirtualPath::parse("/file").expect("path"), meta);
    Broker::new(view, 4)
}

fn scripted(response: &[u8]) -> Client<Cursor<Vec<u8>>, Vec<u8>> {
    let mut bytes = Vec::new();
    write_frame(&mut bytes, response).expect("response framed");
    Client::new(Cursor::new(bytes), Vec::new())
}

#[cfg(unix)]
#[test]
fn full_session_against_a_served_broker() {
    let (near, far) = UnixStream::pair().expect("socket pair");
    let server = std::thread::spawn(move || {
        let mut reader = far.try_clone().expect("clone");
        let mut writer = far;
        serve(broker(), &mut reader, &mut writer)
    });
    let mut client = Client::new(
        near.try_clone().expect("clone"),
        near.try_clone().expect("clone"),
    );
    let id = client.open("/file", rw()).expect("open");
    assert_eq!(client.read(id, 16).expect("read"), b"hello");
    assert_eq!(client.write(id, b"!!").expect("write"), 2);
    client.close(id).expect("close");
    assert!(matches!(client.close(id), Err(ClientError::Status(2))));
    let missing = client.open("/nope", OpenOptions::read_only());
    assert!(matches!(missing, Err(ClientError::Status(_))));
    drop(client);
    near.shutdown(std::net::Shutdown::Both).expect("shutdown");
    server.join().expect("server thread").expect("clean end");
}

#[test]
fn closed_stream_before_a_response_is_reported() {
    let mut client = Client::new(Cursor::new(Vec::new()), Vec::new());
    assert!(matches!(client.close(0), Err(ClientError::Closed)));
}

#[test]
fn bad_version_and_short_responses_are_rejected() {
    assert!(matches!(
        scripted(&[VERSION + 1, 0]).close(0),
        Err(ClientError::BadVersion)
    ));
    assert!(matches!(
        scripted(&[VERSION]).close(0),
        Err(ClientError::Malformed)
    ));
}

#[test]
fn wrong_sized_bodies_are_rejected() {
    assert!(matches!(
        scripted(&[VERSION, 0, 1]).open("/f", rw()),
        Err(ClientError::Malformed)
    ));
    assert!(matches!(
        scripted(&[VERSION, 0, 1]).write(0, b"x"),
        Err(ClientError::Malformed)
    ));
}

#[test]
fn oversized_requests_are_rejected_before_writing() {
    let long = "a".repeat(70_000);
    let mut client = Client::new(Cursor::new(Vec::new()), Vec::new());
    assert!(matches!(
        client.open(&long, rw()),
        Err(ClientError::RequestTooLarge)
    ));
    assert!(matches!(
        client.write(0, &vec![0; 70_000]),
        Err(ClientError::RequestTooLarge)
    ));
}

struct Broken;

impl io::Read for Broken {
    fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
        Ok(0)
    }
}

impl Write for Broken {
    fn write(&mut self, _: &[u8]) -> io::Result<usize> {
        Err(io::Error::new(io::ErrorKind::BrokenPipe, "gone"))
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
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

struct ReadFails;

impl io::Read for ReadFails {
    fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
        Err(io::Error::new(io::ErrorKind::ConnectionReset, "reset"))
    }
}

#[test]
fn server_status_on_write_is_reported() {
    assert!(matches!(
        scripted(&[VERSION, 5]).write(0, b"x"),
        Err(ClientError::Status(5))
    ));
}

#[test]
fn inconsistent_replies_are_rejected_and_poison_the_session() {
    assert!(matches!(
        scripted(&[VERSION, 0, 1, 2, 3]).read(0, 2),
        Err(ClientError::Malformed)
    ));
    assert!(matches!(
        scripted(&[VERSION, 0, 0, 9]).write(0, b"x"),
        Err(ClientError::Malformed)
    ));
    assert!(matches!(
        scripted(&[VERSION, 0, 7]).close(0),
        Err(ClientError::Malformed)
    ));
    assert!(matches!(
        scripted(&[VERSION, 5, 7]).close(0),
        Err(ClientError::Malformed)
    ));
    let mut client = scripted(&[VERSION, 0, 7]);
    assert!(client.close(0).is_err());
    assert!(
        matches!(client.close(0), Err(ClientError::Poisoned)),
        "a poisoned session must refuse further calls"
    );
}

#[test]
fn status_errors_keep_the_session_usable() {
    let mut bytes = Vec::new();
    write_frame(&mut bytes, &[VERSION, 2]).expect("frame");
    write_frame(&mut bytes, &[VERSION, 0]).expect("frame");
    let mut client = Client::new(Cursor::new(bytes), Vec::new());
    assert!(matches!(client.close(0), Err(ClientError::Status(2))));
    client.close(0).expect("session still in sync");
}

#[test]
fn unknown_status_is_malformed_and_poisons_the_session() {
    let mut client = scripted(&[VERSION, 10]);
    assert!(
        matches!(client.close(0), Err(ClientError::Malformed)),
        "unknown status must be rejected"
    );
    assert!(
        matches!(client.close(0), Err(ClientError::Poisoned)),
        "malformed response must poison the session"
    );
}

#[test]
fn read_status_is_reported() {
    assert!(matches!(
        scripted(&[VERSION, 2]).read(0, 4),
        Err(ClientError::Status(2))
    ));
}

#[test]
fn flush_failure_is_reported() {
    let error = Client::new(Cursor::new(Vec::new()), FlushFails)
        .close(0)
        .expect_err("flush must fail");
    assert!(
        matches!(error, ClientError::Frame(FrameError::Io(ref source)) if source.kind() == io::ErrorKind::BrokenPipe)
    );
}

#[test]
fn read_failure_is_reported() {
    let error = Client::new(ReadFails, Vec::new())
        .close(0)
        .expect_err("read must fail");
    assert!(
        matches!(error, ClientError::Frame(FrameError::Io(ref source)) if source.kind() == io::ErrorKind::ConnectionReset)
    );
}

#[test]
fn transport_failure_is_preserved() {
    let error = Client::new(Broken, Broken)
        .close(0)
        .expect_err("write must fail");
    assert!(
        matches!(error, ClientError::Frame(_)),
        "frame error expected"
    );
}
