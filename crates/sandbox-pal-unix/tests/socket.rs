use sandbox_pal::Pal;
use sandbox_pal_unix::{UnixPal, UnixSocket};
use std::{
    io::{self, ErrorKind, Read, Write},
    net::{SocketAddr, TcpListener},
    thread,
    time::Duration,
};

const PEER_TIMEOUT: Duration = Duration::from_secs(10);

fn pal() -> UnixPal {
    UnixPal::new(std::env::temp_dir()).expect("the temporary directory should open as a PAL root")
}

fn loopback_listener() -> (TcpListener, SocketAddr) {
    let listener =
        TcpListener::bind("127.0.0.1:0").expect("a loopback listener should bind to a free port");
    let addr = listener
        .local_addr()
        .expect("the loopback listener should report its address");
    (listener, addr)
}

fn send_all(pal: &UnixPal, socket: &UnixSocket, mut bytes: &[u8]) -> io::Result<()> {
    while !bytes.is_empty() {
        let sent = pal.send(socket, bytes)?;
        if sent == 0 {
            return Err(io::Error::from(ErrorKind::WriteZero));
        }
        bytes = &bytes[sent..];
    }
    Ok(())
}

fn recv_exact(pal: &UnixPal, socket: &UnixSocket, out: &mut [u8]) -> io::Result<()> {
    let mut filled = 0;
    while filled < out.len() {
        let received = pal.recv(socket, &mut out[filled..])?;
        if received == 0 {
            return Err(io::Error::from(ErrorKind::UnexpectedEof));
        }
        filled += received;
    }
    Ok(())
}

#[test]
fn bytes_sent_through_the_pal_come_back_from_a_loopback_echo_server() {
    let (listener, addr) = loopback_listener();
    let server = thread::spawn(move || -> io::Result<()> {
        let (mut stream, _) = listener.accept()?;
        stream.set_read_timeout(Some(PEER_TIMEOUT))?;
        let mut request = [0_u8; 5];
        stream.read_exact(&mut request)?;
        stream.write_all(&request)
    });
    let pal = pal();
    let socket = pal
        .connect(addr)
        .expect("the loopback server should accept a connection");

    send_all(&pal, &socket, b"hello").expect("the request should be sent through the PAL");
    let mut reply = [0_u8; 5];
    recv_exact(&pal, &socket, &mut reply).expect("the echoed reply should be received");

    server
        .join()
        .expect("the echo server thread should not panic")
        .expect("the echo server should complete its exchange");
    assert_eq!(&reply, b"hello", "the reply should echo the request bytes");
}

#[test]
fn dropping_a_socket_closes_the_connection_after_the_sent_bytes() {
    let (listener, addr) = loopback_listener();
    let server = thread::spawn(move || -> io::Result<Vec<u8>> {
        let (mut stream, _) = listener.accept()?;
        stream.set_read_timeout(Some(PEER_TIMEOUT))?;
        let mut received = Vec::new();
        stream.read_to_end(&mut received)?;
        Ok(received)
    });
    let pal = pal();
    let socket = pal
        .connect(addr)
        .expect("the loopback server should accept a connection");
    send_all(&pal, &socket, b"bye").expect("the bytes should be sent before the drop");

    drop(socket);

    let received = server
        .join()
        .expect("the peer thread should not panic")
        .expect("the peer should read until the connection closes");
    assert_eq!(
        received, b"bye",
        "the peer should read the bytes sent before the drop and then see end of stream"
    );
}

#[test]
fn recv_reports_end_of_stream_when_the_peer_closes() {
    let (listener, addr) = loopback_listener();
    let server = thread::spawn(move || -> io::Result<()> {
        let (stream, _) = listener.accept()?;
        drop(stream);
        Ok(())
    });
    let pal = pal();
    let socket = pal
        .connect(addr)
        .expect("the loopback server should accept a connection");
    server
        .join()
        .expect("the peer thread should not panic")
        .expect("the peer should close its stream");

    let mut buf = [0_u8; 8];
    assert_eq!(
        pal.recv(&socket, &mut buf)
            .expect("a receive after the peer closes should succeed"),
        0,
        "a closed peer should report end of stream as a zero-byte receive"
    );
}

#[test]
fn connect_to_a_closed_port_returns_connection_refused() {
    let (listener, addr) = loopback_listener();
    drop(listener);

    let error = pal()
        .connect(addr)
        .expect_err("nothing should listen on a port whose listener was dropped");

    assert_eq!(
        error.kind(),
        ErrorKind::ConnectionRefused,
        "a connection to a closed port should report ConnectionRefused"
    );
}
