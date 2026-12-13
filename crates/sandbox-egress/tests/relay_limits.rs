mod common;

use sandbox_egress::ConnectionError;

const CONNECTED: &[u8] = b"HTTP/1.1 200 Connection established\r\n\r\n";

/// Waits out the full 15-minute `TUNNEL_IDLE`, so it is ignored by default. Run it with
/// `cargo test -p sandbox-egress --test relay_limits -- --ignored`.
#[test]
#[ignore = "waits out the 15-minute TUNNEL_IDLE"]
fn silent_upstream_after_client_eof_ends_the_tunnel() {
    // Kept bound and never accepted: the relay's connect succeeds, and the upstream never sends.
    let (_listener, port) = common::upstream_listener();
    let authority = format!("127.0.0.1:{port}");
    let allowed = [common::destination(&authority)];
    let (outcome, response) = common::exchange(&allowed, &common::connect_head(&authority));
    assert_eq!(
        response, CONNECTED,
        "the relay should confirm the tunnel before the upstream goes silent"
    );
    assert!(
        matches!(outcome, Err(ConnectionError::Tunnel { .. })),
        "a silent upstream should end the tunnel with a tunnel error, got {outcome:?}"
    );
}
