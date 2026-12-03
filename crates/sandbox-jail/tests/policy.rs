use sandbox_jail::{NetworkPolicy, PolicyError, SleepPolicy};
use std::{
    io::{self, ErrorKind},
    net::SocketAddr,
    time::Duration,
};

fn addr(text: &str) -> SocketAddr {
    text.parse().expect("the test address should parse")
}

#[test]
fn default_network_policy_denies_every_connection() {
    let policy = NetworkPolicy::default();
    assert_eq!(
        policy
            .check_connect(addr("127.0.0.1:80"))
            .expect_err("an empty allowlist should deny every connection"),
        PolicyError::NetworkDenied,
    );
}

#[test]
fn network_policy_allows_only_listed_addresses() {
    let policy = NetworkPolicy::default().allow(addr("10.0.0.5:443"));

    policy
        .check_connect(addr("10.0.0.5:443"))
        .expect("the exact allowlisted address should be permitted");
    assert_eq!(
        policy
            .check_connect(addr("10.0.0.5:444"))
            .expect_err("a different port on an allowed host should be denied"),
        PolicyError::NetworkDenied,
    );
    assert_eq!(
        policy
            .check_connect(addr("10.0.0.6:443"))
            .expect_err("a different host should be denied"),
        PolicyError::NetworkDenied,
    );
}

#[test]
fn network_policy_is_ipv6_aware() {
    let policy = NetworkPolicy::default().allow(addr("[::1]:53"));

    policy
        .check_connect(addr("[::1]:53"))
        .expect("the allowlisted IPv6 address should be permitted");
    assert_eq!(
        policy
            .check_connect(addr("127.0.0.1:53"))
            .expect_err("an IPv4 address must not match an IPv6 entry"),
        PolicyError::NetworkDenied,
    );
}

#[test]
fn sleep_policy_accepts_the_limit_and_rejects_longer_sleeps() {
    let policy = SleepPolicy::new(Duration::from_millis(50));

    policy
        .check_sleep(Duration::from_millis(50))
        .expect("a sleep equal to the limit should be permitted");
    assert_eq!(
        policy
            .check_sleep(Duration::from_millis(51))
            .expect_err("a sleep longer than the limit should be denied"),
        PolicyError::SleepTooLong,
    );
}

#[test]
fn policy_errors_convert_to_permission_denied_with_the_typed_source() {
    let cases = [
        (PolicyError::NetworkDenied, "network connection denied"),
        (
            PolicyError::SleepTooLong,
            "sleep exceeds the configured limit",
        ),
    ];
    for (error, message) in cases {
        let converted = io::Error::from(error);
        assert_eq!(
            converted.kind(),
            ErrorKind::PermissionDenied,
            "{error:?} should map to PermissionDenied"
        );
        assert_eq!(
            converted.to_string(),
            message,
            "{error:?} should keep its message"
        );
        let source = converted
            .into_inner()
            .expect("the converted error should carry its typed source");
        assert_eq!(
            source
                .downcast::<PolicyError>()
                .map(|boxed| *boxed)
                .expect("the source should be a PolicyError"),
            error,
            "{error:?} should be recoverable from the source"
        );
    }
}
