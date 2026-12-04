use sandbox_jail::{
    ClockPolicy, Hostname, HostnameError, HostnamePolicy, NetworkPolicy, PolicyError, SleepPolicy,
    WallClock,
};
use std::{
    io::{self, ErrorKind},
    net::SocketAddr,
    time::{Duration, SystemTime, UNIX_EPOCH},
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

fn host_time() -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(1_700_000_000)
}

fn fixed_time() -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(946_684_800)
}

/// Joins labels of the given byte lengths with dots, so the name is the sum of the lengths plus
/// one byte per dot.
fn name_with_labels(lengths: &[usize]) -> String {
    lengths
        .iter()
        .map(|&len| "a".repeat(len))
        .collect::<Vec<_>>()
        .join(".")
}

#[test]
fn host_clock_passes_the_host_wall_time_through() {
    assert_eq!(
        ClockPolicy::host().wall_time(host_time()),
        host_time(),
        "the host clock should expose the host's wall-clock time"
    );
}

#[test]
fn default_clock_is_the_host_clock() {
    assert_eq!(
        ClockPolicy::default().wall_time(host_time()),
        host_time(),
        "the default clock policy should expose the host's wall-clock time"
    );
}

#[test]
fn fixed_clock_ignores_the_host_wall_time() {
    let policy = ClockPolicy::new(WallClock::Fixed(fixed_time()));
    assert_eq!(
        policy.wall_time(host_time()),
        fixed_time(),
        "a fixed clock should expose its fixed time when the host time is later"
    );
    assert_eq!(
        policy.wall_time(UNIX_EPOCH),
        fixed_time(),
        "a fixed clock should expose its fixed time when the host time is earlier"
    );
}

#[test]
fn hostname_accepts_a_single_label() {
    let hostname = Hostname::new("sandbox").expect("a single label should be a valid hostname");
    assert_eq!(
        hostname.as_str(),
        "sandbox",
        "the hostname should keep its text"
    );
}

#[test]
fn hostname_accepts_a_dotted_name_with_hyphens_and_digits() {
    let hostname = Hostname::new("guest-1.example.com")
        .expect("a dotted name with inner hyphens and digits should be valid");
    assert_eq!(
        hostname.as_str(),
        "guest-1.example.com",
        "the hostname should keep its text"
    );
}

#[test]
fn hostname_accepts_a_63_byte_label() {
    let name = name_with_labels(&[63]);
    let hostname = Hostname::new(&name).expect("a 63-byte label should be a valid hostname");
    assert_eq!(hostname.as_str(), name, "the hostname should keep its text");
}

#[test]
fn hostname_accepts_the_253_byte_maximum() {
    let name = name_with_labels(&[63, 63, 63, 61]);
    assert_eq!(name.len(), 253, "the test name should be 253 bytes");
    let hostname = Hostname::new(&name).expect("a 253-byte hostname should be valid");
    assert_eq!(hostname.as_str(), name, "the hostname should keep its text");
}

#[test]
fn hostname_rejects_an_empty_name() {
    assert_eq!(
        Hostname::new("").expect_err("an empty hostname should be rejected"),
        HostnameError::Empty,
    );
}

#[test]
fn hostname_rejects_a_254_byte_name() {
    let name = name_with_labels(&[63, 63, 63, 62]);
    assert_eq!(name.len(), 254, "the test name should be 254 bytes");
    assert_eq!(
        Hostname::new(&name).expect_err("a 254-byte hostname should be rejected"),
        HostnameError::TooLong,
    );
}

#[test]
fn hostname_rejects_a_single_label_longer_than_253_bytes() {
    let name = "a".repeat(300);
    assert_eq!(
        Hostname::new(&name).expect_err("a 300-byte hostname should be rejected"),
        HostnameError::TooLong,
    );
}

#[test]
fn hostname_rejects_empty_labels() {
    for name in ["a..b", ".a", "a."] {
        assert_eq!(
            Hostname::new(name).expect_err("a name with an empty label should be rejected"),
            HostnameError::EmptyLabel,
            "{name:?} should be rejected as an empty label"
        );
    }
}

#[test]
fn hostname_rejects_a_label_longer_than_63_bytes() {
    let long_label = name_with_labels(&[64]);
    let dotted_name = format!("guest.{long_label}");
    for name in [long_label.as_str(), dotted_name.as_str()] {
        assert_eq!(
            Hostname::new(name).expect_err("a name with a 64-byte label should be rejected"),
            HostnameError::LabelTooLong,
            "{name:?} should be rejected as an over-long label"
        );
    }
}

#[test]
fn hostname_rejects_a_label_starting_with_a_hyphen() {
    for name in ["-a", "a.-b"] {
        assert_eq!(
            Hostname::new(name).expect_err("a label starting with a hyphen should be rejected"),
            HostnameError::LeadingHyphen,
            "{name:?} should be rejected as a leading hyphen"
        );
    }
}

#[test]
fn hostname_rejects_a_label_ending_with_a_hyphen() {
    for name in ["a-", "a.b-"] {
        assert_eq!(
            Hostname::new(name).expect_err("a label ending with a hyphen should be rejected"),
            HostnameError::TrailingHyphen,
            "{name:?} should be rejected as a trailing hyphen"
        );
    }
}

#[test]
fn hostname_rejects_non_ascii_names() {
    for name in ["h\u{e9}llo", "\u{4f8b}\u{3048}"] {
        assert_eq!(
            Hostname::new(name).expect_err("a non-ASCII hostname should be rejected"),
            HostnameError::NonAscii,
            "{name:?} should be rejected as non-ASCII"
        );
    }
}

#[test]
fn hostname_rejects_characters_outside_letters_digits_and_hyphens() {
    for name in ["under_score", "a b", "a:b"] {
        assert_eq!(
            Hostname::new(name)
                .expect_err("a hostname with a disallowed character should be rejected"),
            HostnameError::InvalidCharacter,
            "{name:?} should be rejected as an invalid character"
        );
    }
}

#[test]
fn default_hostname_policy_exposes_sandbox() {
    assert_eq!(
        HostnamePolicy::default().hostname().as_str(),
        "sandbox",
        "the default guest hostname should be `sandbox`"
    );
}

#[test]
fn hostname_policy_exposes_the_configured_hostname() {
    let hostname = Hostname::new("guest.example").expect("the test hostname should be valid");
    let policy = HostnamePolicy::new(hostname.clone());
    assert_eq!(
        policy.hostname(),
        &hostname,
        "the policy should expose the hostname it was built with"
    );
}
