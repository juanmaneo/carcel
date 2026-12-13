use sandbox_egress::{Destination, DestinationError, Host};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

#[test]
fn parses_dns_names_case_insensitively() {
    let destination =
        Destination::parse("API.Example.COM:443").expect("a DNS destination should parse");
    assert_eq!(
        destination.host(),
        &Host::Name("api.example.com".to_owned()),
        "DNS names should be normalized to lowercase"
    );
    assert_eq!(destination.port().get(), 443, "the port should be retained");
    assert_eq!(destination.to_string(), "api.example.com:443");
}

#[test]
fn parses_ipv4_destinations() {
    let destination =
        Destination::parse("192.0.2.7:8443").expect("an IPv4 destination should parse");
    assert_eq!(
        destination.host(),
        &Host::Address(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 7))),
        "the parsed IPv4 address should be retained"
    );
    assert_eq!(destination.to_string(), "192.0.2.7:8443");
}

#[test]
fn parses_bracketed_ipv6_destinations() {
    let destination =
        Destination::parse("[2001:db8::1]:443").expect("a bracketed IPv6 destination should parse");
    assert_eq!(
        destination.host(),
        &Host::Address(IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 1,))),
        "the IPv6 address should be retained"
    );
    let loopback = Destination::parse("[::1]:443").expect("IPv6 loopback should parse");
    assert_eq!(loopback.to_string(), "[::1]:443");
}

#[test]
fn rejects_destinations_without_a_port() {
    let error = Destination::parse("example.com").expect_err("a port is required");
    assert_eq!(
        error,
        DestinationError::MissingPort {
            text: "example.com".to_owned()
        },
        "the missing-port error should identify the input"
    );
}

#[test]
fn rejects_invalid_ports() {
    for text in ["example.com:0", "example.com:65536", "example.com:https"] {
        let error = Destination::parse(text).expect_err("invalid ports should be rejected");
        assert_eq!(
            error,
            DestinationError::InvalidPort {
                text: text.to_owned()
            },
            "the invalid-port error should identify its input"
        );
    }
}

#[test]
fn rejects_malformed_ip_literals() {
    for text in [
        "1.2.3:443",
        "[::1:443",
        "[not-ip]:443",
        "[192.0.2.1]:443",
        ":443",
        "2001:db8::1:443",
    ] {
        let error = Destination::parse(text).expect_err("malformed IP literals should be refused");
        assert_eq!(
            error,
            DestinationError::InvalidHost {
                text: text.to_owned()
            },
            "the invalid-host error should identify its input"
        );
    }
}

#[test]
fn enforces_dns_label_and_name_rules() {
    let maximum_label = "a".repeat(63);
    let valid_labels = format!("{maximum_label}.b.example");
    Destination::parse(&format!("{valid_labels}:443")).expect("63-octet labels should be accepted");

    let too_long_label = "a".repeat(64);
    let invalid_names = [
        format!("{too_long_label}:443"),
        "-bad.example:443".to_owned(),
        "bad-.example:443".to_owned(),
        "bad_name.example:443".to_owned(),
        "bad..example:443".to_owned(),
        format!("{}.a:443", "a".repeat(253)),
    ];
    for text in invalid_names {
        let error = Destination::parse(&text).expect_err("invalid DNS names should be refused");
        assert_eq!(
            error,
            DestinationError::InvalidHost { text },
            "the invalid-host error should identify its input"
        );
    }
}
