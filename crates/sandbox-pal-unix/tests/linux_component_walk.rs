//! Resolution confinement of the explicit component walk, driven through the public PAL API.
//!
//! The shared suite runs the same open, `..`, absolute-path, magic-link, mount, and symlink-swap
//! scenarios as the `openat2` backend. The tests below cover where the walk differs: a followed
//! `stat_at` refuses every symlink instead of resolving the ones that stay beneath the handle.
#![cfg(target_os = "linux")]

mod resolution_suite;
mod support;

use resolution_suite::{ELOOP, Fixture, INSIDE, followed, race};
use rustix::io::Errno;
use sandbox_pal_unix::Resolution;
use sandbox_types::NodeKind;
use std::{fs, io, os::unix::fs::symlink};

/// Forces the walk even though this kernel supports `openat2`.
const RESOLUTION: Resolution = Resolution::ComponentWalk;

#[test]
fn a_followed_stat_of_a_regular_file_succeeds() {
    let fixture = Fixture::create();
    let root = fixture.root();
    fs::write(fixture.sandbox().join("plain"), INSIDE).expect("the file should be written");

    assert_eq!(
        followed(&fixture, &root, "plain"),
        Ok((NodeKind::File, 6)),
        "a followed stat of a non-symlink should describe the file",
    );
}

#[test]
fn a_followed_stat_of_a_missing_entry_is_not_found() {
    let fixture = Fixture::create();
    let root = fixture.root();

    assert_eq!(
        followed(&fixture, &root, "missing"),
        Err(Some(Errno::NOENT.raw_os_error())),
        "a missing entry should report the operating-system not-found error",
    );
}

#[test]
fn a_followed_stat_refuses_a_symlink_within_the_root() {
    let fixture = Fixture::create();
    let root = fixture.root();
    fs::write(fixture.sandbox().join("target"), INSIDE).expect("the target should be written");
    symlink("target", fixture.sandbox().join("alias")).expect("the symlink should be created");

    assert_eq!(
        followed(&fixture, &root, "alias"),
        Err(ELOOP),
        "the walk cannot confine a followed link, so even an internal one should be refused",
    );
}

#[test]
fn a_followed_stat_refuses_an_absolute_symlink() {
    let fixture = Fixture::create();
    let root = fixture.root();
    symlink(
        fixture.outside().join("marker"),
        fixture.sandbox().join("leak"),
    )
    .expect("the absolute symlink should be created");

    assert_eq!(
        followed(&fixture, &root, "leak"),
        Err(ELOOP),
        "an absolute symlink should be refused, so the outside size stays hidden",
    );
}

#[test]
fn a_followed_stat_refuses_a_dangling_symlink() {
    let fixture = Fixture::create();
    let root = fixture.root();
    symlink("absent", fixture.sandbox().join("dangling")).expect("the symlink should be created");

    assert_eq!(
        followed(&fixture, &root, "dangling"),
        Err(ELOOP),
        "a symlink should be refused whether or not its target exists",
    );
}

#[test]
fn swapping_a_final_file_for_a_symlink_never_leaks_through_a_followed_stat() {
    let fixture = Fixture::create();
    let root = fixture.root();
    let swap = fixture.sandbox().join("swap");
    let parked = fixture.sandbox().join("parked");
    fs::write(&swap, INSIDE).expect("the swapped file should be written");
    symlink(fixture.outside().join("marker"), &parked)
        .expect("the escaping symlink should be created");
    assert_eq!(
        fs::metadata(&parked)
            .expect("the host should follow the symlink")
            .len(),
        7,
        "the fixture should make an escape observable",
    );

    let observations = race(&swap, &parked, || match followed(&fixture, &root, "swap") {
        Ok((_, size)) => Ok(Some(vec![b'x'; usize::try_from(size).expect("size fits")])),
        Err(errno) if errno == ELOOP => Ok(None),
        Err(errno) => Err(io::Error::from_raw_os_error(errno.expect("an OS error"))),
    });

    assert!(
        observations
            .opened
            .iter()
            .all(|seen| seen.len() == INSIDE.len()),
        "every successful followed stat should see the inside size, never the outside one",
    );
    assert!(
        observations.exercised_both_states(),
        "the race should observe both states",
    );
}

#[test]
fn a_followed_stat_refuses_a_symlink_that_climbs_out_of_the_root() {
    let fixture = Fixture::create();
    let root = fixture.root();
    symlink("../outside/marker", fixture.sandbox().join("leak"))
        .expect("the climbing symlink should be created");

    assert_eq!(
        followed(&fixture, &root, "leak"),
        Err(ELOOP),
        "the explicit walk should refuse the symlink without resolving its parent step",
    );
}
