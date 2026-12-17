//! Resolution confinement of the Linux `openat2` backend, driven through the public PAL API.
#![cfg(target_os = "linux")]

mod resolution_suite;
mod support;

use resolution_suite::{ELOOP, Fixture, INSIDE, followed, race};
use rustix::io::Errno;
use sandbox_pal::Pal;
use sandbox_pal_unix::Resolution;
use sandbox_types::NodeKind;
use std::{
    fs,
    io::{self, ErrorKind},
    os::unix::fs::symlink,
};

/// `RESOLVE_BENEATH` reports a lookup that leaves the directory handle as `EXDEV`.
const EXDEV: Option<i32> = Some(Errno::XDEV.raw_os_error());
/// The Linux default requires `openat2`; it never falls back to a component walk.
const RESOLUTION: Resolution = Resolution::Auto;

#[test]
fn a_followed_stat_through_a_symlink_within_the_root_succeeds() {
    let fixture = Fixture::create();
    let root = fixture.root();
    fs::write(fixture.sandbox().join("target"), INSIDE).expect("the target should be written");
    symlink("target", fixture.sandbox().join("alias")).expect("the symlink should be created");

    assert_eq!(
        followed(&fixture, &root, "alias"),
        Ok((NodeKind::File, 6)),
        "a relative symlink that stays beneath the handle should be followed",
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
        Err(EXDEV),
        "an absolute symlink target should not be resolved, so the outside size stays hidden",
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
        Err(EXDEV),
        "a relative symlink that leaves the handle through `..` should be refused",
    );
}

#[test]
fn a_followed_stat_of_a_dangling_or_looping_symlink_fails() {
    let fixture = Fixture::create();
    let root = fixture.root();
    symlink("absent", fixture.sandbox().join("dangling")).expect("the symlink should be created");
    symlink("loop", fixture.sandbox().join("loop")).expect("the looping symlink should be created");

    assert_eq!(
        (
            fixture
                .pal
                .stat_at(&root, "dangling", true)
                .expect_err("a dangling symlink has no target")
                .kind(),
            followed(&fixture, &root, "loop"),
        ),
        (ErrorKind::NotFound, Err(ELOOP)),
        "a dangling symlink should be NotFound and a self-referential one ELOOP",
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
        Err(errno) if errno == EXDEV => Ok(None),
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
fn a_followed_stat_allows_parent_steps_that_stay_beneath_the_handle() {
    let fixture = Fixture::create();
    let root = fixture.root();
    fs::create_dir(fixture.sandbox().join("child")).expect("the child directory should exist");
    fs::write(fixture.sandbox().join("target"), INSIDE).expect("the target should be written");
    symlink("child/../target", fixture.sandbox().join("alias"))
        .expect("the internal symlink should be created");

    assert_eq!(
        followed(&fixture, &root, "alias"),
        Ok((NodeKind::File, 6)),
        "a parent step within the handle should not be confused with an escape",
    );
}

#[test]
fn a_followed_stat_cannot_leave_a_child_handle_for_a_sibling() {
    let fixture = Fixture::create();
    let root = fixture.root();
    fs::create_dir(fixture.sandbox().join("child")).expect("the child directory should exist");
    fs::write(fixture.sandbox().join("target"), INSIDE).expect("the target should be written");
    symlink("../target", fixture.sandbox().join("child/alias"))
        .expect("the sibling symlink should be created");
    let child = fixture
        .pal
        .open_dir_at(&root, "child")
        .expect("the child should open");

    assert_eq!(
        followed(&fixture, &child, "alias"),
        Err(EXDEV),
        "confinement is beneath the supplied handle, not just beneath the original PAL root",
    );
}

#[test]
fn a_followed_stat_cannot_leave_then_reenter_the_handle() {
    let fixture = Fixture::create();
    let root = fixture.root();
    fs::write(fixture.sandbox().join("target"), INSIDE).expect("the target should be written");
    symlink("../sandbox/target", fixture.sandbox().join("alias"))
        .expect("the reentering symlink should be created");

    assert_eq!(
        followed(&fixture, &root, "alias"),
        Err(EXDEV),
        "resolution must refuse an upward escape even when the final target is inside",
    );
}
