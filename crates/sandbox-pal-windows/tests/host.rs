#![cfg(windows)]
//! Exercises the Windows PAL against real host files. Runs natively on Windows or under Wine.

use sandbox_pal::Pal;
use sandbox_pal_windows::{WindowsDir, WindowsPal};
use sandbox_types::{NodeKind, OpenOptions, PalSeekFrom};
use std::{
    ffi::OsString,
    fmt::Debug,
    fs,
    io::{self, ErrorKind},
    os::windows::{
        ffi::OsStringExt,
        fs::{symlink_dir, symlink_file},
    },
    path::{Path, PathBuf},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

/// Creates a unique directory under the temp dir. Scratch directories are left for the user to
/// remove, because this suite must never delete files.
fn scratch_root(test: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("the system clock should be after the Unix epoch")
        .as_nanos();
    let root = std::env::temp_dir().join(format!(
        "sandbox-pal-windows-{test}-{}-{nanos}",
        std::process::id()
    ));
    fs::create_dir(&root).expect("the scratch root should be created");
    root
}

fn pal_at(root: &Path) -> (WindowsPal, WindowsDir) {
    let pal = WindowsPal::new(root).expect("the scratch root should open as a PAL root");
    let dir = pal.root_dir().expect("the PAL root directory should open");
    (pal, dir)
}

fn write_new_file(pal: &WindowsPal, dir: &WindowsDir, name: &str, contents: &[u8]) {
    let options = OpenOptions {
        write: true,
        create: true,
        truncate: true,
        ..OpenOptions::EMPTY
    };
    let file = pal
        .open_at(dir, name, options)
        .expect("the file should be created inside the PAL root");
    let written = pal
        .write(&file, contents)
        .expect("the file should accept writes");
    assert_eq!(
        written,
        contents.len(),
        "the file should be written in full"
    );
}

fn assert_kind<T: Debug>(result: io::Result<T>, kind: ErrorKind, expectation: &str) {
    match result {
        Err(error) => assert_eq!(error.kind(), kind, "{expectation}: {error}"),
        Ok(value) => panic!("{expectation}; the operation returned Ok({value:?})"),
    }
}

#[test]
fn new_rejects_a_missing_root() {
    let root = scratch_root("missing-root");
    assert_kind(
        WindowsPal::new(root.join("absent")),
        ErrorKind::NotFound,
        "a root that does not exist should be refused",
    );
}

#[test]
fn new_rejects_a_file_as_root() {
    let root = scratch_root("file-root");
    let file = root.join("plain.txt");
    fs::write(&file, b"x").expect("the plain file should be created");
    assert_kind(
        WindowsPal::new(&file),
        ErrorKind::NotADirectory,
        "a regular file should not be accepted as the PAL root",
    );
}

#[test]
fn new_rejects_a_symbolic_link_as_root() {
    let base = scratch_root("link-root");
    let target = base.join("target");
    fs::create_dir(&target).expect("the link target should be created");
    let link = base.join("link");
    symlink_dir(&target, &link).expect("the symbolic link should be created");
    assert_kind(
        WindowsPal::new(&link),
        ErrorKind::PermissionDenied,
        "a symbolic link should not be accepted as the PAL root",
    );
}

#[test]
fn root_dir_refuses_a_root_replaced_by_a_link() {
    let base = scratch_root("root-swap");
    let root = base.join("root");
    fs::create_dir(&root).expect("the root should be created");
    let (pal, _dir) = pal_at(&root);
    let outside = base.join("outside");
    fs::create_dir(&outside).expect("the outside directory should be created");
    fs::rename(&root, base.join("moved")).expect("the root should be moved aside");
    symlink_dir(&outside, &root).expect("the root name should be replaced by a link");
    assert_kind(
        pal.root_dir(),
        ErrorKind::PermissionDenied,
        "a root replaced by a link should not be reopened",
    );
}

#[test]
fn file_contents_round_trip_through_the_pal() {
    let root = scratch_root("round-trip");
    let (pal, dir) = pal_at(&root);
    write_new_file(&pal, &dir, "note.txt", b"hello");
    let file = pal
        .open_at(&dir, "note.txt", OpenOptions::read_only())
        .expect("the file should open for reading");
    let mut buffer = [0; 16];
    let read = pal
        .read(&file, &mut buffer)
        .expect("the file should be readable");
    assert_eq!(
        &buffer[..read],
        b"hello",
        "the bytes written should be read back"
    );
}

#[test]
fn seek_moves_the_read_cursor_from_the_end() {
    let root = scratch_root("seek");
    let (pal, dir) = pal_at(&root);
    write_new_file(&pal, &dir, "digits.txt", b"0123456789");
    let file = pal
        .open_at(&dir, "digits.txt", OpenOptions::read_only())
        .expect("the file should open for reading");
    let position = pal
        .seek(&file, PalSeekFrom::End(-2))
        .expect("seeking from the end should succeed");
    assert_eq!(
        position, 8,
        "seeking two bytes before the end should land at offset 8"
    );
    let mut buffer = [0; 4];
    let read = pal
        .read(&file, &mut buffer)
        .expect("the tail should be readable");
    assert_eq!(
        &buffer[..read],
        b"89",
        "only the last two bytes should remain"
    );
}

#[test]
fn seek_before_the_start_is_refused() {
    let root = scratch_root("seek-negative");
    let (pal, dir) = pal_at(&root);
    write_new_file(&pal, &dir, "short.txt", b"ab");
    let file = pal
        .open_at(&dir, "short.txt", OpenOptions::read_only())
        .expect("the file should open for reading");
    assert_kind(
        pal.seek(&file, PalSeekFrom::Current(-1)),
        ErrorKind::InvalidInput,
        "seeking before offset zero should be refused",
    );
}

#[test]
fn writes_through_a_read_only_handle_are_refused() {
    let root = scratch_root("read-only-write");
    let (pal, dir) = pal_at(&root);
    write_new_file(&pal, &dir, "fixed.txt", b"abc");
    let file = pal
        .open_at(&dir, "fixed.txt", OpenOptions::read_only())
        .expect("the file should open for reading");
    assert_kind(
        pal.write(&file, b"x"),
        ErrorKind::PermissionDenied,
        "a read-only handle should refuse writes",
    );
}

#[test]
fn stat_reports_size_kind_and_a_matching_identity() {
    let root = scratch_root("stat");
    let (pal, dir) = pal_at(&root);
    write_new_file(&pal, &dir, "sized.txt", b"12345");
    let file = pal
        .open_at(&dir, "sized.txt", OpenOptions::read_only())
        .expect("the file should open for reading");
    let by_handle = pal.stat(&file).expect("the handle should be statable");
    let by_name = pal
        .stat_at(&dir, "sized.txt", true)
        .expect("the name should be statable");
    assert_eq!(by_handle.size, 5, "the file size should be reported");
    assert_eq!(
        by_handle.kind,
        NodeKind::File,
        "a regular file should be reported as File"
    );
    assert_eq!(
        by_handle.object_id, by_name.object_id,
        "a handle and its name should report the same object identity"
    );
}

#[test]
fn distinct_files_have_distinct_identities() {
    let root = scratch_root("identity");
    let (pal, dir) = pal_at(&root);
    write_new_file(&pal, &dir, "one.txt", b"1");
    write_new_file(&pal, &dir, "two.txt", b"2");
    let one = pal
        .stat_at(&dir, "one.txt", true)
        .expect("the first file should be statable");
    let two = pal
        .stat_at(&dir, "two.txt", true)
        .expect("the second file should be statable");
    assert_ne!(
        one.object_id, two.object_id,
        "two files must not share an object identity"
    );
}

#[test]
fn stat_at_reports_directories_and_missing_names() {
    let root = scratch_root("stat-dir");
    let (pal, dir) = pal_at(&root);
    pal.mkdir_at(&dir, "sub")
        .expect("the directory should be created");
    let stat = pal
        .stat_at(&dir, "sub", false)
        .expect("the directory should be statable");
    assert_eq!(
        stat.kind,
        NodeKind::Directory,
        "the subdirectory should be reported as Directory"
    );
    assert_kind(
        pal.stat_at(&dir, "absent", false),
        ErrorKind::NotFound,
        "a missing name should report NotFound",
    );
}

#[test]
fn open_without_create_reports_a_missing_file() {
    let root = scratch_root("open-missing");
    let (pal, dir) = pal_at(&root);
    assert_kind(
        pal.open_at(&dir, "absent.txt", OpenOptions::read_only()),
        ErrorKind::NotFound,
        "opening a missing file without create should fail",
    );
}

#[test]
fn create_without_write_access_is_refused() {
    let root = scratch_root("create-read-only");
    let (pal, dir) = pal_at(&root);
    let options = OpenOptions {
        read: true,
        create: true,
        ..OpenOptions::EMPTY
    };
    assert_kind(
        pal.open_at(&dir, "new.txt", options),
        ErrorKind::InvalidInput,
        "creating a file without write access should be refused",
    );
}

#[test]
fn opening_a_directory_as_a_file_is_refused() {
    let root = scratch_root("open-dir-as-file");
    let (pal, dir) = pal_at(&root);
    pal.mkdir_at(&dir, "sub")
        .expect("the directory should be created");
    assert_kind(
        pal.open_at(&dir, "sub", OpenOptions::read_only()),
        ErrorKind::PermissionDenied,
        "a directory should not open as a file",
    );
}

#[test]
fn nested_directories_list_and_contain_their_entries() {
    let root = scratch_root("nested");
    let (pal, dir) = pal_at(&root);
    pal.mkdir_at(&dir, "outer")
        .expect("the outer directory should be created");
    let outer = pal
        .open_dir_at(&dir, "outer")
        .expect("the outer directory should open");
    pal.mkdir_at(&outer, "inner")
        .expect("the inner directory should be created");
    write_new_file(&pal, &outer, "leaf.txt", b"leaf");
    let inner = pal
        .open_dir_at(&outer, "inner")
        .expect("the inner directory should open");
    assert_eq!(
        pal.read_dir(&dir).expect("the root should list"),
        vec!["outer".to_owned()],
        "the root should list only the outer directory"
    );
    let mut outer_entries = pal
        .read_dir(&outer)
        .expect("the outer directory should list");
    outer_entries.sort();
    assert_eq!(
        outer_entries,
        vec!["inner".to_owned(), "leaf.txt".to_owned()],
        "the outer directory should list its file and subdirectory"
    );
    assert!(
        pal.read_dir(&inner)
            .expect("the inner directory should list")
            .is_empty(),
        "the empty inner directory should list no entries"
    );
}

#[test]
fn open_dir_at_refuses_a_regular_file() {
    let root = scratch_root("dir-of-file");
    let (pal, dir) = pal_at(&root);
    write_new_file(&pal, &dir, "plain.txt", b"x");
    assert_kind(
        pal.open_dir_at(&dir, "plain.txt"),
        ErrorKind::NotADirectory,
        "a regular file should not open as a directory",
    );
}

#[test]
fn mkdir_refuses_an_existing_name() {
    let root = scratch_root("mkdir-twice");
    let (pal, dir) = pal_at(&root);
    pal.mkdir_at(&dir, "once")
        .expect("the first directory should be created");
    assert_kind(
        pal.mkdir_at(&dir, "once"),
        ErrorKind::AlreadyExists,
        "creating an existing directory should fail",
    );
}

#[test]
fn unlink_removes_a_file() {
    let root = scratch_root("unlink-file");
    let (pal, dir) = pal_at(&root);
    write_new_file(&pal, &dir, "gone.txt", b"x");
    pal.unlink_at(&dir, "gone.txt", false)
        .expect("the file should be removed");
    assert_kind(
        pal.stat_at(&dir, "gone.txt", false),
        ErrorKind::NotFound,
        "a removed file should no longer be statable",
    );
}

#[test]
fn unlink_distinguishes_files_from_directories() {
    let root = scratch_root("unlink-kind");
    let (pal, dir) = pal_at(&root);
    pal.mkdir_at(&dir, "sub")
        .expect("the directory should be created");
    assert!(
        pal.unlink_at(&dir, "sub", false).is_err(),
        "a directory should not be removed as a file"
    );
    pal.unlink_at(&dir, "sub", true)
        .expect("the empty directory should be removed with directory=true");
    assert!(
        pal.read_dir(&dir).expect("the root should list").is_empty(),
        "the removed directory should no longer be listed"
    );
}

#[test]
fn unlink_reports_a_missing_name() {
    let root = scratch_root("unlink-missing");
    let (pal, dir) = pal_at(&root);
    assert_kind(
        pal.unlink_at(&dir, "absent", false),
        ErrorKind::NotFound,
        "removing a missing name should fail",
    );
}

#[test]
fn rename_moves_an_entry_between_directories() {
    let root = scratch_root("rename");
    let (pal, dir) = pal_at(&root);
    pal.mkdir_at(&dir, "dest")
        .expect("the destination directory should be created");
    let dest = pal
        .open_dir_at(&dir, "dest")
        .expect("the destination directory should open");
    write_new_file(&pal, &dir, "moving.txt", b"payload");
    pal.rename_at(&dir, "moving.txt", &dest, "moved.txt")
        .expect("the file should be renamed into the destination");
    assert_kind(
        pal.stat_at(&dir, "moving.txt", false),
        ErrorKind::NotFound,
        "the old name should be gone after the rename",
    );
    let moved = pal
        .open_at(&dest, "moved.txt", OpenOptions::read_only())
        .expect("the renamed file should open");
    let mut buffer = [0; 16];
    let read = pal
        .read(&moved, &mut buffer)
        .expect("the renamed file should read");
    assert_eq!(
        &buffer[..read],
        b"payload",
        "the renamed file should keep its contents"
    );
}

#[test]
fn read_dir_refuses_names_that_are_not_utf8() {
    let root = scratch_root("surrogate");
    let (pal, dir) = pal_at(&root);
    let unpaired = OsString::from_wide(&[0xD800, u16::from(b'x')]);
    fs::write(root.join(unpaired), b"x")
        .expect("a file with an unpaired surrogate should be created");
    assert_kind(
        pal.read_dir(&dir),
        ErrorKind::InvalidData,
        "a name that is not valid UTF-8 should not be silently dropped",
    );
}

#[test]
fn bad_components_are_refused_before_any_host_access() {
    let root = scratch_root("components");
    let (pal, dir) = pal_at(&root);
    let components = [
        "",
        ".",
        "..",
        "a/b",
        "a\\b",
        "C:x",
        "f:stream",
        "CON",
        "nul.txt",
        "COM1",
        "lpt\u{b9}.log",
        "name.",
        "name ",
        "a<b",
        "x|y",
        "q?",
        "star*",
        "tab\tname",
    ];
    for component in components {
        assert_kind(
            pal.stat_at(&dir, component, false),
            ErrorKind::InvalidInput,
            &format!("component {component:?} should be refused"),
        );
    }
    assert!(
        pal.read_dir(&dir).expect("the root should list").is_empty(),
        "refused components should not create anything"
    );
}

#[test]
fn safe_names_that_only_resemble_device_names_are_accepted() {
    let root = scratch_root("safe-names");
    let (pal, dir) = pal_at(&root);
    write_new_file(&pal, &dir, "CONSOLE.txt", b"x");
    write_new_file(&pal, &dir, "com10", b"x");
    let mut names = pal.read_dir(&dir).expect("the root should list");
    names.sort();
    assert_eq!(
        names,
        vec!["CONSOLE.txt".to_owned(), "com10".to_owned()],
        "names that only resemble reserved device names should be usable"
    );
}

#[test]
fn open_at_refuses_a_symbolic_link_to_a_file() {
    let base = scratch_root("link-file");
    let root = base.join("root");
    fs::create_dir(&root).expect("the root should be created");
    let (pal, dir) = pal_at(&root);
    let secret = base.join("secret.txt");
    fs::write(&secret, b"outside").expect("the outside file should be created");
    symlink_file(&secret, root.join("link.txt")).expect("the symbolic link should be created");
    assert_kind(
        pal.open_at(&dir, "link.txt", OpenOptions::read_only()),
        ErrorKind::PermissionDenied,
        "a symbolic link to a file should not be opened",
    );
}

#[test]
fn create_through_a_dangling_link_does_not_create_the_target() {
    let base = scratch_root("dangling");
    let root = base.join("root");
    fs::create_dir(&root).expect("the root should be created");
    let (pal, dir) = pal_at(&root);
    let target = base.join("created-outside.txt");
    symlink_file(&target, root.join("dangling.txt"))
        .expect("the dangling symbolic link should be created");
    let options = OpenOptions {
        write: true,
        create: true,
        ..OpenOptions::EMPTY
    };
    assert_kind(
        pal.open_at(&dir, "dangling.txt", options),
        ErrorKind::PermissionDenied,
        "creating through a dangling link should be refused",
    );
    assert!(
        !target.exists(),
        "the link target outside the root must not be created"
    );
}

#[test]
fn stat_at_reports_a_link_without_following_it() {
    let base = scratch_root("stat-link");
    let root = base.join("root");
    fs::create_dir(&root).expect("the root should be created");
    let (pal, dir) = pal_at(&root);
    let secret = base.join("secret.txt");
    fs::write(&secret, b"outside").expect("the outside file should be created");
    symlink_file(&secret, root.join("link.txt")).expect("the symbolic link should be created");
    let stat = pal
        .stat_at(&dir, "link.txt", false)
        .expect("the link itself should be statable without following");
    assert_eq!(
        stat.kind,
        NodeKind::Symlink,
        "the link should be reported as Symlink"
    );
    assert_kind(
        pal.stat_at(&dir, "link.txt", true),
        ErrorKind::PermissionDenied,
        "following a link should be refused",
    );
}

#[test]
fn open_dir_at_refuses_a_symbolic_link_to_a_directory() {
    let base = scratch_root("link-dir");
    let root = base.join("root");
    fs::create_dir(&root).expect("the root should be created");
    let (pal, dir) = pal_at(&root);
    let outside = base.join("outside");
    fs::create_dir(&outside).expect("the outside directory should be created");
    symlink_dir(&outside, root.join("linkdir")).expect("the directory link should be created");
    assert_kind(
        pal.open_dir_at(&dir, "linkdir"),
        ErrorKind::PermissionDenied,
        "a symbolic link to a directory should not be entered",
    );
}

#[test]
fn unlink_and_rename_refuse_links_without_touching_their_targets() {
    let base = scratch_root("link-mutation");
    let root = base.join("root");
    fs::create_dir(&root).expect("the root should be created");
    let (pal, dir) = pal_at(&root);
    let secret = base.join("secret.txt");
    fs::write(&secret, b"outside").expect("the outside file should be created");
    symlink_file(&secret, root.join("link.txt")).expect("the symbolic link should be created");
    write_new_file(&pal, &dir, "plain.txt", b"x");
    assert_kind(
        pal.unlink_at(&dir, "link.txt", false),
        ErrorKind::PermissionDenied,
        "unlinking a symbolic link should be refused",
    );
    assert_kind(
        pal.rename_at(&dir, "link.txt", &dir, "renamed.txt"),
        ErrorKind::PermissionDenied,
        "renaming a symbolic link should be refused",
    );
    assert_kind(
        pal.rename_at(&dir, "plain.txt", &dir, "link.txt"),
        ErrorKind::PermissionDenied,
        "renaming over a symbolic link should be refused",
    );
    assert_eq!(
        fs::read(&secret).expect("the outside target should still exist"),
        b"outside",
        "the link target must not be modified"
    );
}

#[test]
fn a_directory_handle_does_not_follow_a_link_that_replaces_it() {
    let base = scratch_root("swap");
    let root = base.join("root");
    fs::create_dir(&root).expect("the root should be created");
    let (pal, dir) = pal_at(&root);
    pal.mkdir_at(&dir, "slot")
        .expect("the slot directory should be created");
    let slot = pal
        .open_dir_at(&dir, "slot")
        .expect("the slot directory should open");
    let outside = base.join("outside");
    fs::create_dir(&outside).expect("the outside directory should be created");
    pal.rename_at(&dir, "slot", &dir, "moved")
        .expect("the slot directory should be moved aside");
    symlink_dir(&outside, root.join("slot")).expect("the slot name should be replaced by a link");
    assert_kind(
        pal.mkdir_at(&slot, "escape"),
        ErrorKind::PermissionDenied,
        "a handle whose directory was replaced by a link should refuse operations",
    );
    assert!(
        !outside.join("escape").exists(),
        "nothing may be created through the replacing link"
    );
}

#[test]
fn random_bytes_are_not_all_zero() {
    let root = scratch_root("random");
    let (pal, _dir) = pal_at(&root);
    let mut bytes = [0; 32];
    pal.random(&mut bytes)
        .expect("random bytes should be available");
    assert!(
        bytes.iter().any(|byte| *byte != 0),
        "32 random bytes should not all be zero"
    );
}

#[test]
fn clocks_and_sleep_are_usable() {
    let root = scratch_root("clocks");
    let (pal, _dir) = pal_at(&root);
    let before = pal
        .monotonic_time()
        .expect("the monotonic clock should read");
    pal.sleep(Duration::from_millis(5))
        .expect("sleeping should succeed");
    let after = pal
        .monotonic_time()
        .expect("the monotonic clock should read");
    assert!(
        after.saturating_sub(before) >= Duration::from_millis(5),
        "the monotonic clock should advance across a 5 ms sleep"
    );
    let wall = pal.wall_time().expect("the wall clock should read");
    assert!(
        wall > UNIX_EPOCH,
        "the wall clock should be after the Unix epoch"
    );
}
