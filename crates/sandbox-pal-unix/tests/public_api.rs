mod support;

use sandbox_pal::Pal;
use sandbox_pal_unix::{Resolution, UnixPal};
use sandbox_types::{NodeKind, OpenOptions, PalSeekFrom};
use std::{fs, io::ErrorKind, time::UNIX_EPOCH};
use support::TestRoot;

#[test]
fn unix_pal_operates_through_its_public_descriptor_relative_api() {
    let test_root = TestRoot::create();
    let pal = UnixPal::new(test_root.path()).expect("the test root should open as a Unix PAL");
    let root_directory = pal
        .root_dir()
        .expect("the PAL should return its root handle");

    assert_eq!(
        pal.stat_at(&root_directory, "missing", false)
            .expect_err("stat should fail for a missing child")
            .kind(),
        ErrorKind::NotFound,
        "missing entries should preserve the operating-system not-found error",
    );
    assert_eq!(
        pal.stat_at(&root_directory, "../outside", false)
            .expect_err("parent traversal should be rejected")
            .kind(),
        ErrorKind::InvalidInput,
        "PAL operations should accept only one safe component",
    );

    pal.mkdir_at(&root_directory, "data")
        .expect("the PAL should create a child directory");
    let child_directory = pal
        .open_dir_at(&root_directory, "data")
        .expect("the PAL should open its child directory");
    let data_file = pal
        .open_at(
            &child_directory,
            "payload",
            OpenOptions {
                read: true,
                write: true,
                create: true,
                truncate: true,
            },
        )
        .expect("the PAL should create a child file");

    assert_eq!(
        pal.write(&data_file, b"sandbox")
            .expect("the PAL should write file contents"),
        7,
        "the write should report the number of bytes written",
    );
    assert_eq!(
        pal.seek(&data_file, PalSeekFrom::Start(0))
            .expect("the PAL should seek to the beginning"),
        0,
        "seeking to the start should return offset zero",
    );
    let mut contents = [0; 7];
    assert_eq!(
        pal.read(&data_file, &mut contents)
            .expect("the PAL should read file contents"),
        7,
        "the read should report the number of bytes read",
    );
    assert_eq!(
        &contents, b"sandbox",
        "the PAL should return written contents"
    );
    assert_eq!(
        pal.stat(&data_file)
            .expect("the PAL should stat an open file")
            .kind,
        NodeKind::File,
        "the open payload should be reported as a file",
    );
    assert_eq!(
        pal.stat_at(&root_directory, "data", false)
            .expect("the PAL should stat a directory entry")
            .kind,
        NodeKind::Directory,
        "the data entry should be reported as a directory",
    );
    assert_eq!(
        pal.read_dir(&child_directory)
            .expect("the PAL should list its child directory"),
        vec!["payload".to_owned()],
        "directory listings should contain ordinary child names",
    );
    assert!(
        pal.monotonic_time()
            .expect("monotonic time should be available")
            .as_nanos()
            > 0,
        "the PAL should report elapsed monotonic time",
    );
    assert!(
        pal.wall_time()
            .expect("wall time should be available")
            .duration_since(UNIX_EPOCH)
            .is_ok(),
        "wall time should not precede the Unix epoch",
    );
    let mut random_bytes = [0; 16];
    pal.random(&mut random_bytes)
        .expect("the PAL should fill a random byte buffer");

    drop(data_file);
    drop(child_directory);
    pal.unlink_at(&root_directory, "data", true)
        .expect_err("a non-empty child directory should not be removed");
    let empty_directory = pal
        .open_dir_at(&root_directory, "data")
        .expect("the remaining child directory should still be available");
    let empty_file = pal
        .open_at(&empty_directory, "payload", OpenOptions::read_only())
        .expect("the PAL should reopen the existing file read-only");
    drop(empty_file);
    pal.unlink_at(&empty_directory, "payload", false)
        .expect("the PAL should remove an existing file");
    drop(empty_directory);
    assert_eq!(
        pal.unlink_at(&root_directory, "data", false)
            .expect_err("a directory should not be unlinked as a file")
            .kind(),
        ErrorKind::IsADirectory,
        "unlinking a directory as a file should preserve the operating-system error",
    );
    pal.unlink_at(&root_directory, "data", true)
        .expect("the PAL should remove an empty directory");
}

#[test]
fn unix_pal_accepts_zero_duration_sleep() {
    let root = TestRoot::create();
    let pal = UnixPal::new(root.path()).expect("the temporary root should open");
    pal.sleep(std::time::Duration::ZERO)
        .expect("a zero-duration sleep should succeed");
}

#[test]
fn unix_pal_reports_an_invalid_root_without_entering_a_chroot() {
    let test_root = TestRoot::create();
    let missing_root = test_root.path().join("not-created");

    assert_eq!(
        UnixPal::new(missing_root)
            .expect_err("an absent root should fail to open")
            .kind(),
        ErrorKind::NotFound,
        "opening an absent PAL root should return the host error",
    );
}

#[test]
fn unix_pal_exercises_open_seek_rename_and_operation_errors() {
    let test_root = TestRoot::create();
    let pal = UnixPal::new(test_root.path()).expect("the temporary root should open");
    let root = pal.root_dir().expect("the root handle should open");

    assert_eq!(
        pal.open_at(&root, "../escape", OpenOptions::EMPTY)
            .expect_err("unsafe open should fail")
            .kind(),
        ErrorKind::InvalidInput
    );
    assert_eq!(
        pal.open_dir_at(&root, "missing")
            .expect_err("opening a missing directory should fail")
            .kind(),
        ErrorKind::NotFound
    );
    assert_eq!(
        pal.open_dir_at(&root, "bad/name")
            .expect_err("an unsafe directory component should fail")
            .kind(),
        ErrorKind::InvalidInput
    );
    assert_eq!(
        pal.open_at(&root, "missing", OpenOptions::read_only())
            .expect_err("opening a missing file should fail")
            .kind(),
        ErrorKind::NotFound
    );
    assert_eq!(
        pal.stat_at(&root, "bad/name", false).unwrap_err().kind(),
        ErrorKind::InvalidInput
    );
    assert_eq!(
        pal.mkdir_at(&root, "bad\\name").unwrap_err().kind(),
        ErrorKind::InvalidInput
    );
    assert_eq!(
        pal.unlink_at(&root, "..", false).unwrap_err().kind(),
        ErrorKind::InvalidInput
    );
    assert_eq!(
        pal.rename_at(&root, "../old", &root, "new")
            .unwrap_err()
            .kind(),
        ErrorKind::InvalidInput
    );
    assert_eq!(
        pal.rename_at(&root, "old", &root, "../new")
            .unwrap_err()
            .kind(),
        ErrorKind::InvalidInput
    );
    assert!(pal.rename_at(&root, "missing", &root, "new").is_err());

    pal.mkdir_at(&root, "directory")
        .expect("a child directory should be created");
    assert!(pal.mkdir_at(&root, "directory").is_err());
    let directory = pal
        .open_dir_at(&root, "directory")
        .expect("the child directory should open");
    let file = pal
        .open_at(
            &directory,
            "original",
            OpenOptions {
                read: false,
                write: true,
                create: true,
                truncate: false,
            },
        )
        .expect("write-only create should open");
    assert_eq!(pal.write(&file, b"contents").unwrap(), 8);
    assert!(pal.read(&file, &mut [0; 1]).is_err());
    drop(file);

    let file = pal
        .open_at(
            &directory,
            "original",
            OpenOptions {
                read: false,
                write: true,
                create: false,
                truncate: true,
            },
        )
        .expect("write-only truncate should open the existing file");
    assert_eq!(pal.stat(&file).unwrap().size, 0);
    assert_eq!(pal.seek(&file, PalSeekFrom::Start(0)).unwrap(), 0);
    pal.write(&file, b"abcdef").unwrap();
    assert_eq!(pal.seek(&file, PalSeekFrom::Current(-2)).unwrap(), 4);
    assert_eq!(pal.seek(&file, PalSeekFrom::End(-1)).unwrap(), 5);
    assert_eq!(pal.seek(&file, PalSeekFrom::Current(1)).unwrap(), 6);
    drop(file);

    let readable = pal
        .open_at(&directory, "original", OpenOptions::read_only())
        .expect("the file should reopen read-only");
    assert!(pal.write(&readable, b"x").is_err());
    let mut bytes = [0; 8];
    assert_eq!(pal.read(&readable, &mut bytes).unwrap(), 6);
    assert_eq!(&bytes[..6], b"abcdef");
    assert_eq!(pal.read(&readable, &mut bytes).unwrap(), 0);
    drop(readable);

    assert!(pal.stat_at(&root, "missing", true).is_err());
    pal.rename_at(&directory, "original", &directory, "renamed")
        .expect("rename should move the file entry");
    assert_eq!(
        pal.stat_at(&directory, "renamed", false).unwrap().kind,
        NodeKind::File
    );
    assert!(pal.unlink_at(&directory, "missing", false).is_err());
    pal.unlink_at(&directory, "renamed", false)
        .expect("unlink should remove the renamed file");
    drop(directory);
    pal.unlink_at(&root, "directory", true)
        .expect("unlink with the directory flag should remove an empty directory");

    let mut empty = [];
    pal.random(&mut empty)
        .expect("an empty random request should succeed");
}

#[test]
fn unix_pal_classifies_symlinks_sockets_and_reports_follow_behavior() {
    use std::os::unix::fs::symlink;
    use std::os::unix::net::UnixListener;

    let test_root = TestRoot::create();
    let pal = UnixPal::new(test_root.path()).expect("the temporary root should open");
    let root = pal.root_dir().expect("the root handle should open");
    let target = pal
        .open_at(
            &root,
            "target",
            OpenOptions {
                read: true,
                write: true,
                create: true,
                truncate: false,
            },
        )
        .expect("the target file should be created");
    drop(target);
    symlink("target", test_root.path().join("link")).expect("the test symlink should be created");
    fs::create_dir(test_root.path().join("subdir")).expect("the directory should be created");
    let _socket = UnixListener::bind(test_root.path().join("socket"))
        .expect("the test Unix socket should bind");

    assert_eq!(
        pal.stat_at(&root, "link", false).unwrap().kind,
        NodeKind::Symlink
    );
    #[cfg(target_os = "linux")]
    assert_eq!(
        pal.stat_at(&root, "link", true)
            .expect("the Linux default should follow an internal symlink")
            .kind,
        NodeKind::File,
        "Linux openat2 should resolve an internal symlink beneath the handle",
    );
    #[cfg(not(target_os = "linux"))]
    assert_eq!(
        pal.stat_at(&root, "link", true)
            .expect_err("the portable component walk should refuse symlinks")
            .raw_os_error(),
        Some(rustix::io::Errno::LOOP.raw_os_error()),
        "without openat2 even an internal symlink must be refused",
    );
    assert_eq!(
        pal.stat_at(&root, "socket", false).unwrap().kind,
        NodeKind::Other
    );
    assert_eq!(
        pal.stat_at(&root, "subdir", false).unwrap().kind,
        NodeKind::Directory
    );
    assert!(
        pal.open_at(&root, "link", OpenOptions::read_only())
            .is_err()
    );
    assert!(pal.open_dir_at(&root, "link").is_err());

    let file_path = test_root.path().join("not-a-directory");
    fs::write(&file_path, b"x").expect("a regular file should be created");
    let file_root =
        UnixPal::new(file_path).expect("opening a regular file as a root handle succeeds");
    assert!(file_root.root_dir().is_err());
}

#[test]
fn unix_pal_rejects_directory_entries_that_are_not_utf8() {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;

    let test_root = TestRoot::create();
    let pal = UnixPal::new(test_root.path()).expect("the temporary root should open");
    let root = pal.root_dir().expect("the root handle should open");
    let invalid_name = OsStr::from_bytes(b"invalid-\xff-name");
    fs::write(test_root.path().join(invalid_name), b"x")
        .expect("the Unix filesystem should accept a non-UTF-8 test name");

    assert_eq!(
        pal.read_dir(&root).unwrap_err().kind(),
        ErrorKind::InvalidData
    );
}

#[test]
fn unix_pal_fills_a_large_random_buffer() {
    let test_root = TestRoot::create();
    let pal = UnixPal::new(test_root.path()).expect("the temporary root should open");
    let mut bytes = vec![0; 1_048_576];

    pal.random(&mut bytes)
        .expect("the PAL should fill a large random buffer");
    assert!(
        bytes.iter().any(|byte| *byte != 0),
        "random output should not consist entirely of zero bytes",
    );
}

#[test]
fn unix_pal_object_ids_are_stable_across_stat_and_rename_and_distinct_per_file() {
    let test_root = TestRoot::create();
    let pal = UnixPal::new(test_root.path()).expect("the temporary root should open");
    let root = pal.root_dir().expect("the root handle should open");
    let create = OpenOptions {
        read: true,
        write: true,
        create: true,
        truncate: false,
    };
    let first = pal
        .open_at(&root, "first", create)
        .expect("first should be created");
    let second = pal
        .open_at(&root, "second", create)
        .expect("second should be created");

    let first_id = pal.stat(&first).expect("first should stat").object_id;
    assert_eq!(
        pal.stat_at(&root, "first", false)
            .expect("first should stat by name")
            .object_id,
        first_id,
        "stat and stat_at should report the same object id",
    );
    assert_ne!(
        pal.stat(&second).expect("second should stat").object_id,
        first_id,
        "distinct files should have distinct object ids",
    );
    pal.rename_at(&root, "first", &root, "moved")
        .expect("rename should succeed");
    assert_eq!(
        pal.stat_at(&root, "moved", false)
            .expect("moved should stat")
            .object_id,
        first_id,
        "rename should preserve the object id",
    );
}

#[test]
fn resolution_defaults_to_auto_and_distinguishes_the_component_walk() {
    assert_eq!(
        (
            Resolution::default(),
            Resolution::default() == Resolution::ComponentWalk,
        ),
        (Resolution::Auto, false),
        "the default should be the automatic strategy, not the forced component walk",
    );
}

#[test]
fn with_resolution_reports_a_missing_root() {
    let test_root = TestRoot::create();

    assert_eq!(
        UnixPal::with_resolution(test_root.path().join("absent"), Resolution::ComponentWalk)
            .expect_err("a missing root should not open")
            .kind(),
        ErrorKind::NotFound,
        "the operating-system error for the root should be propagated",
    );
}
