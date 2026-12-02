use sandbox_fake_pal::FakePal;
use sandbox_pal::Pal;
use sandbox_types::{NodeKind, OpenOptions, PalSeekFrom};
use std::io::ErrorKind;

fn assert_error<T>(result: std::io::Result<T>, kind: ErrorKind) {
    let error = match result {
        Ok(_) => panic!("the operation should fail"),
        Err(error) => error,
    };
    assert_eq!(error.kind(), kind);
}

fn create_options() -> OpenOptions {
    OpenOptions {
        read: true,
        write: true,
        create: true,
        truncate: false,
    }
}

#[test]
fn construction_insert_and_directory_lookups_are_available_through_the_public_api() {
    let pal = FakePal::default();
    assert_eq!(pal.call_count(), 0);
    let root = pal.root_dir().expect("the fake root should be available");
    assert_eq!(pal.call_count(), 1);

    assert_error(pal.insert_file("", b"empty"), ErrorKind::InvalidInput);
    assert_error(
        pal.insert_file("missing/file", b"data"),
        ErrorKind::NotFound,
    );
    pal.insert_file("seed", b"not a directory")
        .expect("a file should be inserted at the root");
    assert_error(
        pal.insert_file("seed/child", b"data"),
        ErrorKind::NotADirectory,
    );
    assert_error(pal.open_dir_at(&root, "missing"), ErrorKind::NotFound);
    assert_error(pal.open_dir_at(&root, "seed"), ErrorKind::NotADirectory);
    assert_error(pal.open_dir_at(&root, "../seed"), ErrorKind::InvalidInput);

    pal.mkdir_at(&root, "folder")
        .expect("a directory should be created");
    assert_error(pal.mkdir_at(&root, "folder"), ErrorKind::AlreadyExists);
    assert_error(pal.mkdir_at(&root, "folder/name"), ErrorKind::InvalidInput);
    let folder = pal
        .open_dir_at(&root, "folder")
        .expect("the new directory should open");
    assert_eq!(pal.read_dir(&folder).unwrap(), Vec::<String>::new());
}

#[test]
fn files_support_open_read_write_seek_stat_and_truncation() {
    let pal = FakePal::new();
    let root = pal.root_dir().unwrap();
    pal.insert_file("payload", b"abcdef").unwrap();

    let file = pal
        .open_at(&root, "payload", OpenOptions::read_only())
        .expect("an existing file should open without creation");
    assert_eq!(pal.stat(&file).unwrap().kind, NodeKind::File);
    assert_eq!(pal.stat_at(&root, "payload", false).unwrap().size, 6);

    let mut first = [0; 2];
    assert_eq!(pal.read(&file, &mut first).unwrap(), 2);
    assert_eq!(&first, b"ab");
    assert_eq!(pal.seek(&file, PalSeekFrom::Current(-1)).unwrap(), 1);
    assert_eq!(pal.seek(&file, PalSeekFrom::End(-1)).unwrap(), 5);
    let mut last = [0; 4];
    assert_eq!(pal.read(&file, &mut last).unwrap(), 1);
    assert_eq!(&last[..1], b"f");
    assert_eq!(pal.read(&file, &mut last).unwrap(), 0);
    assert_eq!(pal.seek(&file, PalSeekFrom::Start(0)).unwrap(), 0);
    assert_error(
        pal.seek(&file, PalSeekFrom::Current(-1)),
        ErrorKind::InvalidInput,
    );
    assert_error(
        pal.seek(&file, PalSeekFrom::End(-7)),
        ErrorKind::InvalidInput,
    );

    let append_handle = pal
        .open_at(
            &root,
            "payload",
            OpenOptions {
                write: false,
                truncate: true,
                ..OpenOptions::EMPTY
            },
        )
        .expect("an existing file should open without truncating when not writable");
    assert_eq!(pal.stat(&append_handle).unwrap().size, 6);
    pal.seek(&append_handle, PalSeekFrom::Start(2)).unwrap();
    assert_eq!(pal.write(&append_handle, b"XY").unwrap(), 2);
    assert_eq!(pal.stat_at(&root, "payload", true).unwrap().size, 6);

    let truncating_handle = pal
        .open_at(
            &root,
            "payload",
            OpenOptions {
                write: true,
                truncate: true,
                ..OpenOptions::EMPTY
            },
        )
        .unwrap();
    assert_eq!(pal.stat(&truncating_handle).unwrap().size, 0);
    assert_eq!(pal.write(&truncating_handle, b"new").unwrap(), 3);
    pal.seek(&truncating_handle, PalSeekFrom::Start(u64::MAX))
        .expect("the start seek accepts any u64 offset");
    assert_error(
        pal.seek(&truncating_handle, PalSeekFrom::Current(1)),
        ErrorKind::InvalidInput,
    );
    pal.seek(&truncating_handle, PalSeekFrom::Start(0)).unwrap();

    let missing = pal.open_at(&root, "created", create_options()).unwrap();
    assert_eq!(pal.stat(&missing).unwrap().size, 0);
    assert_error(
        pal.open_at(&root, "absent", OpenOptions::read_only()),
        ErrorKind::NotFound,
    );
    assert_error(
        pal.open_at(&root, "../escape", create_options()),
        ErrorKind::InvalidInput,
    );
    assert_eq!(pal.call_count(), 27);
}

#[test]
fn directory_handles_report_wrong_kinds_and_mutations_validate_entries() {
    let pal = FakePal::new();
    let root = pal.root_dir().unwrap();
    pal.mkdir_at(&root, "dir").unwrap();
    let directory_as_file = pal
        .open_at(&root, "dir", OpenOptions::read_only())
        .expect("open_at returns an existing node handle");
    assert_eq!(
        pal.stat(&directory_as_file).unwrap().kind,
        NodeKind::Directory
    );
    assert_error(
        pal.read(&directory_as_file, &mut [0; 1]),
        ErrorKind::InvalidInput,
    );
    assert_error(pal.write(&directory_as_file, b"x"), ErrorKind::InvalidInput);

    pal.insert_file("dir/file", b"contents").unwrap();
    let directory = pal.open_dir_at(&root, "dir").unwrap();
    assert_eq!(pal.read_dir(&directory).unwrap(), vec!["file".to_owned()]);
    assert_error(pal.stat_at(&root, "absent", false), ErrorKind::NotFound);
    assert_error(
        pal.stat_at(&root, "bad/name", false),
        ErrorKind::InvalidInput,
    );
    assert_error(
        pal.rename_at(&root, "absent", &root, "new"),
        ErrorKind::NotFound,
    );
    assert_error(
        pal.rename_at(&root, "bad/name", &root, "new"),
        ErrorKind::InvalidInput,
    );
    assert_error(
        pal.rename_at(&root, "dir", &root, "bad/name"),
        ErrorKind::InvalidInput,
    );
    assert_error(pal.unlink_at(&root, "absent", false), ErrorKind::NotFound);
    assert_error(
        pal.unlink_at(&root, "bad/name", false),
        ErrorKind::InvalidInput,
    );
    assert_error(pal.unlink_at(&root, "dir", false), ErrorKind::InvalidInput);
    assert_error(
        pal.unlink_at(&directory, "file", true),
        ErrorKind::InvalidInput,
    );
    assert_error(
        pal.unlink_at(&root, "dir", true),
        ErrorKind::DirectoryNotEmpty,
    );

    pal.rename_at(&directory, "file", &root, "moved")
        .expect("rename should move an entry between directories");
    assert_eq!(pal.read_dir(&root).unwrap(), vec!["dir", "moved"]);
    pal.unlink_at(&root, "moved", false)
        .expect("a file should unlink as a file");
    pal.unlink_at(&root, "dir", true)
        .expect("an empty directory should unlink as a directory");
}

#[test]
fn clocks_randomness_clones_and_call_counts_are_exposed() {
    let pal = FakePal::new();
    let clone = pal.clone();
    assert_eq!(clone.call_count(), 0);
    assert_eq!(pal.monotonic_time().unwrap(), std::time::Duration::ZERO);
    assert_eq!(pal.wall_time().unwrap(), std::time::UNIX_EPOCH);
    let mut first = [0; 8];
    let mut second = [0; 8];
    pal.random(&mut first).unwrap();
    clone.random(&mut second).unwrap();
    assert_ne!(first, [0; 8]);
    assert_ne!(first, second);
    pal.random(&mut []).unwrap();

    let _root = clone.root_dir().unwrap();
    assert_eq!(pal.call_count(), 1);
}

#[test]
fn reads_past_end_of_file_return_zero_and_seeks_outside_the_range_fail() {
    let pal = FakePal::new();
    let root = pal.root_dir().unwrap();
    pal.insert_file("short", b"ab").unwrap();
    let file = pal
        .open_at(&root, "short", OpenOptions::read_only())
        .expect("the file should open read-only");

    pal.seek(&file, PalSeekFrom::Start(10))
        .expect("seeking beyond the end is allowed");
    assert_eq!(
        pal.read(&file, &mut [0; 4]).unwrap(),
        0,
        "a read beyond the end should return zero bytes"
    );
    assert_error(
        pal.seek(&file, PalSeekFrom::End(-3)),
        ErrorKind::InvalidInput,
    );
    pal.seek(&file, PalSeekFrom::Start(u64::MAX))
        .expect("the start seek accepts any u64 offset");
    assert_error(
        pal.seek(&file, PalSeekFrom::Current(1)),
        ErrorKind::InvalidInput,
    );
}

#[test]
fn writes_are_capped_and_checked_against_cursor_overflow() {
    let pal = FakePal::new();
    let root = pal.root_dir().unwrap();
    let file = pal
        .open_at(&root, "capped", create_options())
        .expect("the file should be created");

    pal.seek(&file, PalSeekFrom::Start(1 << 30)).unwrap();
    assert_error(pal.write(&file, b"x"), ErrorKind::FileTooLarge);

    pal.seek(&file, PalSeekFrom::Start(u64::MAX)).unwrap();
    assert_error(pal.write(&file, b"x"), ErrorKind::FileTooLarge);
    assert_eq!(pal.stat(&file).unwrap().size, 0);
}
