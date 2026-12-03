#![cfg(not(windows))]

use sandbox_pal::Pal;
use sandbox_pal_windows::{WindowsDir, WindowsFile, WindowsPal};
use sandbox_types::{OpenOptions, PalSeekFrom};
use std::io;

fn assert_unsupported<T>(result: io::Result<T>) {
    assert_eq!(
        result.err().map(|error| error.kind()),
        Some(io::ErrorKind::Unsupported),
        "the Windows PAL placeholder should fail closed"
    );
}

#[test]
fn constructor_and_every_pal_operation_fail_closed_as_unsupported() {
    assert_unsupported(WindowsPal::new("."));

    // The placeholder unit structs let every trait method be exercised even though
    // `new` refuses to create a usable PAL on this host.
    let pal = WindowsPal;
    let dir = WindowsDir;
    let file = WindowsFile;
    assert_unsupported(pal.root_dir());
    assert_unsupported(pal.open_at(&dir, "child", OpenOptions::read_only()));
    assert_unsupported(pal.open_dir_at(&dir, "child"));
    assert_unsupported(pal.read(&file, &mut [0; 1]));
    assert_unsupported(pal.write(&file, b"x"));
    assert_unsupported(pal.seek(&file, PalSeekFrom::Start(0)));
    assert_unsupported(pal.stat(&file));
    assert_unsupported(pal.stat_at(&dir, "child", false));
    assert_unsupported(pal.mkdir_at(&dir, "child"));
    assert_unsupported(pal.unlink_at(&dir, "child", false));
    assert_unsupported(pal.rename_at(&dir, "old", &dir, "new"));
    assert_unsupported(pal.read_dir(&dir));
    assert_unsupported(pal.sleep(std::time::Duration::ZERO));
    assert_unsupported(pal.monotonic_time());
    assert_unsupported(pal.wall_time());
    assert_unsupported(pal.random(&mut [0; 1]));
}
