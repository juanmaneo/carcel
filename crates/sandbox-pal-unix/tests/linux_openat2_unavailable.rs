//! Fault injection runs on dedicated threads because seccomp denial cannot be undone.
#![cfg(target_os = "linux")]

mod support;

use rustix::io::Errno;
use sandbox_hal::{Syscall, deny_syscalls};
use sandbox_pal::Pal;
use sandbox_pal_unix::UnixPal;
use sandbox_types::{NodeKind, OpenOptions};
use std::{fs, num::NonZeroU16, os::unix::fs::symlink, thread};
use support::TestRoot;

fn assert_no_fallback(errno: Errno) {
    thread::spawn(move || {
        let directory = TestRoot::create();
        fs::write(directory.path().join("file"), b"intact").expect("the file should exist");
        fs::create_dir(directory.path().join("child")).expect("the child should exist");
        symlink("file", directory.path().join("alias")).expect("the internal link should exist");
        let pal = UnixPal::new(directory.path()).expect("the trusted root should open");
        let root = pal.root_dir().expect("the root should open before denial");
        let raw_errno = errno.raw_os_error();
        let denial = NonZeroU16::new(u16::try_from(raw_errno).expect("errno should fit"))
            .expect("the injected errno should be nonzero");
        deny_syscalls(&[Syscall::Openat2], denial).expect("openat2 denial should install");

        assert_eq!(
            pal.root_dir()
                .expect_err("root reopening must not fall back")
                .raw_os_error(),
            Some(raw_errno),
            "root reopening should retain the denied openat2 error",
        );
        assert_eq!(
            pal.open_dir_at(&root, "child")
                .expect_err("directory open must not fall back")
                .raw_os_error(),
            Some(raw_errno),
            "directory opening should retain the denied openat2 error",
        );
        assert_eq!(
            pal.open_at(&root, "file", OpenOptions::read_only())
                .expect_err("file open must not fall back")
                .raw_os_error(),
            Some(raw_errno),
            "file opening should retain the denied openat2 error",
        );
        let create_truncate = OpenOptions {
            read: true,
            write: true,
            create: true,
            truncate: true,
        };
        for name in ["file", "new"] {
            assert_eq!(
                pal.open_at(&root, name, create_truncate)
                    .expect_err("creating or truncating must not fall back")
                    .raw_os_error(),
                Some(raw_errno),
                "denial should occur before creating or truncating a file",
            );
        }
        assert_eq!(
            fs::read(directory.path().join("file")).expect("the original file should remain"),
            b"intact",
            "denial must not truncate an existing file",
        );
        assert!(
            !directory.path().join("new").exists(),
            "denial must not create a new file",
        );
        for name in ["file", "alias"] {
            assert_eq!(
                pal.stat_at(&root, name, true)
                    .expect_err("followed stat must not fall back")
                    .raw_os_error(),
                Some(raw_errno),
                "followed stat should retain the syscall error for files and internal symlinks",
            );
        }
        assert_eq!(
            pal.stat_at(&root, "alias", false)
                .expect("unfollowed stat does not need openat2")
                .kind,
            NodeKind::Symlink,
            "denial should not change operations that never use openat2",
        );
    })
    .join()
    .expect("the isolated denial thread should pass");
}

#[test]
fn enosys_fails_closed_without_fallback() {
    assert_no_fallback(Errno::NOSYS);
}

#[test]
fn eperm_fails_closed_without_fallback() {
    assert_no_fallback(Errno::PERM);
}
