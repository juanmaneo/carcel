use sandbox_fake_pal::{FakeDir, FakePal};
use sandbox_jail::{Limits, QuotaError};
use sandbox_pal::Pal;
use sandbox_types::{
    Credentials, Metadata, NodeKind, ObjectId, OpenOptions, VirtualGid, VirtualMode, VirtualPath,
    VirtualUid,
};
use sandbox_view::{ChrootError, Sandbox};
use std::io;

fn path(value: &str) -> VirtualPath {
    VirtualPath::parse(value).expect("test path should be valid")
}

fn metadata(kind: NodeKind, mode: u16) -> Metadata {
    Metadata {
        object_id: ObjectId(0),
        uid: VirtualUid(1000),
        gid: VirtualGid(1000),
        mode: VirtualMode::from_bits(mode),
        acl: None,
        kind,
    }
}

fn credentials() -> Credentials {
    Credentials {
        uid: VirtualUid(1000),
        gid: VirtualGid(1000),
    }
}

fn sandbox_over(pal: FakePal, limits: Limits) -> Sandbox<FakePal> {
    Sandbox::new(pal, credentials(), limits)
        .expect("sandbox should be created over the fake PAL root")
}

fn set_dir(sandbox: &mut Sandbox<FakePal>, value: &str, mode: u16) {
    sandbox.set_metadata(path(value), metadata(NodeKind::Directory, mode));
}

fn set_file(sandbox: &mut Sandbox<FakePal>, value: &str, mode: u16) {
    sandbox.set_metadata(path(value), metadata(NodeKind::File, mode));
}

/// A PAL with `jail/`, `data/`, and `data/sub/` directories and files holding known contents.
fn fixture_pal() -> FakePal {
    let pal = FakePal::new();
    let root = pal.root_dir().expect("fake PAL should expose its root");
    pal.mkdir_at(&root, "jail")
        .expect("fake PAL should create jail");
    pal.mkdir_at(&root, "data")
        .expect("fake PAL should create data");
    let data = pal
        .open_dir_at(&root, "data")
        .expect("fake PAL should open data");
    pal.mkdir_at(&data, "sub")
        .expect("fake PAL should create data/sub");
    pal.insert_file("jail/inside.txt", b"inside")
        .expect("fake PAL should create jail/inside.txt");
    pal.insert_file("jail/secret", b"secret")
        .expect("fake PAL should create jail/secret");
    pal.insert_file("outside.txt", b"outside")
        .expect("fake PAL should create outside.txt");
    pal.insert_file("data/file", b"mounted")
        .expect("fake PAL should create data/file");
    pal.insert_file("data/sub/nested.txt", b"nested")
        .expect("fake PAL should create data/sub/nested.txt");
    pal
}

/// The `data` directory as a PAL handle, for binding it as a mount.
fn data_mount(pal: &FakePal) -> FakeDir {
    let root = pal.root_dir().expect("fake PAL should expose its root");
    pal.open_dir_at(&root, "data")
        .expect("fake PAL should open data")
}

/// A sandbox over `fixture_pal` where `/jail` is a directory and `/outside.txt` lies beyond it.
fn jail_sandbox(limits: Limits) -> Sandbox<FakePal> {
    let mut sandbox = sandbox_over(fixture_pal(), limits);
    set_dir(&mut sandbox, "/jail", 0o755);
    set_file(&mut sandbox, "/jail/inside.txt", 0o644);
    set_file(&mut sandbox, "/outside.txt", 0o644);
    sandbox
}

fn read_bytes(sandbox: &Sandbox<FakePal>, value: &str) -> io::Result<Vec<u8>> {
    let file = sandbox.open(&path(value), OpenOptions::read_only())?;
    let mut buf = [0_u8; 64];
    let read = sandbox.read(&file, &mut buf)?;
    Ok(buf[..read].to_vec())
}

fn write_bytes(sandbox: &Sandbox<FakePal>, value: &str, data: &[u8]) -> io::Result<()> {
    let file = sandbox.open(
        &path(value),
        OpenOptions {
            read: true,
            write: true,
            ..OpenOptions::EMPTY
        },
    )?;
    sandbox.write_all(&file, data)
}

#[test]
fn chroot_makes_paths_under_the_target_reachable_from_the_new_root() {
    let mut sandbox = jail_sandbox(Limits::default());
    sandbox
        .chroot(&path("/jail"))
        .expect("chroot should succeed for an accessible directory");
    let contents = read_bytes(&sandbox, "/inside.txt")
        .expect("a file beneath the target should be reachable from the new root");
    assert_eq!(
        contents, b"inside",
        "the file beneath the target should keep its contents under the new root"
    );
}

#[test]
fn chroot_makes_paths_outside_the_target_unreachable() {
    let mut sandbox = jail_sandbox(Limits::default());
    sandbox
        .chroot(&path("/jail"))
        .expect("chroot should succeed for an accessible directory");
    let error = read_bytes(&sandbox, "/outside.txt")
        .expect_err("a file outside the target should not be reachable after chroot");
    assert_eq!(
        error.kind(),
        io::ErrorKind::PermissionDenied,
        "a path outside the new root should be denied by policy"
    );
}

#[test]
fn chroot_maps_the_target_metadata_onto_the_new_root() {
    let mut sandbox = jail_sandbox(Limits::default());
    sandbox
        .chroot(&path("/jail"))
        .expect("chroot should succeed for an accessible directory");
    sandbox
        .chroot(&path("/"))
        .expect("the new root should be searchable, so chroot to / should succeed");
}

#[test]
fn chroot_into_a_hidden_target_is_denied() {
    let mut sandbox = jail_sandbox(Limits::default());
    sandbox.hide(path("/jail"));
    let error = sandbox
        .chroot(&path("/jail"))
        .expect_err("chroot should refuse a hidden target");
    assert!(
        matches!(error, ChrootError::Denied(_)),
        "a hidden target should be reported as Denied, got {error}"
    );
}

#[test]
fn chroot_into_a_target_without_metadata_is_denied() {
    let mut sandbox = jail_sandbox(Limits::default());
    let error = sandbox
        .chroot(&path("/missing"))
        .expect_err("chroot should refuse a target with no metadata");
    assert!(
        matches!(error, ChrootError::Denied(_)),
        "a target without metadata should be reported as Denied, got {error}"
    );
}

#[test]
fn chroot_requires_execute_access_on_the_target() {
    let mut sandbox = jail_sandbox(Limits::default());
    set_dir(&mut sandbox, "/jail", 0o644);
    let error = sandbox
        .chroot(&path("/jail"))
        .expect_err("chroot should refuse a target without execute access");
    assert!(
        matches!(error, ChrootError::Denied(_)),
        "a target without execute access should be reported as Denied, got {error}"
    );
}

#[test]
fn chroot_requires_execute_access_on_every_ancestor() {
    let mut sandbox = sandbox_over(FakePal::new(), Limits::default());
    set_dir(&mut sandbox, "/locked", 0o600);
    set_dir(&mut sandbox, "/locked/jail", 0o755);
    let error = sandbox
        .chroot(&path("/locked/jail"))
        .expect_err("chroot should refuse a target beneath a directory without search access");
    assert!(
        matches!(error, ChrootError::Denied(_)),
        "an ancestor without execute access should be reported as Denied, got {error}"
    );
}

#[test]
fn chroot_requires_metadata_on_every_ancestor() {
    let mut sandbox = sandbox_over(FakePal::new(), Limits::default());
    set_dir(&mut sandbox, "/a/b", 0o755);
    let error = sandbox
        .chroot(&path("/a/b"))
        .expect_err("chroot should refuse a target whose ancestor has no metadata");
    assert!(
        matches!(error, ChrootError::Denied(_)),
        "an ancestor without metadata should be reported as Denied, got {error}"
    );
}

#[test]
fn chroot_into_a_file_is_not_a_directory() {
    let mut sandbox = sandbox_over(FakePal::new(), Limits::default());
    set_file(&mut sandbox, "/note", 0o755);
    let error = sandbox
        .chroot(&path("/note"))
        .expect_err("chroot should refuse a regular file");
    assert!(
        matches!(error, ChrootError::NotDirectory),
        "a regular file target should be reported as NotDirectory, got {error}"
    );
}

#[test]
fn chroot_fails_when_the_operation_quota_is_spent() {
    let limits = Limits {
        max_operations: 0,
        ..Limits::default()
    };
    let mut sandbox = jail_sandbox(limits);
    let error = sandbox
        .chroot(&path("/jail"))
        .expect_err("chroot should fail once the operation budget is spent");
    assert!(
        matches!(error, ChrootError::Quota(QuotaError::Operations)),
        "an exhausted operation budget should be reported as Quota, got {error}"
    );
}

#[test]
fn chroot_reports_a_pal_failure_to_open_the_target() {
    let mut sandbox = jail_sandbox(Limits::default());
    set_dir(&mut sandbox, "/missing", 0o755);
    let error = sandbox
        .chroot(&path("/missing"))
        .expect_err("chroot should fail when the PAL has no such directory");
    assert!(
        matches!(error, ChrootError::Pal(ref source) if source.kind() == io::ErrorKind::NotFound),
        "a PAL failure to open the target should be reported as Pal with NotFound, got {error}"
    );
}

#[test]
fn failed_chroot_leaves_the_previous_root_in_place() {
    let mut sandbox = jail_sandbox(Limits::default());
    set_dir(&mut sandbox, "/missing", 0o755);
    sandbox
        .chroot(&path("/missing"))
        .expect_err("chroot should fail when the PAL has no such directory");
    let contents = read_bytes(&sandbox, "/jail/inside.txt")
        .expect("a failed chroot should leave the previous root readable");
    assert_eq!(
        contents, b"inside",
        "after a failed chroot the previous namespace should be unchanged"
    );
}

#[test]
fn hidden_entries_beneath_the_target_stay_hidden() {
    let mut sandbox = jail_sandbox(Limits::default());
    set_file(&mut sandbox, "/jail/secret", 0o644);
    sandbox.hide(path("/jail/secret"));
    sandbox
        .chroot(&path("/jail"))
        .expect("chroot should succeed for an accessible directory");
    let error = read_bytes(&sandbox, "/secret")
        .expect_err("a hidden entry beneath the target should stay hidden after chroot");
    assert_eq!(
        error.kind(),
        io::ErrorKind::PermissionDenied,
        "a hidden entry should still be denied after it is re-rooted"
    );
}

#[test]
fn mounts_beneath_the_target_are_rebased_onto_the_new_root() {
    let pal = fixture_pal();
    let mount = data_mount(&pal);
    let mut sandbox = sandbox_over(pal, Limits::default());
    set_dir(&mut sandbox, "/jail", 0o755);
    set_dir(&mut sandbox, "/jail/mnt", 0o755);
    set_file(&mut sandbox, "/jail/mnt/file", 0o644);
    sandbox.bind(path("/jail/mnt"), mount, false);
    sandbox
        .chroot(&path("/jail"))
        .expect("chroot should succeed for an accessible directory");
    let contents = read_bytes(&sandbox, "/mnt/file")
        .expect("a mount beneath the target should be reachable at its rebased path");
    assert_eq!(
        contents, b"mounted",
        "the mount beneath the target should serve its own directory after re-rooting"
    );
}

#[test]
fn a_mount_exactly_at_the_target_becomes_the_new_root() {
    let pal = fixture_pal();
    let mount = data_mount(&pal);
    let mut sandbox = sandbox_over(pal, Limits::default());
    set_dir(&mut sandbox, "/jail", 0o755);
    set_file(&mut sandbox, "/jail/file", 0o644);
    sandbox.bind(path("/jail"), mount, false);
    sandbox
        .chroot(&path("/jail"))
        .expect("chroot should succeed for a mounted directory");
    let contents =
        read_bytes(&sandbox, "/file").expect("the mount at the target should serve the new root");
    assert_eq!(
        contents, b"mounted",
        "the mount at the target should become the new root"
    );
}

#[test]
fn an_ancestor_mount_is_walked_through_to_reach_the_target() {
    let pal = fixture_pal();
    let mount = data_mount(&pal);
    let mut sandbox = sandbox_over(pal, Limits::default());
    set_dir(&mut sandbox, "/data", 0o755);
    set_dir(&mut sandbox, "/data/sub", 0o755);
    set_file(&mut sandbox, "/data/sub/nested.txt", 0o644);
    sandbox.bind(path("/data"), mount, false);
    sandbox
        .chroot(&path("/data/sub"))
        .expect("chroot should walk from the ancestor mount to the target");
    let contents = read_bytes(&sandbox, "/nested.txt")
        .expect("the target beneath an ancestor mount should be reachable after chroot");
    assert_eq!(
        contents, b"nested",
        "the target reached through an ancestor mount should serve its contents"
    );
}

#[test]
fn an_ancestor_mount_is_not_consulted_after_re_rooting() {
    let pal = fixture_pal();
    let mount = data_mount(&pal);
    let mut sandbox = sandbox_over(pal, Limits::default());
    set_dir(&mut sandbox, "/data", 0o755);
    set_dir(&mut sandbox, "/data/sub", 0o755);
    sandbox.bind(path("/data"), mount, false);
    sandbox
        .chroot(&path("/data/sub"))
        .expect("chroot should walk from the ancestor mount to the target");
    set_dir(&mut sandbox, "/data", 0o755);
    set_file(&mut sandbox, "/data/file", 0o644);
    let result = read_bytes(&sandbox, "/data/file");
    assert!(
        result.is_err(),
        "the ancestor mount should be dropped, so /data/file should not reach its contents, got {result:?}"
    );
}

#[test]
fn read_only_ancestors_make_the_new_root_read_only() {
    let mut sandbox = sandbox_over(fixture_pal(), Limits::default());
    sandbox.set_read_only(path("/data"));
    set_dir(&mut sandbox, "/data", 0o755);
    set_dir(&mut sandbox, "/data/sub", 0o755);
    set_file(&mut sandbox, "/data/sub/nested.txt", 0o644);
    sandbox
        .chroot(&path("/data/sub"))
        .expect("chroot should succeed for an accessible directory");
    let error = write_bytes(&sandbox, "/nested.txt", b"x")
        .expect_err("writes should be denied when the target lies beneath a read-only entry");
    assert_eq!(
        error.kind(),
        io::ErrorKind::PermissionDenied,
        "a write under a read-only ancestor should be denied after chroot"
    );
}

#[test]
fn read_only_mounts_covering_the_target_make_the_new_root_read_only() {
    let pal = fixture_pal();
    let mount = data_mount(&pal);
    let mut sandbox = sandbox_over(pal, Limits::default());
    set_dir(&mut sandbox, "/data", 0o755);
    set_dir(&mut sandbox, "/data/sub", 0o755);
    set_file(&mut sandbox, "/data/sub/nested.txt", 0o644);
    sandbox.bind(path("/data"), mount, true);
    sandbox
        .chroot(&path("/data/sub"))
        .expect("chroot should walk from the read-only mount to the target");
    let error = write_bytes(&sandbox, "/nested.txt", b"x")
        .expect_err("writes should be denied beneath a read-only mount");
    assert_eq!(
        error.kind(),
        io::ErrorKind::PermissionDenied,
        "a write under a read-only mount ancestor should be denied after chroot"
    );
}

#[test]
fn read_only_mount_exactly_at_the_target_stays_read_only() {
    let pal = fixture_pal();
    let mount = data_mount(&pal);
    let mut sandbox = sandbox_over(pal, Limits::default());
    set_dir(&mut sandbox, "/data", 0o755);
    set_file(&mut sandbox, "/data/file", 0o644);
    sandbox.bind(path("/data"), mount, true);
    sandbox
        .chroot(&path("/data"))
        .expect("chroot should succeed for a read-only mount");
    let error = write_bytes(&sandbox, "/file", b"x")
        .expect_err("writes should be denied when the new root is a read-only mount");
    assert_eq!(
        error.kind(),
        io::ErrorKind::PermissionDenied,
        "a read-only mount at the target should keep the new root read-only"
    );
}

#[test]
fn read_only_target_makes_the_new_root_read_only() {
    let mut sandbox = jail_sandbox(Limits::default());
    sandbox.set_read_only(path("/jail"));
    sandbox
        .chroot(&path("/jail"))
        .expect("chroot should succeed for an accessible directory");
    let error = write_bytes(&sandbox, "/inside.txt", b"x")
        .expect_err("writes should be denied when the target itself is read-only");
    assert_eq!(
        error.kind(),
        io::ErrorKind::PermissionDenied,
        "a read-only target should make the new root read-only"
    );
}

#[test]
fn read_only_entries_beneath_the_target_are_preserved() {
    let mut sandbox = jail_sandbox(Limits::default());
    sandbox.set_read_only(path("/jail/inside.txt"));
    sandbox
        .chroot(&path("/jail"))
        .expect("chroot should succeed for an accessible directory");
    let error = write_bytes(&sandbox, "/inside.txt", b"x")
        .expect_err("writes should stay denied to a read-only entry beneath the target");
    assert_eq!(
        error.kind(),
        io::ErrorKind::PermissionDenied,
        "a read-only entry beneath the target should still deny writes after chroot"
    );
}

#[test]
fn open_handles_from_before_chroot_remain_readable() {
    let mut sandbox = sandbox_over(fixture_pal(), Limits::default());
    set_dir(&mut sandbox, "/jail", 0o755);
    set_file(&mut sandbox, "/jail/inside.txt", 0o644);
    let file = sandbox
        .open(&path("/jail/inside.txt"), OpenOptions::read_only())
        .expect("the file should open before chroot");
    sandbox
        .chroot(&path("/jail"))
        .expect("chroot should succeed for an accessible directory");
    let mut buf = [0_u8; 16];
    let read = sandbox
        .read(&file, &mut buf)
        .expect("a handle opened before chroot should remain readable");
    assert_eq!(
        &buf[..read],
        b"inside",
        "a handle opened before chroot should keep reading its file"
    );
}
