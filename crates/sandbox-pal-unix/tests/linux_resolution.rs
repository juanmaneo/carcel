//! Resolution confinement of the Linux `openat2` backend, driven through the public PAL API.
#![cfg(target_os = "linux")]

mod support;

use rustix::{
    fs::{CWD, RenameFlags, renameat_with},
    io::Errno,
};
use sandbox_pal::Pal;
use sandbox_pal_unix::{UnixDir, UnixFile, UnixPal};
use sandbox_types::{NodeKind, OpenOptions};
use std::{
    fs,
    io::{self, ErrorKind},
    os::unix::fs::{MetadataExt, symlink},
    path::{Path, PathBuf},
    sync::mpsc::{self, TryRecvError},
    thread,
};
use support::TestRoot;

/// `ErrorKind::FilesystemLoop` is unstable, so a refused final symlink is matched by errno.
const ELOOP: Option<i32> = Some(Errno::LOOP.raw_os_error());
/// `RESOLVE_BENEATH` reports a lookup that leaves the directory handle as `EXDEV`.
const EXDEV: Option<i32> = Some(Errno::XDEV.raw_os_error());
const INSIDE: &[u8] = b"inside";
const OUTSIDE: &[u8] = b"outside";
/// How often the opener must see each state before a race test has exercised the swap.
const MIN_OBSERVATIONS: usize = 200;
/// Bounds a race test if the scheduler never interleaves the threads; each exchange is one
/// syscall, so the cap takes a few seconds at most.
const MAX_SWAPS: usize = 2_000_000;

const CREATE_TRUNCATE: OpenOptions = OpenOptions {
    read: true,
    write: true,
    create: true,
    truncate: true,
};

/// A PAL root at `<outer>/sandbox` next to `<outer>/outside`, which holds a `marker`
/// file. Reading `OUTSIDE` through the PAL would prove an escape.
struct Fixture {
    outer: TestRoot,
    pal: UnixPal,
}

impl Fixture {
    fn create() -> Self {
        let outer = TestRoot::create();
        fs::create_dir(outer.path().join("sandbox")).expect("the sandbox root should be created");
        fs::create_dir(outer.path().join("outside")).expect("the outside directory should exist");
        fs::write(outer.path().join("outside/marker"), OUTSIDE)
            .expect("the outside marker should be written");
        let pal = UnixPal::new(outer.path().join("sandbox")).expect("the sandbox root should open");
        Self { outer, pal }
    }

    fn sandbox(&self) -> PathBuf {
        self.outer.path().join("sandbox")
    }

    fn outside(&self) -> PathBuf {
        self.outer.path().join("outside")
    }

    fn root(&self) -> UnixDir {
        self.pal.root_dir().expect("the root handle should open")
    }
}

/// Resolves a `/`-separated relative guest path one component at a time, as the view layer does.
fn walk(pal: &UnixPal, root: &UnixDir, path: &str, options: OpenOptions) -> io::Result<UnixFile> {
    let mut components: Vec<&str> = path.split('/').collect();
    let file_name = components
        .pop()
        .expect("splitting a string should yield at least one component");
    let mut dir = root.clone();
    for component in components {
        dir = pal.open_dir_at(&dir, component)?;
    }
    pal.open_at(&dir, file_name, options)
}

fn read_all(pal: &UnixPal, file: &UnixFile) -> io::Result<Vec<u8>> {
    let mut contents = Vec::new();
    let mut buffer = [0; 64];
    loop {
        let count = pal.read(file, &mut buffer)?;
        if count == 0 {
            return Ok(contents);
        }
        contents.extend_from_slice(&buffer[..count]);
    }
}

#[test]
fn parent_components_cannot_create_files_outside_the_root() {
    let fixture = Fixture::create();
    let root = fixture.root();

    let error = fixture
        .pal
        .open_at(&root, "../escaped", CREATE_TRUNCATE)
        .expect_err("a parent traversal should not be opened");

    assert_eq!(
        (error.kind(), fixture.outer.path().join("escaped").exists()),
        (ErrorKind::InvalidInput, false),
        "a `..` component should be rejected before any file is created outside the root",
    );
}

#[test]
fn a_parent_component_cannot_open_the_directory_above_a_handle() {
    let fixture = Fixture::create();
    let root = fixture.root();
    fs::create_dir(fixture.sandbox().join("child")).expect("the child directory should exist");
    let child = fixture
        .pal
        .open_dir_at(&root, "child")
        .expect("the child directory should open");

    assert_eq!(
        [&root, &child].map(|dir| fixture
            .pal
            .open_dir_at(dir, "..")
            .map(drop)
            .map_err(|e| e.kind())),
        [Err(ErrorKind::InvalidInput), Err(ErrorKind::InvalidInput)],
        "`..` should be rejected at the root and below it",
    );
}

#[test]
fn absolute_paths_cannot_create_files_outside_the_root() {
    let fixture = Fixture::create();
    let root = fixture.root();
    let target = fixture.outside().join("absolute");
    let absolute = target.to_str().expect("the temporary path should be UTF-8");

    let error = fixture
        .pal
        .open_at(&root, absolute, CREATE_TRUNCATE)
        .expect_err("an absolute path should not be opened");

    assert_eq!(
        (error.kind(), target.exists()),
        (ErrorKind::InvalidInput, false),
        "an absolute path should be rejected before any file is created outside the root",
    );
}

#[test]
fn absolute_paths_cannot_open_host_directories() {
    let fixture = Fixture::create();
    let root = fixture.root();

    assert_eq!(
        fixture
            .pal
            .open_dir_at(&root, "/")
            .expect_err("the host root should not be opened")
            .kind(),
        ErrorKind::InvalidInput,
        "an absolute directory path should be rejected",
    );
}

#[test]
fn an_intermediate_symlink_out_of_the_root_is_not_traversed() {
    let fixture = Fixture::create();
    let root = fixture.root();
    symlink(fixture.outside(), fixture.sandbox().join("hop"))
        .expect("the escaping directory symlink should be created");

    assert_eq!(
        walk(&fixture.pal, &root, "hop/marker", OpenOptions::read_only())
            .expect_err("the walk should stop at the symlink")
            .kind(),
        ErrorKind::NotADirectory,
        "a directory symlink should be refused, so the outside marker stays unreachable",
    );
}

#[test]
fn an_intermediate_symlink_within_the_root_is_also_refused() {
    let fixture = Fixture::create();
    let root = fixture.root();
    fs::create_dir(fixture.sandbox().join("real")).expect("the real directory should exist");
    fs::write(fixture.sandbox().join("real/marker"), INSIDE).expect("the marker should exist");
    symlink("real", fixture.sandbox().join("alias"))
        .expect("the internal directory symlink should be created");

    assert_eq!(
        walk(
            &fixture.pal,
            &root,
            "alias/marker",
            OpenOptions::read_only()
        )
        .expect_err("the walk should stop at the symlink")
        .kind(),
        ErrorKind::NotADirectory,
        "resolution should refuse every symlink, not only those leaving the root",
    );
}

#[test]
fn a_final_symlink_out_of_the_root_is_not_read() {
    let fixture = Fixture::create();
    let root = fixture.root();
    symlink(
        fixture.outside().join("marker"),
        fixture.sandbox().join("leak"),
    )
    .expect("the escaping file symlink should be created");

    assert_eq!(
        fixture
            .pal
            .open_at(&root, "leak", OpenOptions::read_only())
            .expect_err("the final symlink should not be followed")
            .raw_os_error(),
        ELOOP,
        "a final symlink should fail with ELOOP as with O_NOFOLLOW",
    );
}

#[test]
fn a_final_symlink_out_of_the_root_is_not_truncated() {
    let fixture = Fixture::create();
    let root = fixture.root();
    symlink(
        fixture.outside().join("marker"),
        fixture.sandbox().join("leak"),
    )
    .expect("the escaping file symlink should be created");

    let error = fixture
        .pal
        .open_at(&root, "leak", CREATE_TRUNCATE)
        .expect_err("the final symlink should not be followed");

    assert_eq!(
        (
            error.raw_os_error(),
            fs::read(fixture.outside().join("marker")).expect("the marker should be readable"),
        ),
        (ELOOP, OUTSIDE.to_vec()),
        "a truncating open through a symlink should fail and leave the outside file intact",
    );
}

#[test]
fn a_dangling_final_symlink_does_not_create_its_target() {
    let fixture = Fixture::create();
    let root = fixture.root();
    let target = fixture.outside().join("created");
    symlink(&target, fixture.sandbox().join("dangling"))
        .expect("the dangling symlink should be created");

    let error = fixture
        .pal
        .open_at(&root, "dangling", CREATE_TRUNCATE)
        .expect_err("a creating open should not follow the symlink");

    assert_eq!(
        (error.raw_os_error(), target.exists()),
        (ELOOP, false),
        "creating through a dangling symlink should fail without creating the outside target",
    );
}

/// `/proc/<pid>/root` and `/proc/<pid>/fd/<n>` are magic links that jump to arbitrary
/// objects, so they must never be followed.
#[test]
fn procfs_magic_links_are_not_followed() {
    let pal = UnixPal::new("/").expect("the host root should open as a PAL root");
    let root = pal.root_dir().expect("the root handle should open");
    let held = fs::File::open("/").expect("a descriptor for the fd magic link should open");
    let held_fd = std::os::fd::AsRawFd::as_raw_fd(&held).to_string();
    let process = pal
        .open_dir_at(&root, "proc")
        .and_then(|proc_dir| pal.open_dir_at(&proc_dir, &std::process::id().to_string()))
        .expect("this process's procfs directory should open");
    let fd_dir = pal
        .open_dir_at(&process, "fd")
        .expect("this process's fd directory should open");

    assert_eq!(
        (
            pal.open_dir_at(&process, "root")
                .map(drop)
                .map_err(|e| e.kind()),
            pal.open_at(&fd_dir, &held_fd, OpenOptions::read_only())
                .map(drop)
                .map_err(|e| e.raw_os_error()),
        ),
        (Err(ErrorKind::NotADirectory), Err(ELOOP)),
        "procfs magic links should be refused like ordinary symlinks",
    );
}

/// `RESOLVE_NO_XDEV` is intentionally not used, so a mount point below the root stays usable.
#[test]
fn mount_points_below_the_root_remain_reachable() {
    let root_device = fs::metadata("/").expect("the host root should stat").dev();
    let proc_device = fs::metadata("/proc").expect("/proc should stat").dev();
    assert_ne!(
        root_device, proc_device,
        "the test requires /proc to be a separate mount below /",
    );
    let pal = UnixPal::new("/").expect("the host root should open as a PAL root");
    let root = pal.root_dir().expect("the root handle should open");

    pal.open_dir_at(&root, "proc")
        .expect("crossing into the /proc mount should be allowed");
}

/// What the opener saw: the contents of every file it opened, and how many opens were refused.
#[derive(Default)]
struct Observations {
    opened: Vec<Vec<u8>>,
    refused: usize,
}

impl Observations {
    fn exercised_both_states(&self) -> bool {
        self.opened.len() >= MIN_OBSERVATIONS && self.refused >= MIN_OBSERVATIONS
    }
}

/// Atomically exchanges `first` and `second` while `open` runs repeatedly on another thread.
///
/// `open` returns `Some(contents)` for a successful open and `None` for an expected refusal.
/// Swapping stops once the opener has seen both states often enough, or after `MAX_SWAPS`.
fn race(
    first: &Path,
    second: &Path,
    open: impl Fn() -> io::Result<Option<Vec<u8>>> + Send,
) -> Observations {
    let (opener_done, opener_finished) = mpsc::channel::<()>();
    let (swapper_done, swapper_finished) = mpsc::channel::<()>();
    thread::scope(|scope| {
        let opener = scope.spawn(move || {
            // Dropping the sender on return tells the swapper to stop.
            let _opener_done = opener_done;
            let mut observations = Observations::default();
            loop {
                match open()? {
                    Some(contents) => observations.opened.push(contents),
                    None => observations.refused += 1,
                }
                if observations.exercised_both_states()
                    || swapper_finished.try_recv() == Err(TryRecvError::Disconnected)
                {
                    return io::Result::Ok(observations);
                }
            }
        });
        for _ in 0..MAX_SWAPS {
            if opener_finished.try_recv() == Err(TryRecvError::Disconnected) {
                break;
            }
            renameat_with(CWD, first, CWD, second, RenameFlags::EXCHANGE)
                .expect("the two entries should exchange atomically");
        }
        drop(swapper_done);
        opener
            .join()
            .expect("the opener thread should not panic")
            .expect("every refusal should be the expected symlink error")
    })
}

fn assert_never_escaped(observations: &Observations) {
    assert!(
        observations
            .opened
            .iter()
            .all(|contents| contents == INSIDE),
        "every successful open should read the inside contents, never the outside ones",
    );
    assert!(
        observations.exercised_both_states(),
        "the race should observe at least {MIN_OBSERVATIONS} opens and refusals, got {} and {}",
        observations.opened.len(),
        observations.refused,
    );
}

#[test]
fn swapping_an_intermediate_directory_for_a_symlink_never_escapes() {
    let fixture = Fixture::create();
    let root = fixture.root();
    let swap = fixture.sandbox().join("swap");
    let parked = fixture.sandbox().join("parked");
    fs::create_dir(&swap).expect("the swapped directory should exist");
    fs::write(swap.join("marker"), INSIDE).expect("the inside marker should be written");
    symlink(fixture.outside(), &parked).expect("the escaping symlink should be created");
    assert_eq!(
        fs::read(parked.join("marker")).expect("the host should follow the symlink"),
        OUTSIDE,
        "the fixture should make an escape observable",
    );

    let observations = race(&swap, &parked, || {
        match walk(&fixture.pal, &root, "swap/marker", OpenOptions::read_only()) {
            Ok(file) => read_all(&fixture.pal, &file).map(Some),
            Err(error) if error.kind() == ErrorKind::NotADirectory => Ok(None),
            Err(error) => Err(error),
        }
    });

    assert_never_escaped(&observations);
}

#[test]
fn swapping_a_final_file_for_a_symlink_never_escapes() {
    let fixture = Fixture::create();
    let root = fixture.root();
    let swap = fixture.sandbox().join("swap");
    let parked = fixture.sandbox().join("parked");
    fs::write(&swap, INSIDE).expect("the swapped file should be written");
    symlink(fixture.outside().join("marker"), &parked)
        .expect("the escaping symlink should be created");
    assert_eq!(
        fs::read(&parked).expect("the host should follow the symlink"),
        OUTSIDE,
        "the fixture should make an escape observable",
    );

    let observations = race(&swap, &parked, || {
        match fixture.pal.open_at(&root, "swap", OpenOptions::read_only()) {
            Ok(file) => read_all(&fixture.pal, &file).map(Some),
            Err(error) if error.raw_os_error() == ELOOP => Ok(None),
            Err(error) => Err(error),
        }
    });

    assert_never_escaped(&observations);
}

/// Stats `name` with `follow` and reduces the result to the fields a test compares.
fn followed(fixture: &Fixture, root: &UnixDir, name: &str) -> Result<(NodeKind, u64), Option<i32>> {
    fixture
        .pal
        .stat_at(root, name, true)
        .map(|stat| (stat.kind, stat.size))
        .map_err(|error| error.raw_os_error())
}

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
fn an_unfollowed_stat_reports_the_symlink_itself() {
    let fixture = Fixture::create();
    let root = fixture.root();
    symlink(
        fixture.outside().join("marker"),
        fixture.sandbox().join("leak"),
    )
    .expect("the symlink should be created");

    assert_eq!(
        fixture
            .pal
            .stat_at(&root, "leak", false)
            .expect("the symlink should be statted without following it")
            .kind,
        NodeKind::Symlink,
        "a stat without follow should describe the link, not its target",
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
fn a_followed_stat_refuses_a_procfs_magic_link() {
    let pal = UnixPal::new("/").expect("the host root should open as a PAL root");
    let root = pal.root_dir().expect("the root handle should open");
    let process = pal
        .open_dir_at(&root, "proc")
        .and_then(|proc_dir| pal.open_dir_at(&proc_dir, &std::process::id().to_string()))
        .expect("this process's procfs directory should open");

    assert_eq!(
        pal.stat_at(&process, "root", true)
            .expect_err("the magic link should not be followed")
            .raw_os_error(),
        ELOOP,
        "a followed stat should refuse magic links",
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
