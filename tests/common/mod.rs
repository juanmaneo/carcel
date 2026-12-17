//! Coverage profile handling for tests that run an instrumented `carcel` inside a jail.
//!
//! Under `cargo llvm-cov` every instrumented process writes its profile at exit to the directory
//! named by `LLVM_PROFILE_FILE`. A process inside a jail exits after the host root is detached, so
//! that directory does not exist there and its profile would be lost with an `LLVM Profile Error`.
//! The directory also holds the `carcel` binary, which a jail refuses to mount writable.
//!
//! Each fixture therefore gets a staging directory inside the profile directory. A policy mounts
//! it over the profile directory inside the jail, so the jailed processes write to it unchanged.
//! The host-side relay starts with an empty environment and writes its `default_*.profraw` to its
//! working directory, so the jail command starts in the staging directory too. When the fixture
//! ends, [`Profiles::finish`] moves the staged files into the profile directory, where `cargo
//! llvm-cov` merges them. Outside a coverage run nothing is staged.

use std::{
    env,
    fs::{self, DirBuilder},
    io,
    os::unix::fs::DirBuilderExt,
    path::{Path, PathBuf},
    thread,
};

/// The staging directory of one fixture and the profile directory it is collected into.
pub struct Profiles {
    owner: String,
    profile_dir: PathBuf,
    staging: PathBuf,
}

impl Profiles {
    /// The profile handling for the fixture rooted at `root`, or `None` outside a coverage run and
    /// for a root without a file name. The fixture's directory name keeps the staged files of
    /// different fixtures apart.
    pub fn for_fixture(root: &Path) -> Option<Self> {
        let profile = env::var_os("LLVM_PROFILE_FILE")?;
        let owner = root
            .file_name()?
            .to_str()
            .expect("the fixture name should be UTF-8")
            .to_owned();
        let profile_path =
            std::path::absolute(profile).expect("the profile path should be absolute");
        let profile_dir = profile_path
            .parent()
            .expect("the profile should have a directory")
            .to_path_buf();
        let staging = profile_dir.join(format!("{owner}.profiles"));
        Some(Self {
            owner,
            profile_dir,
            staging,
        })
    }

    /// Creates the staging directory.
    pub fn create(&self) -> io::Result<()> {
        DirBuilder::new().mode(0o700).create(&self.staging)
    }

    /// The directory in which a jail command starts, so that profiles written relative to the
    /// working directory are staged.
    pub fn working_directory(&self) -> &Path {
        &self.staging
    }

    /// A policy `[[mount]]` table that makes the staging directory the jail's profile directory.
    pub fn policy_mount(&self) -> String {
        let source = self
            .staging
            .to_str()
            .expect("the staging directory should be UTF-8");
        let target = self
            .profile_dir
            .to_str()
            .expect("the profile directory should be UTF-8");
        format!("\n[[mount]]\nsource = '{source}'\ntarget = '{target}'\naccess = \"read-write\"\n")
    }

    /// Moves the staged profiles into the profile directory and removes the staging directory.
    /// Fails the test on error unless it is already failing, because a lost profile would
    /// otherwise show up only as a coverage gap.
    pub fn finish(&self) {
        let collected = self.collect();
        // A test that already panicked reports its own failure; a second panic would abort.
        if !thread::panicking() {
            collected.expect("the staged coverage profiles should be collected");
        }
    }

    fn collect(&self) -> io::Result<()> {
        for directory_entry in fs::read_dir(&self.staging)? {
            let entry = directory_entry?;
            let name = entry.file_name();
            let destination =
                self.profile_dir
                    .join(format!("{}-{}", self.owner, name.to_string_lossy()));
            fs::rename(entry.path(), destination)?;
        }
        fs::remove_dir(&self.staging)
    }
}
