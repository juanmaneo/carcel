#![cfg(target_os = "linux")]

//! Compares the virtual chmod implementation with the host `chmod` on temporary
//! files. The implementation itself never calls `chmod`; this test only uses the
//! host as a reference for the semantics.

use sandbox_perm::apply_chmod_spec;
use sandbox_types::{NodeKind, VirtualMode};
use std::fs;
use std::io;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;

/// Specifications GNU chmod accepts and that this implementation must match.
/// `+755` and `=644` are deliberately absent: GNU accepts them, this crate rejects them.
const SPECS: &[&str] = &[
    "0",
    "1",
    "2",
    "4",
    "7",
    "00",
    "644",
    "0755",
    "00755",
    "2750",
    "4755",
    "7777",
    "0000",
    "00000000000000000755",
    "0123",
    "4567",
    "u+x",
    "g+w",
    "o-r",
    "a=",
    "=",
    "+",
    "u+",
    "ug=",
    "a+rwx",
    "u=rwx",
    "g=rx",
    "o=",
    "=rwx",
    "-s",
    "u-s",
    "g-s",
    "o+s",
    "+s",
    "+t",
    "-t",
    "o+t",
    "a+t",
    "u+t",
    "g+t",
    "a-t",
    "o=t",
    "ugo+X",
    "+X",
    "a+X",
    "u+x,a+X",
    "u+x,g+w,o-r",
    "g=u",
    "g+u",
    "o-g",
    "g=u,o=g",
    "u=g+w",
    "g+w=g",
    "o+g",
    "uo+r",
    "u+r-w",
    "u+ug",
    "u+gx",
    "a",
    "u",
    "z+r",
    "u+q",
    "u*r",
    "u+x,",
    ",u+x",
    "u+x,888",
    "888",
    "8",
    "9",
    "10000",
    "77777",
    "",
];

const STARTS: &[u16] = &[0o644, 0o600, 0o755, 0o4755, 0o2750, 0o1777, 0o7777, 0o000];
const UMASKS: &[u16] = &[0o000, 0o022, 0o027];

#[test]
fn matches_host_chmod_for_files_and_directories() {
    let root = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("chmod-host");
    fs::create_dir_all(&root).expect("the target temp directory should be creatable");
    let file = root.join("file");
    let directory = root.join("directory");
    fs::create_dir_all(&directory).expect("the test directory should be creatable");
    if file.exists() {
        fs::set_permissions(&file, fs::Permissions::from_mode(0o600))
            .expect("the leftover test file should be writable by its owner");
    }
    fs::write(&file, b"").expect("the test file should be creatable");

    let mut mismatches = Vec::new();
    for (kind, path) in [(NodeKind::File, &file), (NodeKind::Directory, &directory)] {
        for &start in STARTS {
            for &umask in UMASKS {
                for &spec in SPECS {
                    let host = host_result(path, kind, start, umask, spec)
                        .expect("the host chmod fixture should be prepared");
                    let ours = apply_chmod_spec(
                        VirtualMode::from_bits(start),
                        spec,
                        VirtualMode::from_bits(umask),
                        kind,
                    );
                    let agrees = match (host, ours) {
                        (Some(expected), Ok(mode)) => u32::from(mode.bits()) == expected,
                        (None, Err(_)) => true,
                        (None, Ok(_)) | (Some(_), Err(_)) => false,
                    };
                    if !agrees {
                        mismatches.push(format!(
                            "{kind:?} start {start:o} umask {umask:03o} spec {spec:?}: host {host:?}, virtual {ours:?}"
                        ));
                    }
                }
            }
        }
    }
    assert!(
        mismatches.is_empty(),
        "virtual chmod differs from the host:\n{}",
        mismatches.join("\n")
    );
}

/// Sets `path` to `start` and runs the host chmod, returning the resulting mode
/// or `None` if chmod failed.
fn host_result(
    path: &Path,
    kind: NodeKind,
    start: u16,
    umask: u16,
    spec: &str,
) -> io::Result<Option<u32>> {
    prepare(path, kind, start)?;
    // Output is captured so that the host's diagnostics for rejected specifications stay out of the test log.
    let output = Command::new("sh")
        .arg("-c")
        .arg(r#"umask "$1" && chmod -- "$2" "$3""#)
        .arg("sh")
        .arg(format!("{umask:03o}"))
        .arg(spec)
        .arg(path)
        .output()?;
    if !output.status.success() {
        return Ok(None);
    }
    Ok(Some(fs::metadata(path)?.permissions().mode() & 0o7777))
}

fn prepare(path: &Path, kind: NodeKind, start: u16) -> io::Result<()> {
    if kind != NodeKind::Directory {
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
        fs::write(path, b"")?;
    }
    fs::set_permissions(path, fs::Permissions::from_mode(u32::from(start)))
}
