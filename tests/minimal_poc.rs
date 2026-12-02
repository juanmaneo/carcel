use std::{
    ffi::OsString,
    fs,
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
    time::SystemTime,
};

fn fixture() -> PathBuf {
    let timestamp = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .expect("test clock should be after the epoch")
        .as_nanos();
    let root = std::env::temp_dir().join(format!("carcel-poc-{}-{timestamp}", std::process::id()));
    fs::create_dir(&root).expect("test should create a fresh root");
    fs::create_dir(root.join("data")).expect("test should create the bind source");
    fs::create_dir(root.join("scratch")).expect("test should create the writable bind source");
    fs::create_dir(root.join("secret")).expect("test should create the hidden directory");
    fs::write(root.join("data/message"), b"hello from the sandbox\n")
        .expect("test should create the readable fixture");
    fs::write(root.join("scratch/output"), b"old output\n")
        .expect("test should create the writable fixture");
    fs::write(root.join("secret/token"), b"secret\n")
        .expect("test should create the hidden fixture");
    root
}

fn run_arguments(arguments: impl IntoIterator<Item = OsString>) -> Output {
    Command::new(env!("CARGO_BIN_EXE_carcel"))
        .args(arguments)
        .output()
        .expect("the PoC binary should start")
}

fn run(root: &Path, action: &str, path: &str) -> Output {
    run_arguments([
        root.as_os_str().to_os_string(),
        OsString::from(action),
        OsString::from(path),
    ])
}

fn remove_fixture(root: &Path) {
    fs::remove_dir_all(root).expect("test fixture should be removed");
}

#[test]
fn reads_files_through_the_read_only_virtual_bind() {
    let root = fixture();
    let output = run(&root, "--read", "/data/message");
    remove_fixture(&root);

    assert!(
        output.status.success(),
        "the allowed virtual file should be readable"
    );
    assert_eq!(
        output.stdout, b"hello from the sandbox\n",
        "reads should return the bound file's contents"
    );
}

#[test]
fn hidden_paths_are_denied() {
    let root = fixture();
    let output = run(&root, "--read", "/secret/token");
    remove_fixture(&root);

    assert!(
        !output.status.success(),
        "the hidden virtual path should not be readable"
    );
    assert!(
        output.stdout.is_empty(),
        "denied hidden content should not reach stdout"
    );
}

#[test]
fn traversal_paths_are_rejected() {
    let root = fixture();
    let output = run(&root, "--read", "/data/../secret/token");
    remove_fixture(&root);

    assert!(
        !output.status.success(),
        "a virtual path containing parent traversal should be rejected"
    );
}

#[test]
fn writes_through_read_only_binds_are_denied() {
    let root = fixture();
    let output = run(&root, "--write", "/data/message");
    let contents = fs::read(root.join("data/message")).expect("fixture should remain readable");
    remove_fixture(&root);

    assert!(
        !output.status.success(),
        "writes through the read-only bind should be denied"
    );
    assert_eq!(
        contents, b"hello from the sandbox\n",
        "a denied write should leave host contents unchanged"
    );
}

#[test]
fn writes_replace_scratch_contents() {
    let root = fixture();
    let output = run(&root, "--write", "/scratch/output");
    let contents =
        fs::read(root.join("scratch/output")).expect("scratch output should be readable");
    remove_fixture(&root);

    assert!(
        output.status.success(),
        "a write through the read-write bind should succeed"
    );
    assert_eq!(
        contents, b"sandbox write\n",
        "the write should replace the previous scratch contents"
    );
}

#[test]
fn writes_do_not_create_missing_scratch_files() {
    let root = fixture();
    let output = run(&root, "--write", "/scratch/missing");
    let created = root.join("scratch/missing").exists();
    remove_fixture(&root);

    assert!(
        !output.status.success(),
        "writing a missing file should fail because creation is not supported"
    );
    assert!(
        !created,
        "a failed write should not create the missing host file"
    );
}

#[test]
fn malformed_cli_arguments_return_usage_errors() {
    let root = fixture();
    let root_arg = root.as_os_str().to_os_string();
    let valid_path = OsString::from("/data/message");
    let cases = [
        Vec::new(),
        vec![root_arg.clone()],
        vec![root_arg.clone(), OsString::from("--read")],
        vec![
            root_arg.clone(),
            OsString::from("--execute"),
            valid_path.clone(),
        ],
        vec![
            root_arg.clone(),
            OsString::from("--read"),
            valid_path.clone(),
            OsString::from("0644"),
            OsString::from("extra"),
        ],
    ];

    let outputs: Vec<Output> = cases.into_iter().map(run_arguments).collect();
    remove_fixture(&root);

    for output in outputs {
        assert!(!output.status.success(), "malformed arguments should fail");
        assert!(
            String::from_utf8_lossy(&output.stderr).contains("usage: carcel"),
            "malformed arguments should print the public CLI usage message"
        );
    }
}

#[cfg(unix)]
#[test]
fn non_unicode_fields_return_usage_errors() {
    use std::os::unix::ffi::OsStringExt;

    let root = fixture();
    let root_arg = root.as_os_str().to_os_string();
    let invalid = OsString::from_vec(vec![0xff]);
    let cases = [
        vec![
            root_arg.clone(),
            invalid.clone(),
            OsString::from("/data/message"),
        ],
        vec![root_arg.clone(), OsString::from("--read"), invalid.clone()],
        vec![
            root_arg.clone(),
            OsString::from("--read"),
            OsString::from("/data/message"),
            invalid,
        ],
    ];

    let outputs: Vec<Output> = cases.into_iter().map(run_arguments).collect();
    remove_fixture(&root);

    for output in outputs {
        assert!(
            !output.status.success(),
            "non-Unicode CLI fields should fail"
        );
        assert!(
            String::from_utf8_lossy(&output.stderr).contains("usage: carcel"),
            "non-Unicode action, path, and mode values should print usage"
        );
    }
}

#[test]
fn missing_roots_and_invalid_data_layouts_return_errors() {
    let root = fixture();
    let missing_root_output = run_arguments([
        root.join("missing-root").into_os_string(),
        OsString::from("--read"),
        OsString::from("/data/message"),
    ]);
    let file_root = root.join("file-root");
    fs::write(&file_root, b"not a directory").expect("file root fixture should be created");
    let file_root_output = run_arguments([
        file_root.into_os_string(),
        OsString::from("--read"),
        OsString::from("/data/message"),
    ]);
    let empty_root = root.join("empty-root");
    fs::create_dir(&empty_root).expect("empty root fixture should be created");
    let missing_data_output = run_arguments([
        empty_root.into_os_string(),
        OsString::from("--read"),
        OsString::from("/data/message"),
    ]);
    let data_file_root = root.join("data-file-root");
    fs::create_dir(&data_file_root).expect("data-file root fixture should be created");
    fs::write(data_file_root.join("data"), b"not a directory")
        .expect("non-directory data fixture should be created");
    let data_file_output = run_arguments([
        data_file_root.into_os_string(),
        OsString::from("--read"),
        OsString::from("/data/message"),
    ]);
    remove_fixture(&root);

    for output in [
        missing_root_output,
        file_root_output,
        missing_data_output,
        data_file_output,
    ] {
        assert!(
            !output.status.success(),
            "invalid root or data layouts should fail before file access"
        );
        assert!(
            !output.stderr.is_empty(),
            "invalid root and data errors should be reported on stderr"
        );
    }
}

#[test]
fn missing_guest_files_and_invalid_modes_return_errors() {
    let root = fixture();
    let missing_output = run(&root, "--read", "/data/missing");
    let invalid_mode_output = run_arguments([
        root.as_os_str().to_os_string(),
        OsString::from("--read"),
        OsString::from("/data/message"),
        OsString::from("not-a-mode"),
    ]);
    remove_fixture(&root);

    assert!(
        !missing_output.status.success(),
        "a guest path absent from the host data directory should fail"
    );
    assert!(
        !invalid_mode_output.status.success(),
        "malformed permission modes should fail"
    );
    assert!(
        !invalid_mode_output.stderr.is_empty(),
        "invalid mode failures should be reported on stderr"
    );
}

#[test]
fn nested_guest_paths_collect_directory_metadata() {
    let root = fixture();
    fs::create_dir(root.join("data/nested")).expect("nested fixture directory should be created");
    fs::write(root.join("data/nested/message"), b"nested data\n")
        .expect("nested fixture file should be created");
    let output = run(&root, "--read", "/data/nested/message");
    remove_fixture(&root);

    assert!(
        output.status.success(),
        "a nested guest file should be readable"
    );
    assert_eq!(
        output.stdout, b"nested data\n",
        "nested reads should return the fixture contents"
    );
}

#[test]
fn path_through_a_regular_file_is_rejected() {
    let root = fixture();
    let output = run(&root, "--read", "/data/message/child");
    remove_fixture(&root);

    assert!(
        !output.status.success(),
        "a guest path that descends through a regular file should fail"
    );
    assert!(
        !output.stderr.is_empty(),
        "the host lookup failure should be reported on stderr"
    );
}

#[test]
fn selecting_a_directory_reaches_the_pal_read_error() {
    let root = fixture();
    fs::create_dir(root.join("data/nested")).expect("nested directory should be created");
    let output = run(&root, "--read", "/data/nested");
    remove_fixture(&root);

    assert!(
        !output.status.success(),
        "a directory cannot be consumed as a regular file by the CLI"
    );
    assert!(
        !output.stderr.is_empty(),
        "the PAL directory-read error should be reported"
    );
}

#[test]
fn non_directory_bind_source_fails_sandbox_construction() {
    let root = fixture();
    fs::remove_dir_all(root.join("data")).expect("data directory should be removed");
    fs::write(root.join("data"), b"not a directory").expect("data file should be created");
    // A path outside the mounts skips metadata collection, so only the bind setup can fail.
    let output = run(&root, "--read", "/secret/token");
    remove_fixture(&root);

    assert!(
        !output.status.success(),
        "a bind source that is not a directory should fail before any access"
    );
    assert!(
        !output.stderr.is_empty(),
        "the bind setup failure should be reported on stderr"
    );
}

#[cfg(target_os = "linux")]
#[test]
fn a_full_stdout_device_fails_the_read_command() {
    let root = fixture();
    let full_device = fs::OpenOptions::new()
        .write(true)
        .open("/dev/full")
        .expect("/dev/full should be writable on Linux");
    let output = Command::new(env!("CARGO_BIN_EXE_carcel"))
        .arg(&root)
        .args(["--read", "/data/message"])
        .stdout(Stdio::from(full_device))
        .output()
        .expect("the PoC binary should start");
    remove_fixture(&root);

    assert!(
        !output.status.success(),
        "a stdout write failure should fail the command instead of being dropped"
    );
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("carcel:"),
        "the stdout failure should be reported through the CLI error path"
    );
}
