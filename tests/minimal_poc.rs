use std::{
    fs,
    process::{Command, Output},
    time::SystemTime,
};

fn fixture() -> std::path::PathBuf {
    let timestamp = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .expect("test clock should be after the epoch")
        .as_nanos();
    let root = std::env::temp_dir().join(format!("carcel-poc-{}-{timestamp}", std::process::id()));
    fs::create_dir(&root).expect("test should create a fresh root");
    fs::create_dir(root.join("data")).expect("test should create the bind source");
    fs::create_dir(root.join("secret")).expect("test should create the hidden directory");
    fs::write(root.join("data/message"), b"hello from the sandbox\n")
        .expect("test should create the readable fixture");
    fs::write(root.join("secret/token"), b"secret\n")
        .expect("test should create the hidden fixture");
    root
}

fn run(root: &std::path::Path, action: &str, path: &str) -> Output {
    Command::new(env!("CARGO_BIN_EXE_carcel"))
        .arg(root)
        .arg(action)
        .arg(path)
        .output()
        .expect("the PoC binary should start")
}

#[test]
fn reads_files_through_the_read_only_virtual_bind() {
    let root = fixture();
    let output = run(&root, "--read", "/data/message");
    fs::remove_dir_all(&root).expect("test fixture should be removed");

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
    fs::remove_dir_all(&root).expect("test fixture should be removed");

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
    fs::remove_dir_all(&root).expect("test fixture should be removed");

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
    fs::remove_dir_all(&root).expect("test fixture should be removed");

    assert!(
        !output.status.success(),
        "writes through the read-only bind should be denied"
    );
    assert_eq!(
        contents, b"hello from the sandbox\n",
        "a denied write should leave host contents unchanged"
    );
}
