#![cfg(target_os = "linux")]

//! `carcel jail` must not outlive the process that started it. The guest inherits the launcher's
//! stdout, so that pipe reaches end of file only after every process in the jail has exited.

use std::{
    env, fs,
    io::{BufRead, BufReader},
    path::{Path, PathBuf},
    process::{Child, ChildStdout, Command, Stdio},
    sync::mpsc::{self, Receiver, RecvTimeoutError},
    thread::{self, JoinHandle},
    time::{Duration, Instant, SystemTime},
};

/// The guest prints `ready` and then sleeps, so it keeps stdout open until it is killed.
const GUEST_SCRIPT: &str = "echo ready; exec sleep 300";
const READY_TIMEOUT: Duration = Duration::from_secs(30);
const EXIT_TIMEOUT: Duration = Duration::from_secs(10);

/// A uniquely named project directory under the temporary directory, removed on drop.
struct Project(PathBuf);

impl Project {
    fn create() -> Self {
        let timestamp = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .expect("the test clock should be after the epoch")
            .as_nanos();
        let path =
            env::temp_dir().join(format!("carcel-orphan-{}-{timestamp}", std::process::id()));
        fs::create_dir(&path).expect("the project directory should be created under a fresh name");
        Self(path)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for Project {
    fn drop(&mut self) {
        // Best-effort cleanup: a leftover directory must not mask the test result.
        drop(fs::remove_dir_all(&self.0));
    }
}

/// Kills and reaps the launcher when the test returns early, so a failed assertion cannot leave a
/// jail running.
struct Launcher(Child);

impl Drop for Launcher {
    fn drop(&mut self) {
        // Best-effort cleanup: a launcher that already exited cannot be killed, and that is fine.
        drop(self.0.kill());
        drop(self.0.wait());
    }
}

/// Forwards each line of `stdout` through a channel from a thread. The channel disconnects at end
/// of file, so the receiver can wait for that with a timeout.
fn forward_lines(stdout: ChildStdout) -> (Receiver<String>, JoinHandle<()>) {
    let (sender, receiver) = mpsc::channel();
    let reader = thread::spawn(move || {
        for line in BufReader::new(stdout).lines() {
            sender
                .send(line.expect("the launcher's stdout should be readable UTF-8"))
                .expect("the test should still be receiving output");
        }
    });
    (receiver, reader)
}

/// Waits for the guest's `ready` line and skips any output before it.
fn wait_for_ready(lines: &Receiver<String>) {
    let deadline = Instant::now() + READY_TIMEOUT;
    loop {
        match lines.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
            Ok(line) if line == "ready" => return,
            Ok(_) => {}
            Err(RecvTimeoutError::Disconnected) => {
                panic!("carcel should keep running until the guest prints `ready`")
            }
            Err(RecvTimeoutError::Timeout) => {
                panic!("the guest should print `ready` within {READY_TIMEOUT:?}")
            }
        }
    }
}

/// Requires end of file within `EXIT_TIMEOUT` of the SIGKILL. A process of the jail that survives
/// the launcher keeps the pipe open and fails this check.
fn wait_for_end_of_output(lines: &Receiver<String>) {
    let deadline = Instant::now() + EXIT_TIMEOUT;
    loop {
        match lines.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
            Ok(_) => {}
            Err(RecvTimeoutError::Disconnected) => return,
            Err(RecvTimeoutError::Timeout) => panic!(
                "stdout should reach end of file within {EXIT_TIMEOUT:?} of killing carcel, because the guest should die with it; a process of the jail still holds the pipe"
            ),
        }
    }
}

#[test]
fn killing_the_jail_launcher_ends_the_guest() {
    let project = Project::create();
    let mut launcher = Launcher(
        Command::new(env!("CARGO_BIN_EXE_carcel"))
            .arg("jail")
            .arg(project.path())
            .arg("--")
            .args(["/bin/sh", "-c", GUEST_SCRIPT])
            .stdout(Stdio::piped())
            .spawn()
            .expect("carcel should start"),
    );
    let stdout = launcher
        .0
        .stdout
        .take()
        .expect("stdout was piped, so the launcher should have a handle to it");
    let (lines, reader) = forward_lines(stdout);

    wait_for_ready(&lines);
    launcher.0.kill().expect("carcel should accept SIGKILL");
    wait_for_end_of_output(&lines);
    reader.join().expect("the reader thread should not panic");
    launcher
        .0
        .wait()
        .expect("the killed carcel should be reaped");
}
