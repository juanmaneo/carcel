#![cfg(target_os = "linux")]

//! Loopback bring-up scenarios. Each scenario runs in a re-executed test process, because the
//! namespace and the resource limits it needs must be set before the process starts its work.

use sandbox_hal::bring_up_loopback;
use std::env;
use std::fs::File;
use std::net::{TcpListener, TcpStream};
use std::process::{Command, Output};

const SCENARIO_ENV: &str = "CARCEL_HAL_LOOPBACK_SCENARIO";
const CHILD_TEST: &str = "child_entry";
const DONE_PREFIX: &str = "loopback-scenario-ok:";

fn assert_scenario_ran(scenario: &str, output: &Output) {
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success() && stdout.contains(&format!("{DONE_PREFIX}{scenario}")),
        "scenario `{scenario}` should complete; stdout: {stdout}; stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

fn child_command(scenario: &str) -> Command {
    let mut command = Command::new(env::current_exe().expect("test executable should be known"));
    command
        .args(["--exact", CHILD_TEST, "--ignored", "--nocapture"])
        .env(SCENARIO_ENV, scenario);
    command
}

#[test]
fn loopback_comes_up_in_a_fresh_network_namespace() {
    let mut command = Command::new("unshare");
    command
        .args(["--user", "--map-root-user", "--net", "--"])
        .arg(env::current_exe().expect("test executable should be known"))
        .args(["--exact", CHILD_TEST, "--ignored", "--nocapture"])
        .env(SCENARIO_ENV, "fresh_namespace");
    let output = command.output().expect("unshare should start");
    assert_scenario_ran("fresh_namespace", &output);
}

#[test]
fn loopback_bring_up_is_refused_in_the_host_network_namespace() {
    let mut command = Command::new("unshare");
    command
        .args(["--user", "--map-current-user", "--"])
        .arg(env::current_exe().expect("test executable should be known"))
        .args(["--exact", CHILD_TEST, "--ignored", "--nocapture"])
        .env(SCENARIO_ENV, "host_namespace");
    let output = command.output().expect("unshare should start");
    assert_scenario_ran("host_namespace", &output);
}

#[test]
fn loopback_bring_up_reports_a_failed_control_socket() {
    let output = child_command("no_descriptors")
        .output()
        .expect("scenario process should start");
    assert_scenario_ran("no_descriptors", &output);
}

#[test]
#[ignore = "re-executed inside a namespace or with limits by the scenario tests"]
fn child_entry() {
    let scenario = env::var(SCENARIO_ENV).expect("scenario should be set");
    match scenario.as_str() {
        "fresh_namespace" => {
            // Binding succeeds before bring-up, but no packet can leave a down interface, so the
            // connection is the observable difference.
            let listener = TcpListener::bind("127.0.0.1:0")
                .expect("a listener should bind on loopback in a fresh namespace");
            let address = listener
                .local_addr()
                .expect("the listener should report its address");
            let before = TcpStream::connect(address)
                .expect_err("a connection must fail while the loopback interface is down");
            assert_eq!(
                before.raw_os_error(),
                Some(libc::ENETUNREACH),
                "a fresh network namespace should be unreachable before bring-up"
            );
            bring_up_loopback()
                .expect("the loopback interface should come up in a fresh network namespace");
            TcpStream::connect(address)
                .expect("a connection to the loopback listener should be accepted");
        }
        "host_namespace" => {
            let error = bring_up_loopback()
                .expect_err("the host network namespace must not be reconfigured");
            assert_eq!(
                error.raw_os_error(),
                Some(libc::EPERM),
                "bring-up outside the namespace should fail with EPERM"
            );
        }
        "no_descriptors" => {
            let mut descriptors = Vec::new();
            loop {
                match File::open("/dev/null") {
                    Ok(descriptor) => descriptors.push(descriptor),
                    Err(error) if error.raw_os_error() == Some(libc::EMFILE) => break,
                    Err(error) => panic!("the descriptor table should fill with EMFILE: {error}"),
                }
            }
            let error = bring_up_loopback().expect_err("a control socket needs a descriptor");
            assert_eq!(
                error.raw_os_error(),
                Some(libc::EMFILE),
                "bring-up without a free descriptor should fail with EMFILE"
            );
            drop(descriptors);
        }
        other => panic!("unknown loopback scenario `{other}`"),
    }
    println!("{DONE_PREFIX}{scenario}");
}
