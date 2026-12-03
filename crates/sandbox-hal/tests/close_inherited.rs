#![cfg(target_os = "linux")]

use rustix::io::{FdFlags, dup, fcntl_getfd};
use std::fs::File;

#[test]
fn inherited_descriptors_become_close_on_exec_and_stay_open() {
    let file = File::open("/dev/null").expect("/dev/null should open");
    let inherited = dup(&file).expect("dup should create a descriptor without close-on-exec");
    let before = fcntl_getfd(&inherited).expect("flags should be readable");
    assert!(
        !before.contains(FdFlags::CLOEXEC),
        "the duplicated descriptor should start inheritable"
    );

    sandbox_hal::close_inherited_descriptors()
        .expect("close_range with CLOSE_RANGE_CLOEXEC should succeed on Linux 5.11+");

    let after = fcntl_getfd(&inherited).expect("the descriptor should stay open");
    assert!(
        after.contains(FdFlags::CLOEXEC),
        "the descriptor should be marked close-on-exec"
    );
}
