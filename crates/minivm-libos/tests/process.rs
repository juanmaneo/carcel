use minivm_libos::{
    DescriptorError, FileAccess, FileDescriptorTable, MemFs, MountTable, ProcessError, ProcessId,
    ProcessState, ProcessTable, TranslatorId,
};

fn spawn<const N: usize>(table: &mut ProcessTable<N>, parent: Option<ProcessId>) -> ProcessId {
    table.spawn(parent).expect("process spawns")
}

#[test]
fn new_table_is_empty_and_clamps_the_live_limit_to_capacity() {
    let table = ProcessTable::<4>::new(1, 100);
    assert_eq!(table.capacity(), 4);
    assert_eq!(
        table.live_limit(),
        4,
        "the live limit cannot exceed the slots"
    );
    assert!(table.is_empty());
    assert_eq!((table.len(), table.live_count()), (0, 0));
    assert_eq!(ProcessTable::<4>::new(1, 2).live_limit(), 2);
}

#[test]
fn spawned_processes_run_and_record_their_parent() {
    let mut table = ProcessTable::<4>::new(1, 4);
    let root = spawn(&mut table, None);
    let child = spawn(&mut table, Some(root));
    assert_ne!(root, child, "distinct processes need distinct IDs");
    assert_eq!(table.state(root), Ok(ProcessState::Running));
    assert_eq!(table.state(child), Ok(ProcessState::Running));
    assert_eq!(
        table.parent(root),
        Ok(None),
        "a root is owned by the embedder"
    );
    assert_eq!(table.parent(child), Ok(Some(root)));
    assert_eq!((table.len(), table.live_count()), (2, 2));
    assert!(!table.is_empty());
    assert_eq!(table.child_count(None), Ok(1));
    assert_eq!(table.child_count(Some(root)), Ok(1));
    assert_eq!(table.child_count(Some(child)), Ok(0));
}

#[test]
fn exit_records_the_code_and_keeps_the_slot_until_collected() {
    let mut table = ProcessTable::<2>::new(1, 2);
    let process = spawn(&mut table, None);
    assert_eq!(table.exit(process, -7), Ok(()));
    assert_eq!(table.state(process), Ok(ProcessState::Exited(-7)));
    assert_eq!(
        (table.len(), table.live_count()),
        (1, 0),
        "an exited process is a zombie: occupied but not live"
    );
}

#[test]
fn exit_twice_is_rejected_and_keeps_the_first_code() {
    let mut table = ProcessTable::<2>::new(1, 2);
    let process = spawn(&mut table, None);
    table.exit(process, 3).expect("first exit");
    assert_eq!(table.exit(process, 4), Err(ProcessError::NotRunning));
    assert_eq!(table.state(process), Ok(ProcessState::Exited(3)));
}

#[test]
fn wait_returns_the_code_once_and_frees_the_slot() {
    let mut table = ProcessTable::<2>::new(1, 2);
    let process = spawn(&mut table, None);
    table.exit(process, 42).expect("exit");
    assert_eq!(table.wait(None, process), Ok(42));
    assert!(table.is_empty(), "collecting frees the slot");
    assert_eq!(
        table.wait(None, process),
        Err(ProcessError::InvalidProcess),
        "a second wait must not return the code again"
    );
    assert_eq!(table.state(process), Err(ProcessError::InvalidProcess));
    assert_eq!(table.parent(process), Err(ProcessError::InvalidProcess));
    assert_eq!(table.exit(process, 1), Err(ProcessError::InvalidProcess));
}

#[test]
fn wait_on_a_running_child_fails_without_changing_the_table() {
    let mut table = ProcessTable::<2>::new(1, 2);
    let process = spawn(&mut table, None);
    assert_eq!(table.wait(None, process), Err(ProcessError::StillRunning));
    assert_eq!(table.state(process), Ok(ProcessState::Running));
    table.exit(process, 0).expect("exit");
    assert_eq!(table.wait(None, process), Ok(0));
}

#[test]
fn wait_requires_the_waiter_to_be_the_parent() {
    let mut table = ProcessTable::<4>::new(1, 4);
    let parent = spawn(&mut table, None);
    let other = spawn(&mut table, None);
    let child = spawn(&mut table, Some(parent));
    table.exit(child, 5).expect("exit");
    assert_eq!(
        table.wait(None, child),
        Err(ProcessError::NotChild),
        "the embedder cannot collect a process owned by another process"
    );
    assert_eq!(
        table.wait(Some(other), child),
        Err(ProcessError::NotChild),
        "a sibling cannot collect another process's child"
    );
    assert_eq!(
        table.wait(Some(parent), parent),
        Err(ProcessError::NotChild)
    );
    assert_eq!(table.state(child), Ok(ProcessState::Exited(5)));
    assert_eq!(table.wait(Some(parent), child), Ok(5));
}

#[test]
fn a_process_owned_by_another_process_cannot_be_collected_by_the_embedder() {
    let mut table = ProcessTable::<2>::new(1, 2);
    let parent = spawn(&mut table, None);
    let child = spawn(&mut table, Some(parent));
    table.exit(child, 1).expect("exit");
    assert_eq!(table.wait(None, child), Err(ProcessError::NotChild));
}

#[test]
fn wait_rejects_an_exited_or_stale_waiter() {
    let mut table = ProcessTable::<4>::new(1, 4);
    let waiter = spawn(&mut table, None);
    let child = spawn(&mut table, Some(waiter));
    table.exit(child, 0).expect("child exits");
    let stale = spawn(&mut table, None);
    table.exit(stale, 0).expect("stale exits");
    table.wait(None, stale).expect("stale is collected");
    assert_eq!(
        table.wait(Some(stale), child),
        Err(ProcessError::InvalidProcess),
        "a collected waiter is invalid"
    );
    let zombie_waiter = spawn(&mut table, None);
    table.exit(zombie_waiter, 0).expect("waiter exits");
    assert_eq!(
        table.wait(Some(zombie_waiter), child),
        Err(ProcessError::NotRunning),
        "an exited waiter cannot wait"
    );
    assert_eq!(table.wait(Some(waiter), child), Ok(0));
}

#[test]
fn collected_ids_stay_stale_after_the_slot_is_reused() {
    let mut table = ProcessTable::<1>::new(1, 1);
    let first = spawn(&mut table, None);
    table.exit(first, 1).expect("exit");
    table.wait(None, first).expect("collect");
    let second = spawn(&mut table, None);
    assert_ne!(first, second, "slot reuse must produce a fresh generation");
    assert_eq!(table.state(first), Err(ProcessError::InvalidProcess));
    assert_eq!(table.exit(first, 9), Err(ProcessError::InvalidProcess));
    assert_eq!(table.wait(None, first), Err(ProcessError::InvalidProcess));
    assert_eq!(
        table.state(second),
        Ok(ProcessState::Running),
        "stale operations must not disturb the new occupant"
    );
}

#[test]
fn stale_ids_are_invalid_even_before_the_slot_is_reused() {
    let mut table = ProcessTable::<2>::new(1, 2);
    let process = spawn(&mut table, None);
    table.exit(process, 1).expect("exit");
    table.wait(None, process).expect("collect");
    assert_eq!(
        table.spawn(Some(process)),
        Err(ProcessError::InvalidProcess),
        "a collected process cannot parent a new one"
    );
    assert_eq!(
        table.child_count(Some(process)),
        Err(ProcessError::InvalidProcess)
    );
}

#[test]
fn live_limit_bounds_running_processes_independently_of_capacity() {
    let mut table = ProcessTable::<4>::new(1, 2);
    let first = spawn(&mut table, None);
    spawn(&mut table, None);
    assert_eq!(table.spawn(None), Err(ProcessError::LiveLimitExceeded));
    assert_eq!(table.len(), 2, "a refused spawn leaves the table unchanged");
    table.exit(first, 0).expect("exit");
    spawn(&mut table, None);
    assert_eq!(
        table.spawn(None),
        Err(ProcessError::LiveLimitExceeded),
        "zombies do not count toward the live limit"
    );
    assert_eq!(table.len(), 3);
}

#[test]
fn zombies_exhaust_capacity_until_they_are_collected() {
    let mut table = ProcessTable::<2>::new(1, 2);
    let first = spawn(&mut table, None);
    let second = spawn(&mut table, None);
    table.exit(first, 0).expect("exit");
    assert_eq!(
        table.spawn(None),
        Err(ProcessError::CapacityExceeded),
        "an uncollected zombie still occupies its slot"
    );
    table.wait(None, first).expect("collect");
    let third = spawn(&mut table, None);
    assert_ne!(third, second);
    assert_eq!(table.live_count(), 2);
}

#[test]
fn a_zero_capacity_table_never_spawns() {
    let mut table = ProcessTable::<0>::new(1, 5);
    assert_eq!(table.live_limit(), 0);
    assert_eq!(table.spawn(None), Err(ProcessError::LiveLimitExceeded));
    assert!(table.is_empty());
}

#[test]
fn spawning_under_an_exited_parent_is_rejected() {
    let mut table = ProcessTable::<3>::new(1, 3);
    let parent = spawn(&mut table, None);
    table.exit(parent, 0).expect("exit");
    assert_eq!(
        table.spawn(Some(parent)),
        Err(ProcessError::NotRunning),
        "a zombie cannot gain children"
    );
    assert_eq!(table.len(), 1);
}

#[test]
fn spawning_checks_the_parent_before_the_limits() {
    let mut table = ProcessTable::<1>::new(1, 1);
    let parent = spawn(&mut table, None);
    table.exit(parent, 0).expect("exit");
    table.wait(None, parent).expect("collect");
    spawn(&mut table, None);
    assert_eq!(
        table.spawn(Some(parent)),
        Err(ProcessError::InvalidProcess),
        "a stale parent is reported rather than a full table"
    );
}

#[test]
fn exit_reparents_children_to_the_grandparent() {
    let mut table = ProcessTable::<5>::new(1, 5);
    let grandparent = spawn(&mut table, None);
    let parent = spawn(&mut table, Some(grandparent));
    let running = spawn(&mut table, Some(parent));
    let zombie = spawn(&mut table, Some(parent));
    table.exit(zombie, 8).expect("child exits first");
    table.exit(parent, 0).expect("parent exits");
    assert_eq!(table.parent(running), Ok(Some(grandparent)));
    assert_eq!(table.parent(zombie), Ok(Some(grandparent)));
    assert_eq!(
        table.child_count(Some(parent)),
        Ok(0),
        "an exited process never has children"
    );
    assert_eq!(table.child_count(Some(grandparent)), Ok(3));
    assert_eq!(
        table.wait(Some(parent), zombie),
        Err(ProcessError::NotRunning)
    );
    assert_eq!(table.wait(Some(grandparent), zombie), Ok(8));
    assert_eq!(table.wait(Some(grandparent), parent), Ok(0));
    assert_eq!(table.state(running), Ok(ProcessState::Running));
}

#[test]
fn exit_of_a_root_hands_children_to_the_embedder() {
    let mut table = ProcessTable::<3>::new(1, 3);
    let root = spawn(&mut table, None);
    let orphan = spawn(&mut table, Some(root));
    table.exit(root, 0).expect("root exits");
    assert_eq!(table.parent(orphan), Ok(None));
    table.exit(orphan, 6).expect("orphan exits");
    assert_eq!(
        table.wait(None, orphan),
        Ok(6),
        "the embedder collects orphaned processes"
    );
    assert_eq!(table.wait(None, root), Ok(0));
    assert!(table.is_empty());
}

#[test]
fn exit_leaves_unrelated_processes_alone() {
    let mut table = ProcessTable::<4>::new(1, 4);
    let first = spawn(&mut table, None);
    let second = spawn(&mut table, None);
    let nested = spawn(&mut table, Some(second));
    table.exit(first, 0).expect("exit");
    assert_eq!(table.parent(second), Ok(None));
    assert_eq!(table.parent(nested), Ok(Some(second)));
}

#[test]
fn ids_from_other_tables_or_larger_tables_are_rejected() {
    let mut large = ProcessTable::<4>::new(1, 4);
    for _ in 0..3 {
        spawn(&mut large, None);
    }
    let far = spawn(&mut large, None);
    let mut small = ProcessTable::<1>::new(1, 1);
    let local = spawn(&mut small, None);
    assert_eq!(
        small.state(far),
        Err(ProcessError::InvalidProcess),
        "an ID whose slot is beyond this table is invalid"
    );
    assert_eq!(
        small.exit(far, 0),
        Err(ProcessError::InvalidProcess),
        "mutating lookups must also reject slots outside the table"
    );
    assert_eq!(small.wait(None, far), Err(ProcessError::InvalidProcess));
    let mut other = ProcessTable::<4>::new(2, 4);
    let foreign = spawn(&mut other, None);
    assert_eq!(small.state(foreign), Err(ProcessError::InvalidProcess));
    assert_eq!(small.exit(foreign, 0), Err(ProcessError::InvalidProcess));
    assert_eq!(
        small.spawn(Some(foreign)),
        Err(ProcessError::InvalidProcess)
    );
    assert_eq!(small.state(local), Ok(ProcessState::Running));
}

#[test]
fn errors_describe_themselves() {
    let cases = [
        (ProcessError::CapacityExceeded, "process table is full"),
        (
            ProcessError::LiveLimitExceeded,
            "running process limit reached",
        ),
        (ProcessError::InvalidProcess, "invalid process ID"),
        (ProcessError::NotRunning, "process has exited"),
        (ProcessError::StillRunning, "process is still running"),
        (
            ProcessError::NotChild,
            "process is not a child of the waiter",
        ),
        (
            ProcessError::ChildLimitExceeded,
            "child process limit reached",
        ),
    ];
    for (error, text) in cases {
        assert_eq!(error.to_string(), text);
        assert!(
            std::error::Error::source(&error).is_none(),
            "bookkeeping errors have no underlying cause"
        );
    }
    let boxed: Box<dyn std::error::Error> = Box::new(ProcessError::NotChild);
    assert_eq!(boxed.to_string(), "process is not a child of the waiter");
}

#[test]
fn table_debug_output_lists_its_slots() {
    let mut table = ProcessTable::<1>::new(9, 1);
    spawn(&mut table, None);
    let text = format!("{table:?}");
    assert!(
        text.contains("ProcessTable"),
        "debug output should name the table"
    );
    assert!(
        text.contains("Running"),
        "debug output should show slot state"
    );
}

#[test]
fn child_limit_defaults_to_unbounded_and_is_reported() {
    let table = ProcessTable::<2>::new(1, 2);
    assert_eq!(table.child_limit(), usize::MAX, "no child limit by default");
    assert_eq!(table.with_child_limit(1).child_limit(), 1);
}

#[test]
fn child_limit_bounds_children_per_parent_including_zombies() {
    let mut table = ProcessTable::<6>::new(1, 6).with_child_limit(2);
    let root = spawn(&mut table, None);
    let first = spawn(&mut table, Some(root));
    spawn(&mut table, Some(root));
    assert_eq!(
        table.spawn(Some(root)),
        Err(ProcessError::ChildLimitExceeded),
        "a third child exceeds the limit"
    );
    assert_eq!(table.len(), 3, "a refused spawn leaves the table unchanged");
    table.exit(first, 0).expect("exit");
    assert_eq!(
        table.spawn(Some(root)),
        Err(ProcessError::ChildLimitExceeded),
        "an uncollected child still counts"
    );
    table.wait(Some(root), first).expect("collect");
    let third = spawn(&mut table, Some(root));
    assert_eq!(table.parent(third), Ok(Some(root)));
}

#[test]
fn child_limit_is_per_parent_and_applies_to_the_embedder() {
    let mut table = ProcessTable::<6>::new(1, 6).with_child_limit(1);
    let first = spawn(&mut table, None);
    assert_eq!(
        table.spawn(None),
        Err(ProcessError::ChildLimitExceeded),
        "the embedder is limited like any parent"
    );
    spawn(&mut table, Some(first));
    assert_eq!(table.child_count(Some(first)), Ok(1));
}

#[test]
fn reparenting_may_exceed_the_child_limit_but_blocks_further_spawns() {
    let mut table = ProcessTable::<6>::new(1, 6).with_child_limit(2);
    let root = spawn(&mut table, None);
    let middle = spawn(&mut table, Some(root));
    let first = spawn(&mut table, Some(middle));
    let second = spawn(&mut table, Some(middle));
    spawn(&mut table, Some(root));
    table.exit(middle, 0).expect("exit");
    assert_eq!(
        table.child_count(Some(root)),
        Ok(4),
        "reparenting never fails"
    );
    assert_eq!(
        table.spawn(Some(root)),
        Err(ProcessError::ChildLimitExceeded),
        "an overfull parent cannot spawn"
    );
    table.wait(Some(root), middle).expect("collect middle");
    table.exit(first, 0).expect("exit first");
    table.exit(second, 0).expect("exit second");
    table.wait(Some(root), first).expect("collect first");
    assert_eq!(
        table.spawn(Some(root)),
        Err(ProcessError::ChildLimitExceeded),
        "two children remain, which is exactly the limit"
    );
    table.wait(Some(root), second).expect("collect second");
    spawn(&mut table, Some(root));
}

#[test]
fn child_limit_of_zero_forbids_all_spawns() {
    let mut table = ProcessTable::<2>::new(1, 2).with_child_limit(0);
    assert_eq!(table.spawn(None), Err(ProcessError::ChildLimitExceeded));
}

#[test]
fn slots_index_a_parallel_descriptor_table_array() {
    let fs = MemFs::new(TranslatorId(1), "data", b"abc").expect("valid memfs");
    let mut mounts = MountTable::<1>::new();
    mounts.mount("/", &fs).expect("memfs mounts");
    let mut table = ProcessTable::<3>::new(1, 3);
    let mut descriptors: [FileDescriptorTable<'_, 1>; 3] =
        core::array::from_fn(|_| FileDescriptorTable::new());
    let first = spawn(&mut table, None);
    let second = spawn(&mut table, None);
    assert_ne!(
        first.slot(),
        second.slot(),
        "live processes use distinct slots"
    );
    assert!(
        second.slot() < table.capacity(),
        "slots index an N-sized array"
    );
    let first_descriptor = descriptors[first.slot()]
        .open(&mounts, "/data", FileAccess::ReadOnly)
        .expect("first process opens a file");
    assert_eq!(
        descriptors[first.slot()].open(&mounts, "/data", FileAccess::ReadOnly),
        Err(DescriptorError::CapacityExceeded),
        "the first process's table is full"
    );
    let second_descriptor = descriptors[second.slot()]
        .open(&mounts, "/data", FileAccess::ReadOnly)
        .expect("tables of other processes are independent");
    table.exit(first, 0).expect("exit");
    assert_eq!(
        descriptors[first.slot()].open(&mounts, "/data", FileAccess::ReadOnly),
        Err(DescriptorError::CapacityExceeded),
        "exit records state only; descriptor cleanup belongs to the embedder"
    );
    descriptors[first.slot()]
        .close(first_descriptor)
        .expect("the embedder closes descriptors before slot reuse");
    table.wait(None, first).expect("collect");
    let reused = spawn(&mut table, None);
    assert_eq!(reused.slot(), first.slot(), "a freed slot is reused");
    assert_eq!(
        table.state(first),
        Err(ProcessError::InvalidProcess),
        "the generation, not the slot, detects reuse"
    );
    let reused_descriptor = descriptors[reused.slot()]
        .open(&mounts, "/data", FileAccess::ReadOnly)
        .expect("the new process can use the cleaned descriptor table");
    assert_ne!(
        first_descriptor, reused_descriptor,
        "retaining the descriptor table preserves its generations"
    );
    let mut output = [0; 3];
    assert_eq!(
        descriptors[reused.slot()].read(&mounts, first_descriptor, &mut output),
        Err(DescriptorError::InvalidDescriptor),
        "the old descriptor cannot reach the reused slot"
    );
    assert_eq!(
        descriptors[second.slot()].read(&mounts, second_descriptor, &mut output),
        Ok(3),
        "cleaning one process must not close another process's descriptors"
    );
    assert_eq!(&output, b"abc");
}

#[test]
fn zero_live_limit_rejects_spawns_without_consuming_slots() {
    let mut table = ProcessTable::<2>::new(1, 0);
    assert_eq!(table.spawn(None), Err(ProcessError::LiveLimitExceeded));
    assert_eq!(table.live_count(), 0);
    assert!(table.is_empty(), "a refused spawn must not reserve a slot");
}

#[test]
fn a_replacement_table_with_a_fresh_identity_rejects_previous_ids() {
    let mut original = ProcessTable::<1>::new(1, 1);
    let old = spawn(&mut original, None);
    let mut replacement = ProcessTable::<1>::new(2, 1);
    let current = spawn(&mut replacement, None);
    assert_eq!(old.slot(), current.slot());
    assert_eq!(replacement.state(old), Err(ProcessError::InvalidProcess));
    assert_eq!(replacement.exit(old, 0), Err(ProcessError::InvalidProcess));
    assert_eq!(
        replacement.state(current),
        Ok(ProcessState::Running),
        "a fresh table identity must protect its occupant from old IDs"
    );
}

#[test]
fn collecting_and_reusing_a_parent_slot_does_not_recapture_its_children() {
    let mut table = ProcessTable::<4>::new(1, 4);
    let root = spawn(&mut table, None);
    let parent = spawn(&mut table, Some(root));
    let child = spawn(&mut table, Some(parent));
    table.exit(parent, 7).expect("parent exits");
    assert_eq!(table.wait(Some(root), parent), Ok(7));
    let replacement = spawn(&mut table, Some(root));
    assert_eq!(replacement.slot(), parent.slot());
    assert_eq!(table.parent(child), Ok(Some(root)));
    assert_eq!(
        table.child_count(Some(replacement)),
        Ok(0),
        "a reused parent slot must not inherit its previous occupant's children"
    );
    table.exit(child, 8).expect("child exits after reparenting");
    assert_eq!(
        table.wait(Some(replacement), child),
        Err(ProcessError::NotChild),
        "only the adopted parent can collect the child"
    );
    assert_eq!(table.wait(Some(root), child), Ok(8));
    assert_eq!(table.state(parent), Err(ProcessError::InvalidProcess));
}

#[test]
fn every_exit_order_preserves_collectable_parent_links() {
    for first in 0..4 {
        for second in (0..4).filter(|index| *index != first) {
            for third in (0..4).filter(|index| *index != first && *index != second) {
                let fourth = (0..4)
                    .find(|index| *index != first && *index != second && *index != third)
                    .expect("one exit index remains");
                let mut table = ProcessTable::<4>::new(1, 4);
                let root = spawn(&mut table, None);
                let branch = spawn(&mut table, Some(root));
                let leaf = spawn(&mut table, Some(branch));
                let sibling = spawn(&mut table, Some(root));
                let processes = [root, branch, leaf, sibling];
                for (exited, index) in [first, second, third, fourth].into_iter().enumerate() {
                    let code = i32::try_from(index).expect("four indices fit in i32");
                    table
                        .exit(processes[index], code)
                        .expect("process exits once");
                    assert_eq!(table.live_count(), 3 - exited);
                    assert_eq!(table.len(), 4, "uncollected exits keep their slots");
                    for process in processes {
                        if let Some(parent) = table.parent(process).expect("process remains valid")
                        {
                            assert_eq!(
                                table.state(parent),
                                Ok(ProcessState::Running),
                                "a child must never be owned by an exited process"
                            );
                        }
                    }
                }
                for (index, process) in processes.into_iter().enumerate() {
                    assert_eq!(table.parent(process), Ok(None));
                    let code = i32::try_from(index).expect("four indices fit in i32");
                    assert_eq!(
                        table.wait(None, process),
                        Ok(code),
                        "the embedder must be able to collect every exit in every order"
                    );
                    assert_eq!(table.wait(None, process), Err(ProcessError::InvalidProcess));
                }
                assert!(table.is_empty(), "no exit code may be stranded");
            }
        }
    }
}
