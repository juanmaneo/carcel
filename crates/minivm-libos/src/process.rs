//! Bounded, caller-backed process-table bookkeeping.
//!
//! This is a pure bookkeeping primitive. It records which processes exist, whether each
//! is running or has exited, and who their parent is. It owns no address space, descriptor
//! table, or scheduler state, and it defines no guest ABI; an embedder attaches those to a
//! [`ProcessId`] itself.
//!
//! # Lifecycle
//!
//! A process is spawned [`ProcessState::Running`], moves to [`ProcessState::Exited`] with
//! [`ProcessTable::exit`], and stays in its slot as a zombie until its parent collects the
//! exit code with [`ProcessTable::wait`]. Collecting frees the slot and advances its
//! generation, so the collected [`ProcessId`] is rejected from then on, even after the slot
//! is reused.
//!
//! # Parents and reparenting
//!
//! A process either has a parent in the table or is owned by the embedder (`None`), which
//! plays the role of init for processes spawned without a parent. The embedder waits for
//! such processes by passing `None` as the waiter.
//!
//! When a process exits, its children, running or already exited, are reparented to the
//! exiting process's own parent (or to the embedder if it had none). An exited process
//! therefore never has children, and every child's parent is a running process or the
//! embedder, so no exit code is stranded in a slot that nobody is allowed to collect.
//!
//! # Limits
//!
//! `N` bounds the slots, running and unreaped exited processes together. A separate live
//! limit bounds only running processes, so an embedder can reserve slots for zombies. An
//! optional child limit ([`ProcessTable::with_child_limit`]) bounds how many children, running
//! or uncollected, one parent (or the embedder) may have at spawn time. Reparenting on exit
//! cannot fail, so it may leave a parent above the child limit; that parent simply cannot
//! spawn again until it collects enough children.
//!
//! # Descriptor tables
//!
//! A [`ProcessId`] names a slot through [`ProcessId::slot`], which is always below `N`. An
//! embedder that wants one `FileDescriptorTable` per process keeps a parallel `[_; N]`
//! array and indexes it with the slot, after validating the ID with
//! [`ProcessTable::state`]; slot reuse is detected by the ID's generation, not by the index.
//! A successful state query can still report an exited process; require
//! [`ProcessState::Running`] before allowing it to perform I/O. Exit and wait do not close
//! descriptors or release other resources. The embedder must close each descriptor before
//! reusing the process slot, retaining the descriptor table's generations rather than
//! replacing it with a fresh table. Descriptor values are not process-bound, so validating
//! their owner is also the embedder's responsibility.

/// Opaque, generation-checked reference to one process-table slot.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ProcessId {
    table: u64,
    slot: usize,
    generation: u64,
}

/// Lifecycle state of a process in a [`ProcessTable`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum ProcessState {
    /// The process has been spawned and has not exited.
    Running,
    /// The process exited with this code and awaits collection by its parent.
    Exited(i32),
}

/// Failure returned by process-table operations.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
#[non_exhaustive]
pub enum ProcessError {
    /// No slot is free with a generation that can still be issued.
    #[error("process table is full")]
    CapacityExceeded,
    /// The table already holds as many running processes as its live limit allows.
    #[error("running process limit reached")]
    LiveLimitExceeded,
    /// The process ID is stale, collected, or was issued by another table.
    #[error("invalid process ID")]
    InvalidProcess,
    /// The operation needs a running process but the process has exited.
    #[error("process has exited")]
    NotRunning,
    /// The process has not exited, so there is no exit code to collect.
    #[error("process is still running")]
    StillRunning,
    /// The process is not a child of the waiter.
    #[error("process is not a child of the waiter")]
    NotChild,
    /// The prospective parent already has as many children as the child limit allows.
    #[error("child process limit reached")]
    ChildLimitExceeded,
}

impl ProcessId {
    /// Return the slot index, which is below the table capacity.
    ///
    /// The index is stable for the slot, not for the process: a later process may reuse it
    /// with a new generation. Validate the ID with [`ProcessTable::state`] before trusting it.
    #[must_use]
    pub const fn slot(self) -> usize {
        self.slot
    }
}

#[derive(Clone, Copy, Debug)]
struct ProcessEntry {
    state: ProcessState,
    parent: Option<ProcessId>,
}

#[derive(Debug)]
struct ProcessSlot {
    generation: u64,
    entry: Option<ProcessEntry>,
}

/// Fixed-capacity process table with generation-checked process IDs.
///
/// `N` bounds storage without heap allocation. `table_id` must be unique among all table
/// lifetimes whose IDs may meet, including replacement tables. Reusing a table ID resets
/// generations and can make an old process ID valid again; uniqueness is caller-enforced.
#[derive(Debug)]
pub struct ProcessTable<const N: usize> {
    table_id: u64,
    live_limit: usize,
    child_limit: usize,
    slots: [ProcessSlot; N],
}

impl<const N: usize> ProcessTable<N> {
    /// Create an empty table that allows at most `live_limit` running processes.
    ///
    /// The limit is clamped to the capacity `N`. `table_id` must not be reused while IDs
    /// issued by a previous table with that ID could still be supplied.
    #[must_use]
    pub fn new(table_id: u64, live_limit: usize) -> Self {
        Self {
            table_id,
            live_limit: core::cmp::min(live_limit, N),
            child_limit: usize::MAX,
            slots: core::array::from_fn(|_| ProcessSlot {
                generation: 0,
                entry: None,
            }),
        }
    }

    /// Bound the children, running or uncollected, that one parent may have at spawn time.
    ///
    /// Tables start without a child limit. The embedder counts as a parent for processes
    /// spawned with `None`.
    #[must_use]
    pub const fn with_child_limit(mut self, child_limit: usize) -> Self {
        self.child_limit = child_limit;
        self
    }

    /// Return the child limit, which is `usize::MAX` unless set by
    /// [`ProcessTable::with_child_limit`].
    #[must_use]
    pub const fn child_limit(&self) -> usize {
        self.child_limit
    }

    /// Return the number of slots, which bounds running plus uncollected processes.
    #[must_use]
    pub const fn capacity(&self) -> usize {
        N
    }

    /// Return the effective limit on running processes, after clamping to the capacity.
    #[must_use]
    pub const fn live_limit(&self) -> usize {
        self.live_limit
    }

    /// Return the number of running processes.
    #[must_use]
    pub fn live_count(&self) -> usize {
        self.slots
            .iter()
            .filter_map(|slot| slot.entry)
            .filter(|entry| entry.state == ProcessState::Running)
            .count()
    }

    /// Return the number of occupied slots: running processes plus uncollected exits.
    #[must_use]
    pub fn len(&self) -> usize {
        self.slots
            .iter()
            .filter(|slot| slot.entry.is_some())
            .count()
    }

    /// Return whether no slot is occupied.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Spawn a running process, owned by `parent` or by the embedder when `None`.
    ///
    /// A failed spawn leaves the table unchanged.
    ///
    /// # Errors
    ///
    /// Returns [`ProcessError::InvalidProcess`] if `parent` is stale or foreign,
    /// [`ProcessError::NotRunning`] if it has exited, [`ProcessError::ChildLimitExceeded`] if
    /// it already has as many children as the child limit allows,
    /// [`ProcessError::LiveLimitExceeded`] if the live limit is reached, or
    /// [`ProcessError::CapacityExceeded`] if no slot is free with a usable generation.
    pub fn spawn(&mut self, parent: Option<ProcessId>) -> Result<ProcessId, ProcessError> {
        if let Some(parent_id) = parent {
            self.require_running(parent_id)?;
        }
        if self.count_children(parent) >= self.child_limit {
            return Err(ProcessError::ChildLimitExceeded);
        }
        if self.live_count() >= self.live_limit {
            return Err(ProcessError::LiveLimitExceeded);
        }
        let (slot_index, generation) = self.free_slot().ok_or(ProcessError::CapacityExceeded)?;
        self.slots[slot_index].entry = Some(ProcessEntry {
            state: ProcessState::Running,
            parent,
        });
        Ok(ProcessId {
            table: self.table_id,
            slot: slot_index,
            generation,
        })
    }

    /// Mark a running process as exited with `code`.
    ///
    /// The process keeps its slot until its parent collects it. Its children are reparented
    /// as described in the [module documentation](self).
    ///
    /// # Errors
    ///
    /// Returns [`ProcessError::InvalidProcess`] for a stale, collected, or foreign ID, or
    /// [`ProcessError::NotRunning`] if the process has already exited.
    pub fn exit(&mut self, process: ProcessId, code: i32) -> Result<(), ProcessError> {
        let entry = self.entry_mut(process)?;
        if entry.state != ProcessState::Running {
            return Err(ProcessError::NotRunning);
        }
        let new_parent = entry.parent;
        entry.state = ProcessState::Exited(code);
        self.slots
            .iter_mut()
            .filter_map(|slot| slot.entry.as_mut())
            .filter(|child| child.parent == Some(process))
            .for_each(|child| child.parent = new_parent);
        Ok(())
    }

    /// Collect a child's exit code, freeing its slot and advancing the slot's generation.
    ///
    /// `waiter` is the child's parent: a running process, or `None` for the embedder. The
    /// code is returned once; the collected ID is invalid afterwards.
    ///
    /// # Errors
    ///
    /// Returns [`ProcessError::InvalidProcess`] if `child` or `waiter` is stale, collected,
    /// or foreign, [`ProcessError::NotRunning`] if `waiter` has exited,
    /// [`ProcessError::NotChild`] if `waiter` is not `child`'s parent, or
    /// [`ProcessError::StillRunning`] if `child` has not exited. Failures leave the table
    /// unchanged.
    pub fn wait(
        &mut self,
        waiter: Option<ProcessId>,
        child: ProcessId,
    ) -> Result<i32, ProcessError> {
        if let Some(waiter_id) = waiter {
            self.require_running(waiter_id)?;
        }
        let entry = self.entry(child)?;
        if entry.parent != waiter {
            return Err(ProcessError::NotChild);
        }
        let ProcessState::Exited(code) = entry.state else {
            return Err(ProcessError::StillRunning);
        };
        let slot = &mut self.slots[child.slot];
        slot.entry = None;
        // A slot whose generation reaches `u64::MAX` is never issued again, so a stale ID
        // cannot become valid by wrapping.
        slot.generation = slot.generation.saturating_add(1);
        Ok(code)
    }

    /// Return the current state of a process.
    ///
    /// # Errors
    ///
    /// Returns [`ProcessError::InvalidProcess`] for a stale, collected, or foreign ID.
    pub fn state(&self, process: ProcessId) -> Result<ProcessState, ProcessError> {
        Ok(self.entry(process)?.state)
    }

    /// Return a process's parent, or `None` if the embedder owns it.
    ///
    /// # Errors
    ///
    /// Returns [`ProcessError::InvalidProcess`] for a stale, collected, or foreign ID.
    pub fn parent(&self, process: ProcessId) -> Result<Option<ProcessId>, ProcessError> {
        Ok(self.entry(process)?.parent)
    }

    /// Count the children of `parent`, running or awaiting collection.
    ///
    /// `None` counts the processes owned by the embedder.
    ///
    /// # Errors
    ///
    /// Returns [`ProcessError::InvalidProcess`] if `parent` is stale, collected, or foreign.
    pub fn child_count(&self, parent: Option<ProcessId>) -> Result<usize, ProcessError> {
        if let Some(parent_id) = parent {
            self.entry(parent_id)?;
        }
        Ok(self.count_children(parent))
    }

    fn count_children(&self, parent: Option<ProcessId>) -> usize {
        self.slots
            .iter()
            .filter_map(|slot| slot.entry)
            .filter(|entry| entry.parent == parent)
            .count()
    }

    /// Find the first vacant slot that can still advance its generation.
    fn free_slot(&self) -> Option<(usize, u64)> {
        self.slots
            .iter()
            .enumerate()
            .find(|(_, slot)| slot.entry.is_none() && slot.generation != u64::MAX)
            .map(|(index, slot)| (index, slot.generation))
    }

    fn entry(&self, process: ProcessId) -> Result<&ProcessEntry, ProcessError> {
        if process.table != self.table_id {
            return Err(ProcessError::InvalidProcess);
        }
        self.slots
            .get(process.slot)
            .filter(|slot| slot.generation == process.generation)
            .and_then(|slot| slot.entry.as_ref())
            .ok_or(ProcessError::InvalidProcess)
    }

    fn entry_mut(&mut self, process: ProcessId) -> Result<&mut ProcessEntry, ProcessError> {
        if process.table != self.table_id {
            return Err(ProcessError::InvalidProcess);
        }
        self.slots
            .get_mut(process.slot)
            .filter(|slot| slot.generation == process.generation)
            .and_then(|slot| slot.entry.as_mut())
            .ok_or(ProcessError::InvalidProcess)
    }

    fn require_running(&self, process: ProcessId) -> Result<(), ProcessError> {
        match self.entry(process)?.state {
            ProcessState::Running => Ok(()),
            ProcessState::Exited(_) => Err(ProcessError::NotRunning),
        }
    }
}
