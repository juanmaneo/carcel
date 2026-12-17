#![no_std]

//! Policy layer built over minivm's exokernel-style resource grants.
//!
//! The LibOS applies a page quota, wraps raw frame grants in generation-checked
//! page IDs, and records virtual-page mapping metadata. Those records do not
//! program hardware page tables. Filesystem translators, file descriptors with virtual modes,
//! and a bounded process table are bookkeeping only; persistent storage and a process model
//! beyond that bookkeeping remain future work.

pub mod file_descriptors;
pub mod file_mode;
pub mod memfs;
pub mod memory;
pub mod namespace;
pub mod process;
pub mod ramfs;

pub use file_descriptors::{
    DescriptorError, FileAccess, FileDescriptor, FileDescriptorTable, SeekFrom,
};
pub use file_mode::{FileMode, FileModeError};
pub use memfs::MemFs;
pub use memory::{
    AddressSpace, AddressSpaceError, MappingPermissions, MemoryAccess, PageMapping, VirtualPage,
};
pub use namespace::{
    CreateKind, DirectoryEntry, FilesystemTranslator, FsError, FsHandle, MountTable,
    NamespaceError, NamespaceId, NodeKind, ObjectMetadata, TranslatorId, TranslatorNode,
    UnlinkKind,
};
pub use process::{ProcessError, ProcessId, ProcessState, ProcessTable};
pub use ramfs::{RamFile, RamFs};

use minivm::{FrameGrant, FramePool, FramePoolError};

// Offsets, lengths, and counts pass between `usize` and `u64` throughout this crate. A 64-bit
// `usize` makes both directions lossless, so targets of any other width fail to compile.
const _: () = assert!(usize::BITS == 64);

/// Widen a `usize` to `u64`. Lossless on the 64-bit targets guaranteed above.
const fn usize_to_u64(value: usize) -> u64 {
    value as u64
}

/// Narrow a `u64` to `usize`. Lossless on the 64-bit targets guaranteed above.
const fn u64_to_usize(value: u64) -> usize {
    value as usize
}

/// Source of physical frame grants for a [`PageAllocator`].
///
/// The allocator passes `release_frame` only grants it received from `acquire_frame`.
pub trait FrameProvider {
    /// Error reported by the provider, wrapped in [`PageError::Provider`].
    type Error;

    /// Acquire one frame grant for a new page.
    ///
    /// # Errors
    ///
    /// Returns the provider's error when no frame can be granted.
    fn acquire_frame(&mut self) -> Result<FrameGrant, Self::Error>;

    /// Return a frame grant previously obtained from `acquire_frame`.
    ///
    /// # Errors
    ///
    /// Returns the provider's error when the grant cannot be released.
    fn release_frame(&mut self, grant: &FrameGrant) -> Result<(), Self::Error>;
}

impl<const N: usize> FrameProvider for FramePool<'_, N> {
    type Error = FramePoolError;

    fn acquire_frame(&mut self) -> Result<FrameGrant, Self::Error> {
        self.allocate()
    }

    fn release_frame(&mut self, grant: &FrameGrant) -> Result<(), Self::Error> {
        self.release(grant)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PageId {
    allocator: u64,
    slot: usize,
    generation: u64,
}

#[derive(Debug, Eq, PartialEq)]
pub enum PageError<E> {
    QuotaExceeded,
    InvalidPageId,
    Provider(E),
}

struct PageSlot {
    generation: u64,
    grant: Option<FrameGrant>,
}

impl PageSlot {
    fn empty() -> Self {
        Self {
            generation: 0,
            grant: None,
        }
    }
}

/// A small LibOS page policy over exokernel-provided frame capabilities.
///
/// `N` bounds metadata storage without requiring a heap. `quota` is a policy
/// limit and is clamped to `N`; the provider remains responsible for physical
/// resource validity. `allocator_id` must be unique within the namespace where
/// returned page IDs are used. The allocator does not map frames or expose host
/// memory.
pub struct PageAllocator<P, const N: usize> {
    allocator_id: u64,
    quota: usize,
    provider: P,
    slots: [PageSlot; N],
}

impl<P: FrameProvider, const N: usize> PageAllocator<P, N> {
    pub fn new(allocator_id: u64, quota: usize, provider: P) -> Self {
        Self {
            allocator_id,
            quota: core::cmp::min(quota, N),
            provider,
            slots: core::array::from_fn(|_| PageSlot::empty()),
        }
    }

    /// Return the number of pages that currently hold a provider frame.
    pub fn live_pages(&self) -> usize {
        self.slots
            .iter()
            .filter(|slot| slot.grant.is_some())
            .count()
    }

    /// Allocate a page and acquire its frame from the provider.
    ///
    /// # Errors
    ///
    /// Returns [`PageError::QuotaExceeded`] if the quota is reached or no slot can still
    /// advance its generation, or [`PageError::Provider`] if the provider cannot supply a
    /// frame. A failed allocation leaves the allocator unchanged.
    pub fn allocate(&mut self) -> Result<PageId, PageError<P::Error>> {
        let Some((slot_index, generation)) = self.reusable_slot() else {
            return Err(PageError::QuotaExceeded);
        };
        if self.live_pages() >= self.quota {
            return Err(PageError::QuotaExceeded);
        }
        let grant = self.provider.acquire_frame().map_err(PageError::Provider)?;
        self.slots[slot_index].generation = generation;
        self.slots[slot_index].grant = Some(grant);
        Ok(PageId {
            allocator: self.allocator_id,
            slot: slot_index,
            generation,
        })
    }

    /// Return the guest-physical start address for a live page.
    ///
    /// # Errors
    ///
    /// Returns [`PageError::InvalidPageId`] if `page` is foreign, stale, or released.
    pub fn frame_start(&self, page: PageId) -> Result<u64, PageError<P::Error>> {
        let (_, grant) =
            live_grant(&self.slots, self.allocator_id, page).ok_or(PageError::InvalidPageId)?;
        Ok(grant.start())
    }

    /// Return a page's frame to its provider and release the page quota.
    ///
    /// If the provider rejects the release, the page remains live so the caller can retry.
    ///
    /// # Errors
    ///
    /// Returns [`PageError::InvalidPageId`] for a foreign, stale, or released page, or
    /// [`PageError::Provider`] if the provider cannot release the frame.
    pub fn release(&mut self, page: PageId) -> Result<(), PageError<P::Error>> {
        let (slot_index, grant) =
            live_grant(&self.slots, self.allocator_id, page).ok_or(PageError::InvalidPageId)?;
        self.provider
            .release_frame(grant)
            .map_err(PageError::Provider)?;
        self.slots[slot_index].grant = None;
        Ok(())
    }

    pub fn provider(&self) -> &P {
        &self.provider
    }

    pub fn into_provider(self) -> P {
        self.provider
    }

    pub(crate) fn is_live(&self, page: PageId) -> bool {
        live_grant(&self.slots, self.allocator_id, page).is_some()
    }

    /// Find the first unoccupied slot that can still advance its generation.
    ///
    /// A slot at `u64::MAX` is never selected again. Its old page IDs therefore can never
    /// become valid by wrapping, and the slot is retired without a separate error path.
    fn reusable_slot(&self) -> Option<(usize, u64)> {
        self.slots
            .iter()
            .enumerate()
            .filter(|(_, slot)| slot.grant.is_none())
            .find_map(|(index, slot)| {
                slot.generation
                    .checked_add(1)
                    .map(|generation| (index, generation))
            })
    }
}

fn live_grant(slots: &[PageSlot], allocator_id: u64, page: PageId) -> Option<(usize, &FrameGrant)> {
    if page.allocator != allocator_id {
        return None;
    }
    let slot = slots.get(page.slot)?;
    if slot.generation != page.generation {
        return None;
    }
    slot.grant.as_ref().map(|grant| (page.slot, grant))
}
