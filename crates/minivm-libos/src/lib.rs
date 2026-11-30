#![no_std]
#![forbid(unsafe_code)]

//! Policy layer built over minivm's exokernel-style resource grants.
//!
//! This first libOS component applies a page quota and turns raw frame grants
//! into generation-checked page IDs. Mapping, virtual memory, storage, and
//! process abstractions are intentionally not claimed yet.

pub mod namespace;

pub use namespace::{
    FilesystemTranslator, FsError, FsHandle, MountTable, NamespaceError, NodeKind, TranslatorId,
    TranslatorNode,
};

use minivm::{FrameGrant, FramePool, FramePoolError};

pub trait FrameProvider {
    type Error;

    fn acquire_frame(&mut self) -> Result<FrameGrant, Self::Error>;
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
    TrackingCapacityExceeded,
    InvalidPageId,
    GenerationExhausted,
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
    live_pages: usize,
    provider: P,
    slots: [PageSlot; N],
}

impl<P: FrameProvider, const N: usize> PageAllocator<P, N> {
    pub fn new(allocator_id: u64, quota: usize, provider: P) -> Self {
        Self {
            allocator_id,
            quota: core::cmp::min(quota, N),
            live_pages: 0,
            provider,
            slots: core::array::from_fn(|_| PageSlot::empty()),
        }
    }

    pub const fn live_pages(&self) -> usize {
        self.live_pages
    }

    pub fn allocate(&mut self) -> Result<PageId, PageError<P::Error>> {
        if self.live_pages >= self.quota {
            return Err(PageError::QuotaExceeded);
        }
        let Some(slot_index) = self.slots.iter().position(|slot| slot.grant.is_none()) else {
            return Err(PageError::TrackingCapacityExceeded);
        };
        let generation = self.slots[slot_index]
            .generation
            .checked_add(1)
            .ok_or(PageError::GenerationExhausted)?;
        let grant = self.provider.acquire_frame().map_err(PageError::Provider)?;
        self.slots[slot_index].generation = generation;
        self.slots[slot_index].grant = Some(grant);
        self.live_pages += 1;
        Ok(PageId {
            allocator: self.allocator_id,
            slot: slot_index,
            generation,
        })
    }

    pub fn frame_start(&self, page: PageId) -> Result<u64, PageError<P::Error>> {
        let slot = self.valid_slot(page)?;
        Ok(slot.grant.as_ref().expect("validated live page").start())
    }

    pub fn release(&mut self, page: PageId) -> Result<(), PageError<P::Error>> {
        let slot_index = self.valid_slot_index(page)?;
        let grant = self.slots[slot_index]
            .grant
            .as_ref()
            .expect("validated live page");
        self.provider
            .release_frame(grant)
            .map_err(PageError::Provider)?;
        self.slots[slot_index].grant = None;
        self.live_pages -= 1;
        Ok(())
    }

    pub fn provider(&self) -> &P {
        &self.provider
    }

    pub fn into_provider(self) -> P {
        self.provider
    }

    fn valid_slot(&self, page: PageId) -> Result<&PageSlot, PageError<P::Error>> {
        let index = self.valid_slot_index(page)?;
        Ok(&self.slots[index])
    }

    fn valid_slot_index(&self, page: PageId) -> Result<usize, PageError<P::Error>> {
        if page.allocator != self.allocator_id {
            return Err(PageError::InvalidPageId);
        }
        let Some(slot) = self.slots.get(page.slot) else {
            return Err(PageError::InvalidPageId);
        };
        if slot.generation != page.generation || slot.grant.is_none() {
            return Err(PageError::InvalidPageId);
        }
        Ok(page.slot)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use minivm::{MemoryRegion, RegionKind, ResourceDomainId};

    static MEMORY: [MemoryRegion; 1] = [MemoryRegion {
        start: 0x1000,
        length: 0x8000,
        kind: RegionKind::Usable,
    }];

    fn allocator<const N: usize>(quota: usize) -> PageAllocator<FramePool<'static, N>, N> {
        PageAllocator::new(
            7,
            quota,
            FramePool::new(ResourceDomainId::new(3), &MEMORY).unwrap(),
        )
    }

    #[test]
    fn applies_quota_and_returns_frames_to_the_exokernel() {
        let mut allocator = allocator::<4>(1);
        let page = allocator.allocate().unwrap();
        assert_eq!(allocator.frame_start(page), Ok(0x1000));
        assert_eq!(allocator.live_pages(), 1);
        assert_eq!(allocator.allocate(), Err(PageError::QuotaExceeded));

        allocator.release(page).unwrap();
        assert_eq!(allocator.live_pages(), 0);
        assert_eq!(allocator.frame_start(page), Err(PageError::InvalidPageId));

        let reused = allocator.allocate().unwrap();
        assert_eq!(allocator.frame_start(reused), Ok(0x1000));
        assert_ne!(reused, page);
    }

    #[test]
    fn rejects_page_ids_from_another_libos_instance() {
        let mut first = allocator::<2>(2);
        let mut second = allocator::<2>(2);
        let page = first.allocate().unwrap();
        assert_eq!(second.release(page), Err(PageError::InvalidPageId));
    }
}
