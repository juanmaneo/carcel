//! Exokernel-style resource grants.
//!
//! This module accounts for guest-physical frames within one pool instance. It
//! does not map frames, expose host memory, or prevent overlapping pool instances;
//! platform boot code must provide one authoritative pool over exclusively owned
//! memory before these grants can form part of a security boundary.

use crate::{MemoryRegion, RegionKind};

pub const FRAME_SIZE: u64 = 4096;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ResourceDomainId(u64);

impl ResourceDomainId {
    pub const fn new(raw: u64) -> Self {
        Self(raw)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FramePoolError {
    EmptyMemoryMap,
    InvalidMemoryRegion,
    OverlappingMemoryRegions,
    NoUsableFrames,
    Exhausted,
    TrackingCapacityExceeded,
    ForeignGrant,
    StaleGrant,
    GenerationExhausted,
}

#[derive(Debug, Eq, PartialEq)]
pub struct FrameGrant {
    domain: ResourceDomainId,
    slot: usize,
    generation: u64,
    start: u64,
}

impl FrameGrant {
    pub const fn start(&self) -> u64 {
        self.start
    }

    pub const fn length(&self) -> u64 {
        FRAME_SIZE
    }
}

#[derive(Clone, Copy)]
struct FrameSlot {
    start: u64,
    generation: u64,
    state: SlotState,
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum SlotState {
    Empty,
    Allocated,
    Free,
}

impl FrameSlot {
    const EMPTY: Self = Self {
        start: 0,
        generation: 0,
        state: SlotState::Empty,
    };
}

/// Bounded frame allocator over usable regions from a validated guest memory map.
///
/// `N` is the maximum number of frames this allocator can have allocated or
/// cached for reuse at once. It is intentionally explicit so the core does not
/// require a heap. Each returned grant is domain-tagged, generation-checked, and
/// must be returned to this pool before its frame can be reused. The caller must
/// ensure the regions are exclusively owned by this one pool and that the domain
/// ID is unique; those system-wide properties are not enforced by this type.
pub struct FramePool<'a, const N: usize> {
    domain: ResourceDomainId,
    regions: &'a [MemoryRegion],
    slots: [FrameSlot; N],
    next_region: usize,
    next_address: u64,
    cursor_initialized: bool,
}

impl<'a, const N: usize> FramePool<'a, N> {
    pub fn new(
        domain: ResourceDomainId,
        regions: &'a [MemoryRegion],
    ) -> Result<Self, FramePoolError> {
        validate_regions(regions)?;
        if !regions.iter().any(|region| {
            region.kind == RegionKind::Usable && aligned_frame_start(region).is_some()
        }) {
            return Err(FramePoolError::NoUsableFrames);
        }

        Ok(Self {
            domain,
            regions,
            slots: [FrameSlot::EMPTY; N],
            next_region: 0,
            next_address: 0,
            cursor_initialized: false,
        })
    }

    pub fn allocate(&mut self) -> Result<FrameGrant, FramePoolError> {
        if let Some(slot_index) = self
            .slots
            .iter()
            .position(|slot| slot.state == SlotState::Free)
        {
            return self.activate_slot(slot_index);
        }

        let Some(slot_index) = self
            .slots
            .iter()
            .position(|slot| slot.state == SlotState::Empty)
        else {
            return Err(FramePoolError::TrackingCapacityExceeded);
        };
        let start = self.next_fresh_frame()?;
        self.slots[slot_index].start = start;
        self.activate_slot(slot_index)
    }

    /// Revoke a grant and make the frame available for later reuse.
    pub fn release(&mut self, grant: &FrameGrant) -> Result<(), FramePoolError> {
        if grant.domain != self.domain {
            return Err(FramePoolError::ForeignGrant);
        }
        let Some(slot) = self.slots.get_mut(grant.slot) else {
            return Err(FramePoolError::StaleGrant);
        };
        if slot.state != SlotState::Allocated
            || slot.generation != grant.generation
            || slot.start != grant.start
        {
            return Err(FramePoolError::StaleGrant);
        }
        slot.state = SlotState::Free;
        Ok(())
    }

    fn activate_slot(&mut self, slot_index: usize) -> Result<FrameGrant, FramePoolError> {
        let slot = &mut self.slots[slot_index];
        let generation = slot
            .generation
            .checked_add(1)
            .ok_or(FramePoolError::GenerationExhausted)?;
        slot.generation = generation;
        slot.state = SlotState::Allocated;
        Ok(FrameGrant {
            domain: self.domain,
            slot: slot_index,
            generation,
            start: slot.start,
        })
    }

    fn next_fresh_frame(&mut self) -> Result<u64, FramePoolError> {
        loop {
            let Some(region) = self.regions.get(self.next_region) else {
                return Err(FramePoolError::Exhausted);
            };
            if region.kind != RegionKind::Usable {
                self.next_region += 1;
                self.cursor_initialized = false;
                continue;
            }
            if !self.cursor_initialized {
                let Some(start) = aligned_frame_start(region) else {
                    self.next_region += 1;
                    continue;
                };
                self.next_address = start;
                self.cursor_initialized = true;
            }

            let region_end = region.start + region.length;
            let Some(frame_end) = self.next_address.checked_add(FRAME_SIZE) else {
                self.next_region += 1;
                self.cursor_initialized = false;
                continue;
            };
            if frame_end <= region_end {
                let frame_start = self.next_address;
                self.next_address = frame_end;
                return Ok(frame_start);
            }
            self.next_region += 1;
            self.cursor_initialized = false;
        }
    }
}

fn aligned_frame_start(region: &MemoryRegion) -> Option<u64> {
    let start = region.start.checked_add(FRAME_SIZE - 1)? & !(FRAME_SIZE - 1);
    let end = region.start.checked_add(region.length)?;
    (start.checked_add(FRAME_SIZE)? <= end).then_some(start)
}

fn validate_regions(regions: &[MemoryRegion]) -> Result<(), FramePoolError> {
    if regions.is_empty() {
        return Err(FramePoolError::EmptyMemoryMap);
    }
    for (index, region) in regions.iter().enumerate() {
        let end = region
            .start
            .checked_add(region.length)
            .ok_or(FramePoolError::InvalidMemoryRegion)?;
        if region.length == 0 {
            return Err(FramePoolError::InvalidMemoryRegion);
        }
        for other in &regions[index + 1..] {
            let other_end = other
                .start
                .checked_add(other.length)
                .ok_or(FramePoolError::InvalidMemoryRegion)?;
            if other.length == 0 {
                return Err(FramePoolError::InvalidMemoryRegion);
            }
            if region.start < other_end && other.start < end {
                return Err(FramePoolError::OverlappingMemoryRegions);
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    static REGIONS: [MemoryRegion; 3] = [
        MemoryRegion {
            start: 0x1003,
            length: 0x3000,
            kind: RegionKind::Usable,
        },
        MemoryRegion {
            start: 0x5000,
            length: 0x1000,
            kind: RegionKind::Reserved,
        },
        MemoryRegion {
            start: 0x6000,
            length: 0x2000,
            kind: RegionKind::Usable,
        },
    ];

    #[test]
    fn allocates_only_aligned_usable_frames_and_reuses_revoked_grants() {
        let mut pool = FramePool::<4>::new(ResourceDomainId::new(1), &REGIONS).unwrap();
        let first = pool.allocate().unwrap();
        let second = pool.allocate().unwrap();
        assert_eq!(first.start(), 0x2000);
        assert_eq!(first.length(), FRAME_SIZE);
        assert_eq!(second.start(), 0x3000);
        pool.release(&first).unwrap();
        let replacement = pool.allocate().unwrap();
        assert_eq!(replacement.start(), first.start());
        assert_ne!(replacement, first);
        assert_eq!(pool.release(&first), Err(FramePoolError::StaleGrant));
    }

    #[test]
    fn refuses_foreign_grants_and_exhausted_capacity() {
        let mut pool = FramePool::<1>::new(ResourceDomainId::new(1), &REGIONS).unwrap();
        let grant = pool.allocate().unwrap();
        assert_eq!(
            pool.allocate(),
            Err(FramePoolError::TrackingCapacityExceeded)
        );
        let mut other = FramePool::<1>::new(ResourceDomainId::new(2), &REGIONS).unwrap();
        assert_eq!(other.release(&grant), Err(FramePoolError::ForeignGrant));
    }

    #[test]
    fn rejects_overlapping_memory_map_entries() {
        let regions = [
            MemoryRegion {
                start: 0x1000,
                length: 0x2000,
                kind: RegionKind::Usable,
            },
            MemoryRegion {
                start: 0x2000,
                length: 0x1000,
                kind: RegionKind::Reserved,
            },
        ];
        assert_eq!(
            FramePool::<2>::new(ResourceDomainId::new(1), &regions).err(),
            Some(FramePoolError::OverlappingMemoryRegions)
        );
    }
}
