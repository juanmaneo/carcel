use minivm::{FRAME_SIZE, FramePool, FramePoolError, MemoryRegion, RegionKind, ResourceDomainId};

static MIXED_REGIONS: [MemoryRegion; 3] = [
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
static EMPTY_REGIONS: [MemoryRegion; 0] = [];
static ZERO_LENGTH_REGION: [MemoryRegion; 1] = [MemoryRegion {
    start: 0x1000,
    length: 0,
    kind: RegionKind::Usable,
}];
static OVERFLOWING_REGION: [MemoryRegion; 1] = [MemoryRegion {
    start: u64::MAX,
    length: 1,
    kind: RegionKind::Usable,
}];
static ZERO_LENGTH_FOLLOWING_REGION: [MemoryRegion; 2] = [
    MemoryRegion {
        start: 0x1000,
        length: FRAME_SIZE,
        kind: RegionKind::Usable,
    },
    MemoryRegion {
        start: 0x3000,
        length: 0,
        kind: RegionKind::Reserved,
    },
];
static OVERFLOWING_FOLLOWING_REGION: [MemoryRegion; 2] = [
    MemoryRegion {
        start: 0x1000,
        length: FRAME_SIZE,
        kind: RegionKind::Usable,
    },
    MemoryRegion {
        start: u64::MAX,
        length: 1,
        kind: RegionKind::Reserved,
    },
];
static OVERLAPPING_REGIONS: [MemoryRegion; 2] = [
    MemoryRegion {
        start: 0x1000,
        length: 0x2000,
        kind: RegionKind::Usable,
    },
    MemoryRegion {
        start: 0x2000,
        length: FRAME_SIZE,
        kind: RegionKind::Reserved,
    },
];
static RESERVED_REGIONS: [MemoryRegion; 1] = [MemoryRegion {
    start: 0x1000,
    length: FRAME_SIZE,
    kind: RegionKind::Reserved,
}];
static TOO_SMALL_REGION: [MemoryRegion; 1] = [MemoryRegion {
    start: 0x1000,
    length: FRAME_SIZE - 1,
    kind: RegionKind::Usable,
}];
static UNALIGNED_TOO_SMALL_REGION: [MemoryRegion; 1] = [MemoryRegion {
    start: 0x1001,
    length: FRAME_SIZE,
    kind: RegionKind::Usable,
}];
static ALIGNMENT_OVERFLOW_REGION: [MemoryRegion; 1] = [MemoryRegion {
    start: u64::MAX - 1,
    length: 1,
    kind: RegionKind::Usable,
}];
static FRAME_END_OVERFLOW_REGION: [MemoryRegion; 1] = [MemoryRegion {
    start: u64::MAX - 5000,
    length: 3000,
    kind: RegionKind::Usable,
}];
static MULTIPLE_USABLE_FRAMES: [MemoryRegion; 1] = [MemoryRegion {
    start: 0x1000,
    length: FRAME_SIZE * 2,
    kind: RegionKind::Usable,
}];
static SKIP_TOO_SMALL_REGION: [MemoryRegion; 3] = [
    MemoryRegion {
        start: 0x1000,
        length: FRAME_SIZE,
        kind: RegionKind::Usable,
    },
    MemoryRegion {
        start: 0x3000,
        length: FRAME_SIZE - 1,
        kind: RegionKind::Usable,
    },
    MemoryRegion {
        start: 0x5000,
        length: FRAME_SIZE,
        kind: RegionKind::Usable,
    },
];

#[test]
fn rejects_empty_memory_maps() {
    assert_eq!(
        FramePool::<1>::new(ResourceDomainId::new(1), &EMPTY_REGIONS).err(),
        Some(FramePoolError::EmptyMemoryMap),
        "an empty memory map should be rejected"
    );
}

#[test]
fn rejects_invalid_memory_regions() {
    assert_eq!(
        FramePool::<1>::new(ResourceDomainId::new(1), &ZERO_LENGTH_REGION).err(),
        Some(FramePoolError::InvalidMemoryRegion),
        "a zero-length region should be rejected"
    );
    assert_eq!(
        FramePool::<1>::new(ResourceDomainId::new(1), &OVERFLOWING_REGION).err(),
        Some(FramePoolError::InvalidMemoryRegion),
        "a region whose end overflows should be rejected"
    );
    assert_eq!(
        FramePool::<1>::new(ResourceDomainId::new(1), &ZERO_LENGTH_FOLLOWING_REGION).err(),
        Some(FramePoolError::InvalidMemoryRegion),
        "a following zero-length region should be rejected"
    );
    assert_eq!(
        FramePool::<1>::new(ResourceDomainId::new(1), &OVERFLOWING_FOLLOWING_REGION).err(),
        Some(FramePoolError::InvalidMemoryRegion),
        "a following region whose end overflows should be rejected"
    );
}

#[test]
fn rejects_overlapping_memory_regions() {
    assert_eq!(
        FramePool::<1>::new(ResourceDomainId::new(1), &OVERLAPPING_REGIONS).err(),
        Some(FramePoolError::OverlappingMemoryRegions),
        "overlapping usable and reserved regions should be rejected"
    );
}

#[test]
fn rejects_maps_without_an_aligned_usable_frame() {
    assert_eq!(
        FramePool::<1>::new(ResourceDomainId::new(1), &RESERVED_REGIONS).err(),
        Some(FramePoolError::NoUsableFrames),
        "a map containing only reserved memory should not create a frame pool"
    );
    assert_eq!(
        FramePool::<1>::new(ResourceDomainId::new(1), &TOO_SMALL_REGION).err(),
        Some(FramePoolError::NoUsableFrames),
        "a usable region smaller than one frame should not create a frame pool"
    );
    assert_eq!(
        FramePool::<1>::new(ResourceDomainId::new(1), &UNALIGNED_TOO_SMALL_REGION).err(),
        Some(FramePoolError::NoUsableFrames),
        "alignment padding that leaves less than one frame should be rejected"
    );
    assert_eq!(
        FramePool::<1>::new(ResourceDomainId::new(1), &ALIGNMENT_OVERFLOW_REGION).err(),
        Some(FramePoolError::NoUsableFrames),
        "a region whose aligned start overflows should contain no usable frame"
    );
    assert_eq!(
        FramePool::<1>::new(ResourceDomainId::new(1), &FRAME_END_OVERFLOW_REGION).err(),
        Some(FramePoolError::NoUsableFrames),
        "a frame whose aligned end overflows should not be considered usable"
    );
}

#[test]
fn allocates_aligned_frames_from_usable_regions_and_skips_reserved_memory() {
    let mut pool = FramePool::<3>::new(ResourceDomainId::new(7), &MIXED_REGIONS)
        .expect("valid mixed memory regions should create a frame pool");

    let first = pool
        .allocate()
        .expect("the first aligned usable frame should be allocated");
    let second = pool
        .allocate()
        .expect("the second aligned usable frame should be allocated");
    let third = pool
        .allocate()
        .expect("the next usable region should supply a frame after reserved memory");

    assert_eq!(
        first.start(),
        0x2000,
        "unaligned region start should round up"
    );
    assert_eq!(first.length(), FRAME_SIZE, "grants should span one frame");
    assert_eq!(second.start(), 0x3000, "frames should advance by one frame");
    assert_eq!(
        third.start(),
        0x6000,
        "reserved frames should never be granted"
    );
}

#[test]
fn skips_later_usable_regions_that_cannot_fit_an_aligned_frame() {
    let mut pool = FramePool::<2>::new(ResourceDomainId::new(8), &SKIP_TOO_SMALL_REGION)
        .expect("the map should be valid because later memory contains a frame");
    let first = pool
        .allocate()
        .expect("the first usable region should supply one frame");
    let next = pool
        .allocate()
        .expect("allocation should continue to the usable region after the undersized one");

    assert_eq!(
        first.start(),
        0x1000,
        "the first region should be allocated first"
    );
    assert_eq!(
        next.start(),
        0x5000,
        "the undersized region should be skipped"
    );
}

#[test]
fn reuses_released_frames_with_a_fresh_grant_generation() {
    let mut pool = FramePool::<2>::new(ResourceDomainId::new(3), &MIXED_REGIONS)
        .expect("valid memory regions should create a frame pool");
    let first = pool
        .allocate()
        .expect("the first frame should be allocated");

    pool.release(&first)
        .expect("an active grant should be releasable");
    let replacement = pool
        .allocate()
        .expect("a released frame should be reusable");

    assert_eq!(
        replacement.start(),
        first.start(),
        "the released frame should be reused"
    );
    assert_ne!(
        replacement, first,
        "reuse should issue a distinct generation-tagged grant"
    );
    assert_eq!(
        pool.release(&first),
        Err(FramePoolError::StaleGrant),
        "the previous generation should no longer be releasable"
    );
}

#[test]
fn rejects_foreign_grants_and_reports_exhaustion_distinctly() {
    let mut pool = FramePool::<1>::new(ResourceDomainId::new(1), &MIXED_REGIONS)
        .expect("valid memory regions should create the first pool");
    let grant = pool
        .allocate()
        .expect("the first pool should allocate its available tracking slot");
    assert_eq!(
        pool.allocate(),
        Err(FramePoolError::TrackingCapacityExceeded),
        "an allocated tracking slot should not be silently reused"
    );

    let mut other_pool = FramePool::<1>::new(ResourceDomainId::new(2), &MIXED_REGIONS)
        .expect("valid memory regions should create the second pool");
    assert_eq!(
        other_pool.release(&grant),
        Err(FramePoolError::ForeignGrant),
        "a grant should only be releasable by its originating domain"
    );
}

#[test]
fn reports_physical_exhaustion_after_released_slots_are_used() {
    let mut pool = FramePool::<3>::new(ResourceDomainId::new(4), &MULTIPLE_USABLE_FRAMES)
        .expect("two usable frames and three tracking slots should create a pool");
    let first = pool
        .allocate()
        .expect("the first usable frame should be allocated");
    let second = pool
        .allocate()
        .expect("the second usable frame should be allocated");
    assert_eq!(
        first.start(),
        0x1000,
        "the first allocation should use the first physical frame"
    );
    assert_eq!(
        second.start(),
        0x2000,
        "the second allocation should use the second physical frame"
    );
    pool.release(&first)
        .expect("the first grant should be releasable");
    pool.allocate()
        .expect("the released slot should be reused before fresh memory is requested");

    assert_eq!(
        pool.allocate(),
        Err(FramePoolError::Exhausted),
        "the pool should report physical exhaustion once all fresh frames are consumed"
    );
}

#[test]
fn zero_tracking_capacity_is_reported_without_allocating_frames() {
    let mut pool = FramePool::<0>::new(ResourceDomainId::new(9), &MULTIPLE_USABLE_FRAMES)
        .expect("usable memory should create a pool even with zero tracking slots");

    assert_eq!(
        pool.allocate(),
        Err(FramePoolError::TrackingCapacityExceeded),
        "a zero-capacity pool should reject allocations explicitly"
    );
}

#[test]
fn released_capacity_does_not_hide_physical_exhaustion() {
    let one_frame = [MemoryRegion {
        start: 0x1000,
        length: FRAME_SIZE,
        kind: RegionKind::Usable,
    }];
    let mut pool = FramePool::<2>::new(ResourceDomainId::new(10), &one_frame)
        .expect("one aligned usable frame should create a pool");

    let grant = pool
        .allocate()
        .expect("the only physical frame should be allocated");
    pool.release(&grant)
        .expect("the active grant should be returned to the pool");
    let reused = pool
        .allocate()
        .expect("a released tracking slot should be reusable");

    assert_eq!(reused.start(), grant.start());
    assert_ne!(reused, grant, "reuse should issue a fresh generation");
    assert_eq!(
        pool.allocate(),
        Err(FramePoolError::Exhausted),
        "an available tracking slot cannot provide another physical frame"
    );
}

#[test]
fn grant_from_a_larger_pool_is_stale_in_a_smaller_pool_with_the_same_domain() {
    let mut large = FramePool::<2>::new(ResourceDomainId::new(5), &MULTIPLE_USABLE_FRAMES)
        .expect("two usable frames should create the larger pool");
    let _first = large
        .allocate()
        .expect("the first frame should be allocated from the larger pool");
    let second_slot = large
        .allocate()
        .expect("the second frame should occupy slot one of the larger pool");

    let mut small = FramePool::<1>::new(ResourceDomainId::new(5), &MULTIPLE_USABLE_FRAMES)
        .expect("the smaller pool should be created with the same domain ID");
    assert_eq!(
        small.release(&second_slot),
        Err(FramePoolError::StaleGrant),
        "a grant whose slot does not exist in this pool must fail closed"
    );
}

#[test]
fn allocation_stops_before_a_frame_whose_end_overflows() {
    let top_region = [MemoryRegion {
        start: 0xFFFF_FFFF_FFFF_0000,
        length: 0xFFFF,
        kind: RegionKind::Usable,
    }];
    let mut pool = FramePool::<16>::new(ResourceDomainId::new(6), &top_region)
        .expect("a region ending at u64::MAX should contain aligned frames");

    for _ in 0..15 {
        pool.allocate()
            .expect("frames below the top frame should fit");
    }
    assert_eq!(
        pool.allocate(),
        Err(FramePoolError::Exhausted),
        "the frame whose end would exceed u64::MAX must not be granted"
    );
}

#[test]
fn repeated_reuse_never_revalidates_an_earlier_grant() {
    let mut pool = FramePool::<1>::new(ResourceDomainId::new(11), &MIXED_REGIONS)
        .expect("valid memory regions should create a frame pool");
    let mut retired = Vec::new();
    for _ in 0..8 {
        let grant = pool
            .allocate()
            .expect("the single tracking slot should be reusable after release");
        for old in &retired {
            assert_eq!(
                pool.release(old),
                Err(FramePoolError::StaleGrant),
                "an earlier generation of the reused slot must not be releasable"
            );
        }
        pool.release(&grant)
            .expect("the current grant should be releasable");
        retired.push(grant);
    }
}
