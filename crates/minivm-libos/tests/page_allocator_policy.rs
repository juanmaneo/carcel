use minivm::{FramePool, MemoryRegion, RegionKind, ResourceDomainId};
use minivm_libos::{PageAllocator, PageError};

static MEMORY: [MemoryRegion; 1] = [MemoryRegion {
    start: 0x1000,
    length: 0x8000,
    kind: RegionKind::Usable,
}];

fn allocator<const N: usize>(
    allocator_id: u64,
    domain_id: u64,
    quota: usize,
) -> PageAllocator<FramePool<'static, N>, N> {
    let provider = FramePool::new(ResourceDomainId::new(domain_id), &MEMORY)
        .expect("valid memory should provide at least one frame");
    PageAllocator::new(allocator_id, quota, provider)
}

#[test]
fn applies_quota_and_returns_frames_to_the_exokernel() {
    let mut page_allocator = allocator::<4>(7, 3, 1);
    let page = page_allocator
        .allocate()
        .expect("a page should be allocated below quota");

    assert_eq!(
        page_allocator.frame_start(page),
        Ok(0x1000),
        "the page should expose its granted frame address"
    );
    assert_eq!(
        page_allocator.live_pages(),
        1,
        "a successful allocation should consume one quota unit"
    );
    assert_eq!(
        page_allocator.allocate(),
        Err(PageError::QuotaExceeded),
        "the configured page quota should reject another allocation"
    );

    page_allocator
        .release(page)
        .expect("a live page should return its frame to the provider");
    assert_eq!(
        page_allocator.live_pages(),
        0,
        "a successful release should return the quota unit"
    );
    assert_eq!(
        page_allocator.frame_start(page),
        Err(PageError::InvalidPageId),
        "a released page ID should no longer refer to a live page"
    );

    let reused = page_allocator
        .allocate()
        .expect("released capacity should allow a later allocation");
    assert_eq!(
        page_allocator.frame_start(reused),
        Ok(0x1000),
        "the provider should reuse the released frame"
    );
    assert_ne!(
        reused, page,
        "reusing a page slot should issue a fresh generation"
    );
}

#[test]
fn rejects_page_ids_from_another_allocator_instance() {
    let mut source = allocator::<2>(7, 3, 2);
    let mut other = allocator::<2>(8, 4, 2);
    let page = source
        .allocate()
        .expect("the source allocator should issue a page ID");

    assert_eq!(
        other.release(page),
        Err(PageError::InvalidPageId),
        "a page ID should not be accepted by another allocator instance"
    );
}
