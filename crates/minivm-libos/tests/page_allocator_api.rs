use minivm::{FrameGrant, FramePool, FramePoolError, MemoryRegion, RegionKind, ResourceDomainId};
use minivm_libos::{FrameProvider, PageAllocator, PageError};

struct TestProvider<const N: usize> {
    pool: FramePool<'static, N>,
    marker: u8,
}

impl<const N: usize> FrameProvider for TestProvider<N> {
    type Error = FramePoolError;

    fn acquire_frame(&mut self) -> Result<FrameGrant, Self::Error> {
        self.pool.allocate()
    }

    fn release_frame(&mut self, grant: &FrameGrant) -> Result<(), Self::Error> {
        self.pool.release(grant)
    }
}

static MEMORY: [MemoryRegion; 1] = [MemoryRegion {
    start: 0x1000,
    length: 0x4000,
    kind: RegionKind::Usable,
}];

fn make_allocator<const N: usize>(
    allocator_id: u64,
    domain_id: u64,
    marker: u8,
) -> PageAllocator<TestProvider<N>, N> {
    let pool = FramePool::new(ResourceDomainId::new(domain_id), &MEMORY)
        .expect("test memory should provide usable frames");
    PageAllocator::new(allocator_id, N, TestProvider { pool, marker })
}

#[test]
fn provider_accessors_preserve_the_owned_provider() {
    let allocator = make_allocator::<1>(11, 101, 7);
    assert_eq!(
        allocator.provider().marker,
        7,
        "provider should borrow the configured frame source"
    );

    let provider = allocator.into_provider();
    assert_eq!(
        provider.marker, 7,
        "consuming the allocator should return its configured frame source"
    );
}

#[test]
fn distinct_allocator_ids_reject_foreign_page_handles() {
    let mut source = make_allocator::<1>(21, 201, 1);
    let mut destination = make_allocator::<1>(22, 202, 2);
    let page = source
        .allocate()
        .expect("the source allocator should issue a page ID");

    assert_eq!(
        destination.frame_start(page),
        Err(PageError::InvalidPageId),
        "another allocator should not expose a foreign page's frame"
    );
    assert_eq!(
        destination.release(page),
        Err(PageError::InvalidPageId),
        "another allocator should not release a foreign page ID"
    );
}

#[test]
fn exhausted_tracking_capacity_is_reported_as_quota_exceeded() {
    let mut allocator = make_allocator::<1>(41, 401, 1);
    allocator
        .allocate()
        .expect("the allocator should issue the only tracked page");

    assert_eq!(
        allocator.allocate(),
        Err(PageError::QuotaExceeded),
        "exhausted fixed tracking capacity should use the bounded quota error"
    );
}

#[test]
fn out_of_range_page_slots_are_rejected() {
    let mut source = make_allocator::<2>(31, 301, 1);
    let _first_page = source
        .allocate()
        .expect("the source allocator should issue its first page");
    let second_page = source
        .allocate()
        .expect("the source allocator should issue its second page");
    let destination = make_allocator::<1>(31, 302, 2);

    assert_eq!(
        destination.frame_start(second_page),
        Err(PageError::InvalidPageId),
        "a page slot outside the destination's tracking table should be rejected"
    );
}
