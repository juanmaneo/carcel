use minivm::{FrameGrant, FramePool, FramePoolError, MemoryRegion, RegionKind, ResourceDomainId};
use minivm_libos::{FrameProvider, PageAllocator, PageError};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ProviderError {
    Acquire,
    Release,
    FramePool(FramePoolError),
}

struct TestProvider<const N: usize> {
    pool: FramePool<'static, N>,
    fail_acquire: bool,
    fail_release: bool,
}

impl<const N: usize> FrameProvider for TestProvider<N> {
    type Error = ProviderError;

    fn acquire_frame(&mut self) -> Result<FrameGrant, Self::Error> {
        if self.fail_acquire {
            return Err(ProviderError::Acquire);
        }
        self.pool.allocate().map_err(ProviderError::FramePool)
    }

    fn release_frame(&mut self, grant: &FrameGrant) -> Result<(), Self::Error> {
        if self.fail_release {
            return Err(ProviderError::Release);
        }
        self.pool.release(grant).map_err(ProviderError::FramePool)
    }
}

static MEMORY: [MemoryRegion; 1] = [MemoryRegion {
    start: 0x1000,
    length: 0x2000,
    kind: RegionKind::Usable,
}];

fn make_allocator(
    allocator_id: u64,
    fail_acquire: bool,
    fail_release: bool,
) -> PageAllocator<TestProvider<1>, 1> {
    let pool = FramePool::new(ResourceDomainId::new(9), &MEMORY)
        .expect("test memory should provide at least one frame");
    PageAllocator::new(
        allocator_id,
        1,
        TestProvider {
            pool,
            fail_acquire,
            fail_release,
        },
    )
}

#[test]
fn failed_frame_acquisition_does_not_charge_the_page_quota() {
    let mut allocator = make_allocator(23, true, false);

    assert_eq!(
        allocator.allocate(),
        Err(PageError::Provider(ProviderError::Acquire)),
        "frame acquisition failure should reach the caller"
    );
    assert_eq!(
        allocator.live_pages(),
        0,
        "a failed acquisition must not consume a quota slot"
    );
}

#[test]
fn failed_frame_release_keeps_the_page_live() {
    let mut allocator = make_allocator(23, false, true);
    let page = allocator
        .allocate()
        .expect("the provider should grant a frame before release is tested");

    assert_eq!(
        allocator.release(page),
        Err(PageError::Provider(ProviderError::Release)),
        "frame release failure should reach the caller"
    );
    assert_eq!(
        allocator.live_pages(),
        1,
        "a failed release must not free the page quota"
    );
    assert_eq!(
        allocator.frame_start(page),
        Ok(0x1000),
        "a page remains usable while its frame release fails"
    );
}

#[test]
fn reused_page_id_cannot_access_a_new_generation() {
    let mut allocator = make_allocator(23, false, false);
    let old_page = allocator
        .allocate()
        .expect("the provider should grant the initial page");
    allocator
        .release(old_page)
        .expect("the provider should release the initial page");
    let new_page = allocator
        .allocate()
        .expect("the released frame should be reusable");

    assert_ne!(
        new_page, old_page,
        "reusing a slot should issue a distinct generation"
    );
    assert_eq!(
        allocator.frame_start(old_page),
        Err(PageError::InvalidPageId),
        "an old generation must not access the newly allocated page"
    );
}

#[test]
fn releasing_an_already_released_page_is_rejected() {
    let mut allocator = make_allocator(23, false, false);
    let page = allocator
        .allocate()
        .expect("the provider should grant the page");
    allocator
        .release(page)
        .expect("the provider should release the page");

    assert_eq!(
        allocator.release(page),
        Err(PageError::InvalidPageId),
        "a released page must not be releasable a second time"
    );
    assert_eq!(
        allocator.live_pages(),
        0,
        "a rejected double release must not change the page quota"
    );
}

#[test]
fn repeated_reuse_never_revalidates_an_earlier_page() {
    let mut allocator = make_allocator(23, false, false);
    let mut retired = Vec::new();
    for _ in 0..8 {
        let page = allocator
            .allocate()
            .expect("the released page slot should be reusable");
        for old in &retired {
            assert_eq!(
                allocator.frame_start(*old),
                Err(PageError::InvalidPageId),
                "an earlier generation of the reused slot must not access a frame"
            );
            assert_eq!(
                allocator.release(*old),
                Err(PageError::InvalidPageId),
                "an earlier generation of the reused slot must not be releasable"
            );
        }
        allocator
            .release(page)
            .expect("the current page should be releasable");
        retired.push(page);
    }
}
