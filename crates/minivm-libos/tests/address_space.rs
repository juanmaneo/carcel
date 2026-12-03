use minivm::{FramePool, MemoryRegion, RegionKind, ResourceDomainId};
use minivm_libos::{
    AddressSpace, AddressSpaceError, MappingPermissions, MemoryAccess, PageAllocator, VirtualPage,
};

static MEMORY: [MemoryRegion; 1] = [MemoryRegion {
    start: 0x1000,
    length: 0x4000,
    kind: RegionKind::Usable,
}];

fn allocated_pages() -> (
    PageAllocator<FramePool<'static, 3>, 3>,
    minivm_libos::PageId,
    minivm_libos::PageId,
    minivm_libos::PageId,
) {
    let pool = FramePool::<3>::new(ResourceDomainId::new(41), &MEMORY)
        .expect("test memory should provide frames");
    let mut allocator = PageAllocator::<_, 3>::new(41, 3, pool);
    let first_page = allocator
        .allocate()
        .expect("the first exokernel frame should be allocated");
    let second_page = allocator
        .allocate()
        .expect("the second exokernel frame should be allocated");
    let third_page = allocator
        .allocate()
        .expect("the third exokernel frame should be allocated");
    (allocator, first_page, second_page, third_page)
}

#[test]
fn virtual_pages_require_frame_alignment() {
    assert_eq!(
        VirtualPage::new(0x4001),
        Err(AddressSpaceError::UnalignedAddress),
        "an unaligned virtual address must not identify a page"
    );
    assert_eq!(
        VirtualPage::new(0x4000)
            .expect("an aligned virtual address should identify a page")
            .address(),
        0x4000,
        "the page should preserve its aligned virtual address"
    );
}

#[test]
fn address_space_mapping_iterator_tracks_live_slots_after_unmap() {
    let (allocator, first_page, second_page, _) = allocated_pages();
    let first_virtual_page = VirtualPage::new(0x4000).expect("first page address is aligned");
    let second_virtual_page = VirtualPage::new(0x5000).expect("second page address is aligned");
    let mut address_space = AddressSpace::<2>::new();

    assert_eq!(address_space.mappings().count(), 0);
    address_space
        .map(
            &allocator,
            first_virtual_page,
            first_page,
            MappingPermissions::ReadOnly,
        )
        .expect("first mapping should be accepted");
    address_space
        .map(
            &allocator,
            second_virtual_page,
            second_page,
            MappingPermissions::ReadWrite,
        )
        .expect("second mapping should be accepted");
    let expected_mapping = address_space
        .mapping(second_virtual_page)
        .expect("second mapping should be retrievable");
    assert_eq!(address_space.mappings().count(), 2);

    address_space
        .unmap(first_virtual_page)
        .expect("first mapping should be removable");
    let mut current_mappings = address_space.mappings();
    assert_eq!(current_mappings.next(), Some(expected_mapping));
    assert_eq!(current_mappings.next(), None);
}

#[test]
fn mappings_enforce_access_permissions_and_preserve_metadata() {
    let (allocator, read_only_page, read_write_page, read_execute_page) = allocated_pages();
    let read_only_virtual_page =
        VirtualPage::new(0x4000).expect("the read-only page should be aligned");
    let read_write_virtual_page =
        VirtualPage::new(0x5000).expect("the read-write page should be aligned");
    let read_execute_virtual_page =
        VirtualPage::new(0x6000).expect("the read-execute page should be aligned");
    let mut address_space = AddressSpace::<3>::new();
    address_space
        .map(
            &allocator,
            read_only_virtual_page,
            read_only_page,
            MappingPermissions::ReadOnly,
        )
        .expect("an unused read-only virtual page should accept a mapping");
    address_space
        .map(
            &allocator,
            read_write_virtual_page,
            read_write_page,
            MappingPermissions::ReadWrite,
        )
        .expect("an unused read-write virtual page should accept a mapping");
    address_space
        .map(
            &allocator,
            read_execute_virtual_page,
            read_execute_page,
            MappingPermissions::ReadExecute,
        )
        .expect("an unused executable virtual page should accept a mapping");

    assert_eq!(
        address_space.len(),
        3,
        "each successful mapping should increase the page count"
    );
    assert!(
        !address_space.is_empty(),
        "a populated address space must report that it is not empty"
    );
    let executable_mapping = address_space
        .mapping(read_execute_virtual_page)
        .expect("the mapped virtual page should expose its metadata");
    assert_eq!(
        executable_mapping.virtual_page(),
        read_execute_virtual_page,
        "mapping lookup should preserve the virtual page"
    );
    assert_eq!(
        executable_mapping.page_id(),
        read_execute_page,
        "mapping lookup should preserve the backing grant"
    );
    assert_eq!(
        executable_mapping.permissions(),
        MappingPermissions::ReadExecute,
        "mapping lookup should preserve its access mode"
    );
    assert_eq!(
        address_space.page_for(read_only_virtual_page, MemoryAccess::Read),
        Ok(read_only_page),
        "a read-only mapping should permit reads"
    );
    assert_eq!(
        address_space.page_for(read_only_virtual_page, MemoryAccess::Write),
        Err(AddressSpaceError::PermissionDenied),
        "a read-only mapping should deny writes"
    );
    assert_eq!(
        address_space.page_for(read_only_virtual_page, MemoryAccess::Execute),
        Err(AddressSpaceError::PermissionDenied),
        "a read-only mapping should deny execution"
    );
    assert_eq!(
        address_space.page_for(read_write_virtual_page, MemoryAccess::Read),
        Ok(read_write_page),
        "a writable mapping should permit reads"
    );
    assert_eq!(
        address_space.page_for(read_write_virtual_page, MemoryAccess::Write),
        Ok(read_write_page),
        "a writable mapping should permit writes"
    );
    assert_eq!(
        address_space.page_for(read_write_virtual_page, MemoryAccess::Execute),
        Err(AddressSpaceError::PermissionDenied),
        "a writable mapping should deny execution to preserve W^X"
    );
    assert_eq!(
        address_space.page_for(read_execute_virtual_page, MemoryAccess::Read),
        Ok(read_execute_page),
        "an executable mapping should permit reads"
    );
    assert_eq!(
        address_space.page_for(read_execute_virtual_page, MemoryAccess::Execute),
        Ok(read_execute_page),
        "an executable mapping should permit execution"
    );
    assert_eq!(
        address_space.page_for(read_execute_virtual_page, MemoryAccess::Write),
        Err(AddressSpaceError::PermissionDenied),
        "an executable mapping should deny writes to preserve W^X"
    );
    let unmapped_virtual_page =
        VirtualPage::new(0x7000).expect("an unmapped virtual page should still be aligned");
    assert_eq!(
        address_space.page_for(unmapped_virtual_page, MemoryAccess::Read),
        Err(AddressSpaceError::NotMapped),
        "access lookup must reject a page absent from a populated address space"
    );
}

#[test]
fn protection_changes_permissions_without_violating_wx_or_mutating_missing_pages() {
    let (allocator, page_id, _, _) = allocated_pages();
    let virtual_page = VirtualPage::new(0x4000).expect("the virtual page should be aligned");
    let absent_virtual_page =
        VirtualPage::new(0x5000).expect("the absent virtual page should be aligned");
    let mut address_space = AddressSpace::<2>::new();
    address_space
        .map(
            &allocator,
            virtual_page,
            page_id,
            MappingPermissions::ReadWrite,
        )
        .expect("the initial writable mapping should fit");

    assert_eq!(
        address_space.protect(virtual_page, MappingPermissions::ReadExecute),
        Ok(MappingPermissions::ReadWrite),
        "protection changes should report the mapping's previous access mode"
    );
    assert_eq!(
        address_space.page_for(virtual_page, MemoryAccess::Write),
        Err(AddressSpaceError::PermissionDenied),
        "a read-execute mapping must deny writes"
    );
    assert_eq!(
        address_space.page_for(virtual_page, MemoryAccess::Execute),
        Ok(page_id),
        "a read-execute mapping should permit execution"
    );
    assert_eq!(
        address_space.protect(absent_virtual_page, MappingPermissions::ReadOnly),
        Err(AddressSpaceError::NotMapped),
        "protection must reject an absent virtual page"
    );
    assert_eq!(
        address_space
            .mapping(virtual_page)
            .map(|mapping| mapping.permissions()),
        Ok(MappingPermissions::ReadExecute),
        "a failed protection change must leave existing mappings unchanged"
    );
}

#[test]
fn mapping_rejects_write_execute_aliases_of_one_page_grant() {
    let (allocator, page_id, _, _) = allocated_pages();
    let writable_virtual_page = VirtualPage::new(0x4000).expect("the first page should be aligned");
    let executable_virtual_page =
        VirtualPage::new(0x5000).expect("the second page should be aligned");
    let read_only_virtual_page =
        VirtualPage::new(0x6000).expect("the third page should be aligned");
    let mut address_space = AddressSpace::<3>::new();
    address_space
        .map(
            &allocator,
            writable_virtual_page,
            page_id,
            MappingPermissions::ReadWrite,
        )
        .expect("the first mapping of the grant should fit");

    assert_eq!(
        address_space.map(
            &allocator,
            executable_virtual_page,
            page_id,
            MappingPermissions::ReadExecute
        ),
        Err(AddressSpaceError::WriteExecuteAlias),
        "one grant must not be writable through one alias and executable through another"
    );
    address_space
        .map(
            &allocator,
            read_only_virtual_page,
            page_id,
            MappingPermissions::ReadOnly,
        )
        .expect("a read-only alias does not combine writable and executable access");

    let mut executable_address_space = AddressSpace::<2>::new();
    executable_address_space
        .map(
            &allocator,
            executable_virtual_page,
            page_id,
            MappingPermissions::ReadExecute,
        )
        .expect("an executable mapping should fit in a separate address space");
    assert_eq!(
        executable_address_space.map(
            &allocator,
            writable_virtual_page,
            page_id,
            MappingPermissions::ReadWrite
        ),
        Err(AddressSpaceError::WriteExecuteAlias),
        "one grant must not be executable through one alias and writable through another"
    );
}

#[test]
fn protection_rejects_write_execute_aliases_without_mutating_mappings() {
    let (allocator, page_id, _, _) = allocated_pages();
    let writable_virtual_page = VirtualPage::new(0x4000).expect("the first page should be aligned");
    let read_only_virtual_page =
        VirtualPage::new(0x5000).expect("the second page should be aligned");
    let mut address_space = AddressSpace::<2>::new();
    address_space
        .map(
            &allocator,
            writable_virtual_page,
            page_id,
            MappingPermissions::ReadWrite,
        )
        .expect("the writable mapping should fit");
    address_space
        .map(
            &allocator,
            read_only_virtual_page,
            page_id,
            MappingPermissions::ReadOnly,
        )
        .expect("the read-only alias should fit");

    assert_eq!(
        address_space.protect(read_only_virtual_page, MappingPermissions::ReadExecute),
        Err(AddressSpaceError::WriteExecuteAlias),
        "protection must reject adding executable access beside a writable alias"
    );
    assert_eq!(
        address_space
            .mapping(read_only_virtual_page)
            .map(|mapping| mapping.permissions()),
        Ok(MappingPermissions::ReadOnly),
        "a rejected protection change must preserve the previous mapping permissions"
    );

    let executable_virtual_page =
        VirtualPage::new(0x6000).expect("the third page should be aligned");
    let mut executable_address_space = AddressSpace::<2>::new();
    executable_address_space
        .map(
            &allocator,
            executable_virtual_page,
            page_id,
            MappingPermissions::ReadExecute,
        )
        .expect("the executable mapping should fit in a separate address space");
    executable_address_space
        .map(
            &allocator,
            read_only_virtual_page,
            page_id,
            MappingPermissions::ReadOnly,
        )
        .expect("the read-only alias should fit beside the executable mapping");
    assert_eq!(
        executable_address_space.protect(read_only_virtual_page, MappingPermissions::ReadWrite),
        Err(AddressSpaceError::WriteExecuteAlias),
        "protection must reject adding writable access beside an executable alias"
    );
}

#[test]
fn one_slot_address_space_rejects_a_write_execute_alias_before_capacity() {
    let (allocator, page_id, _, _) = allocated_pages();
    let writable_virtual_page = VirtualPage::new(0x4000).expect("the first page should be aligned");
    let executable_virtual_page =
        VirtualPage::new(0x5000).expect("the second page should be aligned");
    let mut address_space = AddressSpace::<1>::new();
    address_space
        .map(
            &allocator,
            writable_virtual_page,
            page_id,
            MappingPermissions::ReadWrite,
        )
        .expect("the initial mapping should fit");

    assert_eq!(
        address_space.map(
            &allocator,
            executable_virtual_page,
            page_id,
            MappingPermissions::ReadExecute
        ),
        Err(AddressSpaceError::WriteExecuteAlias),
        "alias policy must be checked before the full-capacity result"
    );
}

#[test]
fn mapping_rejects_duplicate_virtual_pages_and_capacity_overflow() {
    let (allocator, first_page, second_page, _) = allocated_pages();
    let first_virtual_page = VirtualPage::new(0x4000).expect("the first page should be aligned");
    let second_virtual_page = VirtualPage::new(0x5000).expect("the second page should be aligned");
    let mut address_space = AddressSpace::<1>::new();
    address_space
        .map(
            &allocator,
            first_virtual_page,
            first_page,
            MappingPermissions::ReadWrite,
        )
        .expect("the first mapping should fit");

    assert_eq!(
        address_space.map(
            &allocator,
            first_virtual_page,
            second_page,
            MappingPermissions::ReadOnly
        ),
        Err(AddressSpaceError::AlreadyMapped),
        "an occupied virtual address must not be replaced implicitly"
    );
    assert_eq!(
        address_space.map(
            &allocator,
            second_virtual_page,
            second_page,
            MappingPermissions::ReadOnly
        ),
        Err(AddressSpaceError::CapacityExceeded),
        "a mapping beyond the fixed capacity must be rejected"
    );
    assert_eq!(
        address_space.len(),
        1,
        "failed maps must not change the mapping count"
    );
}

#[test]
fn mapping_rejects_a_released_page() {
    let (mut allocator, page_id, _, _) = allocated_pages();
    allocator
        .release(page_id)
        .expect("the page allocator should release the page before mapping is tested");
    let virtual_page = VirtualPage::new(0x4000).expect("the virtual page should be aligned");
    let mut address_space = AddressSpace::<1>::new();

    assert_eq!(
        address_space.map(
            &allocator,
            virtual_page,
            page_id,
            MappingPermissions::ReadWrite
        ),
        Err(AddressSpaceError::InvalidPageId),
        "a released page must not be mapped"
    );
    assert!(
        address_space.is_empty(),
        "a rejected mapping of a released page must not occupy a slot"
    );
}

#[test]
fn mapping_rejects_a_stale_page_after_its_slot_is_reused() {
    let (mut allocator, stale_page, _, _) = allocated_pages();
    allocator
        .release(stale_page)
        .expect("the page allocator should release the first page");
    let fresh_page = allocator
        .allocate()
        .expect("the released slot should be reissued");
    let virtual_page = VirtualPage::new(0x4000).expect("the virtual page should be aligned");
    let mut address_space = AddressSpace::<1>::new();

    assert_eq!(
        address_space.map(
            &allocator,
            virtual_page,
            stale_page,
            MappingPermissions::ReadWrite
        ),
        Err(AddressSpaceError::InvalidPageId),
        "a previous generation of a reused slot must not be mapped"
    );
    address_space
        .map(
            &allocator,
            virtual_page,
            fresh_page,
            MappingPermissions::ReadWrite,
        )
        .expect("the reissued page should be mappable");
    assert_eq!(
        address_space.page_for(virtual_page, MemoryAccess::Read),
        Ok(fresh_page),
        "the mapping should resolve to the current generation only"
    );
}

#[test]
fn mapping_rejects_a_page_from_another_allocator() {
    let (allocator, page_id, _, _) = allocated_pages();
    let pool = FramePool::<1>::new(ResourceDomainId::new(42), &MEMORY)
        .expect("test memory should provide a frame");
    let mut foreign_allocator = PageAllocator::<_, 1>::new(42, 1, pool);
    let foreign_page = foreign_allocator
        .allocate()
        .expect("the foreign allocator should grant one frame");
    let virtual_page = VirtualPage::new(0x4000).expect("the virtual page should be aligned");
    let mut address_space = AddressSpace::<1>::new();

    assert_eq!(
        address_space.map(
            &allocator,
            virtual_page,
            foreign_page,
            MappingPermissions::ReadWrite
        ),
        Err(AddressSpaceError::InvalidPageId),
        "a page issued by another allocator must not be mapped"
    );
    assert!(
        address_space.is_empty(),
        "a rejected foreign page must not occupy a slot"
    );
    address_space
        .map(
            &allocator,
            virtual_page,
            page_id,
            MappingPermissions::ReadWrite,
        )
        .expect("a page issued by the mapping allocator should be accepted");
}

#[test]
fn mapping_rejects_a_slot_beyond_a_smaller_allocator_with_the_same_id() {
    let (_, _, _, third_page) = allocated_pages();
    let pool = FramePool::<1>::new(ResourceDomainId::new(43), &MEMORY)
        .expect("test memory should provide a frame");
    let smaller_allocator = PageAllocator::<_, 1>::new(41, 1, pool);
    let virtual_page = VirtualPage::new(0x4000).expect("the virtual page should be aligned");
    let mut address_space = AddressSpace::<1>::new();

    assert_eq!(
        address_space.map(
            &smaller_allocator,
            virtual_page,
            third_page,
            MappingPermissions::ReadWrite
        ),
        Err(AddressSpaceError::InvalidPageId),
        "a page slot outside the mapping allocator's table must be rejected even when IDs collide"
    );
}

#[test]
fn unmapping_keeps_a_page_grant_live_until_the_allocator_releases_it() {
    let pool = FramePool::<1>::new(ResourceDomainId::new(42), &MEMORY)
        .expect("test memory should provide a frame");
    let mut allocator = PageAllocator::<_, 1>::new(42, 1, pool);
    let page_id = allocator
        .allocate()
        .expect("the page allocator should grant one frame");
    let frame_start = allocator
        .frame_start(page_id)
        .expect("the allocated page should identify its frame");
    let virtual_page = VirtualPage::new(0x4000).expect("the virtual page should be aligned");
    let mut address_space = AddressSpace::<1>::new();
    address_space
        .map(
            &allocator,
            virtual_page,
            page_id,
            MappingPermissions::ReadWrite,
        )
        .expect("the address space should accept the allocated page");

    let removed_mapping = address_space
        .unmap(virtual_page)
        .expect("the mapped page should be removable from the address space");
    assert_eq!(
        removed_mapping.page_id(),
        page_id,
        "unmapping should return the grant associated with the removed mapping"
    );
    assert_eq!(
        allocator.frame_start(page_id),
        Ok(frame_start),
        "removing mapping metadata must not revoke the exokernel grant"
    );
    assert_eq!(
        allocator.live_pages(),
        1,
        "unmapping must not consume or release page quota"
    );

    allocator
        .release(page_id)
        .expect("the page allocator should revoke the grant explicitly");
    assert_eq!(
        allocator.live_pages(),
        0,
        "only explicit grant release should free the page quota"
    );
}

#[test]
fn zero_capacity_address_space_rejects_mapping_without_allocating_a_slot() {
    let (allocator, page_id, _, _) = allocated_pages();
    let virtual_page = VirtualPage::new(0x4000).expect("the virtual page should be aligned");
    let mut address_space = AddressSpace::<0>::new();

    assert_eq!(
        address_space.map(
            &allocator,
            virtual_page,
            page_id,
            MappingPermissions::ReadOnly
        ),
        Err(AddressSpaceError::CapacityExceeded),
        "an address space with no slots must reject every mapping"
    );
    assert!(
        address_space.is_empty(),
        "rejected mappings must leave a zero-capacity address space empty"
    );
}

#[test]
fn unmapping_releases_the_mapping_slot_without_releasing_its_page() {
    let (allocator, page_id, second_page, _) = allocated_pages();
    let virtual_page = VirtualPage::new(0x4000).expect("the virtual page should be aligned");
    let next_virtual_page =
        VirtualPage::new(0x5000).expect("the next virtual page should be aligned");
    let mut address_space = AddressSpace::<1>::default();
    address_space
        .map(
            &allocator,
            virtual_page,
            page_id,
            MappingPermissions::ReadWrite,
        )
        .expect("the initial mapping should fit");

    let removed_mapping = address_space
        .unmap(virtual_page)
        .expect("an existing virtual page should be unmapped");
    assert_eq!(
        removed_mapping.virtual_page(),
        virtual_page,
        "unmapping should return metadata for the removed virtual page"
    );
    assert_eq!(
        removed_mapping.page_id(),
        page_id,
        "unmapping should return metadata for the backing grant"
    );
    assert!(
        address_space.is_empty(),
        "unmapping should clear the address space"
    );
    assert_eq!(
        address_space.mapping(virtual_page),
        Err(AddressSpaceError::NotMapped),
        "an unmapped page should no longer expose mapping metadata"
    );
    assert_eq!(
        address_space.page_for(virtual_page, MemoryAccess::Read),
        Err(AddressSpaceError::NotMapped),
        "an unmapped page should not resolve to a backing grant"
    );
    assert_eq!(
        address_space.unmap(virtual_page),
        Err(AddressSpaceError::NotMapped),
        "unmapping an absent virtual page should be rejected"
    );
    address_space
        .map(
            &allocator,
            next_virtual_page,
            second_page,
            MappingPermissions::ReadOnly,
        )
        .expect("unmapping should make the fixed-capacity slot reusable");
    assert_eq!(
        address_space.unmap(virtual_page),
        Err(AddressSpaceError::NotMapped),
        "an absent address must not remove a different live mapping"
    );
    assert_eq!(
        address_space.page_for(next_virtual_page, MemoryAccess::Read),
        Ok(second_page),
        "the reused slot should resolve to its newly assigned page grant"
    );
    assert_eq!(
        address_space.mapping(virtual_page),
        Err(AddressSpaceError::NotMapped),
        "metadata lookup must not match a different live mapping"
    );
    assert_eq!(
        address_space.page_for(virtual_page, MemoryAccess::Read),
        Err(AddressSpaceError::NotMapped),
        "access lookup must not match a different live mapping"
    );
}
