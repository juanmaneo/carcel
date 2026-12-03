//! Fixed-capacity virtual address-space metadata for LibOS processes.
//!
//! This records which exokernel page grants a virtual page uses. It does not
//! install hardware page tables or establish isolation by itself.

use crate::{FrameProvider, PageAllocator, PageId};
use minivm::FRAME_SIZE;

/// A page-aligned guest virtual address.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct VirtualPage(u64);

impl VirtualPage {
    /// Construct a virtual page from its aligned starting address.
    ///
    /// # Errors
    ///
    /// Returns [`AddressSpaceError::UnalignedAddress`] if `address` is not aligned to
    /// [`FRAME_SIZE`].
    pub const fn new(address: u64) -> Result<Self, AddressSpaceError> {
        if !address.is_multiple_of(FRAME_SIZE) {
            Err(AddressSpaceError::UnalignedAddress)
        } else {
            Ok(Self(address))
        }
    }

    /// Return the aligned starting address of this virtual page.
    pub const fn address(self) -> u64 {
        self.0
    }
}

/// Access mode recorded for one virtual page mapping.
///
/// Writable and executable permissions are mutually exclusive to enforce W^X.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MappingPermissions {
    /// The page can be read but not written or executed.
    ReadOnly,
    /// The page can be read and written but not executed.
    ReadWrite,
    /// The page can be read and executed but not written.
    ReadExecute,
}

impl MappingPermissions {
    const fn allows(self, access: MemoryAccess) -> bool {
        matches!(
            (self, access),
            (_, MemoryAccess::Read)
                | (Self::ReadWrite, MemoryAccess::Write)
                | (Self::ReadExecute, MemoryAccess::Execute)
        )
    }

    const fn conflicts_with(self, other: Self) -> bool {
        matches!(
            (self, other),
            (Self::ReadWrite, Self::ReadExecute) | (Self::ReadExecute, Self::ReadWrite)
        )
    }
}

/// Requested operation against a mapped guest page.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MemoryAccess {
    /// Read data from the page.
    Read,
    /// Modify data in the page.
    Write,
    /// Execute instructions from the page.
    Execute,
}

/// A page's virtual address, exokernel grant, and permitted access mode.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PageMapping {
    virtual_page: VirtualPage,
    page_id: PageId,
    permissions: MappingPermissions,
}

impl PageMapping {
    /// Return the virtual address associated with the mapping.
    pub const fn virtual_page(self) -> VirtualPage {
        self.virtual_page
    }

    /// Return the page capability associated with the mapping.
    pub const fn page_id(self) -> PageId {
        self.page_id
    }

    /// Return the access mode recorded for the mapping.
    pub const fn permissions(self) -> MappingPermissions {
        self.permissions
    }
}

/// Errors returned when virtual page mappings cannot be managed or accessed.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AddressSpaceError {
    /// A virtual address was not aligned to [`FRAME_SIZE`].
    UnalignedAddress,
    /// The virtual page already has a mapping.
    AlreadyMapped,
    /// No unused mapping slot is available.
    CapacityExceeded,
    /// The page ID is stale, released, or not live in the allocator that owns the mapping.
    InvalidPageId,
    /// No mapping exists at the requested virtual page.
    NotMapped,
    /// The requested access is not allowed by the mapping.
    PermissionDenied,
    /// Mappings of one page grant would collectively allow both writes and execution.
    WriteExecuteAlias,
}

/// Bounded virtual page map for a LibOS address space.
///
/// `N` is the maximum number of mappings. The caller owns each [`PageId`] and
/// must release it through its [`crate::PageAllocator`] after removing the mapping.
/// W^X alias checks are local to this instance and do not coordinate separate address spaces.
pub struct AddressSpace<const N: usize> {
    mappings: [Option<PageMapping>; N],
    length: usize,
}

impl<const N: usize> AddressSpace<N> {
    /// Create an empty address space with a fixed mapping capacity.
    pub const fn new() -> Self {
        Self {
            mappings: [None; N],
            length: 0,
        }
    }

    /// Return the number of pages currently mapped.
    pub const fn len(&self) -> usize {
        self.length
    }

    /// Return whether the address space has no mapped pages.
    pub const fn is_empty(&self) -> bool {
        self.length == 0
    }

    /// Iterate over the current mappings in their fixed-slot order.
    ///
    /// The iterator copies bounded mapping metadata and allocates no memory. Backends can
    /// use it to synchronize their hardware page tables with this policy record.
    pub fn mappings(&self) -> impl Iterator<Item = PageMapping> + '_ {
        self.mappings.iter().flatten().copied()
    }

    /// Map a live exokernel page grant at a virtual page.
    ///
    /// `allocator` must be the allocator that issued `page_id`. Its liveness check rejects
    /// released pages and stale generations, and its allocator ID rejects foreign pages.
    ///
    /// # Errors
    ///
    /// Returns [`AddressSpaceError::InvalidPageId`] if `page_id` is not live in `allocator`,
    /// [`AddressSpaceError::AlreadyMapped`] if the virtual page is occupied,
    /// [`AddressSpaceError::WriteExecuteAlias`] if another mapping of the same grant has
    /// conflicting write/execute permissions, or [`AddressSpaceError::CapacityExceeded`]
    /// if no mapping slot is available.
    pub fn map<P: FrameProvider, const M: usize>(
        &mut self,
        allocator: &PageAllocator<P, M>,
        virtual_page: VirtualPage,
        page_id: PageId,
        permissions: MappingPermissions,
    ) -> Result<(), AddressSpaceError> {
        if !allocator.is_live(page_id) {
            return Err(AddressSpaceError::InvalidPageId);
        }
        if self
            .mappings
            .iter()
            .flatten()
            .any(|mapping| mapping.virtual_page == virtual_page)
        {
            return Err(AddressSpaceError::AlreadyMapped);
        }
        if self.mappings.iter().flatten().any(|mapping| {
            mapping.page_id == page_id && mapping.permissions.conflicts_with(permissions)
        }) {
            return Err(AddressSpaceError::WriteExecuteAlias);
        }
        let Some(slot) = self.mappings.iter_mut().find(|slot| slot.is_none()) else {
            return Err(AddressSpaceError::CapacityExceeded);
        };
        let next_length = self
            .length
            .checked_add(1)
            .ok_or(AddressSpaceError::CapacityExceeded)?;
        *slot = Some(PageMapping {
            virtual_page,
            page_id,
            permissions,
        });
        self.length = next_length;
        Ok(())
    }

    /// Remove and return the mapping at `virtual_page` without releasing its page grant.
    ///
    /// The returned mapping retains the page ID, allowing the caller to release the grant
    /// through its [`crate::PageAllocator`] after removing the virtual mapping.
    ///
    /// # Errors
    ///
    /// Returns [`AddressSpaceError::NotMapped`] if the virtual page has no mapping.
    pub fn unmap(&mut self, virtual_page: VirtualPage) -> Result<PageMapping, AddressSpaceError> {
        let Some((index, mapping)) = self.mappings.iter().enumerate().find_map(|(index, slot)| {
            slot.filter(|mapping| mapping.virtual_page == virtual_page)
                .map(|mapping| (index, mapping))
        }) else {
            return Err(AddressSpaceError::NotMapped);
        };
        // A found mapping is always counted, so this underflow check is unreachable. It runs
        // before the slot is cleared so an underflow cannot leave the mapping removed but counted.
        let next_length = self
            .length
            .checked_sub(1)
            .ok_or(AddressSpaceError::NotMapped)?;
        self.mappings[index] = None;
        self.length = next_length;
        Ok(mapping)
    }

    /// Change a mapping's access mode and return its previous mode.
    ///
    /// The permission type excludes writable-and-executable mappings, including conflicting
    /// permissions introduced by aliases to the same page grant.
    ///
    /// # Errors
    ///
    /// Returns [`AddressSpaceError::NotMapped`] if no mapping exists at `virtual_page`, or
    /// [`AddressSpaceError::WriteExecuteAlias`] if the new permissions would create a
    /// write/execute alias.
    pub fn protect(
        &mut self,
        virtual_page: VirtualPage,
        permissions: MappingPermissions,
    ) -> Result<MappingPermissions, AddressSpaceError> {
        let Some((mapping_index, mapping)) =
            self.mappings.iter().enumerate().find_map(|(index, slot)| {
                slot.filter(|mapping| mapping.virtual_page == virtual_page)
                    .map(|mapping| (index, mapping))
            })
        else {
            return Err(AddressSpaceError::NotMapped);
        };
        if self.mappings.iter().flatten().any(|candidate| {
            candidate.virtual_page != virtual_page
                && candidate.page_id == mapping.page_id
                && candidate.permissions.conflicts_with(permissions)
        }) {
            return Err(AddressSpaceError::WriteExecuteAlias);
        }
        let previous_permissions = mapping.permissions;
        self.mappings[mapping_index] = Some(PageMapping {
            permissions,
            ..mapping
        });
        Ok(previous_permissions)
    }

    /// Return the backing page if the requested operation is permitted.
    ///
    /// # Errors
    ///
    /// Returns [`AddressSpaceError::NotMapped`] if no mapping exists, or
    /// [`AddressSpaceError::PermissionDenied`] if the mapping does not allow `access`.
    pub fn page_for(
        &self,
        virtual_page: VirtualPage,
        access: MemoryAccess,
    ) -> Result<PageId, AddressSpaceError> {
        let mapping = self
            .mappings
            .iter()
            .flatten()
            .find(|mapping| mapping.virtual_page == virtual_page)
            .ok_or(AddressSpaceError::NotMapped)?;
        if !mapping.permissions.allows(access) {
            return Err(AddressSpaceError::PermissionDenied);
        }
        Ok(mapping.page_id)
    }

    /// Return the mapping metadata for a virtual page.
    ///
    /// # Errors
    ///
    /// Returns [`AddressSpaceError::NotMapped`] if no mapping exists.
    pub fn mapping(&self, virtual_page: VirtualPage) -> Result<PageMapping, AddressSpaceError> {
        self.mappings
            .iter()
            .flatten()
            .find(|mapping| mapping.virtual_page == virtual_page)
            .copied()
            .ok_or(AddressSpaceError::NotMapped)
    }
}

impl<const N: usize> Default for AddressSpace<N> {
    fn default() -> Self {
        Self::new()
    }
}
