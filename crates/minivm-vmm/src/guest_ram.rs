//! KVM-backed guest RAM seen through the `minivm` loader's physical-memory interface.

use minivm::GuestMemory;
use sandbox_hal::kvm::{KvmError, Vm};

/// The RAM slots of one KVM VM, borrowed so that [`minivm::ElfImage::load_into`] can copy a
/// validated image into them.
///
/// Every access is bounds-checked by [`Vm`]: a range that is not entirely inside one memory slot
/// fails with [`KvmError::GuestRange`] and leaves guest memory unchanged.
pub(crate) struct GuestRam<'vm> {
    vm: &'vm mut Vm,
}

impl<'vm> GuestRam<'vm> {
    pub(crate) fn new(vm: &'vm mut Vm) -> Self {
        Self { vm }
    }
}

impl GuestMemory for GuestRam<'_> {
    type Error = KvmError;

    fn write_physical(&mut self, address: u64, bytes: &[u8]) -> Result<(), KvmError> {
        self.vm.write_memory(address, bytes)
    }

    fn zero_physical(&mut self, address: u64, length: u64) -> Result<(), KvmError> {
        self.vm.zero_memory(address, length)
    }
}
