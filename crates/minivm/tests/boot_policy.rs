use minivm::{
    BOOT_ABI_VERSION, BOOT_INFO_MAGIC, BootError, BootInfo, ExitStatus, GuestAbi, Kernel,
    KernelState, MemoryRegion, Platform, RegionKind, RunError, VmmKind,
};

static USABLE_MEMORY: [MemoryRegion; 2] = [
    MemoryRegion {
        start: 0x1000,
        length: 0x1000,
        kind: RegionKind::Usable,
    },
    MemoryRegion {
        start: 0x3000,
        length: 0x1000,
        kind: RegionKind::Reserved,
    },
];
static RESERVED_MEMORY: [MemoryRegion; 1] = [MemoryRegion {
    start: 0x1000,
    length: 0x1000,
    kind: RegionKind::Reserved,
}];
static EMPTY_MEMORY: [MemoryRegion; 0] = [];
static ZERO_LENGTH_MEMORY: [MemoryRegion; 1] = [MemoryRegion {
    start: 0x1000,
    length: 0,
    kind: RegionKind::Usable,
}];
static OVERFLOWING_MEMORY: [MemoryRegion; 1] = [MemoryRegion {
    start: u64::MAX,
    length: 1,
    kind: RegionKind::Usable,
}];
static FOLLOWING_ZERO_LENGTH_MEMORY: [MemoryRegion; 2] = [
    MemoryRegion {
        start: 0x1000,
        length: 0x1000,
        kind: RegionKind::Usable,
    },
    MemoryRegion {
        start: 0x3000,
        length: 0,
        kind: RegionKind::Reserved,
    },
];
static FOLLOWING_OVERFLOWING_MEMORY: [MemoryRegion; 2] = [
    MemoryRegion {
        start: 0x1000,
        length: 0x1000,
        kind: RegionKind::Usable,
    },
    MemoryRegion {
        start: u64::MAX,
        length: 1,
        kind: RegionKind::Reserved,
    },
];
static OVERLAPPING_MEMORY: [MemoryRegion; 2] = [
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

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum PlatformError {
    Initialization,
}

#[derive(Default)]
struct TestPlatform {
    fail_initialize: bool,
    initialized: bool,
    shutdown_called: bool,
    console_bytes: usize,
    random_bytes: usize,
}

impl GuestAbi for TestPlatform {
    type Error = PlatformError;

    fn console_write(&mut self, bytes: &[u8]) -> Result<(), Self::Error> {
        self.console_bytes += bytes.len();
        Ok(())
    }

    fn monotonic_time_ns(&self) -> u64 {
        123
    }

    fn fill_random(&mut self, output: &mut [u8]) -> Result<(), Self::Error> {
        output.fill(0x5a);
        self.random_bytes += output.len();
        Ok(())
    }
}

impl Platform for TestPlatform {
    fn initialize(&mut self, _: &BootInfo<'_>) -> Result<(), Self::Error> {
        if self.fail_initialize {
            return Err(PlatformError::Initialization);
        }
        self.initialized = true;
        Ok(())
    }

    fn shutdown(&mut self) -> Result<(), Self::Error> {
        self.shutdown_called = true;
        Ok(())
    }
}

fn valid_boot_info() -> BootInfo<'static> {
    BootInfo {
        magic: BOOT_INFO_MAGIC,
        abi_version: BOOT_ABI_VERSION,
        vmm: VmmKind::FirecrackerKvm,
        memory: &USABLE_MEMORY,
    }
}

fn assert_boot_error(memory: &'static [MemoryRegion], expected: BootError, message: &str) {
    let mut kernel = Kernel::new();
    assert_eq!(
        kernel.initialize(BootInfo {
            memory,
            ..valid_boot_info()
        }),
        Err(expected),
        "{message}"
    );
    assert_eq!(
        kernel.state(),
        KernelState::Reset,
        "invalid boot data should not advance the kernel state"
    );
}

#[test]
fn default_kernel_accepts_boot_info_only_once() {
    let mut kernel = Kernel::default();
    assert_eq!(kernel.state(), KernelState::Reset);
    assert_eq!(kernel.usable_memory_bytes(), 0);
    kernel
        .initialize(valid_boot_info())
        .expect("valid boot information should initialize the kernel");

    assert_eq!(
        kernel.initialize(valid_boot_info()),
        Err(BootError::InvalidState),
        "boot information should only initialize the reset kernel"
    );
    assert_eq!(
        kernel.state(),
        KernelState::Ready,
        "a rejected second initialization should preserve the ready state"
    );
    assert_eq!(kernel.usable_memory_bytes(), 0x1000);
}

#[test]
fn accepts_xen_pvh_boot_information() {
    let mut kernel = Kernel::new();
    assert_eq!(
        kernel.initialize(BootInfo {
            vmm: VmmKind::XenPvh,
            ..valid_boot_info()
        }),
        Ok(()),
        "valid Xen PVH semantic boot information should initialize the kernel"
    );
    assert_eq!(
        kernel.state(),
        KernelState::Ready,
        "valid Xen boot information should make the kernel ready"
    );
    assert_eq!(
        kernel.usable_memory_bytes(),
        0x1000,
        "Xen boot should expose the validated usable memory size"
    );
}

#[test]
fn rejects_invalid_boot_magic() {
    let mut kernel = Kernel::new();
    assert_eq!(
        kernel.initialize(BootInfo {
            magic: 0,
            ..valid_boot_info()
        }),
        Err(BootError::InvalidMagic),
        "an unrecognized boot magic should be rejected"
    );
}

#[test]
fn rejects_unsupported_boot_abi() {
    let mut kernel = Kernel::new();
    assert_eq!(
        kernel.initialize(BootInfo {
            abi_version: BOOT_ABI_VERSION + 1,
            ..valid_boot_info()
        }),
        Err(BootError::UnsupportedAbi),
        "an unsupported boot ABI version should be rejected"
    );
}

#[test]
fn rejects_empty_memory_maps() {
    assert_boot_error(
        &EMPTY_MEMORY,
        BootError::EmptyMemoryMap,
        "an empty memory map should be rejected",
    );
}

#[test]
fn rejects_malformed_memory_regions() {
    assert_boot_error(
        &ZERO_LENGTH_MEMORY,
        BootError::InvalidMemoryRegion,
        "a zero-length region should be rejected",
    );
    assert_boot_error(
        &OVERFLOWING_MEMORY,
        BootError::InvalidMemoryRegion,
        "a region whose end overflows should be rejected",
    );
    assert_boot_error(
        &FOLLOWING_ZERO_LENGTH_MEMORY,
        BootError::InvalidMemoryRegion,
        "a following zero-length region should be rejected",
    );
    assert_boot_error(
        &FOLLOWING_OVERFLOWING_MEMORY,
        BootError::InvalidMemoryRegion,
        "a following region whose end overflows should be rejected",
    );
}

#[test]
fn rejects_overlapping_memory_regions() {
    assert_boot_error(
        &OVERLAPPING_MEMORY,
        BootError::OverlappingMemoryRegions,
        "overlapping memory regions should be rejected",
    );
}

#[test]
fn rejects_maps_without_usable_memory() {
    assert_boot_error(
        &RESERVED_MEMORY,
        BootError::NoUsableMemory,
        "a memory map without usable memory should be rejected",
    );
}

#[test]
fn failed_platform_initialization_faults_without_running_the_guest() {
    let mut kernel = Kernel::new();
    kernel
        .initialize(valid_boot_info())
        .expect("valid boot information should initialize the kernel");
    let mut platform = TestPlatform {
        fail_initialize: true,
        ..TestPlatform::default()
    };
    let mut application_called = false;

    let result = kernel.run(&mut platform, |_| {
        application_called = true;
        Ok(ExitStatus::SUCCESS)
    });

    assert_eq!(
        result,
        Err(RunError::Platform(PlatformError::Initialization)),
        "platform initialization errors should reach the caller"
    );
    assert_eq!(kernel.state(), KernelState::Faulted);
    assert!(
        !application_called,
        "a failed platform must not start the guest"
    );
    assert!(
        !platform.shutdown_called,
        "shutdown must not run before initialization"
    );
}

#[test]
fn successful_run_exposes_guest_services_and_returns_the_guest_status() {
    let mut kernel = Kernel::new();
    kernel
        .initialize(valid_boot_info())
        .expect("valid boot information should initialize the kernel");
    let mut platform = TestPlatform::default();

    let result = kernel.run(&mut platform, |guest| {
        guest.console_write(b"guest ready")?;
        let mut random = [0; 4];
        guest.fill_random(&mut random)?;
        assert_eq!(random, [0x5a; 4]);
        assert_eq!(guest.monotonic_time_ns(), 123);
        Ok(ExitStatus::failure(7))
    });

    assert_eq!(result, Ok(ExitStatus(7)));
    assert_eq!(kernel.state(), KernelState::Halted);
    assert!(platform.initialized);
    assert!(platform.shutdown_called);
    assert_eq!(platform.console_bytes, 11);
    assert_eq!(platform.random_bytes, 4);
}

#[test]
fn run_rejects_calls_before_initialization_and_after_halt() {
    let mut kernel = Kernel::new();
    let mut platform = TestPlatform::default();
    assert_eq!(
        kernel.run(&mut platform, |_| Ok(ExitStatus::SUCCESS)),
        Err(RunError::InvalidState),
        "a reset kernel should not run an application"
    );

    kernel
        .initialize(valid_boot_info())
        .expect("valid boot information should initialize the kernel");
    kernel
        .run(&mut platform, |_| Ok(ExitStatus::SUCCESS))
        .expect("the initialized kernel should run an application");
    assert_eq!(
        kernel.run(&mut platform, |_| Ok(ExitStatus::SUCCESS)),
        Err(RunError::InvalidState),
        "a halted kernel should not run a second application"
    );
}
