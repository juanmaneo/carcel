use minivm::{
    BOOT_ABI_VERSION, BOOT_INFO_MAGIC, BootInfo, ExitStatus, GuestAbi, Kernel, KernelState,
    MemoryRegion, Platform, RegionKind, RunError, VmmKind,
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum PlatformError {
    Application,
    Shutdown,
}

struct TestPlatform {
    fail_shutdown: bool,
}

impl GuestAbi for TestPlatform {
    type Error = PlatformError;

    fn console_write(&mut self, _: &[u8]) -> Result<(), Self::Error> {
        Ok(())
    }

    fn monotonic_time_ns(&self) -> u64 {
        0
    }

    fn fill_random(&mut self, output: &mut [u8]) -> Result<(), Self::Error> {
        output.fill(0);
        Ok(())
    }
}

impl Platform for TestPlatform {
    fn initialize(&mut self, _: &BootInfo<'_>) -> Result<(), Self::Error> {
        Ok(())
    }

    fn shutdown(&mut self) -> Result<(), Self::Error> {
        if self.fail_shutdown {
            Err(PlatformError::Shutdown)
        } else {
            Ok(())
        }
    }
}

static MEMORY: [MemoryRegion; 1] = [MemoryRegion {
    start: 0x1000,
    length: 0x1000,
    kind: RegionKind::Usable,
}];

fn initialized_kernel() -> Kernel<'static> {
    let mut kernel = Kernel::new();
    kernel
        .initialize(BootInfo {
            magic: BOOT_INFO_MAGIC,
            abi_version: BOOT_ABI_VERSION,
            vmm: VmmKind::FirecrackerKvm,
            memory: &MEMORY,
        })
        .expect("valid test boot information should initialize the kernel");
    kernel
}

#[test]
fn application_error_is_returned_after_successful_shutdown() {
    let mut kernel = initialized_kernel();
    let mut platform = TestPlatform {
        fail_shutdown: false,
    };

    let result = kernel.run(&mut platform, |_| Err(PlatformError::Application));

    assert!(
        matches!(
            result,
            Err(RunError::Application(PlatformError::Application))
        ),
        "application failure should remain the reported run error"
    );
    assert_eq!(
        kernel.state(),
        KernelState::Faulted,
        "an application failure should fault the kernel"
    );
}

#[test]
fn shutdown_error_is_returned_when_application_succeeds() {
    let mut kernel = initialized_kernel();
    let mut platform = TestPlatform {
        fail_shutdown: true,
    };

    let result = kernel.run(&mut platform, |_| Ok(ExitStatus::SUCCESS));

    assert!(
        matches!(result, Err(RunError::Shutdown(PlatformError::Shutdown))),
        "shutdown failure should not be discarded after a successful application"
    );
    assert_eq!(
        kernel.state(),
        KernelState::Faulted,
        "a shutdown failure should fault the kernel"
    );
}

#[test]
fn application_and_shutdown_errors_are_both_preserved() {
    let mut kernel = initialized_kernel();
    let mut platform = TestPlatform {
        fail_shutdown: true,
    };

    let result = kernel.run(&mut platform, |_| Err(PlatformError::Application));

    assert!(
        matches!(
            result,
            Err(RunError::ApplicationAndShutdown {
                application: PlatformError::Application,
                shutdown: PlatformError::Shutdown,
                ..
            })
        ),
        "both application and shutdown failures should remain observable"
    );
}
