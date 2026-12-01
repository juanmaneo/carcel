# minivm

`minivm` is a dependency-free `no_std` kernel core for a single-application guest. It borrows three design ideas:

- **IncludeOS / MirageOS:** one application image and a small, explicit runtime surface instead of a general-purpose process OS.
- **Firecracker:** treat the microVM device model as a narrow, explicit platform interface; a future KVM backend should use virtio devices rather than host callbacks.
- **Xen:** model the guest boot environment explicitly; a future Xen backend should enter through PVH and implement Xen-specific device transport separately.

The `minivm` crate provides validated semantic boot information, memory-map checks, a kernel lifecycle, a versioned `GuestAbi` service interface, and an exokernel-style bounded frame-grant pool. The platform trait supplies platform-specific initialization and shutdown; the guest API exposes console output, monotonic time, and entropy. Run results distinguish initialization, application, and shutdown failures, preserving both application and shutdown errors when both occur. The core is `no_std` and forbids unsafe code.

## Exokernel and LibOS split

The MIT exokernel model places resource multiplexing in the kernel and lets a library operating system choose higher-level policies. Following that division, `minivm::resource::FramePool` accounts for aligned frames from usable guest memory regions using opaque, domain-tagged, generation-checked handles. Grants must be explicitly revoked before a frame can be reused. Its fixed capacity is explicit in the type, so this core needs no heap. This is bookkeeping only: until platform boot code establishes a single authoritative pool over exclusively owned memory and a mapper enforces grants, it is not a hardware isolation boundary.

The separate `minivm-libos` crate starts the policy side: its `PageAllocator` applies a page quota and presents frame grants as revocable page IDs. Failed frame acquisition does not consume quota, and failed release leaves the page live so callers can retry. Its fixed-capacity `AddressSpace` records virtual-page-to-grant mappings and enforces page access permissions with writable and executable mappings mutually exclusive. This is mapping metadata only; it does not install hardware page tables. Its fixed-capacity mount namespace routes paths to independent filesystem translators; translators own lookup and object semantics, while open handles refer to translator-owned object IDs. Child lookup and file/directory creation can proceed relative to a directory handle, and reads and writes are forwarded by object identity. Directories can also be enumerated with translator-provided cursors. The namespace rejects directory reads/writes, file enumeration, foreign handles, and traversal components in handle-relative names; unsupported writes, child lookup, creation, and enumeration are denied by default. This is only a routing capability, not a complete filesystem or a virtual permission layer. These LibOS components take inspiration from GNU Hurd's user-space servers and filesystem translators ([GNU Hurd project](https://www.gnu.org/software/hurd/)), while the exokernel still owns resource validation and grants.

The goal is a familiar Unix-like environment for a guest—not Linux kernel compatibility yet. The namespace and page allocator are only foundations: they do not yet provide a complete POSIX API, filesystem persistence, process model, IPC transport, memory mapping, or a bootable server runtime. Future services such as filesystem, network, device, and process servers should have narrow interfaces and be independently replaceable. Debian GNU/Hurd is a distribution/port using GNU Hurd; the architectural inspiration here is Hurd's server-and-translator design, not Debian-specific kernel code.

`GuestAbi` is a Rust source-level API with an explicit version constant. It is not a stable Rust binary ABI, a C ABI, or a wire protocol. A future cross-language or independently compiled guest boundary will need a separately specified representation and compatibility contract.

## Not a bootable image yet

This milestone does not provide architecture entry assembly, a linker script, page tables, an allocator, interrupt handling, a bootloader adapter, a Firecracker virtio-mmio driver, or Xen PV drivers. Frame grants account for guest-physical ranges but do not themselves map memory or guarantee hardware isolation. It is therefore not yet a deployable Firecracker or Xen guest. The `BootInfo` struct is a Rust-level validated representation, not either hypervisor's wire ABI. Those pieces should live in separate platform crates and translate external boot data into this API.

No filesystem, networking, or host service is exposed by the kernel core. Such services should be added as explicit resources or device interfaces, with the LibOS owning policy rather than embedding application-level abstractions in the exokernel.
