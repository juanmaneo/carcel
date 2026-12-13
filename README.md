# carcel

> [!WARNING]
> **Work in progress.** Nothing here is stable yet: APIs, layout, and behavior can change at any time.

A Rust workspace exploring a composable sandbox/libOS architecture. The current runnable PoC is a **policy-layer demonstration**, not a host-enforced container or a complete VM.

## Minimal Unix PoC

Create a host root with a read-only data directory, a read-write scratch directory, and a hidden directory:

```sh
mkdir -p /tmp/carcel-root/data /tmp/carcel-root/scratch /tmp/carcel-root/secret
printf 'hello from the sandbox\n' > /tmp/carcel-root/data/message
printf 'before\n' > /tmp/carcel-root/scratch/notes
printf 'not visible\n' > /tmp/carcel-root/secret/token
```

Read a file through the sandbox layers:

```sh
cargo run -- /tmp/carcel-root --read /data/message
```

Write a fixed payload to a file in the read-write scratch mount. The target must already exist; the write truncates it:

```sh
cargo run -- /tmp/carcel-root --write /scratch/notes
```

Try the denied operations:

```sh
cargo run -- /tmp/carcel-root --read /secret/token
cargo run -- /tmp/carcel-root --read /data/../secret/token
cargo run -- /tmp/carcel-root --write /data/message
```

The CLI constructs the Unix PAL over the supplied root, binds host `data/` read-only at virtual `/data`, binds host `scratch/` read-write at virtual `/scratch`, hides virtual `/secret`, assigns virtual uid/gid `1000`, and routes opens and reads/writes through `view → perm → jail → PAL`. An optional final argument supplies a chmod-style virtual mode specification, parsed by the portable `sandbox_perm::apply_chmod_spec` (octal such as `0600`, or symbolic such as `u+r`). This changes only virtual metadata; it does not change host permissions. `ROOT` must contain both `data/` and `scratch/`.

`ROOT` is an explicit trusted host directory supplied by the operator. This policy CLI does not call `chroot`, create OS namespaces, launch arbitrary guests, or claim confinement from malicious native code. The separate Linux-only `carcel run` launcher applies namespace and mount isolation to a native guest, denies fork/vfork and process-form clone plus mount/unshare syscalls, and starts it with a clean environment and fixed `PATH=/usr/bin:/bin`; selected host environment variables are not passed through. `--max-open-files COUNT` sets matching soft and hard `RLIMIT_NOFILE` values before the guest starts. `execve`/`execveat` remain allowed, so a guest can replace its image with another executable visible in the filesystem. The launcher remains a PoC: descriptors above stderr are marked close-on-exec before the guest starts (requires Linux 5.11 or newer), and CPU, memory, and other resource controls are incomplete; do not treat it as a production boundary for hostile native code.

## Current scope and limitations

- `sandbox-types`, `sandbox-pal`, Unix and fake PALs, view, permission, and quota crates provide the initial Rust policy stack.
- Unix filesystem operations use descriptor-relative `rustix` calls and reject symlinks during component opens. This is conservative but is not a proof of race-free resolution.
- `sandbox-pal-windows` implements the PAL with `std` filesystem operations that refuse reparse points, but only on Windows. Other hosts get a fail-closed build where every operation returns `Unsupported`. The Linux gate exercises only the fail-closed path, so the Windows implementation is not verified on real Windows.
- `sandbox-jail` accounts for operations, open handles, sockets, file size, and bytes written. `Sandbox::connect` checks an exact `(address, port)` allowlist before the PAL and returns a socket supporting `send`/`recv`; socket and operation quotas are applied. `Sandbox::sleep` checks a sleep limit before the PAL. `Sandbox::wall_time` applies the configured host or fixed wall-clock policy, `monotonic_time` remains PAL-driven, and `hostname` exposes a validated virtual hostname; all three consume operation quota. These APIs affect only guests that call through the libOS. Native ELF system clock/hostname calls are not virtualized. The Linux launcher restricts process creation but does not prevent `execve`/`execveat` image replacement, and CPU, guest-memory, and full process-tree policies remain incomplete.
- `sandbox-view` parses only the filesystem subset `--bind`, `--ro-bind`, `--hide`, and `--ro`. It is not the bubblewrap launcher and does not create namespaces, tmpfs mounts, or process isolation. Separately, Linux `carcel run` applies namespace/mount isolation, closes inherited descriptors, and can enforce an inherited open-file cap with `--max-open-files`; CPU, memory, and other resource limits are not controlled, so it is not a production-grade sandbox.
- `sandbox-broker` provides an in-process session with bounded handles and I/O requests through the policy stack. It has no transport and is not yet an untrusted-guest security boundary.
- `sandbox-wire` decodes bounded, versioned binary frames (open/read/write/close; big-endian, `u16` lengths, `u64` session handles) into broker calls and maps every failure to a status byte. Reads and writes are capped at 32 KiB by the broker. `read_frame`/`write_frame` carry frames over any stream as a big-endian `u32` length prefix (bounded by the maximum frame size, clean EOF is `None`, truncation is `UnexpectedEof`). `serve` runs a whole session over a reader/writer pair until clean EOF (policy failures become status bytes; framing and stream failures end the session as `FrameError`). `Client` implements the same protocol over a reader/writer pair. Transport and malformed-response failures invalidate the client session; valid server errors do not. There is no vsock transport yet.
- `minivm` and `minivm-libos` currently provide policy/resource primitives. `minivm` validates bounded static x86_64 ELF images, recognizes the Xen PVH physical-entry note, and can copy validated load segments plus zero-filled tails through a caller-supplied guest-physical-memory interface; this does not map memory or enter the guest. `minivm-libos::MemFs` is a read-only translator for one caller-borrowed root file. `minivm-libos::RamFs` provides a caller-backed, fixed-capacity writable root containing a fixed array of files, with stable object IDs by array order, partial writes, zero-filled gaps, and logical resizing. `FileDescriptorTable` adds generation-checked file and directory opens/closes, per-descriptor access rights, seek/read/write/resize operations, directory enumeration, and namespace-routed I/O. `AddressSpace` maintains bounded W^X-checked mappings and exposes a no-allocation mapping iterator for backend synchronization. Persistent metadata, process model, and Linux-compatible guest ABI remain future work. The Linux x86_64 `minivm-vmm` crate can boot that minimal PVH image on KVM and collect port `0xE9` output until `hlt`; the default boot bounds RAM at 16 MiB, vCPU exits at 1000, and console output at 64 KiB. The guest ABI remains only a minimal PVH entry contract: there is no interrupt handling, device model, Linux-compatible ABI, or complete unikernel yet.
- Virtual chmod is a portable Rust parser in `sandbox-perm` with no uutils dependency. `sandbox-view` provides a virtual `chroot` that changes the guest root in the view. Neither calls the host `chmod` or `chroot`, and neither is a substitute for host isolation.

## Workspace checks

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace --no-fail-fast
cargo xtask security
cargo xtask coverage
cargo xtask ci
```

`cargo xtask security` runs `cargo deny check advisories bans licenses sources` and `cargo audit --file Cargo.lock`. It needs `cargo-deny` and `cargo-audit` installed, and it fetches the RustSec advisory database over the network. `cargo xtask coverage` needs `cargo-llvm-cov` and the `llvm-tools` rustup component.

### Coverage gate

The gate requires 100% line and region coverage for every source file reported by the workspace coverage run, including `xtask`. Source comments cannot exempt any missed code. A single platform run does not establish coverage for other platforms.

- **Metric.** `llvm-cov` counts each monomorphized instance of a generic function separately. The gate merges code regions by source span across instances, so a span is covered when any instance executes it. A line is missed only when a region starting on it is uncovered and no region starting on it runs.

### Security gate

`cargo xtask security` checks advisories, bans, licenses, and sources with `cargo-deny`, and checks `Cargo.lock` with `cargo-audit`. The workspace is licensed MIT (`[workspace.package]` in the root `Cargo.toml`, inherited by every member), and `deny.toml` `[licenses]` lists the permitted third-party licenses. Add a license to that allow-list only after reviewing it.
