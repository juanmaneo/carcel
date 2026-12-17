# carcel

> [!WARNING]
> **Work in progress.** Nothing here is stable yet: APIs, layout, and behavior can change at any time.

A Rust workspace exploring a composable sandbox/libOS architecture. The Unix PoC below is a **policy-layer demonstration**, not a host-enforced container or a complete VM. On Linux, `carcel jail` runs a command under kernel-enforced namespaces, mounts, and seccomp filters; see the `carcel jail` section.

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

`ROOT` is an explicit trusted host directory supplied by the operator. This policy CLI does not call `chroot`, create OS namespaces, launch arbitrary guests, or claim confinement from malicious native code. The separate Linux-only `carcel run` launcher applies namespace and mount isolation to a native guest, denies mount, namespace, and kernel-control syscalls, and starts it with a clean environment and fixed `PATH=/usr/bin:/bin`. Host variables reach the guest only when named with `--env NAME`; `--set-env NAME=VALUE` sets an explicit guest value. Without `--max-processes COUNT` the guest cannot fork, vfork, or create processes through clone; with it, child processes are allowed up to `COUNT` tasks and namespace creation stays denied. `--max-open-files COUNT` sets matching soft and hard `RLIMIT_NOFILE` values before the guest starts. `--max-cpu-seconds SECONDS`, `--max-address-space BYTES`, and `--max-file-size BYTES` set matching soft and hard `RLIMIT_CPU`, `RLIMIT_AS`, and `RLIMIT_FSIZE` values on the guest; helpers do not inherit them. These are per-process limits: each process the guest starts gets its own budget, and the file-size limit applies to each file, not to the total written. Every limit must be greater than zero. The CPU-time, address-space, and file-size limits must also be less than `18446744073709551615` (`u64::MAX`), which Linux reserves for unlimited. `--cwd DIR` (absolute), `--bind SRC DST`, `--ro-bind SRC DST`, and `--tmpfs DST BYTES` set the working directory and the mounts of the new root. Every tmpfs is mounted `noexec,nosuid,nodev`. Writable binds are remounted `nosuid,nodev` (a bound device node such as `/dev/null` skips `nodev`, so it stays usable), and `--noexec-writable` makes them `noexec` too; read-only binds keep the flags of their source mount. `--loopback` brings up only the new namespace's loopback interface. `--helper PROGRAM` starts a helper before the guest; it must print `ready` followed by a newline, and its stdin is closed when the guest exits. `--helper-arg ARG` adds an argument to the most recently declared helper. `execve`/`execveat` remain allowed, so a guest can replace its image with another executable visible in the filesystem. The launcher remains a PoC: descriptors above stderr are marked close-on-exec before the guest starts (requires Linux 5.11 or newer), and there is no cgroup accounting, so CPU, memory, and disk use are bounded only per process, not for the guest as a whole; do not treat it as a production boundary for hostile native code.

## `carcel jail` (Linux)

`carcel jail` runs one command in a jail. The guest sees the project directory at `/project`, and by default it cannot write to it. The jail uses the same namespace, mount, and seccomp code as `carcel run`, driven by a policy whose defaults are read-only.

```sh
carcel jail PROJECT -- COMMAND [ARG]...
carcel jail --config jail.toml PROJECT -- COMMAND [ARG]...
```

```sh
cargo build
target/debug/carcel jail ./my-project -- /bin/sh -c 'ls /project; echo x > /project/new'
```

The write fails with `Read-only file system` unless the policy grants `read-write`. `--config` must come before `PROJECT`.

### What the guest sees

| Guest path | Contents | Access |
| --- | --- | --- |
| `/project` | the project directory; the working directory at start | read-only by default |
| `/tmp` | empty tmpfs, 64 MiB by default; `noexec`, `nosuid`, `nodev` | read-write |
| `/usr`, `/bin`, `/lib`, `/lib64` | the host's directories | read-only |
| `/dev/zero`, `/dev/random`, `/dev/urandom` | device nodes | read-only |
| `/dev/null` | device node | read-write |
| `/run/carcel-egress` | private relay socket; present only when egress is enabled | read-only |
| `/carcel` | read-only executable used by the bridge helper; present only when egress is enabled | read-only |
| `127.0.0.1:3128` | local HTTP CONNECT bridge; present only when egress is enabled | loopback only |

Nothing else exists in the guest: there is no `/etc`, `/home`, `/proc`, or `/sys`, and the guest root is read-only. The guest runs as root inside its user namespace, which maps to your uid on the host. The launcher passes an empty environment, except `PATH=/usr/bin:/bin` and the `env.pass` variables that are set on the host.

### Policy file

`--config FILE` reads a TOML policy. Every key is optional, and an unknown key is an error. Without `--config` the defaults below apply.

```toml
[project]
access = "read-only"          # "read-only" (default) or "read-write"

[limits]
max_open_files = 1024         # RLIMIT_NOFILE, soft and hard
max_processes = 128           # RLIMIT_NPROC; threads count too
tmp_bytes = 67108864          # size of /tmp in bytes
max_cpu_seconds = 600         # RLIMIT_CPU per process; unset by default
max_address_space = 4294967296  # RLIMIT_AS per process, in bytes; unset by default
max_file_size = 1073741824    # RLIMIT_FSIZE per file, in bytes; unset by default

[filesystem]
noexec_writable = false       # true mounts every writable tree noexec

[env]
pass = ["LANG"]               # host variables copied into the guest when set

[egress]
allow = []                     # empty by default: no proxy and no loopback

[[mount]]
source = "/home/me/datasets"  # absolute host path; symlinks are resolved
target = "/data"              # absolute guest path
access = "read-only"          # "read-only" (default) or "read-write"
```

- `access` accepts only `read-only` and `read-write`. A missing value means read-only, for `[project]` and for each `[[mount]]`.
- A limit of zero is refused. `max_cpu_seconds`, `max_address_space`, and `max_file_size` have no default; when they are unset the guest keeps the limits carcel inherited from the host. Child processes are allowed up to `max_processes` tasks in total. `jail` cannot deny them; use `carcel run` without `--max-processes` for that.
- Writable trees (a read-write project or `[[mount]]`) are mounted `nosuid,nodev`. `noexec_writable = true` also mounts them `noexec`, so the guest cannot run a native program it wrote or found there. It is off by default, because building and then running a program inside the project needs exec. `/tmp` is always `noexec`.
- A mount `source` must be an absolute path that exists. A mount `target` must be an absolute guest path other than `/`, and it cannot equal, contain, or lie inside another target. The fixed targets count, so `target = "/usr/local"` is refused.
- `env.pass` names cannot be `PATH`, proxy variables, or names containing `=` or NUL. The jail controls `HTTPS_PROXY` when egress is enabled.
- `[egress].allow` accepts exact `host:port` entries, such as `"api.example.com:443"` or `"203.0.113.8:443"`. A missing or empty list preserves the default: no proxy, no loopback interface, and no network access.
- A nonempty egress list starts a host-side relay and a jailed loopback bridge. The guest receives `HTTPS_PROXY` and `https_proxy` set to `http://127.0.0.1:3128`; clients must honor one of these variables to use the proxy. Direct outbound connections remain blocked by the network namespace.
- The relay admits only HTTP `CONNECT` requests whose exact authority is allowlisted. For DNS names it resolves on the host and checks that the TLS ClientHello SNI matches the requested name. ECH is refused because the relay cannot inspect its inner server name. IP-literal entries skip SNI validation.
- Egress rules are host-and-port filters, not URL, path, account, or tenant filters. DNS names may resolve to private addresses, so an allowed hostname can create SSRF exposure; IP literals can reach exactly the address you allow. Shared CDNs can serve many tenants from one hostname or address. Allow only destinations the guest is trusted to contact.
- Tools that ignore `HTTPS_PROXY` cannot use egress. Clients that need `/etc` files such as CA bundles or resolver settings may also fail in this minimal root.
- A policy file inside a tree that the guest can write is refused, because the guest could rewrite the policy that the next run reads.
- The exit status is the guest's exit code. A guest killed by signal `N` exits with `128 + N`. A launch failure prints the error chain and exits with 1.

### Enforcement and limits

Enforced by the kernel:

- **Filesystem.** Only the trees above are mounted. The host root is detached after `pivot_root`, and the new root is read-only. `/tmp` is `noexec,nosuid,nodev`, so a program copied there fails to start with `EACCES`. Writable trees are `nosuid,nodev`, and also `noexec` with `noexec_writable`. Read-only trees keep the flags of the host mount they come from.
- **Network.** With no egress allowlist, the guest's network namespace has no interface up, so connections fail, including to loopback. With egress enabled, only `lo` is brought up; an in-namespace TCP bridge reaches a host-side Unix-socket relay, which enforces the CONNECT allowlist. No guest interface has a route to the host or the wider network.
- **Kernel interfaces.** `mount`, `unshare`, `setns`, `pivot_root`, `ptrace`, `bpf`, `io_uring`, module loading, keyrings, and clock or hostname changes return `EPERM`. The full list is `GUEST_DENIED` in `crates/sandbox-run/src/enter.rs`. Namespace-creating `clone` also returns `EPERM`, and terminal input injection (`TIOCSTI`) is denied.
- **Limits.** `RLIMIT_NOFILE` and `RLIMIT_NPROC` are set to the policy values, with hard limits equal to soft limits, so the guest cannot raise them. When the policy sets them, `RLIMIT_CPU`, `RLIMIT_AS`, and `RLIMIT_FSIZE` are set the same way. A process that uses up its CPU time is killed with `SIGKILL`, an allocation past the address-space limit fails with `ENOMEM`, and a write past the file-size limit raises `SIGXFSZ` (or fails with `EFBIG` if the process ignores that signal). `/tmp` is capped by its tmpfs size.

Not enforced:

- The namespace launcher applies the CPU-time, address-space, and file-size caps to itself after starting helpers and before spawning the guest. A very small address-space limit can therefore fail or abort the launcher before the guest starts. Helpers retain the inherited limits, not these guest caps.
- CPU time, memory, and disk use have no limit for the guest as a whole. The CPU, address-space, and file-size limits apply to each process separately, so a guest that may fork can multiply them by `max_processes`, and a new process gets a fresh CPU budget. The address-space limit counts reserved virtual memory, not resident memory, so it can stop runtimes that reserve large ranges up front (JIT engines, Go). The file-size limit applies to each file: a read-write project or mount can still fill the host disk with many files, and `tmp_bytes` covers only `/tmp`. Wall-clock time is not limited. This launcher does not manage cgroups; aggregate limits would require a suitably delegated cgroup v2 subtree or a privileged supervisor.
- The seccomp filters deny a list of calls; they do not allow only a list. `execve` is allowed, so the guest can run any executable in a read-only tree, and by default one it writes into a read-write project or mount. `noexec` stops only the direct execution of files on that mount: an interpreter from `/usr` can still run a script stored there, and a program can still map code it generated.
- Threads count toward `max_processes`, so the guest can fork up to that limit.
- The guest shares the host kernel. A kernel bug reachable through unprivileged user namespaces is outside this boundary. Only a VM tier would remove that dependency.
- Tools that need `/etc` (CA bundles, resolver configuration, passwd entries) or `/proc` fail inside the jail.
- A project or mount source that has a mount point beneath it fails before the guest starts, with `bind a host directory: Invalid argument`. This is fail-closed, but it is a usability limit.
- Only Linux on x86_64 is verified. The launcher needs unprivileged user namespaces and util-linux `unshare`.

## Current scope and limitations

- `sandbox-types`, `sandbox-pal`, Unix and fake PALs, view, permission, and quota crates provide the initial Rust policy stack.
- Unix filesystem operations take one validated component at a time (no `/`, `.`, or `..`) relative to an already-open parent descriptor. The host-selected constructor path is trusted and may itself contain symlinks or `..`; confinement starts at the resulting handle. With the default `Resolution::Auto` on Linux, opens use `openat2` with `RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS`, and followed `stat_at` uses `openat2(O_PATH)` with `RESOLVE_BENEATH | RESOLVE_NO_MAGICLINKS` then `fstat`. A followed stat may resolve relative symlinks, including targets containing `..`, only while resolution stays beneath the supplied directory handle, not merely somewhere under the original PAL root. Absolute targets, targets that step above that handle (even if they would re-enter it), and magic links are refused. Every `openat2` error propagates without fallback or retry, including `ENOSYS` on older kernels and `EPERM` from a denying seccomp filter. The explicit `Resolution::ComponentWalk` option, also used by default on other Unix hosts, uses `openat` with `O_NOFOLLOW` on a validated single component; a followed stat then uses an unfollowed `statat` and refuses every symlink with `ELOOP`. This option relies on validation rather than `RESOLVE_BENEATH` and is never selected automatically on Linux. `mkdirat`, `unlinkat`, `renameat`, and unfollowed stats act on the final entry without following it. Tests exercise both strategies against atomic symlink swaps and inject `ENOSYS`/`EPERM` to verify the Linux default fails closed. `RESOLVE_NO_XDEV` is not set, so mounts below a handle remain reachable. Neither strategy detects a host moving an already-open directory outside the root, changing mounts, or introducing hard links to outside files; these are per-lookup guarantees, not whole-root or hostile-host isolation.
- `sandbox-pal-windows` implements the PAL with `std` filesystem operations that refuse reparse points, but only on Windows. Other hosts get a fail-closed build where every operation returns `Unsupported`. The Linux gate exercises only the fail-closed path. A separate `windows-latest` CI job is configured to build, lint, and test the Windows implementation and the portable `sandbox-types`, `sandbox-pal`, `sandbox-fake-pal`, `sandbox-perm`, and `sandbox-jail` crates, and to check workspace formatting; native Windows behavior remains unverified until that job first passes.
- `sandbox-jail` accounts for operations, open handles, sockets, file size, and bytes written. `Sandbox::connect` checks an exact `(address, port)` allowlist before the PAL and returns a socket supporting `send`/`recv`; socket and operation quotas are applied. `Sandbox::sleep` checks a sleep limit before the PAL. `Sandbox::wall_time` applies the configured host or fixed wall-clock policy, `monotonic_time` remains PAL-driven, and `hostname` exposes a validated virtual hostname; all three consume operation quota. These APIs affect only guests that call through the libOS. Native ELF system clock/hostname calls are not virtualized. The Linux launcher restricts process creation but does not prevent `execve`/`execveat` image replacement; it mounts tmpfs `noexec` and can mount writable binds `noexec`, which stops only direct execution of files there. It can set per-process CPU-time, address-space, and file-size rlimits, but CPU, guest-memory, and disk policies for a whole process tree remain incomplete.
- `sandbox-view` parses only the filesystem subset `--bind`, `--ro-bind`, `--hide`, and `--ro`. It is not the bubblewrap launcher and does not create namespaces, tmpfs mounts, or process isolation. Separately, Linux `carcel run` and `carcel jail` apply namespace/mount isolation and close inherited descriptors, and they can enforce open-file and process caps and per-process CPU-time, address-space, and file-size rlimits; `jail` has no network unless its policy explicitly enables allowlisted HTTPS proxy egress. There are no CPU, memory, or disk limits for the guest's process tree as a whole, so neither command is a production-grade sandbox.
- `sandbox-broker` provides an in-process session with bounded handles and I/O requests through the policy stack. Its only transport is the `sandbox-wire` Unix-socket server below, and it is not yet an untrusted-guest security boundary.
- `sandbox-wire` decodes bounded, versioned binary frames (open/read/write/close; big-endian, `u16` lengths, `u64` session handles) into broker calls and maps every failure to a status byte. Reads and writes are capped at 32 KiB by the broker. `read_frame`/`write_frame` carry frames over any stream as a big-endian `u32` length prefix (bounded by the maximum frame size, clean EOF is `None`, truncation is `UnexpectedEof`). `serve` runs a whole session over a reader/writer pair until clean EOF (policy failures become status bytes; framing and stream failures end the session as `FrameError`). `Client` implements the same protocol over a reader/writer pair. Transport and malformed-response failures invalidate the client session; valid server errors do not. On Unix, `Server::spawn` serves a `UnixListener` (or any `Listener` implementation) from an accept thread, with one thread and one caller-built `Broker` per connection. It caps concurrent sessions and closes over-limit connections at once, ends a session whose complete request or response (including flush) misses its read or write deadline, reports per-connection failures to a callback without stopping, and `Server::shutdown` shuts down live sessions and joins every thread. A panicking report callback stops the server but still shuts down and joins the sessions; shutdown cannot interrupt a caller's blocked factory, broker operation, or report callback. An optional peer-uid check reads `SO_PEERCRED` on Linux and rejects every peer elsewhere. `connect_unix` returns a `Client` for a socket path. The transport is not an untrusted-guest security boundary: access control depends on the socket file's permissions and the optional uid check, which identifies a user rather than a process; the protocol has not been fuzzed or reviewed against a hostile peer; and sessions have no CPU or memory limits beyond the frame, handle, and session bounds. There is no vsock transport yet.
- `minivm` and `minivm-libos` currently provide policy/resource primitives. `minivm` validates bounded static x86_64 ELF images, recognizes the Xen PVH physical-entry note, and can copy validated load segments plus zero-filled tails through a caller-supplied guest-physical-memory interface; this does not map memory or enter the guest. `minivm-libos::MemFs` is a read-only translator for one caller-borrowed root file. `minivm-libos::RamFs` provides a caller-backed, fixed-capacity writable root containing a fixed array of files, with stable object IDs by array order, partial writes, zero-filled gaps, and logical resizing. `FileDescriptorTable` adds generation-checked file and directory opens/closes, per-descriptor access rights, seek/read/write/resize operations, directory enumeration, and namespace-routed I/O. Translators report in-memory file metadata (size, 0o777 permission bits, and a caller-supplied logical modification tick; `RamFs` stamps its caller-advanced clock on writes and resizes and supports `set_mode`/`set_modified`), `FileDescriptorTable::stat`/`set_mode`/`set_modified` expose it, and `open` refuses access the object's owner read/write bits do not grant (there are no users or groups; the read-only `MemFs` therefore refuses write opens). `ProcessTable` provides bounded lifecycle bookkeeping, not a runnable process model; its precise ownership and cleanup limits are described below. `AddressSpace` maintains bounded W^X-checked mappings and exposes a no-allocation mapping iterator for backend synchronization. A process model beyond that bookkeeping, persistent (on-disk) metadata, and a Linux-compatible guest ABI remain future work. The Linux x86_64 `minivm-vmm` crate boots such an image end to end on KVM: it validates the ELF with `minivm`, rejects a PVH entry outside an executable load segment and any segment overlapping its boot data at guest-physical `0x6000..0x7000` (PVH start-info block, GDT, IDT, exception stubs, and boot stack), copies the segments into KVM-backed guest RAM through `minivm`'s `GuestMemory` loader interface (a segment outside RAM fails the load), enters the guest at its PVH entry in 32-bit protected mode, and collects console output. Its device model is the port `0xE9` debug console, a polling 16550-style UART at COM1 (`0x3F8..=0x3FF`), and an exit port. Bytes the guest writes to the UART transmit register (including `rep outsb`) join the same console buffer in order, under the same console bound; the line status register always reports an empty transmitter, so guests that poll it work; the divisor-latch bit selects separate, readable baud-divisor registers instead of transmitting. Line control, scratch, and the defined interrupt-enable and modem-control bits round-trip. Modem-control loopback routes transmissions to a single-byte receive register instead of the console and reflects modem outputs as status inputs (delta bits are not modelled); an unread byte is replaced by the newest one with a read-to-clear overrun flag. Reads consume receive data or clear status independently for each byte of `rep insb`. There is no external receiver, FIFO, or UART interrupt; interrupt identification always reads `0x01` (nothing pending), and only one-byte UART accesses are served. The guest stops cleanly with `hlt` or by writing an exit code to the isa-debug-exit-style port `0x501` (the code is the written value, not QEMU's `(value << 1) | 1`), and the boot returns the stop reason, the console output, and the exit count. Any other port read or write (unmapped ports fail the boot rather than reading `0xFF`), any access to guest-physical memory outside RAM (MMIO), and any other vCPU exit, such as the shutdown after a triple fault, fails the boot with a typed error. Until the guest loads its own IDT, the monitor's flat GDT, boot stack, and 32-vector IDT route each CPU exception to a stub that reports it through port `0x503`, so a fault such as `ud2` or a bad segment load fails the boot with the vector, error code, and `eip` rather than a bare triple fault; this needs a usable guest stack, and a guest that replaces the IDT gets no such reporting. The monitor also has a deterministic virtual timer, off by default: with `BootConfig::timer_interrupts` set to N, a guest that executes `hlt` with interrupts enabled is woken by vector `0x20` (up to N times) instead of stopping, and the guest must handle it through an IDT it installs itself; a `hlt` with interrupts disabled or after the Nth wake-up stops the guest, and the boot reports how many interrupts were delivered. Time passes only while the guest idles, and the interrupt is queued with `KVM_INTERRUPT` without an in-kernel interrupt controller, so there is no PIC, APIC, or wall-clock timer (`sandbox-hal` can create an in-kernel irqchip, but the monitor does not use it). The default boot bounds RAM at 16 MiB, vCPU exits at 1000, and console output at 64 KiB. The guest ABI remains only a minimal PVH entry contract: exceptions are reported, not handled, and there is no interrupt controller, no other interrupt source, virtio or other device beyond the ones above, SMP, Linux-compatible ABI, or complete unikernel yet.
- Virtual chmod is a portable Rust parser in `sandbox-perm` with no uutils dependency. `sandbox-view` provides a virtual `chroot` that changes the guest root in the view. Neither calls the host `chmod` or `chroot`, and neither is a substitute for host isolation.

### Bounded LibOS process bookkeeping

The process module is limited to `ProcessTable`: fixed-capacity slots, generation-checked IDs, running/exited states, parent/child links, live and per-parent spawn limits, and nonblocking, collect-once `wait`. It does not launch or schedule anything. Exit reparents both running and exited children to the exiting process's parent, or to the embedder (`None`). There is no dedicated init process or PID 1; the embedder must collect root exits. Zombies consume slots and child quota until collected, but not live quota. Adoption may exceed the child limit and then blocks further spawns for that parent; exit itself cannot fail because of that limit.

The caller must provide unique table identities, including across replacement tables whose old IDs may still exist. `ProcessId::slot` is an array index, not an authorization check: validate the full ID and require `ProcessState::Running` before process I/O. Address spaces, descriptor ownership, and cleanup are not integrated. An embedder can keep parallel descriptor tables, but must check process ownership itself and close descriptors before reusing a process slot. Retain each descriptor table's generations instead of resetting it with a fresh table; descriptors themselves carry no process identity. There is no fork/exec, descriptor inheritance, blocking wait, signal handling, scheduler, Linux ABI, or isolation guarantee in this module.

File metadata is likewise an in-memory capability policy, not Linux semantics: owner read/write bits gate new opens, `stat` needs read access, and metadata updates need write access. Existing descriptors retain their rights after mode changes. Translators without metadata skip open-time mode checks; the translator remains responsible for its operations. `FileMode` validates the nine permission bits, and timestamps are caller-supplied logical ticks, not host clock reads or persistent timestamps.

## Workspace checks

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace --no-fail-fast
cargo xtask security
cargo xtask coverage
cargo xtask ci
cargo xtask clean-profraw
```

`cargo xtask clean-profraw` removes `*.profraw` coverage profiles left under the workspace, except inside `.git` and `target`. `cargo xtask security` runs `cargo deny check advisories bans licenses sources` and `cargo audit --file Cargo.lock`. It needs `cargo-deny` and `cargo-audit` installed, and it fetches the RustSec advisory database over the network. `cargo xtask coverage` needs `cargo-llvm-cov` and the `llvm-tools` rustup component.

### Windows CI

The `windows-latest` job checks workspace formatting and runs Clippy with warnings denied and tests for `sandbox-pal-windows`, `sandbox-types`, `sandbox-pal`, `sandbox-fake-pal`, `sandbox-perm`, and `sandbox-jail`, using the committed lockfile. It first requires file and directory symbolic-link creation, so missing runner privileges fail the job instead of skipping the PAL's link-rejection tests. Linux-only tests, including the host `chmod` comparison, do not run there. The Windows job does not run the Linux security or coverage gates; cross-compilation on Linux is not evidence that native Windows tests pass.

### Coverage gate

The gate requires 100% line and region coverage for every source file reported by the workspace coverage run, including `xtask`. Source comments cannot exempt any missed code. A single platform run does not establish coverage for other platforms.

Jail tests with a policy stage coverage profiles in a private per-fixture directory mounted at the profile path inside the jail, rather than granting write access to the directory containing the `carcel` executable. The host relay also writes into staging; fixture teardown collects these profiles for `cargo llvm-cov`. This test-only handling is inactive without `LLVM_PROFILE_FILE` and does not change production sandbox policy.

- **Metric.** `llvm-cov` counts each monomorphized instance of a generic function separately. The gate merges code regions by source span across instances, so a span is covered when any instance executes it. A line is missed only when a region starting on it is uncovered and no region starting on it runs.

### Security gate

`cargo xtask security` checks advisories, bans, licenses, and sources with `cargo-deny`, and checks `Cargo.lock` with `cargo-audit`. The workspace is licensed MIT (`[workspace.package]` in the root `Cargo.toml`, inherited by every member), and `deny.toml` `[licenses]` lists the permitted third-party licenses. Add a license to that allow-list only after reviewing it.
