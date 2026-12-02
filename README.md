# carcel

A Rust workspace exploring a composable sandbox/libOS architecture. The current runnable PoC is a **policy-layer demonstration**, not a host-enforced container or a complete VM.

## Minimal Unix PoC

Create a host root with a bind source and a hidden directory:

```sh
mkdir -p /tmp/carcel-root/data /tmp/carcel-root/secret
printf 'hello from the sandbox\n' > /tmp/carcel-root/data/message
printf 'not visible\n' > /tmp/carcel-root/secret/token
```

Read a file through the sandbox layers:

```sh
cargo run -- /tmp/carcel-root --read /data/message
```

Try the denied operations:

```sh
cargo run -- /tmp/carcel-root --read /secret/token
cargo run -- /tmp/carcel-root --read /data/../secret/token
cargo run -- /tmp/carcel-root --write /data/message
```

The CLI constructs the Unix PAL over the supplied root, binds host `data/` read-only at virtual `/data`, hides virtual `/secret`, assigns virtual uid/gid `1000`, and routes opens and reads/writes through `view → perm → jail → PAL`. An optional final argument supplies a chmod-style virtual mode specification, parsed with uutils' `uucore::mode` (for example `0600` or `u+r`). This changes only virtual metadata; it does not change host permissions.

`ROOT` is an explicit trusted host directory supplied by the operator. This PoC does not call `chroot`, create OS namespaces, launch arbitrary guests, or claim confinement from malicious native code. Do not expose an untrusted process to the host root or treat this CLI as a production sandbox.

## Current scope and limitations

- `sandbox-types`, `sandbox-pal`, Unix and fake PALs, view, permission, and quota crates provide the initial Rust policy stack.
- Unix filesystem operations use descriptor-relative `rustix` calls and reject symlinks during component opens. This is conservative but is not a proof of race-free resolution.
- `sandbox-pal-windows` is a fail-closed stub; Windows execution is unavailable.
- `sandbox-jail` currently accounts for operations, open handles, file size, and bytes written. It does not enforce network, process, hostname, clock, CPU, or guest memory policies.
- `sandbox-view` parses only the filesystem subset `--bind`, `--ro-bind`, `--hide`, and `--ro`. It is not the bubblewrap launcher and does not create namespaces, tmpfs mounts, or process isolation.
- `minivm` and `minivm-libos` currently provide policy/resource primitives. There is no bootable unikernel, hypervisor backend, WASI runtime, process model, or Linux-compatible guest ABI yet.
- Rust coreutils mode parsing is used for virtual chmod semantics. A host `chmod` or `chroot` command is not used as a substitute for virtual permissions or isolation; a safe integration with uutils' command crates remains to be assessed.

## Workspace checks

```sh
cargo fmt --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo xtask security
cargo xtask coverage
cargo xtask ci
```

The coverage gate requires 100% per-file line and region coverage for instrumented workspace sources. It is intentionally strict and may currently fail while the PoC is incomplete.
