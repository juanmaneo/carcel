# Coding Style

These rules are mandatory for contributors and coding agents working in this repository. This is a Rust workspace on edition 2024 and stable Rust. The general rules apply to every change; Rust-specific requirements below add detail and take precedence where a Rust-specific rule is more precise.

## 1. Safety of the user's work

1. Never delete a file or directory. To move something, copy it with `cp -a` and leave the original for the user to remove.
2. Never overwrite, revert, or clean up changes you did not make.
3. Never put a secret (API key, password, token) in a file. Secrets come from the environment.

## 2. Verification

1. Code is not done until it compiles and its checks pass. Run the actual tools, inspect their output, fix failures, and rerun. Never claim a check passed unless it did.
2. The minimum Rust check is `cargo check` for all targets touched.
3. The full Rust check is `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, `cargo test`, and this workspace's project gate, `cargo xtask ci`, when applicable.
4. Clippy warnings are errors. Never silence one with `#[allow(...)]` without a comment explaining why.
5. Any quality gate defined by the project must pass before handing work back. Coverage thresholds must not be lowered to make a change pass.
6. Run tests when a change affects something the compiler, build, or tests read. Comment-only and Markdown-only edits do not require tests.
7. Scope checks before broadening them: test the touched code first, then run the full gate when the change is complete.
8. If a check cannot be run, say which check was skipped and why.

## 3. Errors

1. Never swallow an error. Propagate it with the language's typed mechanism and retain its cause. Only best-effort cleanup may ignore a failure, with a comment explaining why.
2. In Rust, propagate errors with `?`. Library code must not call `unwrap()`, `expect()`, or `panic!()` on a `Result` or an `Option` that may be empty. Do not ship `todo!()` or `unimplemented!()`.
3. Tests may use `expect("what should have happened")` as an assertion.
4. Never discard a fallible result with `let _ = fallible()`, `.ok()`, `.unwrap_or_default()`, `.is_ok()`, or `if let Ok(..)` that drops the `Err`. Only best-effort cleanup is exempt, with a comment explaining why.
5. Keep errors typed through the stack. Use one `thiserror` enum per crate or module boundary, with `#[from]` / `#[source]` to preserve the cause chain and `kind()` / `raw_os_error()` where relevant. Do not use `String`, `bool`, `Option`, or `Box<dyn Error>` to represent an error mid-stack. `anyhow` is for a binary's `main` or tests, never a library.
6. Convert an error to text only at an edge such as an HTTP response, log line, or UI.
7. When an API must return `io::Error`, add context with `io::Error::new(err.kind(), format!("{context}: {err}"))`; do not use `io::Error::other(text)` for this.
8. Every `?` introduces an error path and coverage region; add a test for each such path.

## 4. Design, ownership, and allocation

1. Prefer the simplest design that solves the problem. Avoid speculative abstractions and unused flexibility.
2. Keep one source of truth for each fact. Duplicate only when sharing would couple unrelated concerns.
3. Fix root causes, not symptoms. Keep changes minimal and consistent with existing style; do not rename or reformat unrelated code.
4. Prefer the standard library, then dependencies already used by the project. A new dependency needs a reason the standard library and existing dependencies cannot meet the need.
5. Borrow before cloning. Clone only when ownership is genuinely needed, never just to appease the borrow checker.
6. Take general borrowed parameter types: `&str` rather than `&String`, `&[T]` rather than `&Vec<T>`, `impl AsRef<Path>` for paths, and `impl IntoIterator` when only iteration is needed.
7. Return owned values and let callers choose whether to borrow them.
8. Use `Rc` / `Arc` only for real shared ownership and `RefCell` / `Mutex` only for real shared mutation. Keep lock scopes short and never hold a lock across `.await`.
9. Prefer iterators over index loops. Collect only when an owned collection is needed.
10. Do not use global mutable state; pass dependencies explicitly.

## 5. Types and naming

1. Never shadow a variable, including in an inner scope. Do not reuse a name for a different value.
2. Make invalid states unrepresentable: use enums instead of boolean flags, newtypes for units and IDs, and validated constructors that return `Result`.
3. Do not use lossy `as` casts between numeric types. Prefer `From` / `TryFrom` (for example, `u32::try_from(x)?`). Use `as` only when the conversion is lossless and obvious, or for floating-point math with a comment.
4. Mark results that must not be ignored with `#[must_use]`. Use `#[non_exhaustive]` on public enums that may grow.
5. Derive `Debug` on public types. Derive `Clone`, `PartialEq`, `Eq`, `Hash`, and `Default` only when each is meaningful.
6. Follow Rust API naming conventions: `as_` for cheap borrowing, `to_` for costly conversion, `into_` for consuming conversion, `try_` for fallible operations, and `new` / `with_` / `from_` for constructors.
7. Keep visibility minimal: use `pub(crate)` by default and `pub` only for the real public API.

## 6. Unsafe code and environment

1. Zero `unsafe` is the target. Treat every `unsafe` block as a defect until it is shown to be unavoidable.
2. Crates that do not need unsafe code must set `[lints.rust] unsafe_code = "forbid"`. Never lift a `forbid` lint.
3. Prefer safe wrappers in this order: the standard library, a dependency already used by the project (such as `rustix` or `memmap2`), and raw `libc` only as a last resort.
4. If unsafe code is unavoidable (for example, an FFI to a C SDK or hardware registers), isolate it in one module per SDK, window, or syscall. Put `#![allow(unsafe_code)]` on that module only. Every unsafe block needs a `// SAFETY:` comment stating its invariant; check the invariant in safe code first and expose a thin wrapper returning typed errors.
5. `std::env::set_var` and `std::env::remove_var` are forbidden, including in tests. Use `Command::env` or pass the lookup to the sole entry point.
6. If a change adds unsafe code, say so in the handoff summary and state which safe alternatives were tried.

## 7. Tests and coverage

1. Keep tests separate from production code. Rust integration tests belong in `tests/` and must exercise the public API. Do not test private functions or add `#[cfg(test)] mod tests` inside source files.
2. Do not add public test hooks, including a `foo_with_clock` twin, a `#[doc(hidden)]` helper, or a feature used only by tests. Fake below the API using simulators, mock servers, `Command::env`, or files.
3. Shared test helpers belong under `tests/`, in a helper crate or module, never in production code.
4. Adding code always adds tests; coverage must never decrease. Every error path must be tested, and an existing coverage gate must remain at its threshold.
5. Each test should assert one behavior and state in its failure message what should have happened.

## 8. Concurrency and async

1. Prefer message passing (channels) over shared state.
2. Do not perform blocking file, network, sleep, or heavy-compute work inside an async task. Use the runtime's async APIs or `spawn_blocking`.
3. Every spawned thread or task must be joined or owned by something that joins it; propagate its errors.

## 9. Comments and documentation

1. Names say what; code says how; comments say why. Comments must explain an invariant, constraint, trade-off, or workaround, not restate the code.
2. Add `///` documentation to every public item, documenting its contract, errors (`# Errors`), and panics (`# Panics`) where applicable. Include examples when useful; doctests must compile.
3. Update `README.md` in the same change when commands, files, or architecture change.

## 10. Dependencies

1. A new crate needs a reason the standard library and existing dependencies cannot cover the requirement.
2. Prefer small, maintained, widely used crates with permissive licenses.
3. Enable only the features used; use `default-features = false` when appropriate.

## 11. Agent communication and handoff

1. Do not use greetings, preambles, or restate the request. Start with the answer or action.
2. Be concise and direct; include detail only when it helps a decision.
3. Ground claims in the code, tool output, or a reliable source. Label inferences and uncertainty.
4. State when an assumption is wrong or risky, even if that contradicts the request.
5. Ask only when required information is genuinely unavailable or proceeding would be risky.
6. When a turn changes files, finish with a plain-ASCII change log in this format. Use at most 10 bullets and describe behavior changes only, not tests or file lists:

   ```text
   [module] What the change is about

     - module: one behavior change, its reason or effect on the same line
   ```

## 12. Rule-file maintenance

1. Do not modify rule files unless the user asks.
2. Keep rule files static: no timestamps or session-specific values.
