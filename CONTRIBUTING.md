# Development checks

Run the project quality gates from the workspace root:

```sh
cargo xtask security
cargo xtask coverage
cargo xtask ci
cargo xtask clean-profraw
```

- `security` runs `cargo deny check advisories bans licenses sources` and scans the committed `Cargo.lock` with `cargo audit --file Cargo.lock`. The workspace is MIT-licensed; third-party licenses must be on the allow-list in `deny.toml`.
- `coverage` runs the workspace test suite through `cargo llvm-cov`. Every Rust source file included in LLVM's coverage report must have 100% line and region coverage. LLVM may omit files it does not instrument (for example, declaration-only sources); the `xtask` implementation itself is explicitly excluded from the product coverage requirement.
- `ci` runs both gates. GitHub Actions invokes this task for pushes and pull requests.
- `clean-profraw` removes `*.profraw` coverage profiles left under the workspace, except inside `.git`.

The coverage threshold is intentionally strict. The gate will fail until tests cover all instrumented lines and regions in every reported product source file; exclusions should be narrowly justified and reviewed rather than used to lower the threshold.
