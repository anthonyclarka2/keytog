# Local task runner. CI runs the same commands.
# Run `just` for the default check set, `just --list` for all recipes.

default: check

# Format, clippy, tests, and docs: the CI gates.
check: fmt clippy test doc

fmt:
    cargo fmt --all -- --check

clippy:
    cargo clippy --workspace --all-targets --locked -- -D warnings

test:
    cargo test --workspace --locked

doc:
    RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --locked

# MSRV check. Requires the 1.90.0 toolchain; isolated from target/debug.
msrv:
    cargo +1.90.0 check --workspace --all-targets --locked --target-dir target/msrv

# Dependency policy: advisories, licenses, bans, and sources.
deny:
    cargo deny check

# Advisories only. The scheduled workflow runs this daily.
advisories:
    cargo deny check advisories

# Unused dependencies and spelling.
hygiene: machete typos

machete:
    cargo machete

typos:
    typos

# Dependency freshness. Informational; never a gate.
outdated:
    cargo outdated --root-deps-only

bench:
    cargo bench -p keytog-core --bench keytog

coverage:
    cargo llvm-cov nextest

# Mutation testing. Slow; run on a schedule or before a release.
mutants:
    cargo mutants -p keytog-core

# Remove workspace crate artifacts and incremental caches while keeping compiled deps.
clean-workspace:
    cargo clean --workspace

# Remove isolated MSRV target artifacts.
clean-msrv:
    cargo clean --target-dir target/msrv

# Prune target artifacts unused for N days (requires cargo-sweep).
sweep days="14":
    cargo sweep --time {{days}}

# Preview cargo-sweep cleanup without deleting files.
sweep-dry days="14":
    cargo sweep --dry-run --time {{days}}
