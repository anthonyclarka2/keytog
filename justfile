# Local task runner. Verification runs on sulaco/local (.github/workflows/*.yml.disabled remain disabled).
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

# Advisories only. Run locally or on sulaco (`just advisories`).
advisories:
    cargo deny check advisories

# Audit normal dependency tree of keytog-cli for test-only or forbidden crates/features.
release-audit:
    #!/usr/bin/env bash
    set -euo pipefail
    tree=$(cargo tree --locked -p keytog-cli --edges normal -e features)
    echo "$tree"
    for forbidden in test-support rand_chacha wiremock rcgen proptest aws-lc-rs; do
        if grep -qE "(^|[^[:alnum:]_])${forbidden}([^[:alnum:]_]|$)" <<< "$tree"; then
            echo "ERROR: forbidden dependency or feature '${forbidden}' found in keytog-cli normal dependency tree!" >&2
            exit 1
        fi
    done
    echo "release-audit passed: no forbidden crates or test-support features in keytog-cli."

# Web UI typecheck, lint, build, and Playwright Slice 1 parity suite.
web-parity:
    cd apps/web && pnpm install --frozen-lockfile && pnpm run typecheck && pnpm run lint && pnpm run build && pnpm run test:e2e

# Tauri v2 desktop wrapper gates (apps/keytog-gui).
tauri-gui:
    mkdir -p apps/web/dist && [ -f apps/web/dist/index.html ] || printf '<!doctype html><html><body></body></html>\n' > apps/web/dist/index.html
    cargo fmt --manifest-path apps/keytog-gui/Cargo.toml -- --check
    cargo clippy --manifest-path apps/keytog-gui/Cargo.toml --all-targets -- -D warnings
    cargo test --manifest-path apps/keytog-gui/Cargo.toml
    cargo check --manifest-path apps/keytog-gui/Cargo.toml --all-targets

# Run nightly fuzzing smoke campaign across all 7 targets (requires nightly + cargo-fuzz).
fuzz-smoke:
    ./scripts/lab/fuzz-nightly

# Promote a fuzz crash artifact into fuzz/regressions/<target>/ for corpus replay.
fuzz-promote target artifact:
    mkdir -p "fuzz/regressions/{{target}}"
    cp "{{artifact}}" "fuzz/regressions/{{target}}/$(basename "{{artifact}}")"
    @echo "Promoted {{artifact}} -> fuzz/regressions/{{target}}/$(basename "{{artifact}}")"
    @echo "Run 'cargo test --workspace --locked fuzz_corpus' to verify regression replay."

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
