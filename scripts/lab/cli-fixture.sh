#!/usr/bin/env bash
# Shell functions shared by the CLI scenarios.
set -euo pipefail
umask 077

lab_scripts=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
keytog=${KEYTOG_BIN:-"$lab_scripts/../../target/debug/keytog"}

fail() { printf 'keytog CLI scenario: %s\n' "$*" >&2; exit 1; }

new_vault() {
    local did=$1 pds=$2
    [[ -x $keytog ]] || fail 'Build keytog or set KEYTOG_BIN to the executable.'
    command -v jq >/dev/null || fail 'Missing command: jq'
    fixture=$(mktemp -d)
    trap 'rm -rf -- "${fixture:-}"' EXIT
    fixture=$(cd -- "$fixture" && pwd -P)
    cli vault init --allow-placeholder-namespace --repository-did "$did" --pds-url "$pds" \
        --replica-path "$fixture/replica" --share-dir "$fixture/shares" \
        --holder alpha --holder bravo --holder charlie --holder delta --holder echo >/dev/null
}

cli() {
    "$keytog" --vault "$fixture/vault.json" --signer-file "$fixture/signer.json" "$@" </dev/null
}

expect_exit() {
    local expected=$1 status=0
    shift
    cli "$@" >"$fixture/stdout" 2>"$fixture/stderr" || status=$?
    [[ $status == "$expected" ]] || fail "Expected exit $expected, got $status for $1 $2."
}
