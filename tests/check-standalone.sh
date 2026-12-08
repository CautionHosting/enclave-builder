#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Caution SEZC
# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Commercial
# Build only a copied builder tree, without relying on the platform workspace.
set -euo pipefail
root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
python3 -B "$root/tests/test_standalone.py"
parent=${TMPDIR:-/tmp}
work=$(mktemp -d "$parent/enclave-builder-isolated.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT
# Preserve links so an escaping source cannot be silently dereferenced into the copy.
tar -C "$root" --exclude='./target' --exclude='./.git' --exclude='__pycache__' -cf - . |
    tar -C "$work" -xf -
cd "$work"
work=$(pwd -P)
python3 -B tests/test_standalone.py
workspace=$(cargo locate-project --workspace --message-format plain)
if [ "$workspace" != "$work/Cargo.toml" ]; then
    printf 'Refusing non-standalone Cargo workspace: %s\n' "$workspace" >&2
    exit 1
fi
cargo clippy --locked --all-targets --all-features -- -D warnings
cargo test --locked --all-features
cargo build --locked --all-features --bins
if [ "$(uname -s)" = Linux ]; then
    cargo clippy --locked --manifest-path src/tap-framer/Cargo.toml --all-targets -- -D warnings
    cargo test --locked --manifest-path src/tap-framer/Cargo.toml
fi
