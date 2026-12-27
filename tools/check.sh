#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/.."

echo "==> Checking formatting"
cargo fmt --all --check

echo "==> Clippy (host workspace)"
cargo clippy --workspace --exclude netrunner-dll --exclude netrunner-test-host --all-targets -- -D warnings

echo "==> Clippy (Windows x64 target)"
cargo clippy --target x86_64-pc-windows-gnu -p netrunner-dll -p netrunner-test-host --all-targets -- -D warnings

echo "==> Building Windows x64 version.dll"
./tools/build-dll.sh

echo "==> Running end-to-end integration tests"
./tools/e2e.sh
