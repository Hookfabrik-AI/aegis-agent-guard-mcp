#!/bin/sh
set -eu
case "$*" in ""|--files-only) ;; *) echo "Usage: sh build.sh [--files-only]" >&2; exit 2 ;; esac
cd "$(dirname "$0")"
if [ "$(id -u)" = 0 ]; then echo "Build as a regular user." >&2; exit 1; fi
if ! command -v cargo >/dev/null; then PATH="$HOME/.cargo/bin:$PATH"; fi
export PATH
cargo build --offline --locked --release --manifest-path prototype/native/Cargo.toml
cc -shared -fPIC -O2 -Wall -Wextra research/p4/native/signing.c -o research/p4/native/libp4_signing.so -lcrypto
[ "${1:-}" = --files-only ] && exit 0
python3 -I -B research/p7/build_native.py
