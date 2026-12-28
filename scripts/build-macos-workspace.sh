#!/usr/bin/env bash
# Build the configuration library without the forwarding runtime.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
out="${1:?missing destination directory}"
profile="${2:-release}"
mkdir -p "$out"
out="$(cd "$out" && pwd)"
cd "$root/mcpp/apple-client"
log="$(mktemp)"
trap 'rm -f "$log"' EXIT
mcpp --locked build --profile "$profile" --target aarch64-macos --strict --print-fingerprint nexus_workspace 2>&1 | tee "$log"
lineage="$(awk '/^Lineage:/{print $2;exit}' "$log")"
[[ "$lineage" =~ ^[[:xdigit:]]+$ ]]
lib="$(find target -type f -path "*/$lineage/bin/libnexus_workspace.dylib" -print -quit)"
test -s "$lib"
install -m 755 "$lib" "$out/libnexus_workspace.dylib"
