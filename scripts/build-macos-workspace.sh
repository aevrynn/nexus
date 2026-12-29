#!/usr/bin/env bash
# Build the configuration library without the forwarding runtime.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
out="${1:?missing destination directory}"
profile="${2:-release}"
mkdir -p "$out"
out="$(cd "$out" && pwd)"
cd "$root/mcpp/apple-client"
mcpp --locked build --profile "$profile" --target aarch64-macos --strict nexus_workspace
lib="target/aarch64-macos/$profile/bin/libnexus_workspace.dylib"
test -s "$lib"
install -m 755 "$lib" "$out/libnexus_workspace.dylib"
