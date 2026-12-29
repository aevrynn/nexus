#!/usr/bin/env bash
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
case "${1:?select android or host}" in
    android) target=aarch64-linux-android ;;
    host) target=x86_64-linux-gnu ;;
    *) echo 'expected android or host' >&2; exit 2 ;;
esac
out="${2:?missing destination directory}"
mkdir -p "$out"
out="$(cd "$out" && pwd)"
cd "$root/mcpp/android-client"
mcpp --locked build --profile release --strict --target "$target" nexus_workspace
lib="target/$target/release/bin/libnexus_workspace.so"
test -s "$lib"
if ! cmp -s "$lib" "$out/libnexus_workspace.so"; then
    install -m 0755 "$lib" "$out/libnexus_workspace.so"
fi
