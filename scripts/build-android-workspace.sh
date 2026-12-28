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
log="$(mktemp)"
trap 'rm -f "$log"' EXIT
mcpp --locked build --profile release --strict --target "$target" --print-fingerprint nexus_workspace 2>&1 | tee "$log"
lineage="$(awk '/^Lineage:/{print $2;exit}' "$log")"
[[ "$lineage" =~ ^[[:xdigit:]]+$ ]]
lib="target/$target/$lineage/bin/libnexus_workspace.so"
test -s "$lib"
if ! cmp -s "$lib" "$out/libnexus_workspace.so"; then
    install -m 0755 "$lib" "$out/libnexus_workspace.so"
fi
