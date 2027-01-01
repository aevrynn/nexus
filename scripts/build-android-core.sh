#!/usr/bin/env bash
# Build the VPN child with Bionic at the application's minimum API level.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
source "$ROOT/scripts/build-nxd-release.sh"
if (( $# > 1 )); then
    echo 'usage: build-android-core.sh [out]' >&2
    exit 2
fi
out="$(realpath -m "${1:-$ROOT/dist-android-core/nxd-arm64}")"
build_nxd_release android "$ROOT/mcpp/android-arm64" aarch64-linux-android "$out"
elf="$(LC_ALL=C readelf -Whld "$out")"
grep -Eq 'Machine:[[:space:]]+AArch64' <<< "$elf"
grep -Eq 'Type:[[:space:]]+DYN' <<< "$elf"
grep -Fq 'Requesting program interpreter: /system/bin/linker64]' <<< "$elf"
grep -Eq '\(NEEDED\).*\[libc\.so\]' <<< "$elf"
while read -r dep; do
    case "$dep" in
        libc.so|libm.so|libdl.so) ;;
        *) echo "Unexpected Android runtime library $dep" >&2; exit 1 ;;
    esac
done < <(sed -n 's/.*(NEEDED).*\[\([^]]*\)\].*/\1/p' <<< "$elf")
while read -r align; do
    (( align >= 16384 )) || { echo "Android LOAD alignment $align is below 16 KiB" >&2; exit 1; }
done < <(awk '$1 == "LOAD" { print $NF }' <<< "$elf")
