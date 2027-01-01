#!/usr/bin/env bash
# Build the VPN child with Bionic at the application's minimum API level.
set -euo pipefail
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
out="${1:-$root/dist-android-core/nxd-arm64}"
if (( $# )); then shift; fi
if (( $# != 0 && $# != 2 )); then
    echo 'usage: build-android-core.sh [out [--pgo-generate directory | --pgo-use file]]' >&2
    exit 2
fi
profile=release
export NEXUS_PGO_USE= NEXUS_PGO_GENERATE=
case "${1:-}" in
    --pgo-generate)
        profile=pgo-gen
        mkdir -p "${2:?expected profraw directory}"
        NEXUS_PGO_GENERATE="$(realpath "$2")" ;;
    --pgo-use)
        NEXUS_PGO_USE="$(realpath "${2:?expected merged profdata}")"
        test -s "$NEXUS_PGO_USE" ;;
    "") ;;
    *) echo "Unknown profiling option $1" >&2; exit 2 ;;
esac
out="$(realpath -m "$out")"
cd "$root/mcpp/android-arm64"
mcpp --locked build --target aarch64-linux-android --profile "$profile" --strict nxd
bin="target/aarch64-linux-android/$profile/bin/nxd"
elf="$(LC_ALL=C readelf -Whld "$bin")"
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
builder="$root/scripts/build-protocol-modules.py"
dest="$(dirname "$out")"
if [[ -n "$NEXUS_PGO_USE" && -n "${NEXUS_PGO_STAGE1_DIR:-}" ]]; then
    # Only the host carries PGO instrumentation. Use the same release DSOs
    # as the training run, including the plugin-private third-party archives.
    mkdir -p "$dest"
    modules="$(python3 "$builder" --platform android --list)"
    while IFS= read -r name; do
        install -m755 "$NEXUS_PGO_STAGE1_DIR/$name" "$dest/$name"
    done <<< "$modules"
else
    python3 "$builder" --platform android \
        --mcpp-result "$PWD/target/.last-result.json" --out-dir "$dest"
fi
install -Dm755 "$bin" "$out"
