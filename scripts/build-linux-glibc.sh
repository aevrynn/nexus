#!/usr/bin/env bash
# Native Linux distribution binaries. The project keeps LLVM's static C++
# runtime and links glibc dynamically for platform services and trusted plugins.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
source "$ROOT/scripts/package-linux-files.sh"
HOST_ARCH="$(uname -m)"
ARCH=$HOST_ARCH
OFFLINE=0 VERIFY=1 DRY_RUN=0
PROFILE=release FEATURES="" OUT_BIN=""
fail() { echo "error: $*" >&2; exit 2; }
while (($#)); do
    case "$1" in
        --arch) ARCH="${2:?}"; shift ;;
        --profile) PROFILE="${2:?}"; shift ;;
        --features) FEATURES="${2:?}"; shift ;;
        --out) OUT_BIN="${2:?}"; shift ;;
        --offline) OFFLINE=1 ;;
        --no-verify) VERIFY=0 ;;
        --dry-run) DRY_RUN=1 ;;
        --help) echo "usage: $0 [--features io-uring] [--out path] [--profile release] [--offline] [--no-verify] [--dry-run]"; exit ;;
        *) fail "unexpected argument $1" ;;
    esac
    shift
done
[[ "$ARCH" == "$HOST_ARCH" && "$ARCH" =~ ^(x86_64|aarch64)$ ]] || fail "build on a matching Linux host"
[[ "$PROFILE" == release ]] || fail "expected --profile release"
BUILD_FEATURES=full,protocol-modules
BUILD_FEATURES+="${FEATURES:+,$FEATURES}"
OUT_BIN="$(realpath -m "${OUT_BIN:-$ROOT/target/linux-glibc/nxd}")"
echo "Linux $ARCH glibc: nxd $BUILD_FEATURES profile=$PROFILE -> $OUT_BIN"
if ((DRY_RUN)); then exit 0; fi
# Shared dependency build programs also support PGO for non-Linux targets.
unset NEXUS_PGO_GENERATE NEXUS_PGO_USE
flags=(--locked)
if ((OFFLINE)); then flags+=(--offline); fi
pkg="$ROOT/mcpp/linux-glibc"
(cd "$pkg" && mcpp "${flags[@]}" build --profile "$PROFILE" --target "$ARCH-linux-gnu" --strict \
    --features "$BUILD_FEATURES" nxd)
products="$pkg/target/$ARCH-linux-gnu/$PROFILE/bin"
python3 "$ROOT/scripts/build-protocol-modules.py" --platform linux \
    --mcpp-result "$pkg/target/.last-result.json" --out-dir "$(dirname "$OUT_BIN")"
install -m755 "$products/nxd" "$OUT_BIN"
if command -v patchelf >/dev/null; then
    patchelf --remove-rpath "$OUT_BIN"
else
    cmake "-DPROGRAM=$OUT_BIN" -P "$ROOT/scripts/remove-build-rpath.cmake"
fi
if ((VERIFY)); then
    check_linux_runtime_elf "$OUT_BIN" "$ARCH" nxd
    NEXUS_IO_BACKEND=epoll "$OUT_BIN" --version --json
fi
