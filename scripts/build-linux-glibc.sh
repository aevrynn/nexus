#!/usr/bin/env bash
# Native Linux distribution binaries. The project keeps LLVM's static C++
# runtime and links glibc dynamically for platform services and trusted plugins.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
source "$ROOT/scripts/package-linux-files.sh"
HOST_ARCH="$(uname -m)"
ARCH=$HOST_ARCH
CLIENT_ONLY=0 SPLIT_TOOLS=0 TOOLS_ONLY=0 OFFLINE=0 VERIFY=1 DRY_RUN=0
PROFILE=release FEATURES="" OUT_BIN=""
fail() { echo "error: $*" >&2; exit 2; }
while (($#)); do
    case "$1" in
        --arch) ARCH="${2:?}"; shift ;;
        --profile) PROFILE="${2:?}"; shift ;;
        --features) FEATURES="${2:?}"; shift ;;
        --out) OUT_BIN="${2:?}"; shift ;;
        --client-only) CLIENT_ONLY=1 ;;
        --split-tools) SPLIT_TOOLS=1 ;;
        --tools-only) TOOLS_ONLY=1 ;;
        --offline) OFFLINE=1 ;;
        --no-verify) VERIFY=0 ;;
        --dry-run) DRY_RUN=1 ;;
        --help) echo "usage: $0 [--client-only|--split-tools|--tools-only] [--features io-uring] [--out path] [--profile release] [--offline] [--no-verify] [--dry-run]"; exit ;;
        *) fail "unexpected argument $1" ;;
    esac
    shift
done
[[ "$ARCH" == "$HOST_ARCH" && "$ARCH" =~ ^(x86_64|aarch64)$ ]] || fail "build on a matching Linux host"
[[ "$PROFILE" == release ]] || fail "expected --profile release"
((CLIENT_ONLY + TOOLS_ONLY + SPLIT_TOOLS <= 1)) || fail "conflicting targets"
PROGRAM=nxd BUILD_FEATURES=full
if ((CLIENT_ONLY)); then PROGRAM=nxp; BUILD_FEATURES=client-only; fi
if ((SPLIT_TOOLS)); then BUILD_FEATURES=split-tools; fi
if ((TOOLS_ONLY)); then PROGRAM=nxc; BUILD_FEATURES=tools; fi
if ((!TOOLS_ONLY)); then BUILD_FEATURES+=,protocol-modules; fi
BUILD_FEATURES+="${FEATURES:+,$FEATURES}"
OUT_BIN="$(realpath -m "${OUT_BIN:-$ROOT/target/linux-glibc/$PROGRAM}")"
if ((SPLIT_TOOLS)) && [[ ${OUT_BIN##*/} == nxc ]]; then fail "core output conflicts with nxc"; fi
echo "Linux $ARCH glibc: $PROGRAM $BUILD_FEATURES profile=$PROFILE -> $OUT_BIN"
if ((DRY_RUN)); then exit 0; fi
# Shared dependency build programs also support PGO for non-Linux targets.
unset NEXUS_PGO_GENERATE NEXUS_PGO_USE
flags=(--locked)
if ((OFFLINE)); then flags+=(--offline); fi
targets=("$PROGRAM")
if ((SPLIT_TOOLS)); then targets+=(nxc); fi
pkg="$ROOT/mcpp/linux-glibc"
(cd "$pkg" && mcpp "${flags[@]}" build --profile "$PROFILE" --target "$ARCH-linux-gnu" --strict \
    --features "$BUILD_FEATURES" "${targets[@]}")
products="$pkg/target/$ARCH-linux-gnu/$PROFILE/bin"
mkdir -p "$(dirname "$OUT_BIN")"
for program in "${targets[@]}"; do
    dest="$OUT_BIN"
    if [[ "$program" != "$PROGRAM" ]]; then dest="$(dirname "$OUT_BIN")/$program"; fi
    if [[ "$program" != nxc ]]; then
        python3 "$ROOT/scripts/link-protocol-modules.py" "$pkg/target/.last-result.json" "$program" "$dest" "$PROFILE"
    else
        install -m755 "$products/$program" "$dest"
    fi
    if ((VERIFY)); then
        check_linux_runtime_elf "$dest" "$ARCH" "$program"
        NEXUS_IO_BACKEND=epoll "$dest" --version --json
    fi
done
