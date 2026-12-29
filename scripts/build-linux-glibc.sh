#!/usr/bin/env bash
# Native Linux distribution binaries. The project keeps LLVM's static C++
# runtime and links glibc dynamically for platform services and trusted plugins.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
source "$ROOT/scripts/linux-pgo.sh"
source "$ROOT/scripts/package-linux-files.sh"
SCRIPT_PATH="$ROOT/scripts/build-linux-glibc.sh"
HOST_ARCH="$(uname -m)"
ARCH=$HOST_ARCH
CLIENT_ONLY=0 SPLIT_TOOLS=0 TOOLS_ONLY=0 OFFLINE=0 VERIFY=1 DRY_RUN=0
PROFILE=release PGO_MODE=none FEATURES="" OUT_BIN="" PGO_PATH=""
_cleanup_dirs=()
cleanup() { if (( ${#_cleanup_dirs[@]} )); then rm -rf -- "${_cleanup_dirs[@]}"; fi; }
trap cleanup EXIT
fail() { echo "error: $*" >&2; exit 2; }
pgo_mode() {
    [[ $PGO_MODE == none ]] || fail "select only one PGO mode"
    PGO_MODE="$1"
    if [[ -n ${2:-} ]]; then PGO_PATH=$(realpath -m "$2"); fi
}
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
        --pgo) pgo_mode auto ;;
        --pgo-use) pgo_mode use "${2:?}"; shift ;;
        --pgo-generate) pgo_mode generate "${2:?}"; shift ;;
        --native) ;;
        --help) echo "usage: $0 [--client-only|--split-tools|--tools-only] [--features io-uring] [--out path] [--profile release|o3] [--pgo]"; exit ;;
        *) fail "unexpected argument $1" ;;
    esac
    shift
done
[[ "$ARCH" == "$HOST_ARCH" && "$ARCH" =~ ^(x86_64|aarch64)$ ]] || fail "build on a matching Linux host"
[[ "$PROFILE" == release || "$PROFILE" == o3 ]] || fail "expected --profile release or o3"
((CLIENT_ONLY + TOOLS_ONLY + SPLIT_TOOLS <= 1)) || fail "conflicting targets"
[[ "$PGO_MODE" == none || ( "$PROFILE" == release && "$SPLIT_TOOLS$TOOLS_ONLY" == 00 ) ]] || fail "PGO requires a release forwarding core"
PROGRAM=nxd BUILD_FEATURES=full
if ((CLIENT_ONLY)); then PROGRAM=nxp; BUILD_FEATURES=client-only; fi
if ((SPLIT_TOOLS || TOOLS_ONLY)); then BUILD_FEATURES=split-tools; fi
if ((TOOLS_ONLY)); then PROGRAM=nxc; fi
if ((!TOOLS_ONLY)) && [[ "$PGO_MODE" != generate ]]; then BUILD_FEATURES+=,protocol-modules; fi
BUILD_FEATURES+="${FEATURES:+,$FEATURES}"
output_dir="$ROOT/target/linux-glibc"
if [[ "$PROFILE" == o3 ]]; then output_dir+="/o3"; fi
OUT_BIN="$(realpath -m "${OUT_BIN:-$output_dir/$PROGRAM}")"
if ((SPLIT_TOOLS)) && [[ ${OUT_BIN##*/} == nxc ]]; then fail "core output conflicts with nxc"; fi
echo "Linux $ARCH glibc: $PROGRAM $BUILD_FEATURES profile=$PROFILE pgo=$PGO_MODE -> $OUT_BIN"
if ((DRY_RUN)); then exit 0; fi
if [[ $PGO_MODE == auto ]]; then run_pgo_pipeline "$SCRIPT_PATH"; exit; fi
export NEXUS_PGO_GENERATE= NEXUS_PGO_USE=
case "$PGO_MODE" in
    generate) PROFILE=pgo-gen; mkdir -p "$PGO_PATH"; NEXUS_PGO_GENERATE="$PGO_PATH" ;;
    use) test -s "$PGO_PATH"; NEXUS_PGO_USE="$PGO_PATH" ;;
esac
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
    if [[ "$program" != nxc && "$PGO_MODE" != generate ]]; then
        python3 "$ROOT/scripts/link-protocol-modules.py" "$pkg/target/.last-result.json" "$program" "$dest" "$PROFILE"
    else
        install -m755 "$products/$program" "$dest"
    fi
    if ((VERIFY)); then
        if [[ "$PGO_MODE" == generate ]]; then
            check_linux_core_elf "$dest" "$ARCH"
        else
            check_linux_runtime_elf "$dest" "$ARCH" "$program"
        fi
        NEXUS_IO_BACKEND=epoll "$dest" --version --json
    fi
done
