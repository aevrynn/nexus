#!/usr/bin/env bash
set -euo pipefail

# Builds and verifies a 100% static Linux musl + mimalloc Nexus binary using
# mcpp/linux-musl-mimalloc/mcpp.toml inside an Alpine edge sysroot (or natively on Alpine).
#
# Usage:
#   ./scripts/build-linux-musl-mimalloc.sh [options]
#
# Options:
#   --arch <x86_64|aarch64>        Target architecture (must match host in --container mode)
#   --profile <dev|release>        Build profile (default: release, PGO requires release)
#   --features <list>              Optional features (e.g. io-uring)
#   --client-only                  Build minimal client-only profile (profile-client-only)
#   --split-tools                  Build nxd and nxc together without PGO
#   --tools-only                   Build nxc without training or linking a forwarding core
#   --pgo                          2-stage PGO build (generate -> loopback train -> merge -> use)
#   --pgo-generate <profdir>       Stage 1 PGO build instrumented to write .profraw to <profdir>
#   --pgo-use <profdata>           Stage 2 PGO build optimized with merged LLVM <profdata>
#   --out <path>                   Output binary path (default: target/linux-musl-mimalloc/<program>)
#   --engine <auto|podman|docker>  Container engine for non-musl hosts (default: auto)
#   --image <ref>                  Alpine container image (default: docker.io/library/alpine:edge)
#   --native                       Build natively inside an Alpine musl environment
#   --container                    Force containerized Alpine build on non-Alpine hosts
#   --offline                      Pass --offline to mcpp build (automatic in container mode)
#   --no-verify                    Skip static ELF / GNU_STACK / MIMALLOC_SHOW_STATS checks
#   --dry-run                      Print resolved build plan without compiling

SCRIPT_PATH="$(cd "$(dirname "$0")" && pwd)/$(basename "$0")"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
# shellcheck source=scripts/linux-musl-mimalloc-helpers.sh
source "$ROOT/scripts/linux-musl-mimalloc-helpers.sh"

_cleanup_dirs=()
cleanup_tmp_dirs() {
    if [ "${#_cleanup_dirs[@]}" -gt 0 ]; then
        rm -rf "${_cleanup_dirs[@]}"
    fi
}
trap cleanup_tmp_dirs EXIT

HOST_ARCH="$(normalize_arch "$(uname -m)")" || {
    echo "error: unsupported host architecture '$(uname -m)'" >&2
    exit 2
}
ARCH="$HOST_ARCH"
PROFILE="release"
FEATURES=""
CLIENT_ONLY=0
SPLIT_TOOLS=0
TOOLS_ONLY=0
PGO_MODE="none"
PGO_PATH=""
OUT_BIN=""
ENGINE="auto"
IMAGE="${NEXUS_ALPINE_IMAGE:-docker.io/library/alpine:edge}"
MODE="auto"
OFFLINE=0
VERIFY=1
DRY_RUN=0

set_pgo_mode() {
    if [ "$PGO_MODE" != "none" ]; then
        echo "error: --pgo, --pgo-generate, and --pgo-use are mutually exclusive" >&2
        exit 2
    fi
    PGO_MODE="$1"
    PGO_PATH="${2:-}"
}

while [ "$#" -gt 0 ]; do
    case "$1" in
        --arch) ARCH="${2:?--arch requires x86_64 or aarch64}"; shift 2 ;;
        --arch=*) ARCH="${1#*=}"; shift ;;
        --profile) PROFILE="${2:?--profile requires a name}"; shift 2 ;;
        --profile=*) PROFILE="${1#*=}"; shift ;;
        --features) FEATURES="${2:?--features requires a list}"; shift 2 ;;
        --features=*) FEATURES="${1#*=}"; shift ;;
        --client-only) CLIENT_ONLY=1; shift ;;
        --split-tools) SPLIT_TOOLS=1; shift ;;
        --tools-only) TOOLS_ONLY=1; shift ;;
        --pgo) set_pgo_mode "auto" ""; shift ;;
        --pgo-generate) set_pgo_mode "generate" "${2:?--pgo-generate requires a directory path}"; shift 2 ;;
        --pgo-generate=*) set_pgo_mode "generate" "${1#*=}"; shift ;;
        --pgo-use) set_pgo_mode "use" "${2:?--pgo-use requires a .profdata path}"; shift 2 ;;
        --pgo-use=*) set_pgo_mode "use" "${1#*=}"; shift ;;
        --out) OUT_BIN="${2:?--out requires a path}"; shift 2 ;;
        --out=*) OUT_BIN="${1#*=}"; shift ;;
        --engine) ENGINE="${2:?--engine requires auto|podman|docker}"; shift 2 ;;
        --engine=*) ENGINE="${1#*=}"; shift ;;
        --image) IMAGE="${2:?--image requires an image reference}"; shift 2 ;;
        --image=*) IMAGE="${1#*=}"; shift ;;
        --native) MODE="native"; shift ;;
        --container) MODE="container"; shift ;;
        --offline) OFFLINE=1; shift ;;
        --no-verify) VERIFY=0; shift ;;
        --dry-run) DRY_RUN=1; shift ;;
        -h|--help)
            sed -n '4,27p' "$0" | sed 's/^# \{0,1\}//'
            exit 0
            ;;
        *)
            echo "error: unknown argument: $1" >&2
            exit 2
            ;;
    esac
done

ARCH="$(normalize_arch "$ARCH")" || {
    echo "error: unsupported --arch '$ARCH' (expected x86_64 or aarch64)" >&2
    exit 2
}
case "$ARCH" in
    x86_64) DOCKER_PLATFORM="linux/amd64" ;;
    aarch64) DOCKER_PLATFORM="linux/arm64" ;;
esac
case "$PROFILE:$PGO_MODE" in
    release:generate|pgo-gen:generate) PROFILE=pgo-gen ;;
    release:*|dev:none) ;;
    *) echo "error: use --profile release for PGO or --profile dev|release for a regular build" >&2; exit 2 ;;
esac

if [ "$PGO_MODE" = "generate" ] || [ "$PGO_MODE" = "use" ]; then
    [ -n "$PGO_PATH" ] || { echo "error: --pgo-$PGO_MODE requires a non-empty path" >&2; exit 2; }
    PGO_PATH="$(resolve_abs_path "$PGO_PATH")"
fi

if [ "$MODE" = "auto" ]; then
    if [ -f /etc/alpine-release ]; then
        MODE="native"
    else
        MODE="container"
    fi
fi

if [ "$MODE" = "container" ] && [ "$ARCH" != "$HOST_ARCH" ]; then
    echo "error: --container mode mounts the host-arch ($HOST_ARCH) mcpp/llvm@23.1.6 toolchain and cannot cross-build $ARCH." >&2
    echo "       Build ${ARCH}-linux-musl on a native $ARCH Linux host/runner, or with --native inside an $ARCH Alpine environment." >&2
    exit 2
fi

if [[ ",$FEATURES," == *",client-only,"* || ",$FEATURES," == *",full,"* ]]; then
    echo "error: use --client-only to select a preset, not --features" >&2
    exit 2
fi
if [[ ",$FEATURES," == *,runtime-only,* ]]; then
    echo "error: the full service already uses the runtime-only entry" >&2
    exit 2
fi
if [[ ",$FEATURES," == *,split-tools,* ]]; then
    echo "error: select --split-tools directly to include the companion executable" >&2
    exit 2
fi
if (( CLIENT_ONLY + SPLIT_TOOLS + TOOLS_ONLY > 1 )); then
    echo "error: select only one of --client-only, --split-tools or --tools-only" >&2
    exit 2
fi
if (( SPLIT_TOOLS || TOOLS_ONLY )) && [[ "$PGO_MODE" != none ]]; then
    echo "error: PGO is for forwarding cores only. Build nxc separately with --tools-only." >&2
    exit 2
fi
PRESET=full
PROGRAM=nxd
if (( CLIENT_ONLY )); then
    PRESET=client-only
    PROGRAM=nxp
elif (( SPLIT_TOOLS || TOOLS_ONLY )); then
    PRESET=split-tools
    if (( TOOLS_ONLY )); then PROGRAM=nxc; fi
fi
OUT_BIN="$(resolve_abs_path "${OUT_BIN:-$ROOT/target/linux-musl-mimalloc/$PROGRAM}")"
TOOLS_OUT=""
if (( SPLIT_TOOLS )); then
    TOOLS_OUT="$(dirname "$OUT_BIN")/nxc"
    if [[ "$OUT_BIN" == "$TOOLS_OUT" || "$OUT_BIN" -ef "$TOOLS_OUT" ]]; then
        echo "error: --out cannot replace the separate nxc executable" >&2
        exit 2
    fi
fi
BUILD_FEATURES="$PRESET${FEATURES:+,$FEATURES}"

if [ "$DRY_RUN" -eq 1 ]; then
    PRESET_DESC="full service (Linux+srs+tailscale)"
    [ "$CLIENT_ONLY" -eq 1 ] && PRESET_DESC="client-only (profile-client-only)"
    [ "$TOOLS_ONLY" -eq 1 ] && PRESET_DESC="nxc management tools"
    case "$PGO_MODE" in
        none) PGO_DESC="none" ;;
        auto) PGO_DESC="auto (Stage 1 generate -> loopback train -> llvm-profdata merge -> Stage 2 $PROFILE+LTO)" ;;
        generate) PGO_DESC="generate ($PGO_PATH)" ;;
        use) PGO_DESC="use ($PGO_PATH)" ;;
    esac
    echo "Nexus static Linux musl + mimalloc build plan:"
    echo "  mode:     $MODE"
    echo "  arch:     $ARCH ($DOCKER_PLATFORM)"
    echo "  profile:  $PROFILE"
    echo "  preset:   $PRESET_DESC"
    echo "  features: $BUILD_FEATURES"
    echo "  pgo:      $PGO_DESC"
    echo "  manifest: $ROOT/mcpp/linux-musl-mimalloc/mcpp.toml"
    echo "  image:    $IMAGE"
    echo "  out:      $OUT_BIN"
    if [ -n "$TOOLS_OUT" ]; then echo "  tools:    $TOOLS_OUT"; fi
    echo "  verify:   $VERIFY"
    exit 0
fi

if [ "$PGO_MODE" = "use" ]; then
    if [ ! -f "$PGO_PATH" ] || [ ! -s "$PGO_PATH" ]; then
        echo "error: --pgo-use profile data not found or empty: $PGO_PATH" >&2
        exit 2
    fi
fi

if [ "$PGO_MODE" = "auto" ]; then
    run_pgo_pipeline "$SCRIPT_PATH"
    exit 0
fi

if [ "$MODE" = "native" ]; then
    WORK_TMP="$(mktemp -d "${TMPDIR:-/tmp}/nexus-musl-build.XXXXXX")"
    _cleanup_dirs+=("$WORK_TMP")
    BUILD_LOG="$WORK_TMP/mcpp-build.log"

    ACTIVE_MCPP_HOME="${MCPP_HOME:-$HOME/.mcpp}"
    if [ ! -w "$ACTIVE_MCPP_HOME" ] && [ -d "$ACTIVE_MCPP_HOME/registry" ]; then
        mkdir -p "$WORK_TMP/mcpp-home"
        ln -s "$ACTIVE_MCPP_HOME/registry" "$WORK_TMP/mcpp-home/registry"
        ACTIVE_MCPP_HOME="$WORK_TMP/mcpp-home"
    fi

    MCPP_FLAGS=(--locked)
    if [ "$OFFLINE" -eq 1 ]; then
        MCPP_FLAGS=(--offline "${MCPP_FLAGS[@]}")
    fi
    MCPP_CACHE_FLAG="--cache=off"
    if [ "${NEXUS_USE_BUILD_CACHE:-0}" = "1" ]; then
        MCPP_CACHE_FLAG="--cache=global"
    fi
    BUILD_ARGS=(build --profile "$PROFILE" --print-fingerprint "$MCPP_CACHE_FLAG")
    BUILD_ARGS+=(--features "$BUILD_FEATURES" "$PROGRAM")
    if [ -n "$TOOLS_OUT" ]; then BUILD_ARGS+=(nxc); fi

    if [[ ",$FEATURES," != *",io-uring,"* ]]; then
        prepare_epoll_musl_pkg "$ROOT" "$WORK_TMP"
        PKG_DIR="$WORK_TMP/work/mcpp/linux-musl-mimalloc"
    else
        PKG_DIR="$ROOT/mcpp/linux-musl-mimalloc"
    fi

    PGO_ENV=(NEXUS_PGO_GENERATE= NEXUS_PGO_USE=)
    if [ "$PGO_MODE" = "generate" ]; then
        PGO_ENV=(NEXUS_PGO_GENERATE="$PGO_PATH" NEXUS_PGO_USE=)
    elif [ "$PGO_MODE" = "use" ]; then
        PGO_ENV=(NEXUS_PGO_GENERATE= NEXUS_PGO_USE="$PGO_PATH")
    fi
    (
        cd "$PKG_DIR"
        env MCPP_HOME="$ACTIVE_MCPP_HOME" "${PGO_ENV[@]}" mcpp "${MCPP_FLAGS[@]}" "${BUILD_ARGS[@]}" 2>&1 | tee "$BUILD_LOG"
    )
    LINEAGE="$(awk '/^Lineage:[[:space:]]+/ { print $2; exit }' "$BUILD_LOG")"
    if [ -z "$LINEAGE" ]; then
        echo "error: failed to extract mcpp build lineage from $BUILD_LOG" >&2
        exit 1
    fi
    BUILT_BIN="$PKG_DIR/target/${ARCH}-linux-musl/$LINEAGE/bin/$PROGRAM"
    if [ ! -x "$BUILT_BIN" ]; then
        BUILT_BIN="$(find "$PKG_DIR/target" -path "*/$LINEAGE/bin/$PROGRAM" -type f -executable | awk 'NR==1{print}')"
    fi
    [ -x "$BUILT_BIN" ] || { echo "error: built $PROGRAM binary not found for lineage $LINEAGE" >&2; exit 1; }
    mkdir -p "$(dirname "$OUT_BIN")"
    install -m 0755 "$BUILT_BIN" "$OUT_BIN"
    if [ -n "$TOOLS_OUT" ]; then
        install -m 0755 "$(dirname "$BUILT_BIN")/nxc" "$TOOLS_OUT"
    fi
    verify_outputs
    exit 0
fi

# Containerized build on glibc Linux hosts (works with both podman and docker).
if [ "$ENGINE" = "auto" ]; then
    if command -v podman >/dev/null 2>&1; then
        ENGINE="podman"
    elif command -v docker >/dev/null 2>&1; then
        ENGINE="docker"
    else
        echo "error: neither podman nor docker found (or run natively on Alpine with --native)" >&2
        exit 1
    fi
fi

MCPP_OPT="${MCPP_OPT:-/opt/mcpp}"
HOST_MCPP_HOME="${MCPP_HOME:-$HOME/.mcpp}"
MCPP_REG="$HOST_MCPP_HOME/registry"
if [ ! -x "$MCPP_OPT/bin/mcpp" ]; then
    echo "error: mcpp binary not found at $MCPP_OPT/bin/mcpp (set MCPP_OPT if installed elsewhere)" >&2
    exit 1
fi

bootstrap_host_mcpp_cache "$HOST_MCPP_HOME"

OUT_DIR_ABS="$(mkdir -p "$(dirname "$OUT_BIN")" && cd "$(dirname "$OUT_BIN")" && pwd)"
OUT_NAME="$(basename "$OUT_BIN")"

# mcpp locks its install state even during offline builds. Keep the toolchain
# read-only and give each container a private, writable copy of that small state.
SUBOS_TMP="$(mktemp -d "${TMPDIR:-/tmp}/nexus-subos.XXXXXX")"
_cleanup_dirs+=("$SUBOS_TMP")
cp -a "$MCPP_REG/subos/." "$SUBOS_TMP/"

CONTAINER_ARGS=(
    --rm
    --platform "$DOCKER_PLATFORM"
    -v "$MCPP_REG:$MCPP_REG:ro"
    -v "$SUBOS_TMP:$MCPP_REG/subos:rw"
    -v "$MCPP_OPT:/opt/mcpp:ro"
    -v "$ROOT:/work:ro"
    -v "$OUT_DIR_ABS:/out:rw"
)
USE_BUILD_CACHE="0"
if [ -n "${NEXUS_MUSL_BUILD_CACHE:-}" ]; then
    mkdir -p "$NEXUS_MUSL_BUILD_CACHE"
    BUILD_CACHE_ABS="$(cd "$NEXUS_MUSL_BUILD_CACHE" && pwd)"
    CONTAINER_ARGS+=(-v "$BUILD_CACHE_ABS:$HOST_MCPP_HOME/build-cache:rw")
    USE_BUILD_CACHE="1"
fi
CONTAINER_PGO_PATH=""
if [ "$PGO_MODE" = "generate" ]; then
    CONTAINER_PGO_PATH="$PGO_PATH"
elif [ "$PGO_MODE" = "use" ]; then
    # Include profile contents in the compiler flags when the build cache is enabled.
    CONTAINER_PGO_PATH="/pgo/profile.profdata"
    if [ "$USE_BUILD_CACHE" = 1 ]; then
        digest="$(sha256sum < "$PGO_PATH")"
        CONTAINER_PGO_PATH="/pgo/${digest%% *}.profdata"
    fi
    CONTAINER_ARGS+=(-v "$PGO_PATH:$CONTAINER_PGO_PATH:ro")
fi

echo "==> Building static Linux $ARCH musl + mimalloc ($PROFILE, client-only=$CLIENT_ONLY, pgo=$PGO_MODE) via $ENGINE ($IMAGE)..."
"$ENGINE" run "${CONTAINER_ARGS[@]}" \
    -e HOME="$HOME" \
    -e MCPP_HOME="$HOST_MCPP_HOME" \
    -e PATH="/opt/mcpp/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin" \
    -e NEXUS_BUILD_ARCH="$ARCH" \
    -e NEXUS_BUILD_PROFILE="$PROFILE" \
    -e NEXUS_BUILD_FEATURES="$FEATURES" \
    -e NEXUS_CLIENT_ONLY="$CLIENT_ONLY" \
    -e NEXUS_TOOLS_ONLY="$TOOLS_ONLY" \
    -e NEXUS_SPLIT_TOOLS="$SPLIT_TOOLS" \
    -e NEXUS_PGO_MODE="$PGO_MODE" \
    -e NEXUS_PGO_PATH="$CONTAINER_PGO_PATH" \
    -e NEXUS_OUT_NAME="$OUT_NAME" \
    -e NEXUS_USE_BUILD_CACHE="$USE_BUILD_CACHE" \
    "$IMAGE" sh -euxc '
# Use the bind mount owner as seen inside the container. Rootless Podman
# maps the invoking user to UID 0, while Docker normally keeps the host UID.
owner=$(stat -c "%u:%g" "$MCPP_HOME/registry/subos")
cleanup_cache_perms() {
    chown -R "$owner" "$MCPP_HOME/registry/subos"
    if [ "$NEXUS_USE_BUILD_CACHE" = "1" ] && [ -d "$MCPP_HOME/build-cache" ]; then
        chown -R "$owner" "$MCPP_HOME/build-cache" 2>/dev/null || true
    fi
}
if [ "$owner" != "$(id -u):$(id -g)" ]; then trap cleanup_cache_perms EXIT; fi
apk add --no-cache \
    bash musl-dev linux-headers compiler-rt libc++-dev libc++-static \
    llvm-libunwind-dev llvm-libunwind-static \
    file binutils git patch

mkdir -p /tmp/nexus-src
tar -C /work \
    --exclude="./target" \
    --exclude="./mcpp/*/target" \
    --exclude="./mcpp/*/.mcpp" \
    --exclude="./tests/*/target" \
    --exclude="./src/target" \
    --exclude="./src/*/*/target" \
    --exclude="./src/*/target" \
    --exclude="./3rdparty/*/target" \
    --exclude="./.git" \
    --exclude="./android" \
    --exclude="./apple" \
    --exclude="./desktop" \
    --exclude="./web" \
    --exclude="./.mcpp" \
    --exclude="__pycache__" \
    -cf - . | tar -C /tmp/nexus-src -xf -

rm -rf /tmp/nexus-src/mcpp/linux-musl-mimalloc/.mcpp
cp -a /work/mcpp/linux-musl-mimalloc/.mcpp /tmp/nexus-src/mcpp/linux-musl-mimalloc/.mcpp

set -- --native --offline --arch "$NEXUS_BUILD_ARCH" --profile "$NEXUS_BUILD_PROFILE" --out "/out/$NEXUS_OUT_NAME" --no-verify
if [ -n "$NEXUS_BUILD_FEATURES" ]; then
    set -- "$@" --features "$NEXUS_BUILD_FEATURES"
fi
if [ "$NEXUS_CLIENT_ONLY" = "1" ]; then
    set -- "$@" --client-only
elif [ "$NEXUS_TOOLS_ONLY" = "1" ]; then
    set -- "$@" --tools-only
elif [ "$NEXUS_SPLIT_TOOLS" = "1" ]; then
    set -- "$@" --split-tools
fi
if [ "$NEXUS_PGO_MODE" = "generate" ]; then
    set -- "$@" --pgo-generate "$NEXUS_PGO_PATH"
elif [ "$NEXUS_PGO_MODE" = "use" ]; then
    set -- "$@" --pgo-use "$NEXUS_PGO_PATH"
fi
export NEXUS_MUSL_OVERLAY_DIR="${NEXUS_MUSL_OVERLAY_DIR:-/tmp/nexus-llvm-musl-overlay}"
bash /tmp/nexus-src/scripts/build-linux-musl-mimalloc.sh "$@"
chmod 0755 "/out/$NEXUS_OUT_NAME"
'

verify_outputs
echo "==> Done: $OUT_DIR_ABS/$OUT_NAME"
