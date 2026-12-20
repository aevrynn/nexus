#!/usr/bin/env bash
set -euo pipefail

# Reusable 2-stage LLVM PGO builder for Nexus Core on Linux (static musl+mimalloc+io_uring)
# and macOS (darwin-arm64, kqueue), preserving -Oz + LTO + PGO for full or --client-only builds.
# PGO compiler/linker flags are injected natively by build.mcpp via NEXUS_PGO_GENERATE / NEXUS_PGO_USE.
#
# Usage:
#   ./scripts/build-core-pgo.sh [options]
#
# Options:
#   --target <auto|linux-musl|darwin-arm64> Target profile (default: auto from host OS)
#   --arch <x86_64|aarch64|arm64>           Target architecture (Linux musl only)
#   --profile <release|size|speed>          Build profile (default: release = -Oz + LTO)
#   --features <list>                       Extra comma-separated mcpp features
#   --client-only                           Build minimal client-only GUI sidecar core
#   --no-io-uring                           Disable default io-uring feature on Linux musl
#   --no-pgo                                Build single-stage profile without PGO training
#   --out <path>                            Output binary path
#   --engine <auto|podman|docker>           Container engine for Linux musl builds
#   --native | --container                  Linux musl execution mode
#   --offline                               Pass --offline to mcpp
#   --no-verify                             Skip post-build verification
#   --dry-run                               Print build plan without compiling

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TARGET="auto"
ARCH=""
PROFILE="release"
FEATURES=""
CLIENT_ONLY=0
IO_URING=1
USE_PGO=1
OUT_BIN=""
ENGINE="auto"
LINUX_MODE=""
OFFLINE=0
VERIFY=1
DRY_RUN=0

_cleanup_dirs=()
cleanup_tmp() {
    if [ "${#_cleanup_dirs[@]}" -gt 0 ]; then
        rm -rf "${_cleanup_dirs[@]}"
    fi
}
trap cleanup_tmp EXIT

resolve_abs_path() {
    case "$1" in
        /*) printf '%s\n' "$1" ;;
        *) printf '%s/%s\n' "$PWD" "$1" ;;
    esac
}

while [ "$#" -gt 0 ]; do
    case "$1" in
        --target) TARGET="${2:?--target requires linux-musl or darwin-arm64}"; shift 2 ;;
        --target=*) TARGET="${1#*=}"; shift ;;
        --arch) ARCH="${2:?--arch requires a value}"; shift 2 ;;
        --arch=*) ARCH="${1#*=}"; shift ;;
        --profile) PROFILE="${2:?--profile requires release|size|speed}"; shift 2 ;;
        --profile=*) PROFILE="${1#*=}"; shift ;;
        --features) FEATURES="${2:?--features requires a list}"; shift 2 ;;
        --features=*) FEATURES="${1#*=}"; shift ;;
        --client-only) CLIENT_ONLY=1; shift ;;
        --no-io-uring) IO_URING=0; shift ;;
        --no-pgo) USE_PGO=0; shift ;;
        --out) OUT_BIN="${2:?--out requires a path}"; shift 2 ;;
        --out=*) OUT_BIN="${1#*=}"; shift ;;
        --engine) ENGINE="${2:?--engine requires auto|podman|docker}"; shift 2 ;;
        --engine=*) ENGINE="${1#*=}"; shift ;;
        --native) LINUX_MODE="--native"; shift ;;
        --container) LINUX_MODE="--container"; shift ;;
        --offline) OFFLINE=1; shift ;;
        --no-verify) VERIFY=0; shift ;;
        --dry-run) DRY_RUN=1; shift ;;
        -h|--help)
            sed -n '4,24p' "$0" | sed 's/^# \{0,1\}//'
            exit 0
            ;;
        *) echo "error: unknown argument: $1" >&2; exit 2 ;;
    esac
done

if [ "$TARGET" = "auto" ]; then
    case "$(uname -s)" in
        Linux) TARGET="linux-musl" ;;
        Darwin) TARGET="darwin-arm64" ;;
        *) echo "error: unsupported host OS '$(uname -s)'; use scripts/build-core-pgo.ps1 on Windows" >&2; exit 2 ;;
    esac
fi

case "$PROFILE" in
    release|size|speed) ;;
    *) echo "error: unsupported --profile '$PROFILE' (expected release, size, or speed)" >&2; exit 2 ;;
esac

if [ "$TARGET" = "linux-musl" ]; then
    LINUX_FEATURES="$FEATURES"
    if [ "$IO_URING" -eq 1 ] && [[ ",$LINUX_FEATURES," != *",io-uring,"* ]]; then
        LINUX_FEATURES="${LINUX_FEATURES:+$LINUX_FEATURES,}io-uring"
    fi
    ARGS=(--profile "$PROFILE" --engine "$ENGINE")
    [ -n "$ARCH" ] && ARGS+=(--arch "$ARCH")
    [ -n "$LINUX_FEATURES" ] && ARGS+=(--features "$LINUX_FEATURES")
    [ "$CLIENT_ONLY" -eq 1 ] && ARGS+=(--client-only)
    [ "$USE_PGO" -eq 1 ] && ARGS+=(--pgo)
    [ -n "$OUT_BIN" ] && ARGS+=(--out "$OUT_BIN")
    [ -n "$LINUX_MODE" ] && ARGS+=("$LINUX_MODE")
    [ "$OFFLINE" -eq 1 ] && ARGS+=(--offline)
    [ "$VERIFY" -eq 0 ] && ARGS+=(--no-verify)
    [ "$DRY_RUN" -eq 1 ] && ARGS+=(--dry-run)
    exec bash "$ROOT/scripts/build-linux-musl-mimalloc.sh" "${ARGS[@]}"
fi

if [ "$TARGET" != "darwin-arm64" ]; then
    echo "error: unsupported --target '$TARGET' (expected linux-musl or darwin-arm64)" >&2
    exit 2
fi

OUT_BIN="${OUT_BIN:-$ROOT/target/darwin-arm64/nexus}"
OUT_BIN="$(resolve_abs_path "$OUT_BIN")"

if [ "$DRY_RUN" -eq 1 ]; then
    echo "Nexus macOS arm64 PGO build plan:"
    echo "  target:      darwin-arm64 (aarch64-macos)"
    echo "  profile:     $PROFILE (-Oz + LTO when release/size)"
    echo "  client-only: $CLIENT_ONLY"
    echo "  pgo:         $USE_PGO (native build.mcpp NEXUS_PGO_GENERATE -> train -> llvm-profdata -> NEXUS_PGO_USE)"
    echo "  features:    ${FEATURES:-<default>}"
    echo "  manifest:    $ROOT/mcpp/darwin-arm64/mcpp.toml"
    echo "  out:         $OUT_BIN"
    exit 0
fi

[ "$(uname -s)" = "Darwin" ] || { echo "error: darwin-arm64 build must run on macOS" >&2; exit 1; }
command -v mcpp >/dev/null 2>&1 || { echo "error: mcpp not found in PATH" >&2; exit 1; }

find_darwin_llvm_profdata() {
    local mhome="${MCPP_HOME:-$HOME/.mcpp}"
    local ver managed
    for ver in 23.1.3 23.1.6; do
        managed="$mhome/registry/data/xpkgs/xim-x-llvm/${ver}/bin/llvm-profdata"
        if [ -x "$managed" ]; then
            printf '%s\n' "$managed"
            return 0
        fi
    done
    if command -v xcrun >/dev/null 2>&1 && xcrun -f llvm-profdata >/dev/null 2>&1; then
        xcrun -f llvm-profdata
        return 0
    fi
    if command -v llvm-profdata >/dev/null 2>&1; then
        command -v llvm-profdata
        return 0
    fi
    return 1
}

stage_darwin_client_only_pkg() {
    local stage_pkg="$1"
    mkdir -p "$stage_pkg"
    cat > "$stage_pkg/mcpp.toml" <<EOF
[package]
name = "nexus-darwin-arm64"
version = "0.1.0"
standard = "c++26"
mcpp = ">=2026.12.18.1"

[toolchain]
default = "llvm@23.1.3"

[indices]
default = { path = "$ROOT/3rdparty/mcpp-index" }

[dependencies]
nexus = { path = "$ROOT", default-features = false, features = [
    "client-only", "http-connect-tls", "quic-sniff",
    "vless-client", "xhttp-vless-client", "grpc-vless-client",
    "trojan-client", "ss2022-client", "anytls-client",
    "hy2-client", "tuic-client", "masque-ip-endpoint",
    "wireguard-outbound", "snell", "shadowtls-proxy", "ssh", "naive-client", "openvpn", "openconnect",
    "tls-resumption-client", "quic-resumption-client", "tls-certificate-compression",
    "dns-https", "dns-quic-resumption", "dns-https3", "dns-fakeip", "dns-response",
    "http-client-h2", "http-client-h3", "srs", "control-http-json",
] }

[build]
lock_wait = "5m"
sources = []

[profile.release]
opt = "z"
lto = true
strip = true

[profile.size]
opt = "z"
lto = true
strip = true

[profile.speed]
opt = 3
lto = true
strip = true

[profile.pgo-gen]
opt = "z"
lto = false
strip = false

[targets.nexus]
kind = "bin"
main = { from = "nexus/nexus-cli" }
EOF
}

build_darwin_stage() {
    local pkg_dir="$1" dest_bin="$2" pgo_mode="${3:-none}" pgo_path="${4:-}"
    local build_log="$WORK_DIR/mcpp-build-${pgo_mode}.log"
    local stage_profile="$PROFILE"
    if [ "$pgo_mode" = "generate" ] && { [ "$PROFILE" = "release" ] || [ "$PROFILE" = "size" ]; }; then
        stage_profile="pgo-gen"
    fi
    local mcpp_cmd=(mcpp)
    if [ "$OFFLINE" -eq 1 ]; then
        mcpp_cmd+=(--offline)
    fi
    mcpp_cmd+=(build --profile "$stage_profile" --print-fingerprint --cache=off)
    if [ -n "$FEATURES" ]; then
        mcpp_cmd+=(--features "$FEATURES")
    fi
    mcpp_cmd+=(nexus)
    local pgo_env=(NEXUS_PGO_GENERATE= NEXUS_PGO_USE=)
    if [ "$pgo_mode" = "generate" ]; then
        pgo_env=(NEXUS_PGO_GENERATE="$pgo_path" NEXUS_PGO_USE=)
    elif [ "$pgo_mode" = "use" ]; then
        pgo_env=(NEXUS_PGO_GENERATE= NEXUS_PGO_USE="$pgo_path")
    fi
    (
        cd "$pkg_dir"
        env MCPP_HOME="$HOST_MCPP_HOME" "${pgo_env[@]}" "${mcpp_cmd[@]}" 2>&1 | tee "$build_log"
    )
    local lineage built_bin
    lineage="$(awk '/^Lineage:[[:space:]]+/ { print $2; exit }' "$build_log")"
    [ -n "$lineage" ] || { echo "error: failed to extract mcpp lineage" >&2; return 1; }
    built_bin="$(find "$pkg_dir/target" -path "*/$lineage/bin/nexus" -type f -perm +111 | head -n 1)"
    [ -x "$built_bin" ] || { echo "error: built nexus binary not found for lineage $lineage" >&2; return 1; }
    mkdir -p "$(dirname "$dest_bin")"
    install -m 0755 "$built_bin" "$dest_bin"
}

WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/nexus-darwin-pgo.XXXXXX")"
_cleanup_dirs+=("$WORK_DIR")
HOST_MCPP_HOME="${MCPP_HOME:-$HOME/.mcpp}"

if [ "$CLIENT_ONLY" -eq 1 ]; then
    PKG_DIR="$WORK_DIR/pkg-client-only"
    stage_darwin_client_only_pkg "$PKG_DIR"
else
    PKG_DIR="$ROOT/mcpp/darwin-arm64"
fi

if [ "$USE_PGO" -eq 0 ]; then
    build_darwin_stage "$PKG_DIR" "$OUT_BIN" "none" ""
else
    command -v python3 >/dev/null 2>&1 || { echo "error: python3 required for PGO training" >&2; exit 1; }
    PROFRAW_DIR="$WORK_DIR/profraw"
    STAGE1_BIN="$WORK_DIR/nexus-pgo-gen"
    MERGED_PROF="$WORK_DIR/merged.profdata"
    mkdir -p "$PROFRAW_DIR"

    echo "==> [macOS PGO 1/3] Building Stage 1 instrumented binary via build.mcpp..."
    build_darwin_stage "$PKG_DIR" "$STAGE1_BIN" "generate" "$PROFRAW_DIR"

    echo "==> [macOS PGO 2/3] Running loopback PGO training workload..."
    TRAIN_ARGS=("$STAGE1_BIN" --profraw-dir "$PROFRAW_DIR")
    [ "$CLIENT_ONLY" -eq 1 ] && TRAIN_ARGS+=(--client-only)
    python3 "$ROOT/scripts/pgo-train-loopback.py" "${TRAIN_ARGS[@]}"

    PROFDATA_BIN="$(find_darwin_llvm_profdata)" || {
        if [ "$OFFLINE" -eq 1 ]; then
            echo "error: llvm-profdata not found in offline cache or PATH (pre-fetch llvm@23.1.3 or install Xcode Command Line Tools)" >&2
        else
            echo "error: llvm-profdata not found (install llvm@23.1.3 via mcpp or Xcode Command Line Tools)" >&2
        fi
        exit 1
    }

    PROFRAW_FILES=()
    for f in "$PROFRAW_DIR"/*.profraw; do
        if [ -s "$f" ]; then
            PROFRAW_FILES+=("$f")
        fi
    done
    [ "${#PROFRAW_FILES[@]}" -gt 0 ] || { echo "error: zero .profraw files produced" >&2; exit 1; }
    "$PROFDATA_BIN" merge -output="$MERGED_PROF" "${PROFRAW_FILES[@]}"

    echo "==> [macOS PGO 3/3] Building Stage 2 PGO-optimized binary ($PROFILE + LTO + PGO)..."
    build_darwin_stage "$PKG_DIR" "$OUT_BIN" "use" "$MERGED_PROF"
fi

if [ "$VERIFY" -eq 1 ]; then
    "$OUT_BIN" --version --json
    "$OUT_BIN" --help | grep -q 'usage: nexus'
fi
echo "==> Built: $OUT_BIN"
