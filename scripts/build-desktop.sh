#!/usr/bin/env bash
set -euo pipefail

# Build and test Nexus Desktop (C++26 bridge + optional Slint 1.19.1 GUI) via mcpp.
#
# Usage:
#   ./scripts/build-desktop.sh [--ui] [--profile dev|release] [--out-dir <dir>] [--offline] [--skip-tests]
#
# Environment variables:
#   NEXUS_DESKTOP_BUILD_UI=ON|OFF      Build Slint 1.19.1 nexus-desktop GUI (default: OFF)
#   NEXUS_DESKTOP_BUILD_DIR=<dir>      Stage directory for built nexus-desktop + libslint_cpp (default: target/desktop-build)
#   NEXUS_DESKTOP_PROFILE=dev|release  mcpp build profile (default: release)
#   NEXUS_SLINT_DIR / SLINT_DIR        Optional prebuilt Slint 1.19.1 SDK root (auto-fetches xpkg if unset)
#   NEXUS_CORE_BIN=<path>              Optional nexus core binary for live Desktop integration tests

ROOT="$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)"
OUT_DIR="${NEXUS_DESKTOP_BUILD_DIR:-$ROOT/target/desktop-build}"
BUILD_UI="${NEXUS_DESKTOP_BUILD_UI:-OFF}"
PROFILE="${NEXUS_DESKTOP_PROFILE:-release}"
OFFLINE="${NEXUS_DESKTOP_OFFLINE:-0}"
SKIP_TESTS=0

while [ "$#" -gt 0 ]; do
    case "$1" in
        --ui) BUILD_UI="ON"; shift ;;
        --no-ui) BUILD_UI="OFF"; shift ;;
        --profile) PROFILE="${2:?--profile requires dev or release}"; shift 2 ;;
        --profile=*) PROFILE="${1#*=}"; shift ;;
        --out-dir) OUT_DIR="${2:?--out-dir requires a path}"; shift 2 ;;
        --out-dir=*) OUT_DIR="${1#*=}"; shift ;;
        --offline) OFFLINE=1; shift ;;
        --skip-tests) SKIP_TESTS=1; shift ;;
        -h|--help)
            sed -n '4,14p' "$0" | sed 's/^# \{0,1\}//'
            exit 0
            ;;
        *) echo "error: unknown argument: $1" >&2; exit 2 ;;
    esac
done

command -v mcpp >/dev/null 2>&1 || { echo "error: mcpp is required to build Nexus Desktop" >&2; exit 1; }

MCPP_COMMON=(--locked)
[ "$OFFLINE" -eq 1 ] && MCPP_COMMON+=(--offline)

if [ "$SKIP_TESTS" -eq 0 ]; then
    if [ -n "${NEXUS_CORE_BIN:-}" ]; then
        echo "[nexus] Running live Desktop C++26 mcpp test against $NEXUS_CORE_BIN"
    else
        echo "[nexus] Running Desktop C++26 bridge unit tests via mcpp test"
    fi
    (
        cd "$ROOT/desktop"
        NEXUS_DISABLE_NATIVE_TRAY=1 mcpp "${MCPP_COMMON[@]}" test --strict
    )
fi

if [ "$BUILD_UI" = "ON" ] || [ "$BUILD_UI" = "1" ] || [ "$BUILD_UI" = "true" ]; then
    GUI_FEATURE="gui"
    if [ -n "${NEXUS_SLINT_DIR:-}${SLINT_DIR:-}" ]; then
        GUI_FEATURE="gui-local"
    elif [ "$OFFLINE" -eq 1 ] && [ -f "${HOME:-}/.local/opt/slint-cpp-1.19.1/include/slint/slint.h" ]; then
        GUI_FEATURE="gui-local"
    fi

    mkdir -p -- "$OUT_DIR"
    OUT_DIR="$(CDPATH= cd -- "$OUT_DIR" && pwd)"
    BUILD_LOG="$OUT_DIR/mcpp-desktop-build.log"
    (
        set -o pipefail
        cd "$ROOT/desktop"
        mcpp "${MCPP_COMMON[@]}" build --profile "$PROFILE" --strict --print-fingerprint \
            --features "$GUI_FEATURE" nexus-desktop 2>&1 | tee "$BUILD_LOG"
    )

    LINEAGE="$(awk '/^Lineage:[[:space:]]+/ { print $2; exit }' "$BUILD_LOG")"
    [ -n "$LINEAGE" ] || { echo "error: failed to extract mcpp lineage from $BUILD_LOG" >&2; exit 1; }
    BIN_DIR="$(find "$ROOT/desktop/target" -path "*/$LINEAGE/bin" -type d | head -n 1)"
    [ -x "$BIN_DIR/nexus-desktop" ] || { echo "error: built nexus-desktop not found under $BIN_DIR" >&2; exit 1; }

    install -m 0755 "$BIN_DIR/nexus-desktop" "$OUT_DIR/nexus-desktop"
    for lib_name in libslint_cpp.so libslint_cpp.dylib; do
        if [ -f "$BIN_DIR/$lib_name" ]; then
            install -m 0755 "$BIN_DIR/$lib_name" "$OUT_DIR/$lib_name"
        fi
    done
    echo "[nexus] Staged Desktop GUI: $OUT_DIR/nexus-desktop"
else
    (
        cd "$ROOT/desktop"
        mcpp "${MCPP_COMMON[@]}" build --profile "$PROFILE" --strict nexus-desktop-bridge
    )
fi
