#!/usr/bin/env bash
set -euo pipefail

# Packages Linux release tarballs with strict Core vs Desktop separation:
#   - Standalone Core: nexus-<ver>-linux-<arch>.tar.gz (static core + systemd + OpenWrt + completions)
#   - Desktop GUI:     nexus-desktop-<ver>-linux-<arch>.tar.gz (Slint GUI + private lib/nexus-desktop/nexus, NO systemd)
#
# Usage:
#   ./scripts/package-linux-release.sh [--core-bin <nexus>] [--client-bin <client-nexus>] \
#     [--desktop-bin <nexus-desktop>] [--slint-lib <libslint_cpp.so>] \
#     [--version <ver>] [--arch <arch>] [--out-dir <dir>]

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
CORE_BIN=""
CLIENT_BIN=""
DESKTOP_BIN=""
SLINT_LIB="${NEXUS_SLINT_LIB:-}"
VERSION=""
ARCH=""
OUT_DIR=""

while [ "$#" -gt 0 ]; do
    case "$1" in
        --core-bin) CORE_BIN="${2:?--core-bin requires a path}"; shift 2 ;;
        --core-bin=*) CORE_BIN="${1#*=}"; shift ;;
        --client-bin) CLIENT_BIN="${2:?--client-bin requires a path}"; shift 2 ;;
        --client-bin=*) CLIENT_BIN="${1#*=}"; shift ;;
        --desktop|--desktop-bin) DESKTOP_BIN="${2:?--desktop-bin requires a path}"; shift 2 ;;
        --desktop=*|--desktop-bin=*) DESKTOP_BIN="${1#*=}"; shift ;;
        --slint-lib) SLINT_LIB="${2:?--slint-lib requires a path}"; shift 2 ;;
        --slint-lib=*) SLINT_LIB="${1#*=}"; shift ;;
        --version) VERSION="${2:?--version requires a value}"; shift 2 ;;
        --version=*) VERSION="${1#*=}"; shift ;;
        --arch) ARCH="${2:?--arch requires a value}"; shift 2 ;;
        --arch=*) ARCH="${1#*=}"; shift ;;
        --out-dir) OUT_DIR="${2:?--out-dir requires a path}"; shift 2 ;;
        --out-dir=*) OUT_DIR="${1#*=}"; shift ;;
        -h|--help)
            sed -n '4,11p' "$0" | sed 's/^# \{0,1\}//'
            exit 0
            ;;
        *)
            echo "error: unknown argument: $1 (use explicit --core-bin/--desktop-bin/... flags)" >&2
            exit 2
            ;;
    esac
done

VERSION="${VERSION:-0.1.0}"
ARCH="${ARCH:-$(uname -m)}"
OUT_DIR="${OUT_DIR:-$ROOT/target/release-packages}"
VERSION="${VERSION#v}"

if [ -z "$CORE_BIN" ] && [ -z "$DESKTOP_BIN" ]; then
    echo "error: provide --core-bin and/or --desktop-bin" >&2
    exit 2
fi

STAGE="$(mktemp -d "${TMPDIR:-/tmp}/nexus-linux-tar.XXXXXX")"
trap 'rm -rf "$STAGE"' EXIT
mkdir -p "$OUT_DIR"

if [ -n "$CORE_BIN" ]; then
    [ -x "$CORE_BIN" ] || { echo "error: executable core binary not found: $CORE_BIN" >&2; exit 1; }
    PKG_NAME="nexus-${VERSION}-linux-${ARCH}"
    P="$STAGE/$PKG_NAME"
    mkdir -p "$P/bin" "$P/include/nexus" "$P/systemd" "$P/openwrt" "$P/completions"
    install -m 0755 "$CORE_BIN" "$P/bin/nexus"
    install -m 0644 "$ROOT/include/nexus/core_c_api.h" "$P/include/nexus/core_c_api.h"
    install -m 0644 "$ROOT/packaging/systemd/nexus.service" "$P/systemd/nexus.service"
    install -m 0644 "$ROOT/packaging/systemd/nexus@.service" "$P/systemd/nexus@.service"
    install -m 0644 "$ROOT/packaging/systemd/nexus-sysusers.conf" "$P/systemd/nexus-sysusers.conf"
    install -m 0644 "$ROOT/packaging/systemd/nexus.rules" "$P/systemd/nexus.rules"
    install -m 0755 "$ROOT/packaging/openwrt/nexus.init" "$P/openwrt/nexus.init"
    install -m 0644 "$ROOT/packaging/openwrt/Makefile" "$P/openwrt/Makefile"
    install -m 0644 "$ROOT/packaging/completions/nexus.bash" "$P/completions/nexus.bash"
    install -m 0644 "$ROOT/packaging/completions/_nexus" "$P/completions/_nexus"
    install -m 0644 "$ROOT/packaging/completions/nexus.fish" "$P/completions/nexus.fish"
    install -m 0644 "$ROOT/packaging/README.md" "$P/README.md"

    TARBALL="$OUT_DIR/${PKG_NAME}.tar.gz"
    tar -C "$STAGE" -czf "$TARBALL" "$PKG_NAME"
    (cd "$OUT_DIR" && sha256sum "${PKG_NAME}.tar.gz" > "${PKG_NAME}.tar.gz.sha256")
    echo "Packaged: $TARBALL"
fi

if [ -n "$DESKTOP_BIN" ]; then
    [ -x "$DESKTOP_BIN" ] || { echo "error: executable desktop binary not found: $DESKTOP_BIN" >&2; exit 1; }
    BUNDLED_CORE="${CLIENT_BIN:-$CORE_BIN}"
    [ -n "$BUNDLED_CORE" ] && [ -x "$BUNDLED_CORE" ] || {
        echo "error: desktop tarball requires --client-bin (or --core-bin)" >&2
        exit 1
    }

    DPKG_NAME="nexus-desktop-${VERSION}-linux-${ARCH}"
    D="$STAGE/$DPKG_NAME"
    mkdir -p "$D/bin" "$D/lib/nexus-desktop" "$D/share/applications" "$D/share/icons/hicolor/scalable/apps"
    install -m 0755 "$DESKTOP_BIN" "$D/bin/nexus-desktop"
    install -m 0755 "$BUNDLED_CORE" "$D/lib/nexus-desktop/nexus"

    RESOLVED_SLINT="$SLINT_LIB"
    if [ -z "$RESOLVED_SLINT" ] && command -v readelf >/dev/null 2>&1 && readelf -d "$DESKTOP_BIN" 2>/dev/null | grep -q 'libslint_cpp\.so'; then
        adj="$(dirname "$DESKTOP_BIN")/libslint_cpp.so"
        if [ -f "$adj" ]; then
            RESOLVED_SLINT="$adj"
        else
            RESOLVED_SLINT="$(ldd "$DESKTOP_BIN" 2>/dev/null | awk '/libslint_cpp\.so/ { print $3; exit }')" || true
        fi
    fi
    if [ -n "$RESOLVED_SLINT" ] && [ -f "$RESOLVED_SLINT" ]; then
        install -m 0755 "$RESOLVED_SLINT" "$D/lib/nexus-desktop/libslint_cpp.so"
        if command -v patchelf >/dev/null 2>&1; then
            patchelf --set-rpath '$ORIGIN/../lib/nexus-desktop' "$D/bin/nexus-desktop"
        fi
    fi

    install -m 0644 "$ROOT/packaging/desktop/nexus-desktop.desktop" "$D/share/applications/nexus-desktop.desktop"
    install -m 0644 "$ROOT/packaging/desktop/nexus-desktop.svg" "$D/share/icons/hicolor/scalable/apps/nexus-desktop.svg"
    install -m 0644 "$ROOT/packaging/README.md" "$D/README.md"

    DTARBALL="$OUT_DIR/${DPKG_NAME}.tar.gz"
    tar -C "$STAGE" -czf "$DTARBALL" "$DPKG_NAME"
    (cd "$OUT_DIR" && sha256sum "${DPKG_NAME}.tar.gz" > "${DPKG_NAME}.tar.gz.sha256")
    echo "Packaged: $DTARBALL"
fi
