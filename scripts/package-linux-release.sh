#!/usr/bin/env bash
set -euo pipefail

# Packages separate Linux service, tools and desktop archives:
#   - Standalone Core: nexus-<ver>-linux-<arch>.tar.gz (glibc core + systemd + OpenWrt + completions)
#   - Tools:           nexus-tools-<ver>-linux-<arch>.tar.gz (optional management commands + completions)
#   - Desktop GUI:     nexus-desktop-<ver>-linux-<arch>.tar.gz (Slint GUI + private lib/nexus-desktop/nxp, NO systemd)
#
# Usage:
#   ./scripts/package-linux-release.sh [--core-bin <nxd>] [--tools-bin <nxc>] \
#     [--desktop-bin <nxui> --client-bin <nxp>] [--slint-lib <libslint_cpp.so>] \
#     [--version <ver>] [--arch <arch>] [--out-dir <dir>] [--only core|desktop|both]

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
CORE_BIN=""
TOOLS_BIN=""
ONLY=""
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
        --tools-bin) TOOLS_BIN="${2:?--tools-bin requires a path}"; shift 2 ;;
        --tools-bin=*) TOOLS_BIN="${1#*=}"; : "${TOOLS_BIN:?--tools-bin requires a path}"; shift ;;
        --only) ONLY="${2:?--only requires both|core|desktop}"; shift 2 ;;
        --only=*) ONLY="${1#*=}"; shift ;;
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
            sed -n '4,12p' "$0" | sed 's/^# \{0,1\}//'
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
source "$ROOT/scripts/package-linux-files.sh"
check_linux_package_names "$VERSION" "$ARCH"

case "$ONLY" in
    core) DESKTOP_BIN="" ;;
    desktop) CORE_BIN="" ;;
    both|"") ;;
    *) echo "error: --only must be both, core, or desktop" >&2; exit 2 ;;
esac
if [[ "$ONLY" == core || "$ONLY" == both ]]; then
    [ -n "$CORE_BIN" ] || { echo "error: --core-bin required" >&2; exit 2; }
fi
if [[ "$ONLY" == desktop || "$ONLY" == both ]]; then
    [ -n "$DESKTOP_BIN" ] || { echo "error: --desktop-bin required" >&2; exit 2; }
fi
if [ -z "$CORE_BIN$TOOLS_BIN$DESKTOP_BIN" ]; then
    echo "error: provide --core-bin, --tools-bin or --desktop-bin" >&2
    exit 2
fi
if [ -n "$DESKTOP_BIN" ]; then
    [ -x "$DESKTOP_BIN" ] || { echo "error: executable desktop binary not found: $DESKTOP_BIN" >&2; exit 1; }
    [ -f "$CLIENT_BIN" ] && [ -x "$CLIENT_BIN" ] || { echo "error: desktop tarball requires executable --client-bin" >&2; exit 1; }
fi

STAGE="$(mktemp -d "${TMPDIR:-/tmp}/nexus-linux-tar.XXXXXX")"
trap 'rm -rf "$STAGE"' EXIT
mkdir -p "$OUT_DIR"

write_archive() {
    local name="$1"
    tar -C "$STAGE" -czf "$OUT_DIR/$name.tar.gz" "$name"
    (cd "$OUT_DIR" && sha256sum "$name.tar.gz" > "$name.tar.gz.sha256")
    echo "Packaged: $OUT_DIR/$name.tar.gz"
}

stage_cli() {
    local name="$1" bin="$2" dir="$3"
    [ -f "$bin" ] && [ -x "$bin" ] || { echo "error: executable $name not found: $bin" >&2; exit 1; }
    check_linux_runtime_elf "$bin" "$ARCH" "$name"
    install -Dm0755 "$bin" "$dir/bin/$name"
    bash "$ROOT/packaging/completions/install-linux.sh" "$name" "$dir/completions" --archive
    install -m 0644 "$ROOT/packaging/README.md" "$dir/README.md"
}

if [ -n "$CORE_BIN" ]; then
    PKG_NAME="nexus-${VERSION}-linux-${ARCH}"
    P="$STAGE/$PKG_NAME"
    stage_cli nxd "$CORE_BIN" "$P"
    install_linux_modules "$CORE_BIN" nxd "$P/bin"
    mkdir -p "$P/include/nexus" "$P/systemd" "$P/openwrt"
    install -m 0644 "$ROOT/include/nexus/core_c_api.h" "$P/include/nexus/core_c_api.h"
    install -m 0644 "$ROOT/include/nexus/protocol_plugin.h" "$P/include/nexus/protocol_plugin.h"
    install -m 0644 "$ROOT/include/nexus/protocol_buffer.h" "$P/include/nexus/protocol_buffer.h"
    install -m 0644 "$ROOT/include/nexus/protocol_datagram.h" "$P/include/nexus/protocol_datagram.h"
    install -m 0644 "$ROOT/include/nexus/protocol_runtime.h" "$P/include/nexus/protocol_runtime.h"
    install -m 0644 "$ROOT/packaging/systemd/nxd.service" "$P/systemd/nxd.service"
    install -m 0644 "$ROOT/packaging/systemd/nxd@.service" "$P/systemd/nxd@.service"
    install -m 0644 "$ROOT/packaging/systemd/nexus-sysusers.conf" "$P/systemd/nexus-sysusers.conf"
    install -m 0644 "$ROOT/packaging/systemd/nexus.rules" "$P/systemd/nexus.rules"
    install -m 0755 "$ROOT/packaging/openwrt/nxd.init" "$P/openwrt/nxd.init"
    install -m 0644 "$ROOT/packaging/linux-modules.list" "$P/openwrt/linux-modules.list"
    install -m 0644 "$ROOT/packaging/openwrt/Makefile" "$P/openwrt/Makefile"
    write_archive "$PKG_NAME"
fi

if [ -n "$TOOLS_BIN" ]; then
    PKG_NAME="nexus-tools-${VERSION}-linux-${ARCH}"
    stage_cli nxc "$TOOLS_BIN" "$STAGE/$PKG_NAME"
    install -Dm0644 "$ROOT/packaging/systemd/nxc-acme.service" "$STAGE/$PKG_NAME/systemd/nxc-acme.service"
    write_archive "$PKG_NAME"
fi

if [ -n "$DESKTOP_BIN" ]; then
    DPKG_NAME="nexus-desktop-${VERSION}-linux-${ARCH}"
    D="$STAGE/$DPKG_NAME"
    mkdir -p "$D/bin" "$D/lib/nexus-desktop" "$D/share/applications" "$D/share/icons/hicolor/scalable/apps"
    install -m 0755 "$DESKTOP_BIN" "$D/bin/nxui"
    check_linux_runtime_elf "$CLIENT_BIN" "$ARCH" nxp
    install_linux_modules "$CLIENT_BIN" nxp "$D/lib/nexus-desktop"
    install -m 0755 "$CLIENT_BIN" "$D/lib/nexus-desktop/nxp"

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
            patchelf --set-rpath '$ORIGIN/../lib/nexus-desktop' "$D/bin/nxui"
        fi
    fi

    install -m 0644 "$ROOT/packaging/desktop/nexus-desktop.desktop" "$D/share/applications/nexus-desktop.desktop"
    install -m 0644 "$ROOT/desktop/ui/icons/nexus-prism.svg" "$D/share/icons/hicolor/scalable/apps/nexus-desktop.svg"
    install -m 0644 "$ROOT/packaging/README.md" "$D/README.md"

    write_archive "$DPKG_NAME"
fi
