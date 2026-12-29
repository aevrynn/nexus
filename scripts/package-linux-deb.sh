#!/usr/bin/env bash
set -euo pipefail

# Builds separate Linux Debian packages:
#   1. nexus_<ver>-<rel>_<arch>.deb         (standalone glibc core + systemd units + completions)
#   2. nexus-tools_<ver>-<rel>_<arch>.deb (optional management commands + completions)
#   3. nexus-desktop_<ver>-<rel>_<arch>.deb (Slint GUI + private /usr/lib/nexus-desktop/nxp, NO systemd)
#
# Uses dpkg-deb when available, falling back automatically to packaging/deb/build_deb.py
# (standard Debian 2.0 ar archive with control.tar.gz + data.tar.xz).
#
# Usage:
#   ./scripts/package-linux-deb.sh \
#     --core-bin <nxd> [--tools-bin <nxc>] \
#     --client-bin <nxp> \
#     --desktop-bin <nxui> \
#     [--slint-lib <libslint_cpp.so>] \
#     [--version 0.1.0] [--release 1] [--arch amd64] [--out-dir dist/deb] [--only both|core|desktop]

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
CORE_BIN=""
TOOLS_BIN=""
CLIENT_BIN=""
DESKTOP_BIN=""
SLINT_LIB="${NEXUS_SLINT_LIB:-}"
VERSION="${NEXUS_PKGVER:-0.1.0}"
RELEASE="${NEXUS_PKGREL:-1}"
ARCH="$(uname -m)"
OUT_DIR="$ROOT/target/release-packages/deb"
ONLY="both"

while [ "$#" -gt 0 ]; do
    case "$1" in
        --core-bin) CORE_BIN="${2:?--core-bin requires a path}"; shift 2 ;;
        --core-bin=*) CORE_BIN="${1#*=}"; shift ;;
        --tools-bin) TOOLS_BIN="${2:?--tools-bin requires a path}"; shift 2 ;;
        --tools-bin=*) TOOLS_BIN="${1#*=}"; : "${TOOLS_BIN:?--tools-bin requires a path}"; shift ;;
        --client-bin) CLIENT_BIN="${2:?--client-bin requires a path}"; shift 2 ;;
        --client-bin=*) CLIENT_BIN="${1#*=}"; shift ;;
        --desktop-bin) DESKTOP_BIN="${2:?--desktop-bin requires a path}"; shift 2 ;;
        --desktop-bin=*) DESKTOP_BIN="${1#*=}"; shift ;;
        --slint-lib) SLINT_LIB="${2:?--slint-lib requires a path}"; shift 2 ;;
        --slint-lib=*) SLINT_LIB="${1#*=}"; shift ;;
        --version) VERSION="${2:?--version requires a value}"; shift 2 ;;
        --version=*) VERSION="${1#*=}"; shift ;;
        --release) RELEASE="${2:?--release requires a value}"; shift 2 ;;
        --release=*) RELEASE="${1#*=}"; shift ;;
        --arch) ARCH="${2:?--arch requires a value}"; shift 2 ;;
        --arch=*) ARCH="${1#*=}"; shift ;;
        --out-dir) OUT_DIR="${2:?--out-dir requires a path}"; shift 2 ;;
        --out-dir=*) OUT_DIR="${1#*=}"; shift ;;
        --only) ONLY="${2:?--only requires both|core|desktop}"; shift 2 ;;
        --only=*) ONLY="${1#*=}"; shift ;;
        -h|--help)
            sed -n '4,18p' "$0" | sed 's/^# \{0,1\}//'
            exit 0
            ;;
        *) echo "error: unknown argument: $1" >&2; exit 2 ;;
    esac
done

case "$ARCH" in
    x86_64|amd64) DEB_ARCH="amd64" ;;
    aarch64|arm64) DEB_ARCH="arm64" ;;
    *) echo "error: unsupported Debian arch '$ARCH'" >&2; exit 2 ;;
esac
case "$ONLY" in
    both|core|desktop) ;;
    *) echo "error: --only must be both, core, or desktop" >&2; exit 2 ;;
esac

# Strip leading v if tagged (e.g. v0.1.0 -> 0.1.0)
VERSION="${VERSION#v}"
source "$ROOT/scripts/package-linux-files.sh"
check_linux_package_names "$VERSION" "$RELEASE"
DEB_VER="${VERSION}-${RELEASE}"

write_copyright() {
    local dst="$1"
    mkdir -p "$(dirname "$dst")"
    cat > "$dst" <<'EOF'
Format: https://www.debian.org/doc/packaging-manuals/copyright-format/1.0/
Upstream-Name: Nexus
Source: https://github.com/aevrynn/nexus

Files: *
Copyright: Nexus Contributors
License: Apache-2.0
 Licensed under the Apache License, Version 2.0 (the "License");
 you may not use this file except in compliance with the License.
 You may obtain a copy of the License at
     http://www.apache.org/licenses/LICENSE-2.0
EOF
}

detect_slint_lib() {
    local desktop_bin="$1"
    if [ -n "$SLINT_LIB" ]; then
        [ -f "$SLINT_LIB" ] || { echo "error: --slint-lib not found: $SLINT_LIB" >&2; exit 1; }
        printf '%s\n' "$SLINT_LIB"
        return 0
    fi
    if command -v readelf >/dev/null 2>&1 && readelf -d "$desktop_bin" 2>/dev/null | grep -q 'libslint_cpp\.so'; then
        local adj="$(dirname "$desktop_bin")/libslint_cpp.so"
        if [ -f "$adj" ]; then
            printf '%s\n' "$adj"
            return 0
        fi
        local resolved=""
        resolved="$(ldd "$desktop_bin" 2>/dev/null | awk '/libslint_cpp\.so/ { print $3; exit }')" || true
        if [ -n "$resolved" ] && [ -f "$resolved" ]; then
            printf '%s\n' "$resolved"
            return 0
        fi
    fi
    return 0
}

check_deb_runtime() {
    check_linux_runtime_elf "$1" "$DEB_ARCH" "$2"
    RUNTIME_DEPS="libc6 (>= $LINUX_GLIBC_MIN)"
    if (( LINUX_NEEDS_LIBGCC )); then
        RUNTIME_DEPS+=", libgcc-s1"
    fi
}

write_unit_hooks() {
    local dir="$1/DEBIAN"
    cat > "$dir/postinst" <<'EOF'
#!/bin/sh
set -e
EOF
    if [[ "$2" == nexus ]]; then
        cat >> "$dir/postinst" <<'EOF'
if command -v systemd-sysusers >/dev/null 2>&1; then
    systemd-sysusers /usr/lib/sysusers.d/nexus.conf >/dev/null 2>&1 || true
fi
EOF
    fi
    cat > "$dir/postrm" <<'EOF'
#!/bin/sh
set -e
EOF
    cat <<'EOF' | tee -a "$dir/postinst" >> "$dir/postrm"
if [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1; then
    systemctl daemon-reload >/dev/null 2>&1 || true
fi
EOF
    chmod 0755 "$dir/postinst" "$dir/postrm"
}

STAGE="$(mktemp -d "${TMPDIR:-/tmp}/nexus-deb.XXXXXX")"
trap 'rm -rf "$STAGE"' EXIT
mkdir -p "$OUT_DIR"

CORE_DEB=""
TOOLS_DEB=""
DESKTOP_DEB=""

if [ "$ONLY" = "both" ] || [ "$ONLY" = "core" ]; then
    [ -n "$CORE_BIN" ] && [ -x "$CORE_BIN" ] || { echo "error: executable --core-bin required" >&2; exit 1; }
    check_deb_runtime "$CORE_BIN" nxd
    CSTAGE="$STAGE/nexus"
    mkdir -p "$CSTAGE/DEBIAN"
    install -Dm0755 "$CORE_BIN" "$CSTAGE/usr/bin/nxd"
    install_linux_modules "$CORE_BIN" nxd "$CSTAGE/usr/lib/nexus"
    install -Dm0644 "$ROOT/include/nexus/core_c_api.h" "$CSTAGE/usr/include/nexus/core_c_api.h"
    install -Dm0644 "$ROOT/include/nexus/protocol_plugin.h" "$CSTAGE/usr/include/nexus/protocol_plugin.h"
    install -Dm0644 "$ROOT/include/nexus/protocol_buffer.h" "$CSTAGE/usr/include/nexus/protocol_buffer.h"
    install -Dm0644 "$ROOT/include/nexus/protocol_datagram.h" "$CSTAGE/usr/include/nexus/protocol_datagram.h"
    install -Dm0644 "$ROOT/include/nexus/protocol_runtime.h" "$CSTAGE/usr/include/nexus/protocol_runtime.h"
    install -Dm0644 "$ROOT/packaging/systemd/nxd.service" "$CSTAGE/usr/lib/systemd/system/nxd.service"
    install -Dm0644 "$ROOT/packaging/systemd/nxd@.service" "$CSTAGE/usr/lib/systemd/system/nxd@.service"
    install -Dm0644 "$ROOT/packaging/systemd/nexus-sysusers.conf" "$CSTAGE/usr/lib/sysusers.d/nexus.conf"
    install -Dm0644 "$ROOT/packaging/systemd/nexus.rules" "$CSTAGE/usr/share/polkit-1/rules.d/50-nexus.rules"
    bash "$ROOT/packaging/completions/install-linux.sh" nxd "$CSTAGE/usr/share"
    install -Dm0644 "$ROOT/packaging/README.md" "$CSTAGE/usr/share/doc/nexus/README.md"
    write_copyright "$CSTAGE/usr/share/doc/nexus/copyright"

    INSTALLED_KB="$(du -sk "$CSTAGE/usr" | awk '{print $1}')"
    cat > "$CSTAGE/DEBIAN/control" <<EOF
Package: nexus
Version: ${DEB_VER}
Section: net
Priority: optional
Architecture: ${DEB_ARCH}
Installed-Size: ${INSTALLED_KB}
Maintainer: Nexus Contributors <noreply@github.com>
Homepage: https://github.com/aevrynn/nexus
Depends: ${RUNTIME_DEPS}
Recommends: ca-certificates
Suggests: systemd, nexus-tools
Description: Nexus C++26 modular network proxy core
 Standalone glibc + O3 Full LTO network proxy core with automatic
 Linux io_uring to epoll runtime fallback, hardened systemd service units,
 C ABI and protocol plugin headers, and shell completions.
EOF
    write_unit_hooks "$CSTAGE" nexus

    CORE_DEB="$STAGE/nexus_${DEB_VER}_${DEB_ARCH}.deb"
    python3 "$ROOT/packaging/deb/build_deb.py" build "$CSTAGE" "$CORE_DEB"
fi

if [ -n "$TOOLS_BIN" ]; then
    [ -f "$TOOLS_BIN" ] && [ -x "$TOOLS_BIN" ] || { echo "error: executable --tools-bin required" >&2; exit 1; }
    check_deb_runtime "$TOOLS_BIN" nxc
    TSTAGE="$STAGE/nexus-tools"
    mkdir -p "$TSTAGE/DEBIAN"
    install -Dm0755 "$TOOLS_BIN" "$TSTAGE/usr/bin/nxc"
    install -Dm0644 "$ROOT/packaging/systemd/nxc-acme.service" "$TSTAGE/usr/lib/systemd/system/nxc-acme.service"
    bash "$ROOT/packaging/completions/install-linux.sh" nxc "$TSTAGE/usr/share"
    install -Dm0644 "$ROOT/packaging/README.md" "$TSTAGE/usr/share/doc/nexus-tools/README.md"
    write_copyright "$TSTAGE/usr/share/doc/nexus-tools/copyright"
    cat > "$TSTAGE/DEBIAN/control" <<EOF
Package: nexus-tools
Version: ${DEB_VER}
Section: net
Priority: optional
Architecture: ${DEB_ARCH}
Installed-Size: $(du -sk "$TSTAGE/usr" | awk '{print $1}')
Maintainer: Nexus Contributors <noreply@github.com>
Homepage: https://github.com/aevrynn/nexus
Depends: ${RUNTIME_DEPS}
Recommends: ca-certificates
Suggests: nexus
Description: Nexus command-line management tools
 Convert rules and configuration, manage workspaces and subscriptions,
 run diagnostics and control an installed Nexus service.
EOF
    write_unit_hooks "$TSTAGE" nexus-tools
    TOOLS_DEB="$STAGE/nexus-tools_${DEB_VER}_${DEB_ARCH}.deb"
    python3 "$ROOT/packaging/deb/build_deb.py" build "$TSTAGE" "$TOOLS_DEB"
fi

if [ "$ONLY" = "both" ] || [ "$ONLY" = "desktop" ]; then
    [ -n "$DESKTOP_BIN" ] && [ -x "$DESKTOP_BIN" ] || { echo "error: executable --desktop-bin required" >&2; exit 1; }
    [ -n "$CLIENT_BIN" ] && [ -x "$CLIENT_BIN" ] || { echo "error: executable --client-bin required" >&2; exit 1; }
    check_deb_runtime "$CLIENT_BIN" nxp
    DSTAGE="$STAGE/nexus-desktop"
    mkdir -p "$DSTAGE/DEBIAN"
    install -Dm0755 "$DESKTOP_BIN" "$DSTAGE/usr/bin/nxui"
    install -Dm0755 "$CLIENT_BIN" "$DSTAGE/usr/lib/nexus-desktop/nxp"
    install_linux_modules "$CLIENT_BIN" nxp "$DSTAGE/usr/lib/nexus-desktop"
    RESOLVED_SLINT="$(detect_slint_lib "$DESKTOP_BIN")"
    if [ -n "$RESOLVED_SLINT" ]; then
        install -Dm0755 "$RESOLVED_SLINT" "$DSTAGE/usr/lib/nexus-desktop/libslint_cpp.so"
        if command -v patchelf >/dev/null 2>&1; then
            patchelf --set-rpath '$ORIGIN/../lib/nexus-desktop' "$DSTAGE/usr/bin/nxui"
        fi
    fi
    install -Dm0644 "$ROOT/packaging/desktop/nexus-desktop.desktop" "$DSTAGE/usr/share/applications/nexus-desktop.desktop"
    install -Dm0644 "$ROOT/desktop/ui/icons/nexus-prism.svg" "$DSTAGE/usr/share/icons/hicolor/scalable/apps/nexus-desktop.svg"
    install -Dm0644 "$ROOT/packaging/README.md" "$DSTAGE/usr/share/doc/nexus-desktop/README.md"
    write_copyright "$DSTAGE/usr/share/doc/nexus-desktop/copyright"

    INSTALLED_KB="$(du -sk "$DSTAGE/usr" | awk '{print $1}')"
    cat > "$DSTAGE/DEBIAN/control" <<EOF
Package: nexus-desktop
Version: ${DEB_VER}
Section: net
Priority: optional
Architecture: ${DEB_ARCH}
Installed-Size: ${INSTALLED_KB}
Maintainer: Nexus Contributors <noreply@github.com>
Homepage: https://github.com/aevrynn/nexus
Depends: ${RUNTIME_DEPS}, libstdc++6, libfontconfig1, libfreetype6, libxkbcommon0, libinput10, libudev1, libgbm1
Recommends: ca-certificates, libgl1 | libegl1
Description: Nexus Desktop GUI client with bundled private core
 Native Slint desktop controller for Nexus with a private client-only
 core at /usr/lib/nexus-desktop/nxp. Ships no systemd units and installs
 cleanly side-by-side with the standalone nexus package.
EOF
    cat > "$DSTAGE/DEBIAN/postinst" <<'EOF'
#!/bin/sh
set -e
if command -v update-desktop-database >/dev/null 2>&1; then
    update-desktop-database -q /usr/share/applications || true
fi
if command -v gtk-update-icon-cache >/dev/null 2>&1; then
    gtk-update-icon-cache -q -t -f /usr/share/icons/hicolor || true
fi
EOF
    cat > "$DSTAGE/DEBIAN/postrm" <<'EOF'
#!/bin/sh
set -e
if command -v update-desktop-database >/dev/null 2>&1; then
    update-desktop-database -q /usr/share/applications || true
fi
if command -v gtk-update-icon-cache >/dev/null 2>&1; then
    gtk-update-icon-cache -q -t -f /usr/share/icons/hicolor || true
fi
EOF
    chmod 0755 "$DSTAGE/DEBIAN/postinst" "$DSTAGE/DEBIAN/postrm"

    DESKTOP_DEB="$STAGE/nexus-desktop_${DEB_VER}_${DEB_ARCH}.deb"
    python3 "$ROOT/packaging/deb/build_deb.py" build "$DSTAGE" "$DESKTOP_DEB"
fi

VERIFY_ARGS=()
[ -n "$CORE_DEB" ] && VERIFY_ARGS+=(--core "$CORE_DEB")
[ -n "$TOOLS_DEB" ] && VERIFY_ARGS+=(--tools "$TOOLS_DEB")
[ -n "$DESKTOP_DEB" ] && VERIFY_ARGS+=(--desktop "$DESKTOP_DEB")
python3 "$ROOT/packaging/deb/build_deb.py" verify "${VERIFY_ARGS[@]}"

debs=()
for deb in "$CORE_DEB" "$TOOLS_DEB" "$DESKTOP_DEB"; do
    [ -n "$deb" ] || continue
    debs+=("${deb##*/}")
    if command -v dpkg-deb >/dev/null 2>&1; then
        dpkg-deb -I "$deb"
        dpkg-deb -c "$deb"
    fi
    install -m0644 "$deb" "$OUT_DIR/${deb##*/}"
done
(
    cd "$OUT_DIR"
    sha256sum "${debs[@]}" > SHA256SUMS
    ls -lh "${debs[@]}" SHA256SUMS
)
