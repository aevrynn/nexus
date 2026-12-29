#!/usr/bin/env bash
set -euo pipefail

# Builds Linux RPM packages via rpmbuild + packaging/rpm/nexus.spec:
#   1. nexus-<ver>-<rel>.<arch>.rpm         (standalone glibc core + systemd units + completions)
#   2. nexus-tools-<ver>-<rel>.<arch>.rpm (optional management commands + completions)
#   3. nexus-desktop-<ver>-<rel>.<arch>.rpm (Slint GUI + private /usr/lib/nexus-desktop/nxp, NO systemd)
#
# Usage:
#   ./scripts/package-linux-rpm.sh \
#     --core-bin <nxd> [--tools-bin <nxc>] \
#     --client-bin <nxp> \
#     --desktop-bin <nxui> \
#     [--slint-lib <libslint_cpp.so>] \
#     [--version 0.1.0] [--release 1] [--arch x86_64] [--out-dir dist/rpm] [--only both|core|desktop]

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
CORE_BIN=""
TOOLS_BIN=""
CLIENT_BIN=""
DESKTOP_BIN=""
SLINT_LIB="${NEXUS_SLINT_LIB:-}"
VERSION="${NEXUS_PKGVER:-0.1.0}"
RELEASE="${NEXUS_PKGREL:-1}"
ARCH="$(uname -m)"
OUT_DIR="$ROOT/target/release-packages/rpm"
ONLY="both"

resolve_abs() {
    case "$1" in
        /*) printf '%s\n' "$1" ;;
        *) printf '%s/%s\n' "$PWD" "$1" ;;
    esac
}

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
            sed -n '4,15p' "$0" | sed 's/^# \{0,1\}//'
            exit 0
            ;;
        *) echo "error: unknown argument: $1" >&2; exit 2 ;;
    esac
done

case "$ARCH" in
    x86_64|amd64) RPM_ARCH="x86_64" ;;
    aarch64|arm64) RPM_ARCH="aarch64" ;;
    *) echo "error: unsupported RPM arch '$ARCH'" >&2; exit 2 ;;
esac
case "$ONLY" in
    both|core|desktop) ;;
    *) echo "error: --only must be both, core, or desktop" >&2; exit 2 ;;
esac

command -v rpmbuild >/dev/null 2>&1 || { echo "error: rpmbuild not found (install rpm / rpm-build)" >&2; exit 1; }
command -v rpm >/dev/null 2>&1 || { echo "error: rpm command not found" >&2; exit 1; }

# RPM Version cannot contain '-'
VERSION="${VERSION#v}"
VERSION="${VERSION//-/.}"
source "$ROOT/scripts/package-linux-files.sh"
check_linux_package_names "$VERSION" "$RELEASE"

WITH_CORE=0
WITH_TOOLS=0
WITH_DESKTOP=0
WITH_SLINT=0
if [ "$ONLY" = "both" ] || [ "$ONLY" = "core" ]; then
    WITH_CORE=1
    [ -n "$CORE_BIN" ] && [ -x "$CORE_BIN" ] || { echo "error: executable --core-bin required" >&2; exit 1; }
    CORE_BIN="$(resolve_abs "$CORE_BIN")"
fi
if [ -n "$TOOLS_BIN" ]; then
    [ -f "$TOOLS_BIN" ] && [ -x "$TOOLS_BIN" ] || { echo "error: executable --tools-bin required" >&2; exit 1; }
    TOOLS_BIN="$(resolve_abs "$TOOLS_BIN")"
    WITH_TOOLS=1
fi
if [ "$ONLY" = "both" ] || [ "$ONLY" = "desktop" ]; then
    WITH_DESKTOP=1
    [ -n "$DESKTOP_BIN" ] && [ -x "$DESKTOP_BIN" ] || { echo "error: executable --desktop-bin required" >&2; exit 1; }
    [ -n "$CLIENT_BIN" ] && [ -x "$CLIENT_BIN" ] || { echo "error: executable --client-bin required" >&2; exit 1; }
    DESKTOP_BIN="$(resolve_abs "$DESKTOP_BIN")"
    CLIENT_BIN="$(resolve_abs "$CLIENT_BIN")"
    if [ -n "$SLINT_LIB" ]; then
        [ -f "$SLINT_LIB" ] || { echo "error: --slint-lib not found: $SLINT_LIB" >&2; exit 1; }
        SLINT_LIB="$(resolve_abs "$SLINT_LIB")"
        WITH_SLINT=1
    elif command -v readelf >/dev/null 2>&1 && readelf -d "$DESKTOP_BIN" 2>/dev/null | grep -q 'libslint_cpp\.so'; then
        adj="$(dirname "$DESKTOP_BIN")/libslint_cpp.so"
        if [ -f "$adj" ]; then
            SLINT_LIB="$adj"; WITH_SLINT=1
        else
            resolved="$(ldd "$DESKTOP_BIN" 2>/dev/null | awk '/libslint_cpp\.so/ { print $3; exit }')" || true
            if [ -n "$resolved" ] && [ -f "$resolved" ]; then
                SLINT_LIB="$resolved"; WITH_SLINT=1
            fi
        fi
    fi
fi

TOPDIR="$(mktemp -d "${TMPDIR:-/tmp}/nexus-rpm.XXXXXX")"
trap 'rm -rf "$TOPDIR"' EXIT
mkdir -p "$TOPDIR"/{BUILD,BUILDROOT,RPMS,SOURCES,SPECS} "$OUT_DIR"

RPM_DEFS=(
    --define "_topdir $TOPDIR"
    --define "_sourcedir $TOPDIR/SOURCES"
    --define "_rpmdir $TOPDIR/RPMS"
    --define "_rpmfilename %%{ARCH}/%%{NAME}-%%{VERSION}-%%{RELEASE}.%%{ARCH}.rpm"
    --define "repo_root $ROOT"
    --define "pkg_version $VERSION"
    --define "pkg_release $RELEASE"
    --define "with_core $WITH_CORE"
    --define "with_tools $WITH_TOOLS"
    --define "with_desktop $WITH_DESKTOP"
    --define "with_slint_lib $WITH_SLINT"
)
add_rpm_runtime() {
    local role="$1" bin="$2" program="$3"
    check_linux_runtime_elf "$bin" "$RPM_ARCH" "$program"
    if [[ "$program" != nxc ]]; then
        install_linux_modules "$bin" "$program" "$TOPDIR/SOURCES"
    fi
    RPM_DEFS+=(--define "${role}_bin $bin" --define "${role}_glibc $LINUX_GLIBC_MIN" --define "${role}_libgcc $LINUX_NEEDS_LIBGCC")
}

if (( WITH_CORE )); then add_rpm_runtime core "$CORE_BIN" nxd; fi
if (( WITH_TOOLS )); then add_rpm_runtime tools "$TOOLS_BIN" nxc; fi
if (( WITH_DESKTOP )); then
    add_rpm_runtime client "$CLIENT_BIN" nxp
    RPM_DEFS+=(--define "desktop_bin $DESKTOP_BIN")
fi
[ "$WITH_SLINT" -eq 1 ] && RPM_DEFS+=(--define "slint_lib $SLINT_LIB")

rpmbuild -bb --target "${RPM_ARCH}-linux" "${RPM_DEFS[@]}" "$ROOT/packaging/rpm/nexus.spec"

packages=()
[ "$WITH_CORE" -eq 1 ] && packages+=(nexus)
[ "$WITH_TOOLS" -eq 1 ] && packages+=(nexus-tools)
[ "$WITH_DESKTOP" -eq 1 ] && packages+=(nexus-desktop)
collect_linux_packages "$TOPDIR/RPMS/$RPM_ARCH" "$VERSION-$RELEASE.$RPM_ARCH.rpm" "$OUT_DIR" "${packages[@]}"
