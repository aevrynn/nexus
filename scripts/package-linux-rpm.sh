#!/usr/bin/env bash
set -euo pipefail

# Builds dual Linux RPM packages via rpmbuild + packaging/rpm/nexus.spec with ZERO conflicts:
#   1. nexus-<ver>-<rel>.<arch>.rpm         (standalone static core + systemd units + completions)
#   2. nexus-desktop-<ver>-<rel>.<arch>.rpm (Slint GUI + private /usr/lib/nexus-desktop/nexus, NO systemd)
#
# Usage:
#   ./scripts/package-linux-rpm.sh \
#     --core-bin <static-nexus> \
#     --client-bin <static-client-only-nexus> \
#     --desktop-bin <nexus-desktop> \
#     [--slint-lib <libslint_cpp.so>] \
#     [--version 0.1.0] [--release 1] [--arch x86_64] [--out-dir dist/rpm] [--only both|core|desktop]

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
CORE_BIN=""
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
            sed -n '4,14p' "$0" | sed 's/^# \{0,1\}//'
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

WITH_CORE=0
WITH_DESKTOP=0
WITH_SLINT=0
if [ "$ONLY" = "both" ] || [ "$ONLY" = "core" ]; then
    WITH_CORE=1
    [ -n "$CORE_BIN" ] && [ -x "$CORE_BIN" ] || { echo "error: executable --core-bin required" >&2; exit 1; }
    CORE_BIN="$(resolve_abs "$CORE_BIN")"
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
    --define "repo_root $ROOT"
    --define "pkg_version $VERSION"
    --define "pkg_release $RELEASE"
    --define "with_core $WITH_CORE"
    --define "with_desktop $WITH_DESKTOP"
    --define "with_slint_lib $WITH_SLINT"
)
[ "$WITH_CORE" -eq 1 ] && RPM_DEFS+=(--define "core_bin $CORE_BIN")
[ "$WITH_DESKTOP" -eq 1 ] && RPM_DEFS+=(--define "desktop_bin $DESKTOP_BIN" --define "client_bin $CLIENT_BIN")
[ "$WITH_SLINT" -eq 1 ] && RPM_DEFS+=(--define "slint_lib $SLINT_LIB")

rpmbuild -bb --target "${RPM_ARCH}-linux" "${RPM_DEFS[@]}" "$ROOT/packaging/rpm/nexus.spec"

CORE_RPM=""
DESKTOP_RPM=""
while IFS= read -r rpm_path; do
    bn="$(basename "$rpm_path")"
    cp "$rpm_path" "$OUT_DIR/$bn"
    case "$bn" in
        nexus-desktop-*.rpm) DESKTOP_RPM="$OUT_DIR/$bn" ;;
        nexus-*.rpm) CORE_RPM="$OUT_DIR/$bn" ;;
    esac
done < <(find "$TOPDIR/RPMS" -name '*.rpm' -type f | sort)

verify_rpm_files() {
    local core_rpm="$1" desktop_rpm="$2"
    local core_list="" desktop_list=""
    if [ -n "$core_rpm" ]; then
        core_list="$(rpm -qlp "$core_rpm" | sort)"
        echo "==> Verified $(basename "$core_rpm"):"
        echo "$core_list" | sed 's/^/  /'
        for req in \
            /usr/bin/nexus \
            /usr/include/nexus/core_c_api.h \
            /usr/lib/sysusers.d/nexus.conf \
            /usr/lib/systemd/system/nexus.service \
            /usr/lib/systemd/system/nexus@.service \
            /usr/share/polkit-1/rules.d/50-nexus.rules \
            /usr/share/bash-completion/completions/nexus \
            /usr/share/zsh/site-functions/_nexus \
            /usr/share/fish/vendor_completions.d/nexus.fish; do
            grep -qxF "$req" <<< "$core_list" || { echo "FAIL: $(basename "$core_rpm") missing $req" >&2; exit 1; }
        done
    fi
    if [ -n "$desktop_rpm" ]; then
        desktop_list="$(rpm -qlp "$desktop_rpm" | sort)"
        echo "==> Verified $(basename "$desktop_rpm"):"
        echo "$desktop_list" | sed 's/^/  /'
        for req in \
            /usr/bin/nexus-desktop \
            /usr/lib/nexus-desktop/nexus \
            /usr/share/applications/nexus-desktop.desktop \
            /usr/share/icons/hicolor/scalable/apps/nexus-desktop.svg; do
            grep -qxF "$req" <<< "$desktop_list" || { echo "FAIL: $(basename "$desktop_rpm") missing $req" >&2; exit 1; }
        done
        if grep -Eq 'systemd|\.service$|^/usr/bin/nexus$' <<< "$desktop_list"; then
            echo "FAIL: $(basename "$desktop_rpm") contains forbidden systemd or /usr/bin/nexus paths!" >&2
            exit 1
        fi
    fi
    if [ -n "$core_rpm" ] && [ -n "$desktop_rpm" ]; then
        local overlap
        overlap="$(comm -12 <(printf '%s\n' "$core_list") <(printf '%s\n' "$desktop_list"))"
        if [ -n "$overlap" ]; then
            echo "FAIL: file overlap between nexus and nexus-desktop RPMs:" >&2
            echo "$overlap" >&2
            exit 1
        fi
        echo "==> Dual .rpm isolation check PASS: ZERO file overlap, ZERO systemd units in nexus-desktop."
    fi
}

[ "$WITH_CORE" -eq 0 ] || [ -n "$CORE_RPM" ] || { echo "FAIL: nexus RPM not produced" >&2; exit 1; }
[ "$WITH_DESKTOP" -eq 0 ] || [ -n "$DESKTOP_RPM" ] || { echo "FAIL: nexus-desktop RPM not produced" >&2; exit 1; }
verify_rpm_files "$CORE_RPM" "$DESKTOP_RPM"

(
    cd "$OUT_DIR"
    shopt -s nullglob
    rpms=(*.rpm)
    [ "${#rpms[@]}" -gt 0 ] && sha256sum "${rpms[@]}" > SHA256SUMS
)
ls -lh "$OUT_DIR"/*.rpm "$OUT_DIR/SHA256SUMS"
