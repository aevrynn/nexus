#!/usr/bin/env bash
set -euo pipefail

# Builds dual Arch Linux split packages (.pkg.tar.zst) via packaging/arch/PKGBUILD:
#   1. nexus-<ver>-<rel>-<arch>.pkg.tar.zst         (standalone static core + systemd + completions)
#   2. nexus-desktop-<ver>-<rel>-<arch>.pkg.tar.zst (Slint GUI + private /usr/lib/nexus-desktop/nexus, NO systemd)
#
# Usage:
#   ./scripts/package-linux-arch.sh \
#     --core-bin <static-nexus> \
#     --client-bin <static-client-only-nexus> \
#     --desktop-bin <nexus-desktop> \
#     [--slint-lib <libslint_cpp.so>] \
#     [--version 0.1.0] [--release 1] [--arch x86_64|aarch64] [--out-dir dist/arch] [--only both|core|desktop]

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
CORE_BIN=""
CLIENT_BIN=""
DESKTOP_BIN=""
SLINT_LIB="${NEXUS_SLINT_LIB:-}"
VERSION="${NEXUS_PKGVER:-0.1.0}"
RELEASE="${NEXUS_PKGREL:-1}"
ARCH=""
OUT_DIR="$ROOT/target/release-packages/arch"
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

case "$ONLY" in
    both|core|desktop) ;;
    *) echo "error: --only must be both, core, or desktop" >&2; exit 2 ;;
esac
if [ -n "$ARCH" ]; then
    case "$ARCH" in
        x86_64|amd64) ARCH="x86_64" ;;
        aarch64|arm64) ARCH="aarch64" ;;
        *) echo "error: unsupported Arch Linux arch '$ARCH'" >&2; exit 2 ;;
    esac
fi

command -v makepkg >/dev/null 2>&1 || { echo "error: makepkg not found (run on Arch Linux or archlinux:base-devel)" >&2; exit 1; }
if [ "$ONLY" = "both" ] || [ "$ONLY" = "core" ]; then
    [ -n "$CORE_BIN" ] && [ -x "$CORE_BIN" ] || { echo "error: executable --core-bin required" >&2; exit 1; }
    CORE_BIN="$(resolve_abs "$CORE_BIN")"
fi
if [ "$ONLY" = "both" ] || [ "$ONLY" = "desktop" ]; then
    [ -n "$CLIENT_BIN" ] && [ -x "$CLIENT_BIN" ] || { echo "error: executable --client-bin required" >&2; exit 1; }
    [ -n "$DESKTOP_BIN" ] && [ -x "$DESKTOP_BIN" ] || { echo "error: executable --desktop-bin required" >&2; exit 1; }
    CLIENT_BIN="$(resolve_abs "$CLIENT_BIN")"
    DESKTOP_BIN="$(resolve_abs "$DESKTOP_BIN")"
fi
[ -n "$SLINT_LIB" ] && SLINT_LIB="$(resolve_abs "$SLINT_LIB")"
OUT_DIR="$(resolve_abs "$OUT_DIR")"

TARGET_ARCH="${ARCH:-$(uname -m)}"
case "$TARGET_ARCH" in
    x86_64|amd64) TARGET_ARCH="x86_64" ;;
    aarch64|arm64) TARGET_ARCH="aarch64" ;;
    *) echo "error: unsupported Arch Linux arch '$TARGET_ARCH'" >&2; exit 2 ;;
esac

verify_elf_file() {
    local bin="$1" kind="${2:-exec}"
    local expected_mach_hex expected_mach_pat expected_type_pat elf_hdr actual_machine
    local -a hdr=()
    [ -f "$bin" ] && [ -r "$bin" ] || { echo "error: ELF input not readable: $bin" >&2; exit 1; }
    case "$TARGET_ARCH" in
        x86_64)
            expected_mach_hex="3e00"
            expected_mach_pat='^[[:space:]]*Machine:[[:space:]]+Advanced Micro Devices X86-64([[:space:]]|$)'
            ;;
        aarch64)
            expected_mach_hex="b700"
            expected_mach_pat='^[[:space:]]*Machine:[[:space:]]+AArch64([[:space:]]|$)'
            ;;
    esac
    case "$kind" in
        dso) expected_type_pat='^[[:space:]]*Type:[[:space:]]+DYN([[:space:]]|$)' ;;
        *) expected_type_pat='^[[:space:]]*Type:[[:space:]]+(EXEC|DYN)([[:space:]]|$)' ;;
    esac

    # Validate raw 20-byte ELF64 little-endian header directly so ar static archives (.a) and .o files are rejected immediately.
    read -r -a hdr <<< "$(od -An -tx1 -N 20 "$bin" | tr '\n' ' ')"
    if [ "${#hdr[@]}" -lt 20 ] || [ "${hdr[0]}${hdr[1]}${hdr[2]}${hdr[3]}" != "7f454c46" ]; then
        echo "error: $bin is not a standalone ELF binary (e.g. static archive or non-ELF file)" >&2
        exit 1
    fi
    if [ "${hdr[4]}" != "02" ] || [ "${hdr[5]}" != "01" ]; then
        echo "error: $bin is not little-endian ELF64 (class=${hdr[4]}, data=${hdr[5]})" >&2
        exit 1
    fi
    local etype_hex="${hdr[16]}${hdr[17]}"
    if [ "$kind" = "dso" ]; then
        [ "$etype_hex" = "0300" ] || { echo "error: $bin must be an ELF shared object (ET_DYN), got e_type=0x${hdr[17]}${hdr[16]}" >&2; exit 1; }
    else
        [ "$etype_hex" = "0200" ] || [ "$etype_hex" = "0300" ] || {
            echo "error: $bin must be an ELF executable (ET_EXEC/ET_DYN), got e_type=0x${hdr[17]}${hdr[16]}" >&2
            exit 1
        }
    fi
    if [ "${hdr[18]}${hdr[19]}" != "$expected_mach_hex" ]; then
        echo "error: ELF e_machine mismatch in $bin for target arch '$TARGET_ARCH' (got 0x${hdr[19]}${hdr[18]})" >&2
        exit 1
    fi

    command -v readelf >/dev/null 2>&1 || { echo "error: readelf (binutils) required to verify ELF header for $bin" >&2; exit 1; }
    elf_hdr="$(LC_ALL=C readelf -h "$bin")" || { echo "error: readelf -h failed on $bin" >&2; exit 1; }
    if grep -Eq '^File:' <<< "$elf_hdr" ||
        ! grep -Eq '^[[:space:]]*Class:[[:space:]]+ELF64([[:space:]]|$)' <<< "$elf_hdr" ||
        ! grep -Eq "^[[:space:]]*Data:[[:space:]]+2's complement, little endian([[:space:]]|\$)" <<< "$elf_hdr" ||
        ! grep -Eq "$expected_type_pat" <<< "$elf_hdr" ||
        ! grep -Eq "$expected_mach_pat" <<< "$elf_hdr"; then
        actual_machine="$(awk -F: '/^[[:space:]]*Machine:/ { gsub(/^[[:space:]]+/, "", $2); print $2; exit }' <<< "$elf_hdr")"
        echo "error: ELF header validation failed in $bin for target arch '$TARGET_ARCH' (machine='${actual_machine:-unknown}')" >&2
        exit 1
    fi
}

[ -n "$CORE_BIN" ] && verify_elf_file "$CORE_BIN" exec
[ -n "$CLIENT_BIN" ] && verify_elf_file "$CLIENT_BIN" exec
[ -n "$DESKTOP_BIN" ] && verify_elf_file "$DESKTOP_BIN" exec
if [ -n "$SLINT_LIB" ]; then
    verify_elf_file "$SLINT_LIB" dso
fi

# Arch pkgver cannot contain '-'
VERSION="${VERSION#v}"
VERSION="${VERSION//-/.}"

WORK="$(mktemp -d "${TMPDIR:-/tmp}/nexus-arch-pkg.XXXXXX")"
trap 'rm -rf "$WORK"' EXIT
mkdir -p "$WORK/pkg" "$WORK/out" "$OUT_DIR"
cp "$ROOT/packaging/arch/PKGBUILD" "$WORK/pkg/PKGBUILD"

(
    cd "$WORK/pkg"
    export NEXUS_SRC_DIR="$ROOT"
    export NEXUS_PKG_ONLY="$ONLY"
    [ -n "$CORE_BIN" ] && export NEXUS_PREBUILT_BIN="$CORE_BIN"
    [ -n "$CLIENT_BIN" ] && export NEXUS_CLIENT_BIN="$CLIENT_BIN"
    [ -n "$DESKTOP_BIN" ] && export NEXUS_DESKTOP_BIN="$DESKTOP_BIN"
    [ -n "$SLINT_LIB" ] && export NEXUS_SLINT_LIB="$SLINT_LIB"
    export NEXUS_PKGVER="$VERSION"
    export NEXUS_PKGREL="$RELEASE"
    export PKGDEST="$WORK/out"
    export PKGEXT=".pkg.tar.zst"
    MAKEPKG_ARGS=(-f --noconfirm --nodeps)
    if [ -n "$ARCH" ]; then
        {
            [ -r /etc/makepkg.conf ] && cat /etc/makepkg.conf
            printf '\nCARCH="%s"\n' "$ARCH"
        } > "$WORK/makepkg.conf"
        MAKEPKG_ARGS+=(--config "$WORK/makepkg.conf")
        export CARCH="$ARCH"
    fi
    makepkg "${MAKEPKG_ARGS[@]}"
)

CORE_PKG=""
DESKTOP_PKG=""
for f in "$WORK/out"/*.pkg.tar.zst; do
    [ -f "$f" ] || continue
    bn="$(basename "$f")"
    cp "$f" "$OUT_DIR/$bn"
    case "$bn" in
        nexus-desktop-*.pkg.tar.zst) DESKTOP_PKG="$OUT_DIR/$bn" ;;
        nexus-*.pkg.tar.zst) CORE_PKG="$OUT_DIR/$bn" ;;
    esac
done

list_pkg_files() {
    tar --zstd -tf "$1" | awk '!/^\./ && !/\/$/ { print "/" $0 }' | sort
}

CORE_FILES=""
DESKTOP_FILES=""
SUM_FILES=()

if [ "$ONLY" = "both" ] || [ "$ONLY" = "core" ]; then
    [ -n "$CORE_PKG" ] || { echo "FAIL: nexus .pkg.tar.zst not produced" >&2; exit 1; }
    CORE_FILES="$(list_pkg_files "$CORE_PKG")"
    echo "==> Verified $(basename "$CORE_PKG"):"
    echo "$CORE_FILES" | sed 's/^/  /'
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
        grep -qxF "$req" <<< "$CORE_FILES" || { echo "FAIL: $(basename "$CORE_PKG") missing $req" >&2; exit 1; }
    done
    SUM_FILES+=("$(basename "$CORE_PKG")")
fi

if [ "$ONLY" = "both" ] || [ "$ONLY" = "desktop" ]; then
    [ -n "$DESKTOP_PKG" ] || { echo "FAIL: nexus-desktop .pkg.tar.zst not produced" >&2; exit 1; }
    DESKTOP_FILES="$(list_pkg_files "$DESKTOP_PKG")"
    echo "==> Verified $(basename "$DESKTOP_PKG"):"
    echo "$DESKTOP_FILES" | sed 's/^/  /'
    for req in \
        /usr/bin/nexus-desktop \
        /usr/lib/nexus-desktop/nexus \
        /usr/share/applications/nexus-desktop.desktop \
        /usr/share/icons/hicolor/scalable/apps/nexus-desktop.svg; do
        grep -qxF "$req" <<< "$DESKTOP_FILES" || { echo "FAIL: $(basename "$DESKTOP_PKG") missing $req" >&2; exit 1; }
    done
    if grep -Eq 'systemd|\.service$|^/usr/bin/nexus$' <<< "$DESKTOP_FILES"; then
        echo "FAIL: $(basename "$DESKTOP_PKG") contains forbidden systemd or /usr/bin/nexus paths!" >&2
        exit 1
    fi
    SUM_FILES+=("$(basename "$DESKTOP_PKG")")
fi

if [ -n "$CORE_PKG" ] && [ -n "$DESKTOP_PKG" ]; then
    OVERLAP="$(comm -12 <(printf '%s\n' "$CORE_FILES") <(printf '%s\n' "$DESKTOP_FILES"))"
    if [ -n "$OVERLAP" ]; then
        echo "FAIL: file overlap between nexus and nexus-desktop Arch packages:" >&2
        echo "$OVERLAP" >&2
        exit 1
    fi
    echo "==> Dual .pkg.tar.zst isolation check PASS: ZERO file overlap, ZERO systemd units in nexus-desktop."
fi

(
    cd "$OUT_DIR"
    sha256sum "${SUM_FILES[@]}" > SHA256SUMS
)
ls -lh "$OUT_DIR"/*.pkg.tar.zst "$OUT_DIR/SHA256SUMS"
