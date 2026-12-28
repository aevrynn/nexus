#!/usr/bin/env bash
set -euo pipefail

# Packages macOS arm64 + iOS arm64 self-contained Nexus C-ABI dynamic frameworks into NexusCore.xcframework.
# Usage:
#   ./scripts/build-apple-xcframework.sh [--dry-run] [--out-dir <dir>]

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
OUT_DIR="$ROOT/apple/Frameworks"
DRY_RUN=0

while [ "$#" -gt 0 ]; do
    case "$1" in
        --dry-run) DRY_RUN=1; shift ;;
        --out-dir) OUT_DIR="${2:?--out-dir requires path}"; shift 2 ;;
        -h|--help)
            sed -n '4,6p' "$0"
            exit 0
            ;;
        *) echo "unknown option: $1" >&2; exit 2 ;;
    esac
done

HEADER="$ROOT/include/nexus/core_c_api.h"
if [ ! -f "$HEADER" ]; then
    echo "error: missing C ABI header: $HEADER" >&2
    exit 1
fi

for manifest in "$ROOT/mcpp/darwin-arm64/mcpp.toml" "$ROOT/mcpp/ios-arm64/mcpp.toml"; do
    if [ ! -f "$manifest" ]; then
        echo "error: missing Apple mcpp consumer manifest: $manifest" >&2
        exit 1
    fi
done

if [ "$DRY_RUN" -eq 1 ]; then
    echo "[dry-run] step 1: (cd mcpp/darwin-arm64 && mcpp --offline build --target aarch64-macos --release --strict --print-fingerprint nexus-core-apple) + lineage-pinned dylib lookup"
    echo "[dry-run] step 2: (cd mcpp/ios-arm64 && mcpp --offline build --target aarch64-ios --release --strict --print-fingerprint nexus-core-ios) + lineage-pinned dylib lookup"
    echo "[dry-run] step 3: verify exported nexus_core_* C ABI symbols and system-only dylib install names"
    echo "[dry-run] step 4: stage macOS (Versions/A) & iOS NexusCoreC.framework bundles with $HEADER"
    echo "[dry-run] step 5: xcodebuild -create-xcframework -> $OUT_DIR/NexusCore.xcframework"
    exit 0
fi

if [ "$(uname -s)" != "Darwin" ] || ! command -v xcodebuild >/dev/null 2>&1; then
    echo "error: Apple XCFramework packaging requires macOS with xcodebuild installed" >&2
    exit 1
fi
if ! command -v mcpp >/dev/null 2>&1; then
    echo "error: mcpp toolchain is required to build nexus-core-apple and nexus-core-ios" >&2
    exit 1
fi

LOG_DIR="$(mktemp -d "${TMPDIR:-/tmp}/nexus-xcfw.XXXXXX")"
trap 'rm -rf "$LOG_DIR"' EXIT

build_and_locate_dylib() {
    local pkg_dir="$1" triple="$2" target="$3" pattern="$4" out_file="$5"
    local build_log="$LOG_DIR/mcpp-${target}.log"
    if ! (
        cd "$pkg_dir" &&
        mcpp --offline build --target "$triple" --release --strict --print-fingerprint "$target" 2>&1 | tee "$build_log" >&2
    ); then
        echo "error: mcpp build failed for $target ($triple)" >&2
        return 1
    fi
    local lineage
    lineage="$(awk '/^Lineage:[[:space:]]+/ { print $2; exit }' "$build_log")"
    if [ -z "$lineage" ]; then
        echo "error: failed to extract mcpp lineage for $target ($triple)" >&2
        return 1
    fi
    local matches=() d found_line find_out="$LOG_DIR/find-${target}.out"
    for d in "$pkg_dir/target" "$ROOT/target"; do
        [ -d "$d" ] || continue
        if ! find "$d" -type f -name "$pattern" -path "*/$lineage/*" >"$find_out"; then
            echo "error: failed searching $d for $pattern" >&2
            return 1
        fi
        while IFS= read -r found_line; do
            [ -n "$found_line" ] || continue
            local dup=0 existing
            for existing in "${matches[@]:-}"; do
                if [ "$existing" = "$found_line" ]; then dup=1; break; fi
            done
            [ "$dup" -eq 0 ] && matches+=("$found_line")
        done <"$find_out"
    done
    if [ "${#matches[@]}" -ne 1 ]; then
        echo "error: expected 1 built dylib matching $pattern for lineage $lineage, found ${#matches[@]}" >&2
        return 1
    fi
    printf '%s\n' "${matches[0]}" > "$out_file"
}

build_and_locate_dylib "$ROOT/mcpp/darwin-arm64" "aarch64-macos" "nexus-core-apple" 'libnexus-core-apple*.dylib' "$LOG_DIR/macos.dylib"
build_and_locate_dylib "$ROOT/mcpp/ios-arm64" "aarch64-ios" "nexus-core-ios" 'libnexus-core-ios*.dylib' "$LOG_DIR/ios.dylib"
IFS= read -r MACOS_DYLIB < "$LOG_DIR/macos.dylib"
IFS= read -r IOS_DYLIB < "$LOG_DIR/ios.dylib"
if [ -z "$MACOS_DYLIB" ] || [ -z "$IOS_DYLIB" ]; then
    echo "error: missing resolved dylib output path" >&2
    exit 1
fi

verify_dylib() {
    local dylib="$1"
    local exports deps bad_dep
    exports="$(nm -gU "$dylib")"
    for sym in \
        _nexus_core_version \
        _nexus_core_run_args \
        _nexus_core_run_args_with_ready \
        _nexus_core_request_network_change \
        _nexus_core_compose_workspace \
        _nexus_core_workspace_seal_sync_v2 \
        _nexus_core_workspace_open_sync_v2 \
        _nexus_core_tun_bridge_enable; do
        if ! grep -Eq "(^| )$sym\$" <<<"$exports"; then
            echo "error: $dylib is missing exported symbol $sym" >&2
            exit 1
        fi
    done
    deps="$(otool -L "$dylib" | tail -n +2 | awk '{print $1}')"
    bad_dep="$(grep -Ev '^(/System/Library/|/usr/lib/)' <<<"$deps" || true)"
    if [ -n "$bad_dep" ]; then
        # Allow the dylib's own install name entry printed first before rewriting with install_name_tool.
        local self_id
        self_id="$(otool -D "$dylib" | sed -n '2p')"
        if [ -n "$self_id" ]; then
            bad_dep="$(grep -vxF "$self_id" <<<"$bad_dep" || true)"
        fi
        if [ -n "$bad_dep" ]; then
            echo "error: $dylib references non-system dependency: $bad_dep" >&2
            exit 1
        fi
    fi
}

verify_dylib "$MACOS_DYLIB"
verify_dylib "$IOS_DYLIB"

write_info_plist() {
    local dest="$1" min_os_key="$2" min_os_ver="$3" platform_name="$4"
    cat > "$dest" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleDevelopmentRegion</key><string>en</string>
    <key>CFBundleExecutable</key><string>NexusCoreC</string>
    <key>CFBundleIdentifier</key><string>org.nexus.NexusCoreC</string>
    <key>CFBundleInfoDictionaryVersion</key><string>6.0</string>
    <key>CFBundleName</key><string>NexusCoreC</string>
    <key>CFBundlePackageType</key><string>FMWK</string>
    <key>CFBundleShortVersionString</key><string>0.1.0</string>
    <key>CFBundleVersion</key><string>1</string>
    <key>$min_os_key</key><string>$min_os_ver</string>
    <key>CFBundleSupportedPlatforms</key><array><string>$platform_name</string></array>
</dict>
</plist>
EOF
}

write_modulemap() {
    cat > "$1" <<'EOF'
framework module NexusCoreC {
    header "core_c_api.h"
    export *
}
EOF
}

STAGE="$OUT_DIR/stage"
rm -rf "$STAGE" "$OUT_DIR/NexusCore.xcframework"
MACOS_FW="$STAGE/macos/NexusCoreC.framework"
IOS_FW="$STAGE/ios/NexusCoreC.framework"

# macOS framework uses versioned Versions/A layout required by Apple codesign/xcodebuild.
mkdir -p "$MACOS_FW/Versions/A/Headers" "$MACOS_FW/Versions/A/Modules" "$MACOS_FW/Versions/A/Resources"
cp "$MACOS_DYLIB" "$MACOS_FW/Versions/A/NexusCoreC"
chmod 755 "$MACOS_FW/Versions/A/NexusCoreC"
install_name_tool -id "@rpath/NexusCoreC.framework/Versions/A/NexusCoreC" "$MACOS_FW/Versions/A/NexusCoreC"
cp "$HEADER" "$MACOS_FW/Versions/A/Headers/core_c_api.h"
write_modulemap "$MACOS_FW/Versions/A/Modules/module.modulemap"
write_info_plist "$MACOS_FW/Versions/A/Resources/Info.plist" "LSMinimumSystemVersion" "14.0" "MacOSX"
ln -s A "$MACOS_FW/Versions/Current"
ln -s Versions/Current/NexusCoreC "$MACOS_FW/NexusCoreC"
ln -s Versions/Current/Headers "$MACOS_FW/Headers"
ln -s Versions/Current/Modules "$MACOS_FW/Modules"
ln -s Versions/Current/Resources "$MACOS_FW/Resources"

# iOS framework uses flat bundle layout.
mkdir -p "$IOS_FW/Headers" "$IOS_FW/Modules"
cp "$IOS_DYLIB" "$IOS_FW/NexusCoreC"
chmod 755 "$IOS_FW/NexusCoreC"
install_name_tool -id "@rpath/NexusCoreC.framework/NexusCoreC" "$IOS_FW/NexusCoreC"
cp "$HEADER" "$IOS_FW/Headers/core_c_api.h"
write_modulemap "$IOS_FW/Modules/module.modulemap"
write_info_plist "$IOS_FW/Info.plist" "MinimumOSVersion" "17.0" "iPhoneOS"

xcodebuild -create-xcframework \
    -framework "$MACOS_FW" \
    -framework "$IOS_FW" \
    -output "$OUT_DIR/NexusCore.xcframework"

echo "Packaged Apple XCFramework: $OUT_DIR/NexusCore.xcframework"
