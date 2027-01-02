#!/usr/bin/env bash
set -euo pipefail

# Packages macOS arm64 + iOS arm64 self-contained Nexus C-ABI dynamic frameworks into NexusCore.xcframework.
# Usage:
#   ./scripts/build-apple-xcframework.sh [--dry-run] [--online] [--out-dir <dir>]

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
OUT_DIR="$ROOT/apple/Frameworks"
IOS_MIN_VERSION="17.0"
DRY_RUN=0
OFFLINE=1

while [ "$#" -gt 0 ]; do
    case "$1" in
        --dry-run) DRY_RUN=1; shift ;;
        --online) OFFLINE=0; shift ;;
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
    mode=""
    if [ "$OFFLINE" -eq 1 ]; then mode=" --offline"; fi
    echo "[dry-run] step 1: (cd mcpp/darwin-arm64 && mcpp${mode} build --target aarch64-macos --release --strict nexus-core-apple)"
    echo "[dry-run] step 2: (cd mcpp/ios-arm64 && SDKROOT=\$(xcrun --sdk iphoneos --show-sdk-path) mcpp${mode} build --target aarch64-ios --release --strict nexus-core-ios)"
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

build_dylib() {
    local pkg_dir="$1" triple="$2" target="$3"
    local dylib="$pkg_dir/target/$triple/release/bin/lib$target.dylib"
    local args=(build --target "$triple" --release --strict "$target")
    if [ "$OFFLINE" -eq 1 ]; then args=(--offline "${args[@]}"); fi
    (cd "$pkg_dir" && mcpp "${args[@]}") >&2 || return 1
    if [[ ! -s "$dylib" ]]; then
        echo "error: expected shared library at $dylib" >&2
        return 1
    fi
    printf '%s\n' "$dylib"
}

MACOS_DYLIB="$(build_dylib "$ROOT/mcpp/darwin-arm64" aarch64-macos nexus-core-apple)"
IOS_DYLIB="$(
    if [[ -n "${NEXUS_IOS_DEVELOPER_DIR:-}" ]]; then export DEVELOPER_DIR="$NEXUS_IOS_DEVELOPER_DIR"; fi
    SDKROOT="$(xcrun --sdk iphoneos --show-sdk-path)"
    export SDKROOT
    build_dylib "$ROOT/mcpp/ios-arm64" aarch64-ios nexus-core-ios
)"

verify_dylib() {
    local dylib="$1"
    local exports deps bad_dep
    exports="$(nm -gU "$dylib")"
    for sym in \
        _nexus_core_register_protocol \
        _nexus_core_version \
        _nexus_core_run_args \
        _nexus_core_run_args_with_ready \
        _nexus_core_request_network_change \
        _nexus_core_tun_bridge_enable; do
        if ! grep -Eq "(^| )$sym\$" <<<"$exports"; then
            echo "error: $dylib is missing exported symbol $sym" >&2
            exit 1
        fi
    done
    if grep -Eq ' _nexus_core_(workspace_|compose_|convert_config$|check_config_text$)' <<<"$exports"; then
        echo "error: $dylib exports client workspace operations" >&2
        exit 1
    fi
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
if otool -L "$IOS_DYLIB" | awk 'NR > 1 {print $1}' | grep -Eq '^/usr/lib/libc\+\+(abi)?\.'; then
    echo "error: $IOS_DYLIB links to the system C++ runtime" >&2
    exit 1
fi
if ! xcrun vtool -show-build "$IOS_DYLIB" |
    awk -v expected="$IOS_MIN_VERSION" '$1 == "minos" && $2 == expected { found = 1 } END { exit !found }'; then
    echo "error: $IOS_DYLIB does not declare the iOS $IOS_MIN_VERSION deployment target" >&2
    exit 1
fi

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

# Only C headers belong to Swift's Clang module. C++ consumers compile the
# adjacent named module sources with their target toolchain.
HEADERS=("$HEADER" "$ROOT"/include/nexus/protocol_*.h)
SDK_FILES=("${HEADERS[@]}" "$ROOT"/include/nexus/protocol_*.hpp "$ROOT"/include/nexus/*.cppm)
write_modulemap() {
    local header
    {
        echo 'framework module NexusCoreC {'
        for header in "${HEADERS[@]}"; do
            printf '    header "%s"\n' "${header##*/}"
        done
        echo '    export *'
        echo '}'
    } > "$1"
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
cp "${SDK_FILES[@]}" "$MACOS_FW/Versions/A/Headers/"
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
cp "${SDK_FILES[@]}" "$IOS_FW/Headers/"
write_modulemap "$IOS_FW/Modules/module.modulemap"
write_info_plist "$IOS_FW/Info.plist" "MinimumOSVersion" "$IOS_MIN_VERSION" "iPhoneOS"

xcodebuild -create-xcframework \
    -framework "$MACOS_FW" \
    -framework "$IOS_FW" \
    -output "$OUT_DIR/NexusCore.xcframework"

echo "Packaged Apple XCFramework: $OUT_DIR/NexusCore.xcframework"
