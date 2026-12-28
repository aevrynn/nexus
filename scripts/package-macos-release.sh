#!/usr/bin/env bash
set -euo pipefail

# Packages macOS release artifacts:
#   1. Standalone Core tarball: nexus-<ver>-darwin-<arch>.tar.gz (CLI + C header + launchd + completions)
#   2. Nexus.app bundle zip (+ optional dmg on macOS): Nexus-<ver>-darwin-<arch>.app.zip
#      with SwiftUI app at Contents/MacOS/Nexus and bundled PGO core at Contents/Helpers/nexus.
#
# Usage:
#   ./scripts/package-macos-release.sh [--dry-run] [--lib <lib-path>] [--app-bin <NexusMenuBarApp>] \
#     [--client-bin <client-core-bin>] [--workspace-lib <dylib> | --xcframework <NexusCore.xcframework>] [--dmg] <core-binary-path> [version] [arch] [output-dir]

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
DRY_RUN=0
LIB_PATH=""
APP_BIN=""
CLIENT_BIN=""
WORKSPACE_LIB=""
XCFW_PATH="$ROOT/apple/Frameworks/NexusCore.xcframework"
MAKE_DMG=0
POS=()

while [ "$#" -gt 0 ]; do
    case "$1" in
        --dry-run) DRY_RUN=1; shift ;;
        --lib) LIB_PATH="${2:?--lib requires path}"; shift 2 ;;
        --lib=*) LIB_PATH="${1#*=}"; shift ;;
        --desktop|--app-bin) APP_BIN="${2:?--app-bin requires path}"; shift 2 ;;
        --desktop=*|--app-bin=*) APP_BIN="${1#*=}"; shift ;;
        --client-bin) CLIENT_BIN="${2:?--client-bin requires path}"; shift 2 ;;
        --client-bin=*) CLIENT_BIN="${1#*=}"; shift ;;
        --workspace-lib) WORKSPACE_LIB="${2:?--workspace-lib requires path}"; shift 2 ;;
        --xcframework) XCFW_PATH="${2:?--xcframework requires path}"; shift 2 ;;
        --xcframework=*) XCFW_PATH="${1#*=}"; shift ;;
        --dmg) MAKE_DMG=1; shift ;;
        -h|--help)
            sed -n '4,11p' "$0" | sed 's/^# \{0,1\}//'
            exit 0
            ;;
        *) POS+=("$1"); shift ;;
    esac
done

VERSION="${POS[1]:-0.1.0}"
VERSION="${VERSION#v}"
ARCH="${POS[2]:-arm64}"
OUT_DIR="${POS[3]:-$ROOT/target/release-packages}"
PKG_NAME="nexus-${VERSION}-darwin-${ARCH}"

write_sha256() {
    local dir="$1" file="$2"
    if command -v sha256sum >/dev/null 2>&1; then
        (cd "$dir" && sha256sum "$file" > "${file}.sha256")
    else
        (cd "$dir" && shasum -a 256 "$file" > "${file}.sha256")
    fi
}

if [ "$DRY_RUN" -eq 1 ]; then
    echo "[dry-run] stage $PKG_NAME in $OUT_DIR/${PKG_NAME}.tar.gz"
    echo "[dry-run] include: bin/nexus, include/nexus/core_c_api.h, launchd/org.nexus.core.daemon.plist, completions/*"
    if [ -n "$APP_BIN" ]; then
        fw_note=", Contents/Frameworks/libnexus_workspace.dylib"
        if [ -z "$WORKSPACE_LIB" ] && [ -d "$XCFW_PATH" ]; then fw_note=", Contents/Frameworks/NexusCoreC.framework"; fi
        echo "[dry-run] stage Nexus.app bundle -> $OUT_DIR/Nexus-${VERSION}-darwin-${ARCH}.app.zip (Contents/Helpers/nexus, Contents/Library/LaunchDaemons/org.nexus.apple.daemon.plist${fw_note})"
        [ "$MAKE_DMG" -eq 1 ] && echo "[dry-run] stage DMG -> $OUT_DIR/Nexus-${VERSION}-darwin-${ARCH}.dmg"
    fi
    exit 0
fi

BIN="${POS[0]:?usage: $0 [--dry-run] [--lib <lib-path>] [--app-bin <app-bin>] [--client-bin <core>] [--dmg] <binary-path> [version] [arch] [output-dir]}"
[ -x "$BIN" ] || { echo "error: executable binary not found: $BIN" >&2; exit 1; }

STAGE="$(mktemp -d "${TMPDIR:-/tmp}/${PKG_NAME}.XXXXXX")"
trap 'rm -rf "$STAGE"' EXIT
mkdir -p "$OUT_DIR"
OUT_DIR="$(cd "$OUT_DIR" && pwd)"

# 1. Standalone Core tarball
mkdir -p \
    "$STAGE/$PKG_NAME/bin" \
    "$STAGE/$PKG_NAME/include/nexus" \
    "$STAGE/$PKG_NAME/launchd" \
    "$STAGE/$PKG_NAME/completions"

install -m 0755 "$BIN" "$STAGE/$PKG_NAME/bin/nexus"
if [ -n "$LIB_PATH" ] && [ -f "$LIB_PATH" ]; then
    mkdir -p "$STAGE/$PKG_NAME/lib"
    install -m 0644 "$LIB_PATH" "$STAGE/$PKG_NAME/lib/"
fi
install -m 0644 "$ROOT/include/nexus/core_c_api.h" "$STAGE/$PKG_NAME/include/nexus/core_c_api.h"
install -m 0644 "$ROOT/packaging/launchd/org.nexus.core.daemon.plist" "$STAGE/$PKG_NAME/launchd/org.nexus.core.daemon.plist"
install -m 0644 "$ROOT/packaging/completions/nexus.bash" "$STAGE/$PKG_NAME/completions/nexus.bash"
install -m 0644 "$ROOT/packaging/completions/_nexus" "$STAGE/$PKG_NAME/completions/_nexus"
install -m 0644 "$ROOT/packaging/completions/nexus.fish" "$STAGE/$PKG_NAME/completions/nexus.fish"
install -m 0644 "$ROOT/packaging/README.md" "$STAGE/$PKG_NAME/README.md"

TARBALL="$OUT_DIR/${PKG_NAME}.tar.gz"
tar -C "$STAGE" -czf "$TARBALL" "$PKG_NAME"
write_sha256 "$OUT_DIR" "${PKG_NAME}.tar.gz"
echo "Packaged: $TARBALL"

# 2. Nexus.app macOS GUI bundle (Contents/MacOS/Nexus + Contents/Helpers/nexus + Contents/Library/LaunchDaemons/org.nexus.apple.daemon.plist)
if [ -n "$APP_BIN" ]; then
    [ -x "$APP_BIN" ] || { echo "error: executable macOS app binary not found: $APP_BIN" >&2; exit 1; }
    HELPER_CORE="${CLIENT_BIN:-$BIN}"
    [ -x "$HELPER_CORE" ] || { echo "error: executable helper core not found: $HELPER_CORE" >&2; exit 1; }
    GUI_DAEMON_PLIST="$ROOT/packaging/launchd/org.nexus.apple.daemon.plist"
    [ -f "$GUI_DAEMON_PLIST" ] || { echo "error: GUI daemon launchd plist not found: $GUI_DAEMON_PLIST" >&2; exit 1; }

    APP_ROOT="$STAGE/app-stage/Nexus.app"
    mkdir -p "$APP_ROOT/Contents/MacOS" "$APP_ROOT/Contents/Helpers" "$APP_ROOT/Contents/Resources" "$APP_ROOT/Contents/Library/LaunchDaemons"
    install -m 0755 "$APP_BIN" "$APP_ROOT/Contents/MacOS/Nexus"
    install -m 0755 "$HELPER_CORE" "$APP_ROOT/Contents/Helpers/nexus"
    install -m 0644 "$GUI_DAEMON_PLIST" "$APP_ROOT/Contents/Library/LaunchDaemons/org.nexus.apple.daemon.plist"
    APP_SVG="$APP_ROOT/Contents/Resources/nexus-desktop.svg"
    install -m 0644 "$ROOT/desktop/ui/icons/nexus-prism.svg" "$APP_SVG"
    ICON_PLIST_ENTRY=""
    if [ "$(uname -s)" = "Darwin" ] && command -v iconutil >/dev/null 2>&1 && command -v sips >/dev/null 2>&1; then
        ICON_WORK="$STAGE/icon-work"
        ICONSET="$ICON_WORK/AppIcon.iconset"
        mkdir -p "$ICONSET"
        MASTER_PNG="$ICON_WORK/master-1024.png"
        if command -v rsvg-convert >/dev/null 2>&1; then
            rsvg-convert -w 1024 -h 1024 "$APP_SVG" -o "$MASTER_PNG" || true
        elif command -v qlmanage >/dev/null 2>&1; then
            qlmanage -t -s 1024 -o "$ICON_WORK" "$APP_SVG" >/dev/null 2>&1 || true
            [ -f "$ICON_WORK/nexus-desktop.svg.png" ] && mv "$ICON_WORK/nexus-desktop.svg.png" "$MASTER_PNG"
        fi
        if [ -f "$MASTER_PNG" ]; then
            for sz in 16 32 128 256 512; do
                sips -z "$sz" "$sz" "$MASTER_PNG" --out "$ICONSET/icon_${sz}x${sz}.png" >/dev/null 2>&1
                sz2=$((sz * 2))
                sips -z "$sz2" "$sz2" "$MASTER_PNG" --out "$ICONSET/icon_${sz}x${sz}@2x.png" >/dev/null 2>&1
            done
            if iconutil -c icns "$ICONSET" -o "$APP_ROOT/Contents/Resources/AppIcon.icns" >/dev/null 2>&1; then
                ICON_PLIST_ENTRY=$'    <key>CFBundleIconFile</key>\n    <string>AppIcon</string>'
            fi
        fi
    fi
    if [ -n "$WORKSPACE_LIB" ]; then
        if [ "$(uname -s)" = Darwin ] && otool -L "$APP_BIN" | grep 'NexusCoreC.framework/' >/dev/null; then
            echo "error: app linked to NexusCoreC.framework, use --xcframework or rebuild with the standalone configuration library" >&2
            exit 1
        fi
        python3 "$ROOT/tests/workspace_library.py" "$WORKSPACE_LIB"
        mkdir -p "$APP_ROOT/Contents/Frameworks"
        install -m 0755 "$WORKSPACE_LIB" "$APP_ROOT/Contents/Frameworks/libnexus_workspace.dylib"
    elif [ -d "$XCFW_PATH" ]; then
        MACOS_SLICE="$(find "$XCFW_PATH" -mindepth 2 -maxdepth 2 -type d -name 'NexusCoreC.framework' -path '*/macos-*' | head -n 1)"
        [ -n "$MACOS_SLICE" ] || { echo "error: macOS NexusCoreC.framework slice not found under $XCFW_PATH" >&2; exit 1; }
        mkdir -p "$APP_ROOT/Contents/Frameworks"
        cp -R "$MACOS_SLICE" "$APP_ROOT/Contents/Frameworks/NexusCoreC.framework"
    else
        echo "error: the app requires --workspace-lib or a linked NexusCore.xcframework" >&2
        exit 1
    fi

    cat > "$APP_ROOT/Contents/Info.plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleDevelopmentRegion</key>
    <string>en</string>
    <key>CFBundleDisplayName</key>
    <string>Nexus</string>
    <key>CFBundleExecutable</key>
    <string>Nexus</string>
${ICON_PLIST_ENTRY:+${ICON_PLIST_ENTRY}
}    <key>CFBundleIdentifier</key>
    <string>org.nexus.apple</string>
    <key>CFBundleInfoDictionaryVersion</key>
    <string>6.0</string>
    <key>CFBundleName</key>
    <string>Nexus</string>
    <key>CFBundlePackageType</key>
    <string>APPL</string>
    <key>CFBundleShortVersionString</key>
    <string>${VERSION}</string>
    <key>CFBundleVersion</key>
    <string>${VERSION}</string>
    <key>LSMinimumSystemVersion</key>
    <string>14.0</string>
    <key>NSHighResolutionCapable</key>
    <true/>
</dict>
</plist>
EOF

    if [ "$(uname -s)" = "Darwin" ] && command -v codesign >/dev/null 2>&1; then
        identity="${NEXUS_MACOS_SIGN_IDENTITY:--}"
        profile="${NEXUS_NOTARY_PROFILE:-}"
        if [[ -n "$profile" && "$identity" == "-" ]]; then
            echo "Notarization requires a Developer ID Application identity" >&2
            exit 1
        fi
        opts=(--force --sign "$identity")
        if [[ "$identity" != "-" ]]; then opts+=(--options runtime --timestamp); fi
        codesign "${opts[@]}" "$APP_ROOT/Contents/Helpers/nexus"
        if [[ -f "$APP_ROOT/Contents/Frameworks/libnexus_workspace.dylib" ]]; then
            codesign "${opts[@]}" "$APP_ROOT/Contents/Frameworks/libnexus_workspace.dylib"
        fi
        if [[ -d "$APP_ROOT/Contents/Frameworks/NexusCoreC.framework" ]]; then
            codesign "${opts[@]}" "$APP_ROOT/Contents/Frameworks/NexusCoreC.framework"
        fi
        codesign "${opts[@]}" "$APP_ROOT"
        codesign --verify --deep --strict "$APP_ROOT"
        if [[ -n "$profile" ]]; then
            ditto -c -k --keepParent "$APP_ROOT" "$STAGE/notary.zip"
            xcrun notarytool submit "$STAGE/notary.zip" --keychain-profile "$profile" --wait
            xcrun stapler staple "$APP_ROOT"
            xcrun stapler validate "$APP_ROOT"
        fi
    fi

    APP_ZIP_NAME="Nexus-${VERSION}-darwin-${ARCH}.app.zip"
    APP_ZIP="$OUT_DIR/$APP_ZIP_NAME"
    rm -f "$APP_ZIP"
    if [ "$(uname -s)" = "Darwin" ] && command -v ditto >/dev/null 2>&1; then
        ditto -c -k --sequesterRsrc --keepParent "$APP_ROOT" "$APP_ZIP"
    else
        (cd "$STAGE/app-stage" && python3 -c '
import os, sys, zipfile
root, out = sys.argv[1], sys.argv[2]
with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as zf:
    for dp, _, fns in os.walk(root):
        for fn in sorted(fns):
            p = os.path.join(dp, fn)
            zf.write(p, os.path.relpath(p, "."))
' "Nexus.app" "$APP_ZIP")
    fi
    write_sha256 "$OUT_DIR" "$APP_ZIP_NAME"
    echo "Packaged: $APP_ZIP"

    if [ "$MAKE_DMG" -eq 1 ] && [ "$(uname -s)" = "Darwin" ] && command -v hdiutil >/dev/null 2>&1; then
        DMG_NAME="Nexus-${VERSION}-darwin-${ARCH}.dmg"
        DMG_PATH="$OUT_DIR/$DMG_NAME"
        rm -f "$DMG_PATH"
        ln -s /Applications "$STAGE/app-stage/Applications"
        hdiutil create -volname "Nexus ${VERSION}" -srcfolder "$STAGE/app-stage" -ov -format UDZO "$DMG_PATH"
        if [[ "${NEXUS_MACOS_SIGN_IDENTITY:--}" != "-" ]]; then
            codesign --force --timestamp --sign "$NEXUS_MACOS_SIGN_IDENTITY" "$DMG_PATH"
            codesign --verify --strict "$DMG_PATH"
            if [[ -n "${NEXUS_NOTARY_PROFILE:-}" ]]; then
                xcrun notarytool submit "$DMG_PATH" --keychain-profile "$NEXUS_NOTARY_PROFILE" --wait
                xcrun stapler staple "$DMG_PATH"
                xcrun stapler validate "$DMG_PATH"
            fi
        fi
        write_sha256 "$OUT_DIR" "$DMG_NAME"
        echo "Packaged: $DMG_PATH"
    fi
fi
