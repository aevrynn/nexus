#!/usr/bin/env bash
# Common Release build for the Linux and Android forwarding executables.

build_nxd_release() {
    local platform="$1" package="$2" target="$3" out="$4"
    shift 4
    # Release builds use a single Full LTO link on both platforms.
    unset NEXUS_PGO_GENERATE NEXUS_PGO_USE
    (cd "$package" && mcpp --locked build --profile release --target "$target" --strict "$@" nxd)
    python3 "$ROOT/scripts/build-protocol-modules.py" --platform "$platform" \
        --mcpp-result "$package/target/.last-result.json" --out-dir "$(dirname "$out")"
    install -Dm755 "$package/target/$target/release/bin/nxd" "$out"
}
