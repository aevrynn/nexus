#!/usr/bin/env bash
# Execute the instrumented ARM64 Android client under qemu-user. Only the
# loopback peer runs natively on the Linux host. It contributes no samples.
set -euo pipefail
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
peer="$(realpath "${1:?expected native nxd peer}")"
out="$(realpath -m "${2:-$root/dist-android-core/nxd-arm64}")"
test -x "$peer"
qemu="$(command -v qemu-aarch64 || command -v qemu-aarch64-static)" || {
    echo 'Install qemu-user to run ARM64 Android PGO training' >&2
    exit 1
}
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
work="$(realpath "$work")"
cd "$work"
bash "$root/scripts/build-android-core.sh" "$work/nxd" --pgo-generate "$work/profiles"

# Use the system linker and Bionic from the official API 29 emulator image.
# The NDK sysroot only contains link-time stubs. Pin the exact GPT/super
# layout and read the ext4 system partition without mounting it or using root.
img=arm64-v8a-29_r08.zip
curl -fsSL --retry 3 -o "$img" "https://dl.google.com/android/repository/sys-img/android/$img"
echo "7fd1610e16a69ac2e202278e82077de134ce404fe099d872019f69f3a340acdd  $img" | sha256sum -c -
python3 - "$img" <<'PY'
import sys
import zipfile
with zipfile.ZipFile(sys.argv[1]) as archive, archive.open("arm64-v8a/system.img") as source, open("system.ext4", "wb") as out:
    source.seek((4096 + 2048) * 512)
    remaining = 2091624 * 512
    while remaining:
        data = source.read(min(remaining, 1 << 20))
        if not data:
            raise EOFError("short Android system partition")
        out.write(data)
        remaining -= len(data)
PY
mkdir -p sysroot/system/{bin,lib64}
for file in bin/linker64 lib64/bionic/lib{c,dl,m}.so; do
    dest="sysroot/system/${file/bionic\//}"
    debugfs -R "dump /system/apex/com.android.runtime.debug/$file $dest" system.ext4
    test -s "$dest"
done
rm "$img" system.ext4
cat > run-client <<'SH'
#!/bin/sh
exec "$NEXUS_QEMU" -L "$NEXUS_ANDROID_ROOT/sysroot" "$NEXUS_ANDROID_ROOT/nxd" "$@"
SH
chmod +x run-client
export NEXUS_QEMU="$qemu" NEXUS_ANDROID_ROOT="$work" NEXUS_IO_BACKEND=epoll
python3 "$root/scripts/pgo-train-loopback.py" "$work/run-client" --require-backend epoll \
    --server-binary "$peer" --profraw-dir "$work/profiles"
ndk_version="$(sed -n 's/^toolchain = "android-ndk@\([^"]*\)"/\1/p' "$root/mcpp/android-arm64/mcpp.toml")"
ndk="${MCPP_HOME:-$HOME/.mcpp}/registry/data/xpkgs/xim-x-android-ndk/$ndk_version"
python3 "$root/scripts/pgo_profiles.py" "$ndk/toolchains/llvm/prebuilt/linux-x86_64/bin/llvm-profdata" \
    "$work/profiles" "$work/merged.profdata"
NEXUS_PGO_STAGE1_DIR="$work" bash "$root/scripts/build-android-core.sh" "$out" --pgo-use "$work/merged.profdata"
"$qemu" -L "$work/sysroot" "$out" --version --json | python3 -c '
import json, sys
info = json.load(sys.stdin)
assert info["os"] == "android" and info["arch"] == "aarch64" and info["backend"] == "epoll", info
assert {"runtime-only", "protocol-modules", "snell", "openconnect", "tun-inbound"} <= set(info["features"]), info
'

cat > "$work/plugin.kdl" <<'KDL'
libraries { library "external" path="/tmp/plugin.so"; }
inbounds { socks5 "local" { listen host="127.0.0.1" port=1080; authentication "none"; } }
outbounds { direct "direct"; plugin "external" { server host="127.0.0.1" port=1081; library "external"; } }
routing { final "external"; }
KDL
if "$qemu" -L "$work/sysroot" "$out" check -c "$work/plugin.kdl" >check.log 2>&1; then
    echo 'Android must reject external protocol plugins' >&2
    exit 1
fi
if ! grep -Fq 'libraries require Linux with glibc, macOS or Windows' check.log; then
    cat check.log >&2
    exit 1
fi
