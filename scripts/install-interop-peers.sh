#!/usr/bin/env bash
# Independent Linux amd64 peers for the loopback interoperability suite.
set -euo pipefail
dest=${1:?usage: install-interop-peers.sh output-directory}
mkdir -p "$dest"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
fetch() {
    curl -fsSL --retry 3 "https://github.com/$1/releases/download/$2/$3" -o "$work/$3"
    printf '%s  %s\n' "$4" "$work/$3" | sha256sum --check
}
sing=1.14.11
xray=26.12.22
name=sing-box-$sing-linux-amd64
fetch SagerNet/sing-box "v$sing" "$name.tar.gz" 4ee312005becc6cdb9315508f42238d2908eac62cde895d2000aa278ec7feeec
tar -xzf "$work/$name.tar.gz" -C "$work" "$name/sing-box"
install -m755 "$work/$name/sing-box" "$dest/sing-box"
fetch XTLS/Xray-core "v$xray" Xray-linux-64.zip 70d9c5eaee8950b117c1a00ee118ae1e65d3bfd4217c7447a4b37b0cb9d7d34e
unzip -q "$work/Xray-linux-64.zip" xray -d "$work"
install -m755 "$work/xray" "$dest/xray"
