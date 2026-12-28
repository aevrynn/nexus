#!/usr/bin/env bash
# Independent Linux amd64 peers for the loopback interoperability suite.
set -euo pipefail
dest=${1:?usage: install-interop-peers.sh output-directory}
mkdir -p "$dest"
dest=$(realpath "$dest")
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
fetch() {
    curl -fsSL --retry 3 "https://github.com/$1/releases/download/$2/$3" -o "$work/$3"
    printf '%s  %s\n' "$4" "$work/$3" | sha256sum --check
}
# Build the current testing branch, resolving it exactly once per run.
# CI checks it out before setting up Go so go.sum keys the module/build cache.
src=$work/sing-box
if [[ -n ${SING_BOX_SOURCE:-} ]]; then
    src=$SING_BOX_SOURCE
else
    git clone --quiet --depth 1 --single-branch --branch testing \
        https://github.com/SagerNet/sing-box.git "$src"
fi
revision=$(git -C "$src" rev-parse HEAD)
[[ $revision =~ ^[0-9a-f]{40}$ ]]
echo "sing-box testing $revision"
# Only the loopback transport peer runs here. No system services or client UI.
CGO_ENABLED=0 GOWORK=off go -C "$src" build -mod=readonly -trimpath -buildvcs=true \
    -tags with_quic,with_utls \
    -ldflags "-s -w -X github.com/sagernet/sing-box/constant.Version=testing-$revision" \
    -o "$work/peer" ./cmd/sing-box
go version -m "$work/peer" | grep -F "vcs.revision=$revision"
install -m755 "$work/peer" "$dest/sing-box"
printf '%s\n' "$revision" > "$dest/sing-box.commit"

xray=26.12.22
fetch XTLS/Xray-core "v$xray" Xray-linux-64.zip 70d9c5eaee8950b117c1a00ee118ae1e65d3bfd4217c7447a4b37b0cb9d7d34e
unzip -q "$work/Xray-linux-64.zip" xray -d "$work"
install -m755 "$work/xray" "$dest/xray"
(cd "$dest" && sha256sum sing-box xray > SHA256SUMS)
