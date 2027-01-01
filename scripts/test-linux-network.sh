#!/usr/bin/env bash
# Build a small fixture graph. Run binaries placed by this profile.
set -euo pipefail
cd "$(dirname "$0")/.."
target=x86_64-linux-gnu
options=(--profile ci --target "$target" --strict)
for package in platform-tests http2-tests tun-tests protocol-tests fingerprint-tests; do
    mcpp --locked test "${options[@]}" -p "$package"
done
bins=(socket-binding-tcp core-c-api-unit route-mode-control-unit control-state-audit-unit tun-udp-fragments containers-utility-process-owner-unit
      datagram-driver quic-cid-registry quic-native-memory hy2-stream-buffer tuic-v5-test tuic-loopback-test wireguard-udp-test xhttp-wire-client-unit quic-datagram-port quic-datagram-pending
      hy2-udp-owners hysteria2-udp-test hysteria2-fragment-allocation-test
      mux-unit shared-connection-pool grpc-retire grpc-multiplex grpc-multiplex-async
      dns-response-race-walk dns-address-race-local dns-race-admission
      quic-graceful-port quic-graceful-driver tailscale-derp-handshake-test
      tailscale-bootstrap-unit tailscale-stun-test tailscale-map-policy-test
      tailscale-zero-pin-loopback-unit derp-ssmapi-memory-watchdog-unit
      ss2022-udp-datapath ss-ordered-dispatch-test ss2022-udp-audit-unit udp-fastpath-unit)
mcpp --locked build -p nexus-fixtures "${options[@]}" \
    --features test-hy2-production,tailscale-map-projection,tailscale-endpoint,tailscale-outbound,dns-tls,tls,derp-server,ssmapi,memory-budget,tuic,wireguard-outbound,xhttp-vless,http2,grpc,dns-response,ss2022,tun-inbound,dns-fakeip,control-http,network-bins,workspace-c-api
for bin in "${bins[@]}"; do
    echo "Running $bin"
    timeout 90 "target/$target/ci/bin/nexus-fixtures/$bin"
done
