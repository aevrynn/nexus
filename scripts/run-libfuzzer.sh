#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TIME_PER_TARGET="${NEXUS_FUZZ_SECONDS:-20}"
RSS_LIMIT_MB="${NEXUS_FUZZ_RSS_MB:-2048}"
CORPUS_ROOT="${NEXUS_FUZZ_CORPUS_DIR:-$ROOT_DIR/target/fuzz-corpus}"
ARTIFACT_ROOT="${NEXUS_FUZZ_ARTIFACT_DIR:-$ROOT_DIR/target/fuzz-artifacts}"
TARGETS=(fuzz-wire fuzz-tls-http fuzz-config-provider)

if (( $# > 0 )); then
    TARGETS=("$@")
fi

seed_corpora() {
    python3 - "$CORPUS_ROOT" <<'PY'
import pathlib, sys
root = pathlib.Path(sys.argv[1])
seeds = {
    "fuzz-wire": {
        "dns_query": b"\x00\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01",
        "hy2_req": b"\x01\x44\x01\x0bexample.com\x00",
        "tuic_conn": b"\x02\x05\x01\x00\x0bexample.com\x01\xbb",
        "ss2022_hdr": b"\x03\x00\x00\x00\x00\x65\x53\xf1\x00\x00\x10" + b"\x00" * 16,
        "ovpn_ctrl": b"\x04\x38" + b"\x01" * 24,
        "derp_pkt": b"\x05\x04\x00\x00\x00\x24" + b"\xaa" * 36,
    },
    "fuzz-tls-http": {
        "tls_ch": b"\x01\x16\x03\x01\x00\x2f\x01\x00\x00\x2b\x03\x03" + b"\x00" * 32 + b"\x00\x00\x02\x13\x01\x01\x00\x00\x00",
        "spki_der": b"\x02\x30\x2a\x30\x05\x06\x03\x2b\x65\x70\x03\x21\x00" + b"\x11" * 32,
        "http_conn": b"\x03CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n",
        "http_get": b"\x04GET /path HTTP/1.1\r\nHost: example.com\r\nUser-Agent: test\r\n\r\n",
    },
    "fuzz-config-provider": {
        "kdl_min": b"\x00schema-version 1\nrole \"client\"\ninbounds { inbound \"in\" type=\"socks5\" { listen host=\"127.0.0.1\" port=1080\nauthentication \"none\" } }\noutbounds { outbound \"direct\" type=\"direct\" }\nrouting { final \"direct\" }\n",
        "uri_vless": b"\x01vless://11111111-1111-1111-1111-111111111111@example.com:443?security=reality&sni=example.com&pbk=AAAA#n",
        "clash_yaml": b"\x05proxies:\n  - name: p1\n    type: trojan\n    server: example.com\n    port: 443\n    password: secret\n",
        "singbox_json": b"\x06{\"outbounds\":[{\"type\":\"trojan\",\"tag\":\"t\",\"server\":\"example.com\",\"server_port\":443,\"password\":\"pw\"}]}",
        "ovpn": b"\x08client\ndev tun\nproto udp\nremote example.com 1194\n<ca>\n-----BEGIN CERTIFICATE-----\nAA==\n-----END CERTIFICATE-----\n</ca>\n",
    },
}
for target, items in seeds.items():
    d = root / target
    d.mkdir(parents=True, exist_ok=True)
    for name, data in items.items():
        p = d / f"seed_{name}"
        if not p.exists():
            p.write_bytes(data)
PY
}

cd "$ROOT_DIR"
printf 'Building full-workspace instrumented libFuzzer + ASan/UBSan targets: %s\n' "${TARGETS[*]}" >&2
profile="${NEXUS_FUZZ_PROFILE:-fuzz}"
# Plugin-injected sanitizer flags can share a package cache key with normal C builds.
if ! build_out="$(NEXUS_FUZZ_INSTRUMENT=1 mcpp --locked build --cache=local -p fuzz-tests --profile "$profile" --print-fingerprint 2>&1)"; then
    printf '%s\n' "$build_out" >&2
    exit 1
fi
printf '%s\n' "$build_out"
# An early awk exit must not interrupt a pipe writer under pipefail on long logs.
lineage="$(awk '/^[[:space:]]*Lineage:[[:space:]]*/ { print $2; exit }' <<<"$build_out")"

mkdir -p "$CORPUS_ROOT" "$ARTIFACT_ROOT"
seed_corpora

for target in "${TARGETS[@]}"; do
    if [[ -n "$lineage" ]]; then
        bin="$(ls -t "$ROOT_DIR"/target/*/"$lineage"/bin/fuzz-tests/"$target" 2>/dev/null | head -1 || true)"
    else
        bin="$(ls -t "$ROOT_DIR"/target/*/*/bin/fuzz-tests/"$target" 2>/dev/null | head -1 || true)"
    fi
    if [[ -z "$bin" || ! -x "$bin" ]]; then
        printf 'FAIL: built fuzz binary not found for %s\n' "$target" >&2
        exit 1
    fi
    corpus_dir="$CORPUS_ROOT/$target"
    art_dir="$ARTIFACT_ROOT/$target/"
    mkdir -p "$corpus_dir" "$art_dir"
    printf '\n=== Fuzzing %s (%ss, full-workspace ASan+UBSan+libFuzzer) ===\n' "$target" "$TIME_PER_TARGET" >&2
    ASAN_OPTIONS="detect_leaks=1:abort_on_error=1:symbolize=1" \
    UBSAN_OPTIONS="print_stacktrace=1:halt_on_error=1" \
        "$bin" "$corpus_dir" \
        -artifact_prefix="$art_dir" \
        -max_total_time="$TIME_PER_TARGET" \
        -rss_limit_mb="$RSS_LIMIT_MB" \
        -max_len=8192 \
        -print_final_stats=1
done
