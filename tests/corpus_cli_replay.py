#!/usr/bin/env python3
"""Fast end-to-end adversarial corpus replay against the compiled `nexus` CLI binary.

Feeds malformed/hostile KDL 2.0 configs, external subscriptions (URI/Base64/Clash/sing-box/OVPN),
and rule-set inputs into `nexus check`, `nexus convert-config`, and `nexus rule convert`, verifying
zero crashes (no negative signal exit codes), zero hangs, and strict rejection of invalid inputs.
"""
import subprocess
import sys
import tempfile
from pathlib import Path


def run_cli(binary: Path, args: list[str], stdin_bytes: bytes | None = None) -> subprocess.CompletedProcess[bytes]:
    proc = subprocess.run(
        [str(binary), *args],
        input=stdin_bytes,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        timeout=5.0,
    )
    if proc.returncode < 0:
        raise AssertionError(f"CRASH (signal {-proc.returncode}) on {args}: stderr={proc.stderr!r}")
    return proc


def main() -> int:
    if len(sys.argv) != 2:
        print(f"usage: {sys.argv[0]} <path-to-nexus-binary>", file=sys.stderr)
        return 2
    binary = Path(sys.argv[1]).resolve(strict=True)

    with tempfile.TemporaryDirectory(prefix="nexus-corpus-replay-") as tmp:
        root = Path(tmp)

        # 1. Valid baseline KDL must pass `nexus check`.
        valid_kdl = root / "valid.kdl"
        valid_kdl.write_text(
            'schema-version 1\n'
            'role "client"\n'
            'inbounds {\n'
            '    inbound "local" type="socks5" {\n'
            '        listen host="127.0.0.1" port=1080\n'
            '        authentication "none"\n'
            '    }\n'
            '}\n'
            'outbounds {\n'
            '    outbound "direct" type="direct"\n'
            '}\n'
            'routing {\n'
            '    final "direct"\n'
            '}\n',
            encoding="utf-8",
        )
        res = run_cli(binary, ["check", "--config", str(valid_kdl)])
        if res.returncode != 0:
            raise AssertionError(f"valid baseline KDL rejected: {res.stderr.decode(errors='replace')}")

        # 2. Malformed KDL 2.0 corpus must be rejected cleanly (exit > 0, never crash).
        bad_kdls = [
            b"",
            b"schema-version 999999999999999999999999999999\n",
            b'schema-version 1\ninbound "x" { type "socks5"; listen "[::1]:99999"; }\n',
            b'schema-version 1\ninbound "unclosed { "quote',
            b'schema-version 1\n\x00inbound "nul" {}\n',
            b"{" * 512 + b"}" * 512,
            b'schema-version 1\noutbound "a" { type "direct"; }\noutbound "a" { type "direct"; }\n',
            b'schema-version 1\nrouting { rules { rule { domain-regex "((((a"; outbound "direct"; } } }\n',
        ]
        for idx, payload in enumerate(bad_kdls):
            p = root / f"bad_{idx}.kdl"
            p.write_bytes(payload)
            r = run_cli(binary, ["check", "--config", str(p)])
            if r.returncode == 0:
                raise AssertionError(f"malformed KDL #{idx} unexpectedly accepted")

        # 3. Malformed external subscriptions across URI / Clash / sing-box / OVPN.
        bad_subs: list[tuple[str, bytes]] = [
            ("uri", b"vless://not-a-uuid@[::1:443?pbk=$$$\n"),
            ("base64", b"!!!invalid-base64!!!\x00\xff"),
            ("clash", b"proxies:\n  - {name: [unclosed\n"),
            ("sing-box", b'{"outbounds":[{"type":"vless","server":12345}]}'),
            ("sip008", b'{"version":1,"servers":[{"server_port":"nan"}]}'),
            ("ovpn", b"client\ndev tun\nproto udp\nremote 198.51.100.1 1194\nca /etc/passwd\n"),
            ("ovpn", b"client\n<ca>\nUNTERMINATED_BLOCK"),
        ]
        for idx, (fmt, payload) in enumerate(bad_subs):
            src = root / f"sub_{idx}.txt"
            out = root / f"sub_{idx}.kdl"
            src.write_bytes(payload)
            r = run_cli(binary, ["convert-config", "--from", fmt, str(src), "-o", str(out)])
            if r.returncode == 0:
                raise AssertionError(f"malformed {fmt} subscription #{idx} unexpectedly succeeded")

        # 4. Malformed binary/text rule-sets (SRS / BEVE / JSON / KDL) must fail closed.
        bad_rules: list[tuple[str, bytes]] = [
            ("srs", b"SRS\x99\xff\xff\xff\xff\x00"),
            ("beve", b"\xff\xfe\xfd\xfc\x00\x01"),
            ("json", b'{"version":2,"rules":[{"domain":[12345'),
            ("kdl", b'rule-set { domain "unclosed'),
        ]
        for idx, (fmt, payload) in enumerate(bad_rules):
            src = root / f"rule_{idx}.{fmt}"
            dst = root / f"rule_{idx}.out.kdl"
            src.write_bytes(payload)
            r = run_cli(binary, ["rule", "convert", fmt, str(src), "kdl", str(dst)])
            if r.returncode == 0:
                raise AssertionError(f"malformed {fmt} ruleset #{idx} unexpectedly converted")

    print(f"PASS: corpus_cli_replay ({len(bad_kdls)} KDL + {len(bad_subs)} provider + {len(bad_rules)} ruleset adversarial cases)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
