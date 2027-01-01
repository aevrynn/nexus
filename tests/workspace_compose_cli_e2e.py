#!/usr/bin/env python3
"""Verify Unified Core Workspace v2 Compiler & URI parser CLI E2E:
- Outbounds (protocol + custom_kdl + detour_target), groups (selector/url-test + filters), raw_configs
- Fail-Closed detour_target (missing, cycle, vless+xhttp, group target) + secret rollback
- desktop_process vs android_packages platform isolation
- Android protect-path + detour="direct" encrypted DNS + canonical v2 TUN/mixed inbounds
- Desktop Linux strict-route mixed suppression with warning
- SimpleDNS FakeIP prefix preservation and bounds, block_aaaa/block_svcb_https, ProtectDomainList, underscore strategy
- Hy2 mport/upmbps/downmbps & WireGuard reserved (base64 & CSV) URI parsing
"""
import base64
import json
import re
import stat
import subprocess
import sys
import tempfile
from pathlib import Path

from e2e_harness import tools_binary

WG_PRIVATE = base64.b64encode(b"\x01" * 32).decode("ascii")
WG_PEER = base64.b64encode(b"\x02" * 32).decode("ascii")


def compose(nexus: str, root: Path, name: str, ws: dict, host: dict,
            active: str | None = None, emit_kdl: bool = False) -> tuple[int, dict, Path, Path]:
    ws_p = root / f"{name}-ws.json"
    host_p = root / f"{name}-host.json"
    sec_d = root / f"{name}-secrets"
    out_kdl = root / f"{name}-out.kdl"
    ws_p.write_text(json.dumps(ws), encoding="utf-8")
    host_p.write_text(json.dumps(host), encoding="utf-8")
    cmd = [tools_binary(nexus), "workspace", "compose", "--workspace", str(ws_p), "--host", str(host_p),
           "--secrets-dir", str(sec_d), "--json-result"]
    if active:
        cmd += ["--active", active]
    if emit_kdl:
        cmd += ["--emit-kdl", str(out_kdl)]
    p = subprocess.run(cmd, capture_output=True, text=True, timeout=15)
    res = json.loads(p.stdout)
    if res["ok"] and emit_kdl:
        assert out_kdl.is_file(), f"{out_kdl} not written"
        assert stat.S_IMODE(out_kdl.stat().st_mode) == 0o600
        chk = subprocess.run([nexus, "check", str(out_kdl)], capture_output=True, text=True, timeout=15)
        assert chk.returncode == 0, f"nxd check failed for {name}: {chk.stderr}\n{res['kdl']}"
    return p.returncode, res, sec_d, out_kdl


def make_ob(oid: str, name: str, proto: str = "vless", server: str = "edge.example.test",
            port: int = 443, sub: str = "", detour: str = "", **extra) -> dict:
    node = {
        "protocol": proto, "server": server, "port": port,
        "password": "11111111-2222-3333-4444-555555555555",
        "tls": {"enabled": True, "sni": server},
    }
    node.update(extra)
    return {
        "id": oid, "tag": oid, "name": name, "subscription_id": sub,
        "kind": "protocol", "detour_target": detour, "node": node,
    }


def make_desktop_host(**extra) -> dict:
    host = {
        "schema_version": 2, "platform": "desktop-linux",
        "inbounds": [{"tag": "mixed-in", "type": "mixed", "listen": "127.0.0.1:7890"}],
    }
    host.update(extra)
    return host


def test_workspace_v2_compose_and_platforms(nexus: str, root: Path) -> None:
    ws = {
        "schema_version": 2,
        "outbounds": [
            make_ob("ob_n1", "HK-1", server="hk1.example.test", sub="sub1"),
            make_ob("ob_n2", "JP-2", proto="trojan", server="jp2.example.test", sub="sub1", password="tr-pw", detour="ob_n1"),
            make_ob("ob_n3", "US-3", proto="shadowsocks", server="us3.example.test", port=8388, sub="sub2",
                    method="2022-blake3-aes-128-gcm", password="AAAAAAAAAAAAAAAAAAAAAA==", packet_encoding="uot"),
            {
                "id": "ob_co1", "tag": "ob_co1", "name": "Custom-Trojan", "kind": "custom_kdl", "detour_target": "ob_n2",
                "custom_kdl": (
                    'outbound "{{tag}}" type="trojan" {\n'
                    '  server host="custom.example.test" port=443\n'
                    '  authentication { password-file "/etc/hosts"; }\n'
                    '  tls { server-name "custom.example.test"; verify #true; }\n'
                    '  detour "{{detour}}"\n}\n'
                ),
            },
        ],
        "groups": [
            {"id": "grp_proxy", "tag": "proxy", "name": "Proxy", "mode": "selector",
             "filters": [{"subscription_id": "*"}]},
            {"id": "grp_auto", "tag": "grp_auto", "name": "Auto-Sub1", "mode": "url-test",
             "filters": [{"subscription_id": "sub1", "include_regex": "HK|JP"}],
             "probe": {"url": "https://www.gstatic.com/generate_204", "interval_ms": 60000, "tolerance_ms": 50}},
            {"id": "grp_sel", "tag": "grp_sel", "name": "Manual-Sel", "mode": "selector",
             "static_members": ["ob_n1", "ob_n2"]},
        ],
        "routing_schemes": [{
            "id": "rs1", "name": "Default",
            "domain_strategy": "ip-if-non-match", "default_target": "grp_proxy",
            "rules": [
                {"id": "r-priv", "enabled": True, "scope": "routing_only", "target": "direct", "ips": ["private"]},
                {"id": "r-cn", "enabled": True, "scope": "both", "target": "direct", "domains": ["domain:cn.example.test"]},
                {"id": "r-proc-desk", "enabled": True, "scope": "routing_only", "target": "ob_n3",
                 "desktop_process": ["curl", "/usr/bin/git"], "tls_fragment": True},
                {"id": "r-proc-and", "enabled": True, "scope": "routing_only", "target": "ob_n3",
                 "android_packages": ["com.example.app"]},
                {"id": "r-proc-mixed", "enabled": True, "scope": "routing_only", "target": "ob_n3",
                 "desktop_process": ["curl"], "android_packages": ["com.example.app"]},
                {"id": "r-bad-tgt", "enabled": True, "scope": "routing_only", "target": "deleted-profile",
                 "domains": ["full:fallback.example.test"]},
            ],
        }],
        "active_routing_scheme_id": "rs1",
        "dns": {
            "mode": "simple",
            "simple": {
                "bootstrap_dns": "223.5.5.5",
                "direct_dns": ["https://dns.alidns.com/dns-query"],
                "remote_dns": ["https://1.1.1.1/dns-query"],
                "fake_ip_enabled": True,
                "fake_ip_v4_pool": "198.18.0.0/15",
                "fake_ip_v6_pool": "fc00::/18",
                "block_aaaa": True,
                "block_svcb_https": True,
                "serve_stale_seconds": 60,
                "strategy": "prefer-ipv4",
            },
        },
    }
    host_desk = {
        "schema_version": 2, "platform": "desktop-linux", "workers": 2,
        "state_dir": str(root / "desk-state"), "log_level": "info",
        "control_http_listen": "127.0.0.1:9090",
        "inbounds": [
            {"tag": "mixed-in", "type": "mixed", "listen": "127.0.0.1:7890"},
            {"tag": "lan-in", "type": "mixed", "listen": "127.0.0.1:7891", "username": "u", "password": "p"},
        ],
        "desktop": {"bind_interface": "eth0", "theme": "dark", "language": "en"},
    }

    # 1. Active outbound + proxy selector + valid FakeIP /15 + desktop_process (no android_packages)
    rc, res, _, _ = compose(nexus, root, "desk-node", ws, host_desk, active="ob_n1", emit_kdl=True)
    assert rc == 0 and res["ok"], res
    assert res["selector_tag"] == "proxy" and res["active_tag"] == "ob_n1", res
    assert {"ob_n1", "ob_n2", "ob_n3"}.issubset(set(res["selector_members"])), res
    assert not any("fake_ip_v4_pool" in w for w in res["warnings"]), res["warnings"]
    assert any("deleted-profile" in w for w in res["warnings"]), res["warnings"]
    assert "r-bad-tgt" in res["quarantined_rule_ids"] and "r-proc-mixed" in res["quarantined_rule_ids"], res
    kdl = res["kdl"]
    assert all(s in kdl for s in ('display-name "HK-1"', 'display-name "JP-2"', 'display-name "US-3"', 'selected "ob_n1"')), kdl
    assert 'ipv4-pool="198.18.0.0/15"' in kdl and 'strategy "prefer_ipv4"' in kdl, kdl
    assert 'query-type="AAAA" action="reject" rcode="NOERROR"' in kdl and 'query-type="SVCB" action="reject" rcode="NOERROR"' in kdl, kdl
    assert 'domain="hk1.example.test" to="direct-dns-0"' in kdl, kdl
    assert 'process-name "curl"' in kdl and 'process-path "/usr/bin/git"' in kdl, kdl
    assert "package-name" not in kdl and "com.example.app" not in kdl, kdl
    assert 'tls-record-fragment=#true' in kdl, kdl
    assert 'control http-listen="127.0.0.1:9090" metrics=#true' in kdl, kdl
    assert 'detour "ob_n1"' in kdl and 'detour "ob_n2"' in kdl and 'custom.example.test' in kdl, kdl
    for sf in res["secret_files"]:
        assert stat.S_IMODE(Path(sf).stat().st_mode) == 0o600

    # Workspace composition clamps out-of-range prefixes and normalizes host bits.
    for prefix, expected in [(7, "198.0.0.0/8"), (31, "198.18.0.0/30")]:
        dns = {"mode": "simple", "simple": dict(ws["dns"]["simple"], fake_ip_v4_pool=f"198.18.0.1/{prefix}")}
        rc, bounded, _, _ = compose(nexus, root, f"fakeip-{prefix}", dict(ws, dns=dns), host_desk,
                                    active="ob_n1", emit_kdl=True)
        assert rc == 0 and bounded["ok"], bounded
        assert f'ipv4-pool="{expected}"' in bounded["kdl"], bounded["kdl"]
        assert any("fake_ip_v4_pool" in w and f"/{prefix}" in w for w in bounded["warnings"]), bounded["warnings"]

    # 2. Group (url-test with subscription filter)
    rc, res_pg, _, _ = compose(nexus, root, "desk-pg", ws, host_desk, active="grp_auto", emit_kdl=True)
    assert rc == 0 and res_pg["ok"] and 'type="url-test"' in res_pg["kdl"], res_pg

    # 3. Android host: protect-path, detour="direct" on direct encrypted DNS, android_packages (no desktop_process), TUN without auto-route
    host_and = {
        "schema_version": 2, "platform": "android", "state_dir": str(root / "and-state"),
        "dns_listen": "127.0.0.1:1053",
        "inbounds": [
            {"tag": "tun-in", "type": "tun", "mtu": 1400, "udp_mapping": "address-port-dependent"},
            {"tag": "local-mixed", "type": "mixed", "listen": "127.0.0.1:10808"},
        ],
        "android": {"protect_socket_path": "/tmp/nexus-protect.sock"},
    }
    rc, res_and, _, _ = compose(nexus, root, "and-vpn", ws, host_and, active="ob_n1", emit_kdl=True)
    assert rc == 0 and res_and["ok"], res_and
    akdl = res_and["kdl"]
    assert 'protect-path "/tmp/nexus-protect.sock"' in akdl, akdl
    assert 'server "direct-dns-0" type="https"' in akdl and 'detour="direct"' in akdl, akdl
    assert 'inbound "tun-in" type="tun"' in akdl and 'udp-mapping "address-port-dependent"' in akdl, akdl
    assert "auto-route" not in akdl and "strict-route" not in akdl and "inet4-address" not in akdl, akdl
    assert 'package-name "com.example.app"' in akdl and "process-name" not in akdl, akdl
    assert "r-proc-mixed" in res_and["quarantined_rule_ids"] and "r-proc-desk" in res_and["quarantined_rule_ids"], res_and

    # 4. Android proxy_only mode emits mixed only (no TUN)
    host_po = {
        "schema_version": 2, "platform": "android", "state_dir": str(root / "and-state"),
        "inbounds": [{"tag": "local-mixed", "type": "mixed", "listen": "127.0.0.1:10808"}],
        "android": {"protect_socket_path": "/tmp/nexus-protect.sock"},
    }
    rc, res_po, _, _ = compose(nexus, root, "and-po", ws, host_po, active="ob_n1", emit_kdl=True)
    assert rc == 0 and res_po["ok"] and 'type="tun"' not in res_po["kdl"] and 'type="mixed"' in res_po["kdl"], res_po

    # 5. Cross-track interop: transport.type=="tcp" preserves VLESS Reality+Vision, hosts accepts string OR array & wildcards
    ws_interop = {
        "schema_version": 2,
        "outbounds": [
            make_ob("ob_real", "VLESS-Real", server="198.51.100.30", flow="xtls-rprx-vision",
                    transport={"type": "tcp"},
                    tls={"enabled": True, "sni": "real.example.test",
                         "reality_public_key": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
                         "reality_short_id": "abcd"}),
        ],
        "dns": {
            "mode": "simple",
            "simple": {
                "direct_dns": ["223.5.5.5", "https://[2606:4700:4700::1111]/dns-query"],
                "remote_dns": ["https://1.1.1.1/dns-query"],
                "hosts": {
                    "desk.lan": "10.0.0.3",
                    "*.app.lan": ["10.0.0.1", "10.0.0.2"],
                },
            },
        },
    }
    rc, res_io, _, _ = compose(nexus, root, "interop", ws_interop, host_and, active="ob_real", emit_kdl=True)
    assert rc == 0 and res_io["ok"], res_io
    ikdl = res_io["kdl"]
    assert 'flow "xtls-rprx-vision"' in ikdl and "reality {" in ikdl, ikdl
    assert 'entry host="desk.lan" ip="10.0.0.3"' in ikdl, ikdl
    assert 'entry host="*.app.lan" ip="10.0.0.1,10.0.0.2"' in ikdl, ikdl
    assert 'domain-wildcard="*.app.lan" to="static-hosts"' in ikdl, ikdl
    assert any("2606:4700:4700::1111" in w for w in res_io["warnings"]), res_io["warnings"]

    # 6. Duplicate CLI flag must exit 2
    dup = subprocess.run([tools_binary(nexus), "workspace", "compose", "--workspace", "a", "--workspace", "b",
                          "--host", "h", "--secrets-dir", "s"], capture_output=True, text=True, timeout=10)
    assert dup.returncode == 2, (dup.returncode, dup.stderr)

    # 7. secret_files includes .pem and .ech alongside .secret (for orphan GC tracking)
    ws_sec = {
        "schema_version": 2,
        "outbounds": [
            make_ob("ob_hy", "Hy2-Sec", proto="hysteria2", server="hy2.example.test", password="hy-pw",
                    tls={"enabled": True, "sni": "hy2.example.test",
                         "ca_pem": "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n",
                         "ech_mode": "config", "ech_config": "AAAA"}),
        ],
    }
    rc, res_sec, _, _ = compose(nexus, root, "sec-ext", ws_sec, host_desk, active="ob_hy", emit_kdl=True)
    assert rc == 0 and res_sec["ok"], res_sec
    exts = {Path(p).suffix for p in res_sec["secret_files"]}
    assert {".secret", ".pem", ".ech"}.issubset(exts), (exts, res_sec["secret_files"])
    for sf in res_sec["secret_files"]:
        assert Path(sf).is_file() and stat.S_IMODE(Path(sf).stat().st_mode) == 0o600


def test_fail_closed_detours_and_version_rejection(nexus: str, root: Path) -> None:
    host = make_desktop_host()
    base_obs = [
        make_ob("ob_a", "Node-A", server="198.51.100.1"),
        make_ob("ob_xhttp", "XH", server="198.51.100.4", transport={"type": "xhttp", "path": "/x"}),
    ]
    base_grps = [
        {"id": "grp_proxy", "tag": "proxy", "name": "Proxy", "mode": "selector", "filters": [{"subscription_id": "*"}]},
        {"id": "grp_ut", "tag": "grp_ut", "name": "UT", "mode": "url-test", "static_members": ["ob_a"]},
    ]
    bad_cases = [
        ("missing-detour", [make_ob("ob_bad", "Bad", server="198.51.100.5", detour="ob_ghost")], "detour_target"),
        ("self-cycle", [make_ob("ob_bad", "Bad", server="198.51.100.5", detour="ob_bad")], "detour_target"),
        ("xhttp-detour", [make_ob("ob_bad", "Bad", server="198.51.100.5", detour="ob_xhttp")], "detour_target"),
        ("group-detour", [make_ob("ob_bad", "Bad", server="198.51.100.5", detour="grp_ut")], "detour_target"),
    ]
    for label, extra_obs, expect_err in bad_cases:
        ws = {"schema_version": 2, "outbounds": base_obs + extra_obs, "groups": base_grps}
        rc, res, sec_d, _ = compose(nexus, root, f"fail-{label}", ws, host, active="ob_bad")
        assert rc == 1 and not res["ok"], (label, rc, res)
        assert any(expect_err in e for e in res["errors"]), (label, res["errors"])
        assert not sec_d.exists() or not any(sec_d.iterdir()), f"leaked secrets on {label}: {list(sec_d.iterdir())}"

    # Reject legacy v1 workspace and v1/inboundless host configs cleanly
    rc1, r1, _, _ = compose(nexus, root, "rej-v1-ws", {"schema_version": 1, "profiles": []}, host)
    assert rc1 == 1 and not r1["ok"] and any("schema_version" in e for e in r1["errors"]), r1
    rc2, r2, _, _ = compose(nexus, root, "rej-v1-host", {"schema_version": 2, "outbounds": base_obs[:1]},
                            {"schema_version": 1, "platform": "desktop-linux"})
    assert rc2 == 1 and not r2["ok"] and any("schema_version" in e for e in r2["errors"]), r2
    rc3, r3, _, _ = compose(nexus, root, "rej-no-inb", {"schema_version": 2, "outbounds": base_obs[:1]},
                            {"schema_version": 2, "platform": "desktop-linux"})
    assert rc3 == 1 and not r3["ok"] and any("inbounds" in e for e in r3["errors"]), r3


def test_linux_strict_route_and_raw_config_override(nexus: str, root: Path) -> None:
    # 1. desktop-linux strict-route allows loopback mixed coexistence and omits non-loopback lan-in with warning
    ws_ip = {"schema_version": 2, "outbounds": [make_ob("ob_ip1", "IP-Node", server="198.51.100.9")]}
    host_strict = {
        "schema_version": 2, "platform": "desktop-linux",
        "inbounds": [
            {"tag": "mixed-in", "type": "mixed", "listen": "127.0.0.1:7890"},
            {"tag": "lan-in", "type": "mixed", "listen": "0.0.0.0:7891"},
            {"tag": "tun-in", "type": "tun", "interface_name": "nx0", "inet4_address": "198.18.0.1/30",
             "auto_route": True, "strict_route": True, "route_exclude": ["10.0.0.0/8"]},
        ],
    }
    rc, res_st, _, _ = compose(nexus, root, "linux-strict", ws_ip, host_strict, active="ob_ip1", emit_kdl=True)
    assert rc == 0 and res_st["ok"], res_st
    assert 'inbound "mixed-in" type="mixed"' in res_st["kdl"] and "strict-route #true" in res_st["kdl"], res_st["kdl"]
    assert 'lan-in' not in res_st["kdl"], res_st["kdl"]
    assert any("strict-route" in w and "lan-in" in w for w in res_st["warnings"]), res_st["warnings"]

    # 2. raw_configs + Android host override strips base TUN and injects Android TUN + control
    ws_fc = {
        "schema_version": 2, "active_config_mode": "raw_config:raw_fc1",
        "raw_configs": [{
            "id": "raw_fc1", "name": "CustomFull",
            "kdl": (
                'inbounds { mixed "m" { listen "127.0.0.1:1080"; authentication "none"; }\n'
                '           tun "old-tun" { inet4-address "198.18.0.1/30"; mtu 1400; } }\n'
                'outbounds { direct; block; }\nrouting { final "direct"; }\n'
            ),
        }],
    }
    host_and = {
        "schema_version": 2, "platform": "android", "control_socket": "/tmp/nx-fc-ctl.sock",
        "inbounds": [{"tag": "tun-in", "type": "tun", "mtu": 1480, "udp_mapping": "address-port-dependent"}],
    }
    rc, res_fc, _, _ = compose(nexus, root, "and-fc", ws_fc, host_and, emit_kdl=True)
    assert rc == 0 and res_fc["ok"], res_fc
    assert "old-tun" not in res_fc["kdl"] and "tun-in" in res_fc["kdl"] and "/tmp/nx-fc-ctl.sock" in res_fc["kdl"], res_fc["kdl"]

    # 2b. raw_configs with TUN-only inbound under Android proxy_only injects local-mixed
    host_and_po = {
        "schema_version": 2, "platform": "android",
        "inbounds": [{"tag": "local-mixed", "type": "mixed", "listen": "127.0.0.1:10809"}],
    }
    rc, res_fc_po, _, _ = compose(nexus, root, "and-fc-po", ws_fc, host_and_po, emit_kdl=True)
    assert rc == 0 and res_fc_po["ok"], res_fc_po
    assert "old-tun" not in res_fc_po["kdl"] and "local-mixed" in res_fc_po["kdl"] and "10809" in res_fc_po["kdl"], res_fc_po["kdl"]


def test_uri_parser_hy2_mport_and_wg_reserved(nexus: str, root: Path) -> None:
    sec_d = root / "uri-secrets"
    uris = "\n".join([
        "hy2://mypw@198.51.100.20:443?sni=hy2.test&mport=20000-20100,30000&hop-interval=15&upmbps=100&downmbps=200#Hy2-Hop",
        "hy2://mypw@198.51.100.23:443?sni=hy2b.test&mport=20000-20100&hop-interval=600#Hy2-Sec600",
        "hy2://mypw@198.51.100.24:443?sni=hy2c.test&mport=20000-20100&hop-interval-ms=750#Hy2-Ms750",
        f"wg://{WG_PRIVATE}@198.51.100.21:51820?publickey={WG_PEER}&address=172.16.0.2/32&reserved=1,2,3#WG-CSV",
        f"wg://{WG_PRIVATE}@198.51.100.22:51820?publickey={WG_PEER}&address=172.16.0.3/32&reserved=AQID#WG-B64",
        f"wg://{WG_PRIVATE}@198.51.100.25:51820?publickey={WG_PEER}&address=172.16.0.4/32&reserved=1,2,3,4#WG-BadCSV",
    ]) + "\n"
    p = subprocess.run(
        [tools_binary(nexus), "convert-config", "--emit-nodes-json", "--from", "uri", "--secrets-dir", str(sec_d), "-"],
        input=uris, text=True, capture_output=True, timeout=15,
    )
    assert p.returncode == 0, (p.returncode, p.stderr)
    nodes = {n["tag"]: n for n in json.loads(p.stdout)["nodes"]}
    hy2_kdl = nodes["Hy2-Hop"]["kdl"]
    assert 'ports "20000-20100,30000"' in hy2_kdl and "hop-interval-ms 15000" in hy2_kdl, hy2_kdl
    assert "send-bps 12500000" in hy2_kdl and "receive-bps 25000000" in hy2_kdl, hy2_kdl
    assert "hop-interval-ms 600000" in nodes["Hy2-Sec600"]["kdl"], nodes["Hy2-Sec600"]["kdl"]
    assert "hop-interval-ms 750" in nodes["Hy2-Ms750"]["kdl"], nodes["Hy2-Ms750"]["kdl"]
    assert "reserved 1 2 3" in nodes["WG-CSV"]["kdl"], nodes["WG-CSV"]["kdl"]
    assert "reserved 1 2 3" in nodes["WG-B64"]["kdl"], nodes["WG-B64"]["kdl"]
    assert "reserved " not in nodes["WG-BadCSV"]["kdl"], nodes["WG-BadCSV"]["kdl"]
    assert not sec_d.exists() or not any(sec_d.iterdir()), "JSON preview wrote credentials"

    # Only a trusted KDL conversion creates files for the plugin configuration check.
    converted = subprocess.run(
        [tools_binary(nexus), "convert-config", "--from", "uri", "--secrets-dir", str(sec_d), "-"],
        input=uris, text=True, capture_output=True, timeout=15,
    )
    assert converted.returncode == 0, converted.stderr

    def credential(match: re.Match[str]) -> str:
        stem = match.group(1)
        files = [f for f in sec_d.iterdir() if f.name.startswith(stem + "-") and f.suffix == ".secret"]
        assert len(files) == 1 and str(files[0]) in converted.stdout, stem
        assert files[0].is_file() and stat.S_IMODE(files[0].stat().st_mode) == 0o600, stem
        return str(files[0])

    for tag, n in nodes.items():
        probe = root / f"uri-{tag}.kdl"
        kdl, count = re.subn(r'/etc/nexus/secrets/([^/"]+)\.secret', credential, n["kdl"])
        assert count == (2 if n["protocol"] == "wireguard" else 1), tag
        is_ep = kdl.lstrip().startswith("endpoint ")
        ob_block = 'outbounds {\noutbound "direct" type="direct"\n' + ("" if is_ep else kdl) + '}\n'
        ep_block = ('endpoints {\n' + kdl + '}\n') if is_ep else ""
        probe.write_text(
            'certificate { store "system"; }\n'
            'inbounds { inbound "i" type="socks5" { listen host="127.0.0.1" port=1080; authentication "none"; }; }\n'
            + ob_block + ep_block +
            f'routing {{ final "{tag}"; }}\n'
        )
        chk = subprocess.run([nexus, "check", str(probe)], capture_output=True, text=True, timeout=15)
        assert chk.returncode == 0, f"URI probe failed for {tag}: {chk.stderr}\n{n['kdl']}"


def test_review_kernel_regressions(nexus: str, root: Path) -> None:
    host = make_desktop_host()

    # Failed fault-isolated sibling rolls back secrets from disk and res.secret_files
    ws_sib = {
        "schema_version": 2,
        "outbounds": [
            make_ob("ob_ok1", "OK1", server="198.51.100.41"),
            make_ob("ob_bad1", "BAD1", server="198.51.100.42", password="22222222-3333-4444-5555-666666666666",
                    tls={"enabled": True, "sni": "bad.test", "reality_public_key": "not-valid-key"}),
        ],
    }
    rc, res, sec_d, _ = compose(nexus, root, "p1-sib-rb", ws_sib, host, active="ob_ok1", emit_kdl=True)
    assert rc == 0 and res["ok"] and len(res["secret_files"]) == 1, res
    sec_files = [p for p in sec_d.iterdir() if p.name != ".nexus-secret.lock"]
    assert len(sec_files) == 1, sec_files

    # Invalid rule-sets skipped, raw_kdl DNS server extracted for remote rule-set, lazy ip-if-non-match
    ws_rs = {
        "schema_version": 2, "outbounds": [make_ob("ob_p1", "P1", server="198.51.100.47")],
        "rule_sets": [
            {"tag": "bad-http", "source_type": "remote", "url": "http://insecure.test/a.nxmm", "format": "nxmm"},
            {"tag": "bad-sha", "source_type": "remote", "url": "https://ok.test/a.nxmm", "sha256": "z" * 64, "format": "nxmm"},
            {"tag": "bad-loc", "source_type": "local", "path": "", "format": "nxmm"},
            {"tag": "good-rem", "source_type": "remote", "url": "https://ok.test/good.nxmm", "format": "nxmm"},
        ],
        "dns": {"mode": "raw_kdl", "raw_kdl": 'dns {\n  servers { server "my-dns" type="udp" host="223.5.5.5" port=53; }\n  final "my-dns"\n}\n'},
        "routing_schemes": [{
            "id": "rs", "name": "Default", "domain_strategy": "ip-if-non-match", "default_target": "grp_proxy",
            "rules": [
                {"id": "r1", "enabled": True, "scope": "both", "target": "direct", "domains": ["domain:pure.test"]},
                {"id": "r2", "enabled": True, "scope": "both", "target": "direct",
                 "rule_sets": ["good-rem"], "ips": ["private"]},
                {"id": "r3-mixed-rs", "enabled": True, "scope": "both", "target": "direct",
                 "rule_sets": ["bad-http", "bad-sha", "bad-loc", "good-rem"], "ips": ["private"]},
            ],
        }],
        "active_routing_scheme_id": "rs",
    }
    rc, r_rs, _, _ = compose(nexus, root, "p1-rs", ws_rs, host, active="ob_p1", emit_kdl=True)
    assert rc == 0 and r_rs["ok"], r_rs
    assert "r3-mixed-rs" in r_rs["quarantined_rule_ids"], r_rs
    kdl = r_rs["kdl"]
    assert 'domain-resolver "my-dns"' in kdl and "bad-http" not in kdl and "bad-sha" not in kdl and "bad-loc" not in kdl, kdl
    assert kdl.index('domain-suffix "pure.test"') < kdl.index('- "resolve" route-only=#true') < kdl.index("ip-is-private #true"), kdl

    # WG 4-byte reserved rejected in compose; workers_spec + workers_max + fail-closed invalid workers_spec
    ws_wg_bad = {"schema_version": 2, "outbounds": [make_ob("ob_w1", "WG", proto="wireguard", server="198.51.100.48", port=51820,
                 password=WG_PRIVATE, extra={"wg_peer_public_key": WG_PEER, "wg_local_addresses": ["172.16.0.2/32"], "wg_reserved": "1,2,3,4"})]}
    rc, r_wg, _, _ = compose(nexus, root, "p2-wg", ws_wg_bad, host, active="ob_w1")
    assert rc == 1 and not r_wg["ok"] and any("reserved" in e for e in r_wg["errors"]), r_wg

    ws_w = {"schema_version": 2, "outbounds": [make_ob("ob_w1", "W1", server="198.51.100.50")]}
    h_spec = make_desktop_host(workers_spec="max-2", workers_max=12)
    rc, r_ws, _, _ = compose(nexus, root, "w-spec", ws_w, h_spec, active="ob_w1", emit_kdl=True)
    assert rc == 0 and r_ws["ok"] and 'workers "max-2" max=12\n' in r_ws["kdl"], r_ws
    rc, r_whi, _, _ = compose(nexus, root, "w-hi", ws_w, make_desktop_host(workers=20), active="ob_w1", emit_kdl=True)
    assert rc == 0 and r_whi["ok"] and "workers 20\n" in r_whi["kdl"], r_whi
    ws_fcw = {
        "schema_version": 2, "active_config_mode": "raw_config:raw_fcw",
        "raw_configs": [{"id": "raw_fcw", "name": "FCW", "kdl": 'workers 2\ninbounds { inbound "i" type="mixed" { listen "127.0.0.1:1080"; authentication "none"; }; }\noutbounds { outbound "direct" type="direct"; }\nrouting { final "direct"; }\n'}],
    }
    rc, r_fcw, _, _ = compose(nexus, root, "w-fc", ws_fcw, h_spec, emit_kdl=True)
    assert rc == 0 and r_fcw["ok"] and 'workers "max-2" max=12' in r_fcw["kdl"], r_fcw
    for bad in ("max-abc", "max--1", "foo"):
        rc, r_wb, sec_b, _ = compose(nexus, root, f"w-bad-{bad}", ws_w, make_desktop_host(workers_spec=bad), active="ob_w1")
        assert rc == 1 and not r_wb["ok"] and any("workers_spec" in e for e in r_wb["errors"]) and not (sec_b.exists() and any(sec_b.iterdir()))


def main() -> int:
    if len(sys.argv) != 2:
        print(f"usage: {sys.argv[0]} <nxd>", file=sys.stderr)
        return 2
    nexus = sys.argv[1]
    with tempfile.TemporaryDirectory(prefix="nexus-workspace-compose-cli-") as td:
        root = Path(td)
        test_workspace_v2_compose_and_platforms(nexus, root)
        test_fail_closed_detours_and_version_rejection(nexus, root)
        test_linux_strict_route_and_raw_config_override(nexus, root)
        test_uri_parser_hy2_mport_and_wg_reserved(nexus, root)
        test_review_kernel_regressions(nexus, root)
    print("WORKSPACE V2 COMPOSE CLI TESTS PASSED")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
