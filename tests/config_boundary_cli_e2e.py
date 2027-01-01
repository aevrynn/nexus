#!/usr/bin/env python3
"""Check configuration composition, protected inputs and the Linux CLI boundary."""
import os
import socket
import stat
import subprocess
import sys
import tempfile
from pathlib import Path

from e2e_harness import exact, line, listener_ports, make_cert, process, reload_signal


def check_listener(port: int) -> None:
    with socket.create_connection(("127.0.0.1", port), timeout=3) as sock:
        sock.sendall(b"\x05\x01\x00")
        assert exact(sock, 2) == b"\x05\x00"


def run_cli(nexus: str, *args: str, stdin_text: str | None = None) -> subprocess.CompletedProcess:
    return subprocess.run(
        [nexus, *args],
        input=stdin_text,
        text=True,
        capture_output=True,
        timeout=15,
    )


def test_check_and_host_override(nexus: str, root: Path, repo: Path) -> None:
    base = root / "custom.kdl"
    base.write_text(
        'workers 1\n'
        'inbounds {\n'
        '    socks5 "local-in" { listen "127.0.0.1:1080"; authentication "none"; }\n'
        '    tun "base-tun" { inet4-address "198.18.0.1/30"; mtu 1400; }\n'
        '}\n'
        'outbounds {\n'
        '    direct\n'
        '    block\n'
        '}\n'
        'routing { final "direct"; }\n'
    )
    ov = root / "host-override.kdl"
    ov.write_text(
        'host-override {\n'
        '    strip-tun #true\n'
        '}\n'
        'workers 2\n'
        'inbounds {\n'
        '    inbound "local-in" type="mixed" { listen host="127.0.0.1" port=17890; authentication "none"; }\n'
        '}\n'
    )

    # 1. check without --print-merged prints configuration valid
    r = run_cli(nexus, "check", "--config", str(base), "--host-override", str(ov))
    assert r.returncode == 0 and r.stdout.strip() == "configuration valid", (r.returncode, r.stdout, r.stderr)

    # 2. check --print-merged outputs ONLY valid merged KDL to stdout (re-checkable!)
    r2 = run_cli(nexus, "check", "--host-override", str(ov), "-c", str(base), "--print-merged")
    assert r2.returncode == 0, (r2.returncode, r2.stderr)
    assert "configuration valid" not in r2.stdout, r2.stdout
    assert "host-override" not in r2.stdout, r2.stdout
    assert "base-tun" not in r2.stdout, r2.stdout
    assert "17890" in r2.stdout, r2.stdout
    merged_file = root / "00-effective.kdl"
    merged_file.write_text(r2.stdout)
    r3 = run_cli(nexus, "check", str(merged_file))
    assert r3.returncode == 0, (r3.returncode, r3.stderr)

    # 3. Round-trip real docs/configuration/examples/*.kdl + full TUN/DNS/routing/selector config
    empty_ov = root / "noop-override.kdl"
    empty_ov.write_text("workers 2\n")
    ex_dir = repo / "docs/configuration/examples"
    for name in ("ergonomic-client.kdl", "low-memory-client.kdl", "mixed.kdl", "socks5.kdl"):
        ex = ex_dir / name
        if not ex.exists():
            continue
        if name == "ergonomic-client.kdl":
            # Trusted checks now prepare both the VLESS plugin and TLS carrier.
            uuid = root / "edge.uuid"
            uuid.write_text("cca19796-8029-485e-a2b1-a9d75aae9d31\n")
            uuid.chmod(0o600)
            ca, _ = make_cert(root)
            example = ex.read_text().replace("/etc/nexus/edge.uuid", str(uuid)).replace("/etc/nexus/ca.pem", str(ca))
            ex = root / name
            ex.write_text(example)
        rr = run_cli(nexus, "-D", str(ex_dir), "check", "--config", str(ex), "--host-override", str(empty_ov), "--print-merged")
        assert rr.returncode == 0, f"round-trip failed for {name}: {rr.stderr}"
        rt = root / f"rt-{name}"
        rt.write_text(rr.stdout)
        rr2 = run_cli(nexus, "-D", str(ex_dir), "check", str(rt))
        assert rr2.returncode == 0, f"re-check failed for {name}: {rr2.stderr}"

    rich = root / "rich.kdl"
    rich.write_text(
        'certificate { store "system"; }\n'
        'inbounds {\n'
        '    mixed "local" { listen "127.0.0.1:7890"; authentication "none"; }\n'
        '    tun "sys-tun" { inet4-address "198.18.0.1/30"; mtu 1420; }\n'
        '}\n'
        'outbounds {\n'
        '    direct\n'
        '    block\n'
        '    selector "proxy" { members "direct"; }\n'
        '}\n'
        'dns {\n'
        '    servers { local "sys"; udp "cf" host="1.1.1.1" port=53; }\n'
        '    rules { - domain-suffix "lan" to="sys"; }\n'
        '    final "cf"\n'
        '}\n'
        'routing {\n'
        '    rules { - ip-is-private #true to="direct"; - final "proxy"; }\n'
        '}\n'
    )
    rich_ov = root / "rich-ov.kdl"
    rich_ov.write_text(
        'inbounds {\n'
        '    inbound "host-tun" type="tun" { device-fd 7; mtu 1500; }\n'
        '}\n'
        'state { directory "' + str(root / "state") + '"; }\n'
    )
    rr_rich = run_cli(nexus, "check", "--config", str(rich), "--host-override", str(rich_ov), "--print-merged")
    assert rr_rich.returncode == 0, f"rich round-trip failed: {rr_rich.stderr}"
    assert "sys-tun" not in rr_rich.stdout and "host-tun" in rr_rich.stdout, rr_rich.stdout
    rich_eff = root / "rich-eff.kdl"
    rich_eff.write_text(rr_rich.stdout)
    rr_rich2 = run_cli(nexus, "check", str(rich_eff))
    assert rr_rich2.returncode == 0, f"rich re-check failed: {rr_rich2.stderr}"

    # 4. Empty or duplicate --host-override rejected with exit 2 on check & run
    for cmd in (
        ("check", "--config", str(base), "--host-override", ""),
        ("check", "--config", str(base), "--host-override", "", "--host-override", str(ov)),
        ("run", "--config", str(base), "--host-override", ""),
        ("run", "--config", str(base), "--host-override", "", "--host-override", str(ov)),
    ):
        rc = run_cli(nexus, *cmd)
        assert rc.returncode == 2, f"expected exit 2 for {cmd}, got {rc.returncode}: {rc.stderr}"

    # 5. Override TUN placed BEFORE host-override { strip-tun #false; } still strips base TUN
    ov_order = root / "ov-order.kdl"
    ov_order.write_text(
        'inbounds {\n'
        '    inbound "new-tun" type="tun" { device-fd 5; mtu 1500; }\n'
        '}\n'
        'host-override { strip-tun #false; }\n'
    )
    r_ord = run_cli(nexus, "check", "--config", str(base), "--host-override", str(ov_order), "--print-merged")
    assert r_ord.returncode == 0, r_ord.stderr
    assert "base-tun" not in r_ord.stdout and "new-tun" in r_ord.stdout, r_ord.stdout

def test_run_host_override_and_hot_reload(nexus: str, root: Path) -> None:
    p1, p2 = listener_ports(2)
    base = root / "run-base.kdl"
    base.write_text(
        'inbounds { inbound "in" type="socks5" { listen host="127.0.0.1" port=1080; authentication "none"; }; }\n'
        'outbounds { outbound "direct" type="direct"; outbound "block" type="block"; }\n'
        'routing { final "direct"; }\n'
    )
    ov = root / "run-ov.kdl"
    ov.write_text(
        f'inbounds {{ inbound "in" type="socks5" {{ listen host="127.0.0.1" port={p1}; authentication "none"; }}; }}\n'
    )

    with process([nexus, "run", "--host-override", str(ov), "--config", str(base)], bufsize=0) as proc:
        assert b"listening" in line(proc)
        check_listener(p1)
        # Update host-override to a new port and send SIGHUP: hot reload must keep applying host-override!
        ov.write_text(
            f'inbounds {{ inbound "in" type="socks5" {{ listen host="127.0.0.1" port={p2}; authentication "none"; }}; }}\n'
        )
        reload_signal(proc)
        check_listener(p2)
        # Reload attempting to direct a file log sink at host-override.kdl must fail without overwriting it
        bad_reload_ov = (
            f'log {{ sink "file" path="{ov}"; }}\n'
            f'inbounds {{ inbound "in" type="socks5" {{ listen host="127.0.0.1" port={p2}; authentication "none"; }}; }}\n'
        )
        ov.write_text(bad_reload_ov)
        os.chmod(ov, 0o600)
        reload_signal(proc, failure=b"")
        check_listener(p2)
        assert ov.read_text() == bad_reload_ov, "reload log sink corrupted host-override.kdl"
    # Startup with a log file sink pointing at host-override.kdl (including relative path via -D) must be rejected
    prot_ov = root / "protected-ov.kdl"
    prot_text = (
        f'log {{ sink "file" path="{prot_ov}"; }}\n'
        f'inbounds {{ inbound "in" type="socks5" {{ listen host="127.0.0.1" port={p1}; authentication "none"; }}; }}\n'
    )
    prot_ov.write_text(prot_text)
    os.chmod(prot_ov, 0o600)
    r_prot = run_cli(nexus, "-D", str(root), "run", "-c", str(base), "--host-override", "protected-ov.kdl")
    assert r_prot.returncode != 0, (r_prot.returncode, r_prot.stdout, r_prot.stderr)
    assert "conflicts" in r_prot.stderr, r_prot.stderr
    assert prot_ov.read_text() == prot_text, "startup log sink corrupted host-override.kdl"


def main() -> int:
    if len(sys.argv) != 2:
        print(f"usage: {sys.argv[0]} <nxd>", file=sys.stderr)
        return 2
    nexus = sys.argv[1]
    repo = Path(__file__).resolve().parent.parent
    with tempfile.TemporaryDirectory(prefix="nexus-config-boundary-cli-") as td:
        root = Path(td)
        test_check_and_host_override(nexus, root, repo)
        test_run_host_override_and_hot_reload(nexus, root)
    print("Configuration boundary CLI tests passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
