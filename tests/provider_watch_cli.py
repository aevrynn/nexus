"""Check subscription publication, refresh, control reload and rollback."""

import os
import selectors
import subprocess
import sys
import tempfile
from pathlib import Path

from e2e_harness import free_port, nexus_process, tools_binary


def test_provider_watch(core: str, root: Path) -> None:
    tools = tools_binary(core)
    work = root / "provider-watch"
    work.mkdir(mode=0o700)
    sub, cfg, override = work / "feed.txt", work / "source.kdl", work / "override.kdl"
    output, cache = work / "active.kdl", work / "cache"
    source = (
        'certificate { store "system"; }\n'
        'proxy-providers { file "feed" { '
        f'path "{sub}"; format "uri"; cache-dir "{cache}"; update-interval-ms 1000; '
        '}; }\n'
        'inbounds { socks5 "local" { listen "127.0.0.1:1080"; authentication "none"; }; }\n'
        'outbounds { direct; selector "auto" { use "feed"; selected "keep"; }; }\n'
        'routing { final "auto"; }\n'
    )
    cfg.write_text(source)
    override.write_text('workers 1\n')
    sub.write_text("trojan://version1@198.51.100.1:443?sni=test.example#keep\n")
    args = [tools, "-D", str(work), "provider"]

    def run(*flags: str) -> subprocess.CompletedProcess:
        return subprocess.run([*args, *flags], capture_output=True, text=True, timeout=10)

    for flags in (("watch", "-c", cfg.name), ("watch", "-c", cfg.name, "-o", "-"),
                  ("sync", "-c", cfg.name, "--print-merged", "-o", output.name),
                  ("sync", "-c", cfg.name, "--host-override", ""),
                  ("sync", "-c", cfg.name, "-c", cfg.name)):
        assert run(*flags).returncode == 2, flags
    for conflict in (sub, cfg, override):
        before = conflict.read_bytes()
        result = run("sync", "-c", cfg.name, "--host-override", override.name, "-o", conflict.name)
        assert result.returncode != 0 and conflict.read_bytes() == before, result
    fragments = work / "fragments"
    fragments.mkdir()
    (fragments / "00-main.kdl").write_text('proxy-providers {}\ninbounds { socks5 "local" { listen "127.0.0.1:1080"; authentication "none"; }; }\n')
    (fragments / "01-route.kdl").write_text('outbounds { direct; }\nrouting { final "direct"; }\n')
    merged = run("sync", "-C", fragments.name, "--host-override", override.name, "-o", "-")
    assert merged.returncode == 0 and "workers 1" in merged.stdout and "proxy-providers" not in merged.stdout, merged
    assert run("sync", "-C", fragments.name, "-o", str(fragments / "new.kdl")).returncode != 0
    assert run("watch", "-C", fragments.name, "-o", output.name).returncode != 0
    # Validation must load the rule file before staging a credential on disk.
    invalid = work / "missing-rule.kdl"
    invalid.write_text(source.replace('routing { final "auto"; }',
        'routing { rulesets { private path="absent.kdl" format="kdl"; }; '
        'rules { - rule-set "private" to="direct"; }; final "auto"; }'))
    result = run("sync", "-c", invalid.name, "-o", output.name)
    assert result.returncode != 0 and not output.exists(), result
    assert not list(cache.rglob("*.secret"))

    def rotate(content: str) -> None:
        tmp = sub.with_suffix(".new")
        tmp.write_text(content)
        # Replacing a file while preserving its mtime must still refresh the subscription.
        timestamp = sub.stat().st_mtime_ns
        os.utime(tmp, ns=(timestamp, timestamp))
        tmp.replace(sub)

    def credentials() -> set[str]:
        return {path.read_text() for path in cache.rglob("*.secret")}

    proc = subprocess.Popen([*args, "watch", "-c", cfg.name, "--host-override", override.name, "-o", output.name],
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    assert proc.stdout and proc.stderr
    try:
        def event(stream, needle: str) -> None:
            with selectors.DefaultSelector() as ready:
                ready.register(stream, selectors.EVENT_READ)
                assert ready.select(10), f"provider watch timed out waiting for {needle}"
                line = stream.readline()
                assert needle in line, (proc.poll(), line)

        event(proc.stdout, "provider=feed")
        competing = run("sync", "-c", cfg.name, "-o", output.name)
        assert competing.returncode and "another publisher" in competing.stderr, competing
        old = output.read_text()
        assert "workers 1" in old and "198.51.100.1" in old and "proxy-providers" not in old
        assert credentials() == {"version1"}
        # A valid subscription with an invalid selector target must fail before writing its secrets.
        rotate("trojan://rejected@198.51.100.2:443?sni=test.example#removed\n")
        event(proc.stderr, "selected outbound")
        assert output.read_text() == old and credentials() == {"version1"}
        rotate("malformed subscription\n")
        event(proc.stderr, "proxy-provider")
        assert output.read_text() == old and credentials() == {"version1"}
        rotate("trojan://version2@198.51.100.3:443?sni=test.example#keep\n")
        event(proc.stdout, "provider=feed")
        assert "198.51.100.3" in output.read_text() and credentials() == {"version1", "version2"}
        assert output.stat().st_mode & 0o777 == 0o600
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()
    assert proc.returncode == 0, proc.returncode
    result = subprocess.run([core, "check", "-c", str(output)], capture_output=True, text=True, timeout=10)
    assert result.returncode == 0, result

    # A non-cooperating writer must not be overwritten on the next refresh.
    with subprocess.Popen([*args, "watch", "-c", cfg.name, "-o", output.name],
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True) as proc:
        try:
            event(proc.stdout, "provider=feed")
            external = output.read_bytes() + b"// external change\n"
            output.write_bytes(external)
            rotate("trojan://external@198.51.100.5:443?sni=test.example#keep\n")
            assert proc.wait(timeout=10) != 0 and "output changed" in proc.stderr.read()
            assert output.read_bytes() == external and "external" not in credentials()
        finally:
            if proc.poll() is None:
                proc.kill()
    if sys.platform != "linux":
        return
    assert run("sync", "-c", cfg.name, "--reload").returncode == 2
    assert run("sync", "-c", cfg.name, "-o", "-", "--reload").returncode == 2
    port = free_port()
    live = (f'workers 1\ncontrol socket="{work / "control.sock"}"\n'
            + source.replace("127.0.0.1:1080", f"127.0.0.1:{port}"))
    cfg.write_text(live)
    sync = ("sync", "-c", cfg.name, "-o", output.name)
    ready = run(*sync)
    assert ready.returncode == 0, ready
    original = output.read_bytes()
    rotate("trojan://version3@198.51.100.4:443?sni=test.example#keep\n")
    unavailable = run(*sync, "--reload")
    assert unavailable.returncode != 0 and output.read_bytes() == original, unavailable
    with nexus_process(core, output):
        applied = run(*sync, "--reload")
        assert applied.returncode == 0, applied
        current = output.read_bytes()
        assert b"198.51.100.4" in current and current != original
        # Incompatible process options require restart. Restore the exact previous bytes.
        cfg.write_text("shutdown-grace-ms 400\n" + live)
        declined = run(*sync, "--reload")
        assert declined.returncode and "restart required" in declined.stderr, declined
        assert "previous output restored" in declined.stderr and output.read_bytes() == current
        # Sending a new source digest to a process reading a different file must not succeed.
        other = work / "inactive.kdl"
        other.write_bytes(original)
        mismatch = run("sync", "-c", cfg.name, "-o", other.name, "--reload")
        assert mismatch.returncode and "service rejected configuration" in mismatch.stderr, mismatch
        assert "previous output restored" in mismatch.stderr, mismatch
        assert other.read_bytes() == original and output.read_bytes() == current


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as temp_dir:
        test_provider_watch(sys.argv[1], Path(temp_dir))
