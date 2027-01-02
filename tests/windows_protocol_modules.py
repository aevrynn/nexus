"""Check Windows sidecar modules, packaged copies and the native DLL loader."""
import argparse
import ctypes
import hashlib
from http.client import HTTPConnection
import json
import os
from pathlib import Path
import re
import runpy
import secrets
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
from sdk_modules import public_sdk

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "scripts"


def manifest(reference=ROOT):
    # Treat a historical checkout as data only. Its build scripts and Python
    # modules must never be imported or executed by the verification job.
    path = reference / "packaging/protocol-modules.list"
    if not path.is_file():
        raise RuntimeError(f"Missing release protocol module manifest: {path}")
    names, seen = set(), set()
    for row in path.read_text(encoding="utf-8").splitlines():
        if not re.fullmatch(r"[a-z0-9]+(?: (?:linux|android|windows))+", row):
            raise ValueError(f"Invalid release module declaration: {row}")
        name, *platforms = row.split()
        if name in seen or len(platforms) != len(set(platforms)):
            raise ValueError(f"Duplicate release module declaration: {row}")
        seen.add(name)
        if "windows" in platforms:
            names.add(f"nxd-{name}.dll")
    if not names:
        raise ValueError("No Windows protocol modules in the release manifest")
    return names


def inventory(core, expected):
    found = {dll.name for dll in core.parent.glob("nxd-*.dll")}
    if found != expected:
        raise RuntimeError(f"{core}: missing {sorted(expected - found)}, unexpected {sorted(found - expected)}")
    for path in [core, *(core.with_name(name) for name in expected)]:
        if not path.is_file() or not path.stat().st_size:
            raise RuntimeError(f"Missing or empty runtime file {path}")


def compare_packages(core, desktop, expected, reference=ROOT):
    inventory(desktop, expected)
    for name in sorted(expected | {"nxd.exe"}):
        def digest(path):
            with path.open("rb") as source:
                return hashlib.file_digest(source, "sha256").digest()

        if digest(core.with_name(name)) != digest(desktop.with_name(name)):
            raise RuntimeError(f"Core and desktop archives disagree on {name}")
    include = core.parent / "include/nexus"
    sources = public_sdk(reference)
    if {p.name for p in include.iterdir()} != {p.name for p in sources}:
        raise RuntimeError("Incorrect Windows SDK inventory")
    for source in sources:
        if (include / source.name).read_bytes() != source.read_bytes():
            raise RuntimeError(f"Outdated Windows SDK component {source.name}")
    for path in (core.with_name("install-service.ps1"),
                 desktop.with_name("nxui.exe"), desktop.with_name("nexus-tun-helper.exe"), desktop.with_name("slint_cpp.dll")):
        if not path.is_file() or not path.stat().st_size:
            raise RuntimeError(f"Missing Windows release component {path}")


def runtime_digest(directory, names):
    record = hashlib.sha256()
    for name in sorted(names):
        with (directory / name).open("rb") as source:
            digest = hashlib.file_digest(source, "sha256").hexdigest()
        record.update(f"{name} {digest}\n".encode("ascii"))
    return record.hexdigest()


def verify_helper(desktop, expected, root):
    # Exercise the helper's real inventory validation without installing a
    # service or touching HKLM. Resolve only files beside the helper image.
    directory = root / "TUN helper"
    directory.mkdir()
    helper = directory / "nexus-tun-helper.exe"
    names = expected | {desktop.name, helper.name}
    for name in names:
        shutil.copyfile(desktop.with_name(name), directory / name)

    def verify(pin, accept):
        result = subprocess.run([helper, "--verify-runtime", pin], cwd=desktop.parent, timeout=15)
        if result.returncode != (0 if accept else 3):
            raise RuntimeError(f"Unexpected TUN helper verification status {result.returncode} (accept={accept})")

    full = runtime_digest(directory, names)
    verify(full, True)
    removed = directory / "nxd-ssh.dll"
    removed.unlink()
    verify(full, False)
    subset = runtime_digest(directory, names - {removed.name})
    verify(subset, True)
    shutil.copyfile(desktop.with_name("nxd-trojan.dll"), removed)
    verify(full, False)
    verify(subset, False)
    removed.write_bytes(b"")
    verify(runtime_digest(directory, names), False)
    removed.unlink()
    extra = directory / "nxd-unknown.dll"
    shutil.copyfile(desktop.with_name("nxd-ssh.dll"), extra)
    verify(subset, False)
    extra.unlink()
    shutil.copyfile(desktop.with_name("nxd-ssh.dll"), removed)
    verify(full, True)


def verify_pe(path):
    """Read the x64 DLL directories without requiring a VS command prompt."""
    data = path.read_bytes()

    def uint(offset):
        return struct.unpack_from("<I", data, offset)[0]

    pe = uint(0x3c)
    machine, count = struct.unpack_from("<HH", data, pe + 4)
    size, flags, kind = struct.unpack_from("<HHH", data, pe + 20)
    if (data[pe:pe + 4] != b"PE\0\0" or machine != 0x8664 or kind != 0x20b
            or not flags & 0x2000):
        raise RuntimeError(f"Expected an x64 PE32+ DLL in {path}")
    header = pe + 24
    sections = [struct.unpack_from("<III", data, header + size + 40 * i + 12)
                for i in range(count)]

    def offset(rva):
        for address, length, position in sections:
            if address <= rva < address + length:
                return position + rva - address
        raise RuntimeError(f"Invalid data directory RVA in {path}")

    def string(rva):
        start = offset(rva)
        return data[start:data.index(b"\0", start)].decode("ascii")

    exports, length, imports, import_size = struct.unpack_from("<IIII", data, header + 112)
    functions, names, addresses, labels = struct.unpack_from("<IIII", data, offset(exports) + 20)
    if functions != 1 or names != 1 or string(uint(offset(labels))) != "nexus_protocol":
        raise RuntimeError(f"Unexpected Windows protocol exports in {path}")
    function = uint(offset(addresses))
    if not function or exports <= function < exports + length:
        raise RuntimeError(f"Missing or forwarded plugin entry in {path}")
    if imports:
        start = offset(imports)
        for index in range(start, start + import_size, 20):
            name = uint(index + 12)
            if not name:
                break
            dependency = string(name).lower()
            if dependency.startswith(("nxd-", "nxd.", "nxc.", "msvcp", "vcruntime", "libc++", "libstdc++")):
                raise RuntimeError(f"Unexpected dependency {dependency} in {path}")


def verify_exports(core, expected, sdk):
    # Read only the stable prefix of the public C descriptor. Dependency
    # lookup is restricted to the module's directory and System32.
    header = (sdk / "include/nexus/protocol_plugin.h").read_text(encoding="utf-8")
    version = int(re.search(r"(?m)^#define NX_PROTOCOL_ABI (\d+)u", header)[1])
    prefix = ctypes.c_uint32 * 3
    for name in sorted(expected):
        verify_pe(core.with_name(name))
        module = ctypes.CDLL(str(core.with_name(name)), winmode=0x100 | 0x800)
        entry = module.nexus_protocol
        entry.argtypes, entry.restype = [], ctypes.POINTER(prefix)
        result = entry()
        if not result:
            raise RuntimeError(f"Missing C ABI descriptor in {name}")
        abi, size, capabilities = result.contents
        if abi != version or size < ctypes.sizeof(prefix) or not capabilities:
            raise RuntimeError(f"Invalid Windows protocol descriptor in {name}")


def verify_external_path(core, ssh, root, port, quote, password):
    # Use an arbitrary absolute filename. A fallback to the installed SSH DLL
    # cannot satisfy the missing-file check in a fresh process.
    image = root / "中文目录" / "协议-\U0002000b.dll"
    image.parent.mkdir()
    external = root / "external.kdl"
    external.write_text(f'''libraries {{ - "external" path={quote(image)}; }}
inbounds {{ socks5 "local" {{ listen host="127.0.0.1" port={port}; authentication "none"; }} }}
outbounds {{
    direct "direct"
    external "jump" {{
        server host="127.0.0.1" port=9
        options {{
            user "test"
            password-file {quote(password)}
            host-key-sha256 "SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU"
        }}
    }}
}}
routing {{ final "jump"; }}
''', encoding="utf-8")
    command = [core, "check", "--config", external]
    missing = subprocess.run(command, capture_output=True, timeout=12)
    if missing.returncode != 1 or image.name.encode("utf-8") not in missing.stderr:
        raise RuntimeError(f"Missing external Windows DLL was not reported by its UTF-8 name: {missing}")
    shutil.copyfile(ssh, image)
    subprocess.run(command, check=True, timeout=12)


def verify_loader(core, expected, root):
    # Use the same private-file ACL, start notification and shutdown event as
    # the cross-platform training workload. No upstream SSH connection is made.
    sys.path.insert(0, str(SCRIPTS))
    helper = runpy.run_path(str(SCRIPTS / "pgo-train-loopback.py"))
    token = secrets.token_urlsafe(32)
    token_file, password = root / "control.token", root / "ssh.password"
    for path, value in ((token_file, token), (password, secrets.token_urlsafe(24))):
        path.write_text(value, encoding="ascii")
        helper["chmod_0600"](path)
    reserve = helper["reserve_port"]
    port = reserve(socket.SOCK_STREAM, dual=True)
    control = reserve(socket.SOCK_STREAM, exclude=(port,))
    quote = helper["kdl_str"]
    cfg = root / "loopback.kdl"
    cfg.write_text(f'''workers 1
log {{ privacy "verbose"; }}
control http-listen="127.0.0.1:{control}" bearer-token-file={quote(token_file)}
inbounds {{ socks5 "local" {{ listen host="127.0.0.1" port={port}; authentication "none"; }} }}
outbounds {{
    direct "direct"
    outbound "jump" type="ssh" {{
        server host="127.0.0.1" port=9
        user "test"
        password-file {quote(password)}
        host-key-sha256 "SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU"
    }}
}}
routing {{ final "jump"; }}
''', encoding="utf-8")
    with helper["run_nexus"](core, cfg, None):
        client = HTTPConnection("127.0.0.1", control, timeout=5)
        try:
            client.request("GET", "/v1/capabilities", headers={"Authorization": "Bearer " + token})
            response = client.getresponse()
            if response.status != 200:
                raise RuntimeError(f"HTTP capabilities failed with {response.status}")
            rows = json.loads(response.read())["protocols"]
        finally:
            client.close()
        actual = {f'nxd-{row["module"]}.dll': row["state"] for row in rows if "module" in row}
        wanted = {name: "loaded" if name in {"nxd-ssh.dll", "nxd-socks5.dll"} else "present" for name in expected}
        if actual != wanted:
            raise RuntimeError(f"Unexpected Windows protocol discovery or eager loading: {actual}, expected {wanted}")

    verify_external_path(core, core.with_name("nxd-ssh.dll"), root, port, quote, password)

    # Exercise negative cases using an isolated executable, never the package.
    # An unrelated working directory must not supply the missing library.
    isolated = root / core.name
    shutil.copyfile(core, isolated)
    shutil.copyfile(core.with_name("nxd-socks5.dll"), isolated.with_name("nxd-socks5.dll"))
    env = dict(os.environ, LLVM_PROFILE_FILE=str(root / "failure-%p-%m.profraw"))
    for wrong in (False, True):
        if wrong:
            shutil.copyfile(core.with_name("nxd-shadowtls.dll"), root / "nxd-ssh.dll")
        result = subprocess.run([isolated, "run", "--config", cfg], cwd=core.parent, env=env,
                                stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=12)
        errors = result.stdout.decode(errors="replace")
        expected_error = "incompatible protocol module nxd-ssh.dll" if wrong else "nxd-ssh.dll"
        if result.returncode == 0 or expected_error not in errors.lower() or " listening on " in errors:
            raise RuntimeError(f"Expected rejection of {'wrong' if wrong else 'missing'} SSH DLL: {errors}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("core", type=Path)
    parser.add_argument("--desktop", type=Path, help="nxd.exe extracted from the desktop archive")
    args = parser.parse_args()
    core = args.core.resolve(strict=True)
    reference = (ROOT / os.environ.get("NEXUS_WINDOWS_REFERENCE", "")).resolve(strict=True)
    expected = manifest(reference)
    inventory(core, expected)
    if args.desktop:
        desktop = args.desktop.resolve(strict=True)
        compare_packages(core, desktop, expected, reference)
    with tempfile.TemporaryDirectory(prefix="nexus modules ") as tmp:
        root = Path(tmp)
        os.environ["LLVM_PROFILE_FILE"] = str(root / "module-%p-%m.profraw")
        if args.desktop:
            verify_helper(desktop, expected, root)
        verify_exports(core, expected, core.parent if args.desktop else reference)
        verify_loader(core, expected, root)
    print(f"PASS {len(expected)} Windows protocol DLLs, lazy loading and failure handling")


if __name__ == "__main__":
    main()
