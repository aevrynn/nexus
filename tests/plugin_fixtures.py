"""Build independent C++26 protocol fixtures using only the public SDK."""
from pathlib import Path
import os
import re
import sys
import tempfile
import tomllib

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "tests/fixtures"
sys.path.insert(0, str(ROOT / "scripts"))
from protocol_toolchain import HOME, Toolchain


def fixture_compiler():
    if clang := os.environ.get("NEXUS_PLUGIN_CLANG"):
        return Path(clang)
    manifest = ROOT / "mcpp/linux-glibc/mcpp.toml"
    compiler = tomllib.loads(manifest.read_text(encoding="utf-8"))["toolchain"]["default"]
    version = compiler.removeprefix("llvm@")
    return HOME / "registry/data/xpkgs/xim-x-llvm" / version / "bin/clang++"


class FixtureBuilder:
    """One serial compiler and standard library per test's temporary root.

    imports lists additional module interface sources in dependency order.
    A source can be an absolute path or a filename under tests/fixtures.
    """
    def __init__(self, root, include=ROOT / "include", *, clang=None, std_module=None):
        self.include = Path(include).resolve(strict=True)
        stage = Path(tempfile.mkdtemp(prefix="cpp26-", dir=root)).resolve()
        self.toolchain = Toolchain(clang or fixture_compiler(), "linux", stage,
                                   Path(std_module).resolve(strict=True) if std_module else None, [])
        self.units = {}
        self.std = None

    def __call__(self, output, *flags, source=None, imports=()):
        if source is None:
            source = "protocol_plugin.cppm"
            imports = ("protocol_endpoint.cppm",)
        target = Path(output).absolute()
        toolchain = self.toolchain
        if not self.std:
            self.std = toolchain.standard_library()
        pcm, obj = self.std
        objects = [obj]
        options = ["-I", self.include, f"-fmodule-file=std={pcm}", *flags]
        for unit in (*imports, source):
            path = (FIXTURES / unit).resolve(strict=True)
            text = path.read_text(encoding="utf-8")
            declaration = re.search(r"^\s*export\s+module\s+([\w.]+)\s*;", text, re.MULTILINE)
            if path.suffix != ".cppm" or not declaration:
                raise ValueError(f"expected a C++26 named module interface in {path}")
            name = declaration[1]
            key = (path, text, tuple(options))
            if key not in self.units:
                directory = Path(tempfile.mkdtemp(prefix="unit-", dir=toolchain.stage))
                self.units[key] = toolchain.interface(path, name, directory, options)
            pcm, obj = self.units[key]
            options.append(f"-fmodule-file={name}={pcm}")
            objects.append(obj)
        toolchain.shared_library(target.name, objects)
        (toolchain.stage / target.name).replace(target)
        return target
