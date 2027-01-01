"""Platform inputs for independent Clang protocol builds.

All plugins share one freshly compiled std module. Each private BMI directory,
runtime, third-party archive and export list is independent of the host.
"""
import json
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess
import tomllib

ROOT = Path(__file__).resolve().parents[1]
PLUGINS = ROOT / "plugins"
PLATFORMS = {"linux": "nxd-{}.so", "android": "libnxd-{}.so", "windows": "nxd-{}.dll"}
DEPENDENCIES = {"boringssl-crypto", "argon2", "beman-inplace-vector"}
PACKAGES = {"linux": "linux-glibc", "android": "android-arm64", "windows": "windows-x64"}
HOME = Path(os.environ.get("MCPP_HOME") or Path.home() / ".mcpp")


def check_host_unit(unit):
    """Check the distribution host before building its separate libraries."""
    source = unit["file"].replace("\\", "/")
    args = unit["arguments"]
    # Check both the standalone tree and stale inputs under the protocols
    # package. The host's relay/plugin adapters also use plugin_*.cpp.
    if re.search(r"(?:^|/)(?:plugins|src/protocols|mcpplibs\.protocols)/(?:proxy|vpn|service)/"
                 r"[^/]+/plugin(?:_\w+)?(?:\.private)?\.cppm?$", source):
        raise RuntimeError(f"protocol implementation in dynamic host: {source}")
    if any(arg.startswith(("-fmodule-file=plugin.", "-DNEXUS_STATIC_PLUGIN", "/DNEXUS_STATIC_PLUGIN"))
           or arg.partition("=")[0] == "NEXUS_STATIC_PLUGIN" for arg in args):
        raise RuntimeError(f"static plugin dependency in dynamic host: {source}")
    if source.endswith("/module_loader.cppm") and not any(
            arg.partition("=")[0] in ("-DMCPP_FEATURE_PROTOCOL_MODULES", "/DMCPP_FEATURE_PROTOCOL_MODULES",
                                      "MCPP_FEATURE_PROTOCOL_MODULES") for arg in args):
        raise RuntimeError(f"dynamic loading disabled in protocol host: {source}")


def mcpp_inputs(record, target):
    last = json.loads(record.read_text(encoding="utf-8"))["data"]
    if last["status"] != "ok":
        raise RuntimeError("no successful mcpp build")
    result = json.loads(Path(last["result"]).read_text(encoding="utf-8"))["data"]
    hosts = {"nxd", "nxc"} if target == "linux" else {"nxd"}
    if not any(item["name"] in hosts and item["kind"] == "bin" for item in result["artifacts"]):
        raise RuntimeError("no protocol host in the mcpp build")
    database = result.get("compileDatabase")
    cxx = None
    includes = set()
    if database:
        for unit in json.loads(Path(database).read_text(encoding="utf-8")):
            check_host_unit(unit)
            args = unit["arguments"]
            # A workspace can redirect the package cache. Retain include
            # directory names as lookup hints only. Nothing from this command
            # line is forwarded to the module compiler.
            for index, word in enumerate(args):
                if word in ("-I", "-isystem", "-imsvc", "/I"):
                    includes.add(args[index + 1])
                elif word.startswith(("-I", "/I")):
                    includes.add(word[2:])
                elif word.startswith("-isystem"):
                    includes.add(word[len("-isystem"):])
            if cxx or Path(args[0]).stem not in ("clang++", "clang-cl"):
                continue
            if target == "linux" and (result["configuration"]["profile"] != "release" or
                                      not {"-O3", "-flto", "-DNDEBUG"}.issubset(args)):
                raise RuntimeError("expected -O3 Full LTO in the Linux release build")
            cxx = Path(args[0]).with_name("clang++.exe" if target == "windows" else "clang++")
    if not cxx and target == "windows":
        # Some Windows plans omit the compile database. Match the pinned
        # compiler in the mcpp registry, even when PATH has a different LLVM.
        manifest = ROOT / "mcpp/windows-x64/mcpp.toml"
        spec = tomllib.loads(manifest.read_text(encoding="utf-8"))["toolchain"]["default"]
        cxx = HOME / "registry/data/xpkgs/xim-x-llvm" / spec.split("@")[1] / "bin/clang++.exe"
    if not cxx:
        raise RuntimeError("missing mcpp C++ compiler")
    return cxx, [Path(directory) for directory in sorted(includes) if Path(directory).is_absolute()]


def driver(path, target):
    found = shutil.which(str(path))
    if not found:
        raise RuntimeError(f"LLVM driver not found: {path}")
    # Do not resolve the clang++ symlink. Clang selects the C++ driver by argv[0].
    cxx = Path(found).absolute()
    if cxx.stem in ("clang", "clang-cl"):
        cxx = cxx.with_name("clang++.exe" if target == "windows" else "clang++")
    return cxx


class Toolchain:
    def __init__(self, cxx, target, stage, std_module, includes):
        self.target = target
        self.cxx = driver(cxx, target)
        self.stage = stage
        self.includes = includes
        # Preserve the VS developer prompt (INCLUDE, LIB, PATH), but don't let
        # the caller inject a host header or link input into a plugin build.
        self.environment = os.environ.copy()
        for key in ("CPATH", "CPLUS_INCLUDE_PATH", "C_INCLUDE_PATH", "LIBRARY_PATH",
                    "COMPILER_PATH", "CCC_OVERRIDE_OPTIONS", "CL", "_CL_", "LINK"):
            self.environment.pop(key, None)
        llvm = self.cxx.parent.parent
        self.std = std_module or llvm / "share/libc++/v1/std.cppm"
        self.common = ["--no-default-config", "-O3" if target == "linux" else "-Oz", "-flto",
                       "-fvisibility=hidden", "-ffunction-sections", "-fdata-sections",
                       "-fstack-protector-all", "-DNDEBUG", f"-ffile-prefix-map={stage}=."]
        self.cpp = ["-std=c++26", "-fvisibility-inlines-hidden"]
        self.link = ["--no-default-config", "-shared", "-flto", "-fuse-ld=lld",
                     "-O3" if target == "linux" else "-Oz"]
        self.libs = []
        if target == "windows":
            if not std_module:
                tools = os.environ.get("VCToolsInstallDir")
                if not tools:
                    raise RuntimeError("use a VS x64 developer prompt or provide --std-module <std.ixx>")
                self.std = Path(tools) / "modules/std.ixx"
            flags = ["--target=x86_64-pc-windows-msvc", "-fms-runtime-lib=static"]
            self.common += flags
            self.cpp += ["-fno-modules-reduced-bmi", "-DNOMINMAX", "-D_WIN32_WINNT=0x0A00"]
            self.link += [*flags, "-Wl,/opt:ref,/opt:icf,/noimplib,/include:nexus_protocol"]
        else:
            exports = stage / "exports.map"
            exports.write_text("{ global: nexus_protocol; local: *; };\n", encoding="ascii")
            self.common += ["-fPIC"]
            self.cpp += ["-D_LIBCPP_ABI_ENABLE_UNIQUE_PTR_TRIVIAL_ABI"]
            self.link += [f"--ld-path={llvm / 'bin/ld.lld'}",
                          "-Wl,--gc-sections,--icf=safe,-z,defs,-z,relro,-z,now,-z,noexecstack",
                          "-Wl,--exclude-libs,ALL,--no-undefined-version", "-s",
                          "-Xlinker", f"--version-script={exports}"]
            if target == "android":
                flags = ["--target=aarch64-linux-android29", f"--sysroot={llvm / 'sysroot'}"]
                self.common += flags
                self.cpp += ["-nostdinc++", "-isystem", llvm / "sysroot/usr/include/c++/v1"]
                self.link += [*flags, "-stdlib=libc++", "-static-libstdc++", "-Wl,-z,max-page-size=16384"]
            else:
                triple = f"{platform.machine()}-unknown-linux-gnu"
                runtime = llvm / "lib" / triple
                self.common += ["-fmerge-all-constants", "-pthread"]
                self.cpp += ["-nostdinc++", "-isystem", llvm / "include" / triple / "c++/v1",
                             "-isystem", llvm / "include/c++/v1"]
                self.link += ["--rtlib=compiler-rt", "--unwindlib=none", "-nostdlib++", "-pthread",
                              "-Wl,--lto-O3,--lto-CGO3,-z,pack-relative-relocs,-mllvm,-enable-merge-functions"]
                self.libs += [runtime / name for name in ("libc++.a", "libc++abi.a", "libunwind.a")]
                self.libs += ["-lm", "-ldl"]
        if not self.std.is_file():
            raise RuntimeError(f"standard library module not found: {self.std} (use --std-module)")

    def run(self, *args):
        subprocess.run([self.cxx, *args], cwd=self.stage, env=self.environment, check=True)

    def interface(self, source, name, directory, flags):
        pcm = directory / f"{name}.pcm"
        obj = directory / f"{name}.o"
        self.run(*self.common, *self.cpp, *flags, "-x", "c++-module", "-c", source,
                 f"-fmodule-output={pcm}", "-o", obj)
        return pcm, obj

    def standard_library(self):
        flags = ["-isystem", self.std.parent, "-Wno-reserved-module-identifier"]
        if self.target == "android":
            # Bionic's default static inline ctype functions have internal
            # linkage, which std.cppm cannot export. Match mcpp's NDK row.
            flags.append("-D__BIONIC_CTYPE_INLINE=")
        return self.interface(self.std, "std", self.stage, flags)

    def shared_library(self, filename, objects):
        soname = [] if self.target == "windows" else [f"-Wl,-soname,{filename}"]
        self.run(*self.link, *soname, *objects, *self.libs, "-o", self.stage / filename)


def dependency_root(name, target, includes=()):
    # The lock also identifies the *patched* source tree. Never fall back to
    # the pristine BoringSSL archive or to headers under /usr/include.
    pkg = ROOT / "mcpp" / PACKAGES[target]
    lock = pkg / "mcpp.lock"
    if not lock.is_file():
        lock = ROOT / "mcpp.lock"
    packages = tomllib.loads(lock.read_text(encoding="utf-8"))["package"]
    info, = (value for key, value in packages.items() if key.split("+")[0] == name)
    namespace, version = info["namespace"], info["version"]
    if variant := info.get("variant"):
        identity = Path(f"{namespace}.{name}") / f"{version}+p{variant[:12]}"
        parents = [HOME / "cache/src" / identity]
    else:
        identity = Path(f"{namespace}-x-{name}") / version
        parents = [root / ".mcpp/.xlings/data/xpkgs" / identity for root in (pkg, ROOT)]
    for header in includes:
        if header.name == "include" and header.parent.parent.match(str(identity)) and header.is_dir():
            return header.parent
    for directory in parents:
        for header in directory.glob("*/include"):
            return header.parent
    raise RuntimeError(f"missing pinned {name} sources, use --dependency {name}=PATH")


def upstream_archive(toolchain, name, root, order, tasks):
    """Add a pinned source-only package to the independent build graph."""
    if name not in ("boringssl-crypto", "argon2"):
        raise ValueError(f"unsupported plugin dependency {name}")
    recipe = ROOT / "3rdparty/mcpp-index/pkgs" / name[0] / (name + ".lua")
    settings = recipe.read_text(encoding="utf-8").split("mcpp = {", 1)[1]

    # These descriptors contain literal lists. In particular take *all* the
    # Argon2 symbol renames and all preprocessor-guarded assembly sources.
    def words(key, block=settings):
        match = re.search(r"\b" + key + r"\s*=\s*\{([^{}]*)\}", block)
        return re.findall(r'"([^"]+)"', match[1]) if match else []

    files = [root / item.removeprefix("*/") for item in words("sources")]
    if not files or not words("defines"):
        raise RuntimeError(f"missing source or define list in {recipe}")
    flags = [*toolchain.common, *(f"-D{word}" for word in words("defines"))]
    for item in words("include_dirs"):
        flags += ["-I", root / item.removeprefix("*/")]
    windows = settings.split("windows = {", 1)[1] if toolchain.target == "windows" else ""
    build = toolchain.stage / name
    build.mkdir()
    flags += [f"-ffile-prefix-map={root}=."]
    cpp = [*toolchain.cpp, *words("cxxflags"), *words("cxxflags", windows)]
    c = words("cflags", windows)
    if windows and name == "argon2":
        # Under _MSC_VER the reference header defaults to dllexport.
        # Use its Clang visibility annotations for this private archive.
        c.append("-DA2_VISCTL")
    if "-DOPENSSL_NO_ASM" in c:
        files = [source for source in files if source.suffix != ".S"]

    objects = []
    for index, source in enumerate(files):
        obj = build / f"{index}.o"
        if source.suffix == ".S":
            options = ["-x", "assembler-with-cpp", "-Wno-unused-command-line-argument", *c]
        elif source.suffix == ".c":
            options = ["-x", "c", "-std=gnu11", *c]
        else:
            options = cpp
        tasks[obj] = toolchain.run, *flags, *options, "-c", source, "-o", obj
        order.add(obj)
        objects.append(obj)

    archive = build / f"lib{name}.a"
    ar = toolchain.cxx.with_name("llvm-ar.exe" if windows else "llvm-ar")

    def pack():
        # Short names avoid Windows' command-line size limit.
        subprocess.run([ar, "rcs", archive, *(obj.name for obj in objects)],
                       cwd=build, env=toolchain.environment, check=True)

    tasks[name] = (pack,)
    order.add(name, *objects)
    return archive
