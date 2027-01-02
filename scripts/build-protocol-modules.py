#!/usr/bin/env python3
"""Build bundled C++26 module libraries against the public protocol SDK.

plugins.list records one source directory, static feature and optional build
dependencies per line. Runtime dependencies are declared in the C descriptor.
Only the standard library, SDK units and the plugin's own units supply BMIs.
"""
import argparse
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
from graphlib import TopologicalSorter
import os
from pathlib import Path
import re
import shutil
import tempfile

from protocol_toolchain import (DEPENDENCIES, PLATFORMS, PLUGINS, ROOT, Toolchain,
                                argon2_archive, dependency_root, mcpp_inputs)

MODULE_IMPORT = re.compile(r"^\s*(?:export\s+)?import\s+([\w.]+)\s*;", re.M)


def libraries(target, selected):
    result, seen = {}, set()
    for line in (ROOT / "packaging/protocol-modules.list").read_text(encoding="utf-8").splitlines():
        name, *targets = line.split()
        if (not re.fullmatch(r"[a-z0-9]+", name) or name in seen or not targets or
                len(targets) != len(set(targets)) or not set(targets) <= PLATFORMS.keys()):
            raise RuntimeError(f"invalid module declaration: {line}")
        seen.add(name)
        if target in targets and (not selected or name in selected):
            result[name] = PLATFORMS[target].format(name)
    if missing := set(selected) - result.keys():
        raise ValueError(f"no {target} module for {', '.join(sorted(missing))}")
    if not result:
        raise RuntimeError("empty protocol module manifest")
    return result


def plugins(manifest, names):
    result = {}
    for line in manifest.read_text(encoding="utf-8").splitlines():
        folder, _, *deps = line.split()
        if not re.fullmatch(r"(proxy|vpn|service|transport)/[a-z0-9]+", folder):
            raise ValueError(f"invalid plugin directory: {folder}")
        name = Path(folder).name
        if name not in names:
            continue
        if name in result or len(deps) != len(set(deps)):
            raise ValueError(f"duplicate declaration for {name}")
        for dep in deps:
            if dep not in DEPENDENCIES and not re.fullmatch(r"plugin\.sdk\.\w+", dep):
                raise ValueError(f"{name}: unknown dependency {dep}")
        result[name] = folder, deps
    if missing := names.keys() - result.keys():
        raise ValueError(f"missing plugin declarations: {', '.join(sorted(missing))}")
    return result


def dependencies(toolchain, declarations, overrides):
    needed = {dep for _, deps in declarations.values() for dep in deps if dep in DEPENDENCIES}
    roots = {}
    for option in overrides:
        name, _, path = option.partition("=")
        if name not in needed or not path or name in roots:
            raise ValueError(f"unexpected --dependency {option}")
        roots[name] = Path(path).resolve(strict=True)
    for name in sorted(needed):
        root = roots.get(name) or dependency_root(name, toolchain.target, toolchain.includes)
        if not (root / "include").is_dir():
            raise ValueError(f"{name}: expected an include directory under {root}")
        roots[name] = root
    return roots


def sdk_sources(toolchain, include, declarations):
    local = toolchain.stage / "sdk"
    directory = local / "nexus"
    directory.mkdir(parents=True)
    for pattern in ("protocol_*.h", "protocol_*.hpp"):
        for header in (include / "nexus").glob(pattern):
            shutil.copyfile(header, directory / header.name)
    if not (directory / "protocol_plugin.h").is_file():
        raise RuntimeError(f"missing public SDK in {include}")
    modules = {}
    for name in sorted({dep for _, deps in declarations.values() for dep in deps if dep.startswith("plugin.sdk.")}):
        filename = name.removeprefix("plugin.sdk.") + ".cppm"
        source = directory / filename
        shutil.copyfile(include / "nexus" / filename, source)
        modules[name] = source
    return local, modules


def units(folder, directory, name):
    # Stage only private fragments and the declared module units. A relative
    # include cannot accidentally pick up a file from a neighboring host tree.
    directory.mkdir()
    for fragment in folder.glob("*.inc"):
        shutil.copyfile(fragment, directory / fragment.name)
    prefix = f"plugin.{name}"
    sources = {}
    for path in [folder / "plugin.cppm", *sorted(folder.glob("plugin_*.cppm")), *sorted(folder.glob("plugin_*.cpp"))]:
        source = directory / path.name
        shutil.copyfile(path, source)
        content = source.read_text(encoding="utf-8")
        interface = path.suffix == ".cppm"
        keyword = r"export\s+module" if interface else r"module"
        declaration = re.search(r"^\s*" + keyword + r"\s+([\w.]+)\s*;", content, re.M)
        if not declaration:
            raise ValueError(f"{path}: missing module declaration")
        module = declaration[1]
        if (module != prefix and not module.startswith(prefix + ".")) or (path.name == "plugin.cppm" and module != prefix):
            raise ValueError(f"{path}: invalid plugin module {module}")
        imports = set(MODULE_IMPORT.findall(content))
        key = module if interface else path.name
        if key in sources:
            raise ValueError(f"{path}: duplicate unit {key}")
        if not interface:
            imports.add(module)
        sources[key] = source, imports
    return sources


def build(toolchain, names, declarations, args):
    limit = os.environ.get("MCPP_JOBS")
    jobs = max(1, int(limit)) if limit and limit != "auto" else min(16, os.cpu_count() or 1)
    external = dependencies(toolchain, declarations, args.dependency)
    local, modules = sdk_sources(toolchain, args.include, declarations)
    common = ["-I", local, f"-fmodule-file=std={toolchain.stage / 'std.pcm'}"]
    order = TopologicalSorter()
    tasks = {"std": (toolchain.standard_library,)}
    order.add("std")
    sdk_imports = {}
    for dep, source in modules.items():
        imports = set(MODULE_IMPORT.findall(source.read_text(encoding="utf-8"))) - {"std"}
        if missing := imports - modules.keys():
            raise ValueError(f"{source.name}: undeclared import {', '.join(sorted(missing))}")
        sdk_imports[dep] = imports
        flags = [*common, f"-fprebuilt-module-path={local}"]
        tasks[dep] = toolchain.interface, source, dep, local, flags
        order.add(dep, "std", *sorted(imports))
    archives = {}
    if "argon2" in external:
        archives["argon2"] = argon2_archive(toolchain, external["argon2"], order, tasks)
    for name, (folder, deps) in declarations.items():
        directory = toolchain.stage / name
        flags = [*common, f"-fprebuilt-module-path={directory}"]
        objects = [toolchain.stage / "std.o"]
        libs = []
        public = {"std"}
        for dep in deps:
            if dep in modules:
                public.add(dep)
                flags.append(f"-fmodule-file={dep}={local / (dep + '.pcm')}")
                objects.append(local / (dep + ".o"))
            else:
                flags += ["-I", external[dep] / "include"]
                if dep in archives:
                    libs.append(archives[dep])
        for dep in public - {"std"}:
            if missing := sdk_imports[dep] - public:
                raise ValueError(f"{name}: missing SDK dependencies {', '.join(sorted(missing))}")
        sources = units(args.source_root / folder, directory, name)
        for key, (source, imports) in sources.items():
            if missing := imports - public - sources.keys():
                raise ValueError(f"{source.name} ({name}): undeclared import {', '.join(sorted(missing))}")
            obj = directory / (key + ".o")
            objects.append(obj)
            if source.suffix == ".cppm":
                tasks[name, key] = toolchain.interface, source, key, directory, flags
            else:
                tasks[name, key] = toolchain.run, *toolchain.common, *toolchain.cpp, *flags, "-c", source, "-o", obj
            order.add((name, key), *sorted(public), *((name, dep) for dep in sorted(imports - public)))
        tasks[name, None] = toolchain.shared_library, names[name], [*objects, *libs]
        order.add((name, None), *((name, key) for key in sources), *(dep for dep in deps if dep in archives))

    # A single job budget covers all plugins, including multi-unit builds and
    # links. Independent branches of a large plugin can progress concurrently.
    order.prepare()
    pool = ThreadPoolExecutor(max_workers=jobs)
    try:
        running = {}
        while order.is_active():
            for key in order.get_ready():
                function, *arguments = tasks[key]
                running[pool.submit(function, *arguments)] = key
            done, _ = wait(running, return_when=FIRST_COMPLETED)
            for future in done:
                future.result()
                order.done(running.pop(future))
    finally:
        pool.shutdown(cancel_futures=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--platform", choices=PLATFORMS, default="linux")
    selector = parser.add_mutually_exclusive_group(required=True)
    selector.add_argument("--mcpp-result", type=Path)
    selector.add_argument("--clang", help="standalone LLVM clang++ driver with lld")
    selector.add_argument("--list", action="store_true", help="print library names without compiling")
    parser.add_argument("--std-module", type=Path, help="override the toolchain std.cppm or MSVC std.ixx")
    parser.add_argument("--include", type=Path, default=ROOT / "include", help="public SDK include directory")
    parser.add_argument("--source-root", type=Path, default=PLUGINS, help="plugin source tree (defaults to plugins/)")
    parser.add_argument("--manifest", type=Path, help="build declarations (defaults to plugins.list)")
    parser.add_argument("--module", action="append", default=[], help="select one plugin, repeatable")
    parser.add_argument("--dependency", action="append", default=[], metavar="NAME=PATH",
                        help="third-party source root, including any pinned patches")
    parser.add_argument("--out-dir", type=Path)
    args = parser.parse_args()
    names = libraries(args.platform, args.module)
    if args.list:
        print(*names.values(), sep="\n")
        return
    if not args.out_dir:
        parser.error("--out-dir is required when compiling")
    manifest = args.manifest or args.source_root / "plugins.list"
    if not args.manifest and not manifest.is_file():
        manifest = PLUGINS / "plugins.list"
    declarations = plugins(manifest, names)
    out = args.out_dir.resolve()
    out.mkdir(parents=True, exist_ok=True)
    cxx, includes = (args.clang, []) if args.clang else mcpp_inputs(args.mcpp_result, args.platform)
    std = args.std_module.resolve() if args.std_module else None
    with tempfile.TemporaryDirectory(dir=out) as staging:
        build(Toolchain(cxx, args.platform, Path(staging), std, includes), names, declarations, args)
        # Replacing a completed file cannot truncate a mapped DSO. Publish
        # only after the entire selected set has linked successfully.
        for filename in names.values():
            (Path(staging) / filename).replace(out / filename)


if __name__ == "__main__":
    main()
