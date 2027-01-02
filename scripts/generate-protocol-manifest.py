#!/usr/bin/env python3
"""Regenerate the checked-in protocol tables, or use --check to report drift.

Only maintainers need the source declaration. Independent builds, static
builds and installation tools continue reading their native file formats.
"""
import argparse
from itertools import combinations
import json
import re
import textwrap
import tomllib

from protocol_toolchain import DEPENDENCIES, PLATFORMS, PLUGINS, ROOT

HOST = ROOT / "src/protocols"
EDITOR = ROOT / "tools/plugin-sdk/editor.js"
ANDROID_WORKSPACE = ROOT / "android/core-bridge/src/main/kotlin/org/nexus/android/bridge/workspace"
ROLES = ("inbound", "outbound", "endpoint", "service", "transport")
NOTICE = "// Generated from plugins/plugins.toml by scripts/generate-protocol-manifest.py."


def read(path):
    with path.open("rb") as file:
        return tomllib.load(file)


def fields(table, required, optional=()):
    if not isinstance(table, dict) or not set(required) <= table.keys() <= set(required) | set(optional):
        raise ValueError(f"expected {required} with optional {optional}, found {table!r}")


def names(values, *, allow_empty=False):
    if (not isinstance(values, list) or not (values or allow_empty) or
            any(not isinstance(v, str) or not re.fullmatch(r"[a-z][a-z0-9-]{0,254}", v) for v in values) or
            len(set(values)) != len(values)):
        raise ValueError(f"invalid or duplicate name in {values!r}")
    return values


def macro(feature):
    return "MCPP_FEATURE_" + feature.upper().replace("-", "_")


def role_cases(gates):
    """Match the largest enabled set first.

    A client feature can supply the outbound role alone. A full feature
    often enables both directions, whereas MASQUE gates them independently.
    """
    for count in range(len(gates), 0, -1):
        for active in combinations(gates, count):
            # Earlier branches already handle extra roles. Remove features
            # which would enable one, then skip impossible combinations.
            extra = set().union(*(gates[r] for r in gates if r not in active))
            clauses = dict.fromkeys(gates[role] - extra for role in active)
            if not all(clauses):
                continue
            clauses = [c for c in clauses if not any(d < c for d in clauses)]
            terms = []
            for clause in clauses:
                expr = " || ".join(f"defined({macro(name)})" for name in sorted(clause))
                terms.append(f"({expr})" if len(clause) > 1 and len(clauses) > 1 else expr)
            yield " && ".join(terms), active


def mask(roles):
    return " | ".join(f"NX_{role.upper()}" for role in roles)


def catalog(types):
    rows, labels = [], {}
    for module, name, selector, gates in types:
        for index, (condition, active) in enumerate(role_cases(gates)):
            labels[mask(active)] = json.dumps(",".join(map(json.dumps, active)))
            suffix = f', "{selector}"' if selector else ""
            rows.append(("#elif " if index else "#if ") + condition)
            rows.append(f'        {{"{name}", "{module}", {mask(active)}{suffix}}},')
        rows.append("#endif")
    cases = [f"        case {key}: return {value};" for key, value in labels.items()]
    return "\n".join([
        NOTICE,
        "    inline auto Role::labels() const noexcept -> std::string_view {",
        "        switch (roles) {", *cases, "        default: std::unreachable();", "        }", "    }",
        "    inline constexpr Role catalog[] = {", *rows, "        {}", "    };", "",
    ])


def strings(items, indent):
    return textwrap.fill(", ".join(map(json.dumps, items)), width=108, initial_indent=indent,
                         subsequent_indent=indent, break_long_words=False, break_on_hyphens=False)


def config_types(groups, host):
    arrays = {f"{role}_types": values for role, values in groups.items()}
    arrays.update(reserved_names=host["reserved"], reserved_prefixes=host["prefixes"])
    lines = [NOTICE]
    for name, values in arrays.items():
        lines += [f"        static constexpr std::array<std::string_view, {len(values)}> {name}{{",
                  strings(values, "            "), "        };"]
    return "\n".join(lines) + "\n"


def editor(names, prefixes):
    # Keep editor.js self-contained for file:// and Node consumers.
    text = EDITOR.read_text(encoding="utf-8")
    begin, end = "// BEGIN generated library names\n", "// END generated library names\n"
    if text.count(begin) != 1 or text.count(end) != 1 or text.index(begin) >= text.index(end):
        raise ValueError(f"missing or ambiguous generated region in {EDITOR}")
    return "\n".join([
        text.partition(begin)[0] + begin + NOTICE,
        "const reservedNames = new Set([", strings(sorted(names), "    "), "]);",
        f"const reservedPrefixes = {json.dumps(prefixes)};",
        end + text.partition(end)[2],
    ])


def generate():
    manifest = read(PLUGINS / "plugins.toml")
    fields(manifest, ("host", "module"))
    host, modules = manifest["host"], manifest["module"]
    fields(host, (*ROLES, "reserved", "prefixes"))
    groups = {role: names(host[role], allow_empty=True) for role in ROLES}
    prefixes = tuple(names(host["prefixes"]))
    reserved = set(names(host["reserved"]))
    builtin = set().union(*groups.values())
    if reserved & builtin or any(name.startswith(prefixes) for name in builtin):
        raise ValueError("host type conflicts with a reserved library name")
    if not isinstance(modules, dict) or not modules:
        raise ValueError("expected at least one module")
    static_features = read(HOST / "mcpp.toml")["features"]
    app_features = read(ROOT / "mcpp.toml")["features"]
    sources, platforms, adapters, types = {}, {}, {}, []
    published_types = set()
    for module, entry in modules.items():
        required = ("family", "feature", "platforms", "type")
        if module == "tailscale":
            required += ("default_control_url",)
        fields(entry, required, ("dependencies",))
        if not re.fullmatch("[a-z][a-z0-9]{0,254}", module) or entry["family"] not in ("proxy", "vpn", "service", "transport"):
            raise ValueError(f"invalid module directory for {module}")
        path = entry["family"] + "/" + module
        if not (PLUGINS / path / "plugin.cppm").is_file():
            raise ValueError(f"missing entry module in {path}")
        feature = names([entry["feature"]])[0]
        if feature not in static_features:
            raise ValueError(f"{module}: unknown static feature {feature}")
        targets = names(entry["platforms"])
        if unknown := set(targets) - PLATFORMS.keys():
            raise ValueError(f"{module}: unknown platforms {sorted(unknown)}")
        deps = entry.get("dependencies", [])
        if not isinstance(deps, list) or not all(isinstance(d, str) for d in deps) or len(set(deps)) != len(deps):
            raise ValueError(f"{module}: invalid or duplicate dependencies")
        for dep in deps:
            if dep in DEPENDENCIES:
                continue
            sdk = re.fullmatch(r"plugin\.sdk\.([a-zA-Z_]\w*)", dep)
            if not sdk or not (ROOT / "include/nexus" / (sdk[1] + ".cppm")).is_file():
                raise ValueError(f"{module}: unknown dependency {dep}")
        sources[module] = " ".join([path, feature, *deps])
        platforms[module] = " ".join([module, *targets])
        adapters[module] = f"#ifdef {macro(feature)}\nNX_MODULE({module})\n#endif"

        selectors = set()
        if not isinstance(entry["type"], dict) or not entry["type"]:
            raise ValueError(f"{module}: missing protocol types")
        for name, spec in entry["type"].items():
            names([name])
            fields(spec, (), (*ROLES, "selector", "implicit"))
            # The same KDL type can have a host listener and a module
            # outbound until both directions move to a single descriptor.
            if (name in reserved or name in published_types or name.startswith(prefixes) or
                    any(name in groups[role] for role in ROLES if role in spec)):
                raise ValueError(f"{module}: duplicate or reserved protocol type {name}")
            published_types.add(name)
            selector = spec.get("selector")
            if "selector" in spec:
                if (not isinstance(selector, str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,255}", selector)
                        or selector in selectors):
                    raise ValueError(f"{module}: duplicate or invalid selector {selector!r}")
                selectors.add(selector)
            gates = {}
            implicit = set(names(spec.get("implicit", []), allow_empty=True))
            for role in ROLES:
                if role not in spec:
                    continue
                values = spec[role]
                gates[role] = frozenset(names([values] if isinstance(values, str) else values))
                if missing := gates[role] - app_features.keys():
                    raise ValueError(f"{name}: unknown {role} features {sorted(missing)}")
                if role not in implicit:
                    groups[role].append(name)
            # A library alias can select a service and its other roles
            # independently without reserving a native KDL spelling.
            alias_service = entry["family"] == "service" and "service" in gates and implicit == gates.keys()
            if not alias_service and not implicit < gates.keys():
                raise ValueError(f"{name}: expected an explicit role or an alias-only service")
            types.append((module, name, selector, gates))

    def ordered(rows):
        return "".join(rows[key] + "\n" for key in sorted(rows))

    # Emit the authority only for its consumers. The host can load another
    # mesh implementation and never supplies a control URL on its behalf.
    control = modules["tailscale"]["default_control_url"]
    if not isinstance(control, str) or not re.fullmatch(r"https://[A-Za-z0-9.-]+", control):
        raise ValueError("invalid default Tailscale control URL")
    return {
        PLUGINS / "vpn/tailscale/control_defaults.inc":
            f'{NOTICE}\n    inline constexpr std::string_view default_control_url = "{control}";\n',
        ANDROID_WORKSPACE / "TailscaleDefaults.kt":
            f'{NOTICE}\npackage org.nexus.android.bridge.workspace\n\nconst val TAILSCALE_CONTROL_URL = "{control}"\n',
        PLUGINS / "plugins.list": ordered(sources),
        ROOT / "packaging/protocol-modules.list": ordered(platforms),
        HOST / "module_adapters.inc": NOTICE + "\n" + ordered(adapters),
        ROOT / "src/app/runtime/protocol_catalog.inc": catalog(types),
        ROOT / "src/app/config/protocol_types.inc": config_types(groups, host),
        # Match the parser's native syntax exactly. A module with only
        # implicit roles can use its own ID as a declared library alias.
        EDITOR: editor(set(host["reserved"]).union(*groups.values()), prefixes),
    }


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--check", action="store_true", help="report stale tables without updating them")
    args = cli.parse_args()
    try:
        updates = {path: text for path, text in generate().items()
                   if not path.is_file() or path.read_text(encoding="utf-8") != text}
        if args.check and updates:
            stale = ", ".join(str(path.relative_to(ROOT)) for path in updates)
            cli.error(f"stale files: {stale}. Run python3 scripts/generate-protocol-manifest.py")
        for path, text in updates.items():
            path.write_text(text, encoding="utf-8", newline="\n")
    except (OSError, ValueError) as error:
        cli.error(str(error))


if __name__ == "__main__":
    main()
