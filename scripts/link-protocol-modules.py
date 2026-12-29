#!/usr/bin/env python3
"""Link matching optional protocol modules from the same LLVM objects as the host."""
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor
import argparse
import hashlib
import json
import os
import re
import shlex
import subprocess
import tempfile


def symbols(nm, objects, *flags):
    output = subprocess.check_output([nm, "--format=just-symbols", *flags, *objects], text=True)
    return {s for s in output.splitlines() if s and not s.endswith(":")}


def link(record, program, output, profile):
    last = json.loads(record.read_text())["data"]
    if last["status"] != "ok":
        raise RuntimeError("no successful build to link")
    result = Path(last["result"])
    data = json.loads(result.read_text())["data"]
    if data["configuration"]["profile"] != profile:
        raise RuntimeError(f"expected mcpp profile {profile}, another build replaced the link plan")
    if not any(item["name"] == program and item["kind"] == "bin" for item in data["artifacts"]):
        raise RuntimeError("executable missing from the selected mcpp build")
    os.chdir(data["configuration"]["outputDir"])
    plan = result.with_name("build.ninja").read_text()
    cxx = Path(re.search(r"^cxx\s+= (.+)", plan, re.M)[1])
    nm = cxx.with_name("llvm-nm")
    match = re.search(rf"^build bin/{program} : cxx_link (.+)\n  unit_ldflags = (.*)", plan, re.M)
    if not match:
        raise RuntimeError("missing mcpp executable link plan")
    args = shlex.split(re.search(r"^ldflags\s+= (.+)", plan, re.M)[1]) + shlex.split(match[2])
    args = [a for a in args if not a.startswith("-Wl,-rpath,")]
    # The module objects already come from the same C/C++ build. Carry the
    # host's Full LTO level through each separate shared-library link too.
    lto = [arg for arg in args if arg == "-flto" or arg.startswith(("-Wl,--lto-O", "-Wl,--lto-CGO"))]
    marker_flags = []
    if profile == "release":
        if not {"-flto", "-Wl,--lto-O3", "-Wl,--lto-CGO3"}.issubset(lto):
            raise RuntimeError("release requires Full LTO at optimization level 3")
        for name in ("cflags", "cxxflags"):
            flags = shlex.split(re.search(rf"^{name}\s+= (.+)", plan, re.M)[1])
            if not {"-O3", "-flto", "-DNDEBUG"}.issubset(flags):
                raise RuntimeError(f"unexpected release {name} in mcpp build plan")
        marker_flags = ["-O3", "-flto", "-DNDEBUG"]
    entry_points = {
        "snell": ("nx_snell", "nx_snell_inbound", "nx_snell_registry"),
        "ssh": ("nx_ssh",),
        "anytls": ("nx_anytls",),
        "trojan": ("nexus_protocol",),
        "shadowsocks": ("nx_shadowsocks",),
        "vless": ("nx_vless", "nx_vless_cache", "nx_vless_xhttp"),
        "tuic": ("nx_tuic",),
        "hysteria2": ("nx_hysteria2",),
        "naive": ("nx_naive",),
        "masque": ("nx_masque",),
        "wireguard": ("nx_wireguard", "nx_wireguard_raw"),
        "shadowtls": ("nx_shadowtls", "nx_shadowtls_inbound"),
        "openconnect": ("nx_openconnect", "nx_openconnect_raw"),
        "openvpn": ("nx_openvpn", "nx_openvpn_raw"),
    }
    entry_points["openvpn"] += ("nx_openvpn_server",)
    entry_points["tailscale"] = ("nx_tailscale", "nx_tailscale_system")
    entry_points["derp"] = ("nx_derp", "nx_derp_port", "nx_derp_stun", "nx_derp_key")
    entry_points["tor"] = ("nx_tor", "nx_tor_service", "nx_tor_signal", "nx_tor_bootstrap")
    entry_points["anytls"] += ("nx_anytls_inbound",)
    entry_points["shadowsocks"] += ("nx_shadowsocks_inbound", "nx_shadowsocks_udp")
    entry_points["vless"] += ("nx_vless_inbound", "nx_vless_xhttp_inbound", "nx_vless_h3")
    for name in ("tuic", "hysteria2", "masque"):
        entry_points[name] += (f"nx_{name}_inbound",)
    entry_points["naive"] += ("nx_naive_h2_inbound",)
    manifest = Path(__file__).resolve().parents[1] / "packaging/linux-modules.list"
    expected = {name for name in manifest.read_text().splitlines() if name.startswith(program + "-")}
    if expected != {f"{program}-{name}.so" for name in entry_points}:
        raise RuntimeError(f"module set for {program} disagrees with packaging manifest")
    groups = {name: [] for name in entry_points}
    dedicated = {"snell", "ssh", "shadowtls", "tuic", "hysteria2"}
    host = []
    for obj in shlex.split(match[1]):
        # Ninja passes only explicit inputs to $in.
        if obj in ("|", "||", "|@"):
            break
        leaf = Path(obj).name
        stream = leaf.split(".", 1)[0].split("_", 1)[0]
        # The SS user directory is shared with the management API. All native
        # UDP listener work, including its DNS bindings, belongs to the module.
        if ("/proxy/shadowsocks/" in obj or "/mcpplibs_ss-udp-runtime/" in obj or
                "/mcpplibs_dns-group-udp/" in obj or
                ("/mcpplibs_relay-runtime/" in obj and stream == "shadowsocks" and leaf != "shadowsocks_users.m.o") or
                ("/src/app/tools/" in obj and leaf in {"udp_cli_runtime.o", "udp_cli_enabled.m.o"})):
            groups["shadowsocks"].append(obj)
            continue
        # XUDP wire and client sessions also serve TUN and other UDP tunnels.
        # Keep those and the XHTTP configuration parser in the host.
        if (("/proxy/vless/" in obj and ("/xudp/" not in obj or leaf.startswith("server_"))) or
                ("/transport/xhttp/" in obj and leaf.split(".", 1)[0] in {"client", "server", "xmux"}) or
                ("/mcpplibs_relay-runtime/" in obj and
                 (stream in {"vless", "xhttp"} or leaf.startswith(("grpc_vless", "reality_tcp_server."))))):
            groups["vless"].append(obj)
            continue
        if "/proxy/trojan/" in obj and leaf in {"codec.o", "codec.c.o"}:
            groups["trojan"].append(obj)
        elif "/mcpplibs_relay-runtime/" in obj and stream in dedicated:
            groups[stream].append(obj)
        elif "/proxy/" in obj and Path(obj).parent.name in dedicated:
            groups[Path(obj).parent.name].append(obj)
        elif "/src/app/tools/" in obj and leaf.startswith(("tuic_cli.", "hy2_cli.")):
            groups["tuic" if leaf.startswith("tuic") else "hysteria2"].append(obj)
        # CONNECT-IP system TUN uses the client sessions in the host. Only
        # move the server side of these libraries alongside the MASQUE adapter.
        elif (("/src/app/tools/" in obj and leaf.startswith(("masque_cli.", "masque_ip_server"))) or
                ("/vpn/masque/" in obj and leaf.split(".", 1)[0] in {
                    "connect_udp", "target", "udp_owner", "bearer", "ip_server", "server", "config", "host", "listener"})):
            groups["masque"].append(obj)
        elif "/mcpplibs_relay-runtime/" in obj and leaf in {"anytls.o", "anytls_grpc.m.o", "anytls_inbound.o"}:
            groups["anytls"].append(obj)
        elif "/proxy/anytls/" in obj and leaf in {"auth.m.o", "writer.m.o", "session.m.o", "connection.m.o", "client.m.o"}:
            groups["anytls"].append(obj)
        elif "/mcpplibs_relay-runtime/" in obj and leaf in {"naive_module.o", "naive_inbound.o"}:
            groups["naive"].append(obj)
        elif "/endpoints/" in obj and leaf in {"masque_outbound.o", "masque_common.m.o", "masque_ip_tunnel.m.o"}:
            groups["masque"].append(obj)
        elif leaf in {"svc_derp.o", "svc_derp_support.m.o", "derp_server.o", "derp_server.m.o"}:
            groups["derp"].append(obj)
        elif (obj.endswith("/src/app/tools/svc_tor.o") or
                                   ("/mcpplibs_relay-runtime/" in obj and leaf in {"tor_tunnel.o", "tor_outbound.o", "tor_outbound.m.o"})):
            groups["tor"].append(obj)
        # Tailscale shares the WireGuard endpoint and port with the host.
        elif ("/endpoints/" in obj and leaf in {"wireguard_outbound.o", "wireguard_udp.m.o", "wireguard_detour.m.o"}) or (
                "/vpn/wireguard/" in obj and leaf.startswith("multi_peer_")):
            groups["wireguard"].append(obj)
        # Keep the endpoint registry, DNS and certificates
        # in the host. The module owns the live identity and exit views.
        elif (("/src/app/tools/tailscale_" in obj and (
                leaf == "tailscale_endpoint.o" or leaf.startswith(("tailscale_bootstrap.", "tailscale_mesh_link.",
                    "tailscale_identity", "tailscale_pkt_wait_", "tailscale_relay_runner.")))) or
                ("/vpn/tailscale/" in obj and leaf.startswith(("wireguard_", "netlink_worker", "discovery.",
                    "multi_worker.", "derp_connection.", "derp_handshake.", "stun_queries.", "control_application.",
                    "control_connection.", "control_early.", "control_stream.", "control_record_codec.")))):
            groups["tailscale"].append(obj)
        elif "/endpoints/openvpn_server" in obj:
            if obj.endswith("/openvpn_server.m.o"):
                host.append(obj)
            else:
                groups["openvpn"].append(obj)
        elif "/endpoints/openvpn_" in obj and not obj.endswith("/openvpn_dispatch.o"):
            groups["openvpn"].append(obj)
        elif "/vpn/openvpn/" in obj and not obj.endswith(("/ovpn_parser.o", "/ovpn_parser.m.o")):
            groups["openvpn"].append(obj)
        elif "/vpn/openconnect/" in obj or "/endpoints/openconnect_" in obj:
            groups["openconnect"].append(obj)
        else:
            host.append(obj)
    output.parent.mkdir(parents=True, exist_ok=True)
    if not any(path.endswith("/protocol_modules.o") for path in host):
        raise RuntimeError("protocol module dispatch missing from host")
    with tempfile.TemporaryDirectory() as temp:
        temp = Path(temp)
        # Do not let an updated process bind to an older C++ module, even when
        # its entry symbol still happens to have the same spelling.
        stamp = hashlib.sha256(program.encode())
        inputs = [p for p in host if "/mcpplibs_relay-runtime/" in p or "/mcpplibs_app-config/" in p
                  or p.endswith("/src/app/tools/quic_dispatch.m.o")]
        for name, objects in groups.items():
            if name != "trojan":
                inputs.extend(objects)
        for path in sorted(inputs):
            stamp.update(Path(path).read_bytes())
        key = "nx_build_" + stamp.hexdigest()[:32]
        def marker(name, body):
            obj = temp / (name + ".o")
            subprocess.run([cxx, "-x", "c", "-fPIC", *marker_flags, "-c", "-", "-o", obj],
                           input=body, text=True, check=True)
            return obj
        host.append(str(marker("host", f"void {key}(void) {{}}")))
        guard = marker("guard", f"extern void {key}(void); __attribute__((constructor)) static void verify(void) {{ {key}(); }}")
        def link_group(group):
            objects = groups[group]
            entries = entry_points[group]
            exports = symbols(nm, objects, "--defined-only", "--extern-only")
            aliases = []
            public = entries == ("nexus_protocol",)
            for entry in entries:
                if public:
                    if entry not in exports:
                        raise RuntimeError(f"missing C ABI entry in {group}: {objects}")
                    aliases.append(f"-Wl,-u,{entry}")
                    continue
                # Match the factory declaration, never a template instantiated
                # with one of its local lambdas as a parameter.
                prefix = re.compile(rf"^_ZN(?:5relay(?:9endpoints)?W5relay(?:W9endpointsW14openvpn_server)?|3cliW3cliW11udp_enabled|3cliW3cliW(?:14proxy_services|12tuic_enabled|11hy2_enabled|14masque_enabled)|3cli18tailscale_endpointW3cliW18tailscale_endpoint){len(entry)}{entry}E")
                matches = [s for s in exports if prefix.match(s)]
                if len(matches) != 1:
                    raise RuntimeError(f"expected one {entry} factory, found {len(matches)}")
                symbol = matches[0]
                aliases.extend([f"-Wl,-u,{symbol}", f"-Wl,--defsym,{entry}={symbol}"])
            version = temp / (group + ".map")
            version.write_text("{ global: " + "; ".join(entries) + "; local: *; };\n")
            dest = output.with_name(program + "-" + group + ".so")
            subprocess.run([cxx, "--no-default-config", "-fuse-ld=lld", "-shared", "-nostdlib++",
                            "-s", "--rtlib=compiler-rt", "--unwindlib=none", *lto, "-Wl,--icf=safe,--gc-sections,-z,now,-z,relro,-z,noexecstack",
                            "-Wl,--version-script=" + str(version), *aliases, *objects, *([] if public else [guard]), "-o", dest], check=True)
            dest.chmod(0o755)
            required = symbols(nm, [dest], "--undefined-only", "--dynamic")
            if public:
                if any(sym.startswith(("_Z", "nx_")) for sym in required):
                    raise RuntimeError(f"{group} has private imports: {required}")
                return set()
            if group == "openvpn" and any(re.match(r"_ZN[KVR]*7openvpn", sym) for sym in required):
                raise RuntimeError("OpenVPN module still depends on host protocol code")
            return required

        with ThreadPoolExecutor(max_workers=min(4, os.cpu_count() or 1)) as pool:
            imports = set().union(*pool.map(link_group, groups))
        dynamic = temp / "exports.list"
        dynamic.write_text("{\n" + "".join(f"  {s};\n" for s in sorted(imports) if re.fullmatch(r"\w+", s)) + "};\n")
        rsp = temp / "host.rsp"
        rsp.write_text("\n".join(host))
        subprocess.run([cxx, "@" + str(rsp), "-o", output, *args,
                        "-Wl,--export-dynamic-symbol-list=" + str(dynamic)], check=True)
        output.chmod(0o755)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("record", type=Path)
    parser.add_argument("program", choices=["nxd"])
    parser.add_argument("output", type=Path)
    parser.add_argument("profile")
    options = parser.parse_args()
    link(options.record.resolve(), options.program, options.output.absolute(), options.profile)
