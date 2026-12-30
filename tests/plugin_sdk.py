"""Use the release archive as an external C and C++ consumer would."""
from pathlib import Path
from tempfile import TemporaryDirectory
from zipfile import ZipFile
import argparse
import hashlib
import json
import os
import subprocess
import shutil
import sys

ROOT = Path(__file__).resolve().parents[1]


def run(*args, ok=True, **kwargs):
    result = subprocess.run(args, capture_output=True, text=True, timeout=40, **kwargs)
    assert (result.returncode == 0) == ok, (args, result.stdout, result.stderr)
    return result.stdout


def verify(host, tmp):
    run(sys.executable, ROOT / "scripts/package-plugin-sdk.py", "--version", "test", "--out-dir", tmp)
    sdk = tmp / "nexus-plugin-sdk-test"
    with ZipFile(sdk.with_suffix(".zip")) as archive:
        archive.extractall(tmp)
    assert (sdk / "index.html").is_file()
    flags = ["-Wall", "-Wextra", "-Werror", "-I", sdk / "include"]
    exe = tmp / "views"
    run(os.environ.get("CXX", "c++"), "-std=c++20", *flags, "-x", "c++", "-", "-o", exe, input=r'''
#include <nexus/protocol_plugin.hpp>
#include <cassert>
using namespace nexus::plugin;
static_assert(nexus::plugin::request_codec{}.key_bytes() == 0);
static int destroyed;
static void destroy(nx_aead*) { ++destroyed; }
int main() {
    constexpr auto desc = descriptor(NX_INBOUND);
    static_assert(desc.version == NX_PROTOCOL_ABI && desc.size == sizeof(desc));
    nx_transport_v1 transport{NX_TRANSPORT_ABI, sizeof(nx_transport_v1),
        [](const void*, uint32_t, const nx_destination*, uint64_t) -> void* { return nullptr; },
        [](void*) {}, nullptr, nullptr};
    assert(nx_transport_valid(&transport, NX_INBOUND) && nx_transport_valid(&transport, NX_OUTBOUND));
    assert(!nx_transport_valid(&transport, NX_ENDPOINT));
    transport.size = offsetof(nx_transport_v1, accept_local);
    assert(!nx_transport_valid(&transport, NX_INBOUND));
    static int resource_value;
    nx_resource_v1 resource{NX_RESOURCE_ABI, sizeof(nx_resource_v1), NX_RESOURCE_BATCH,
        []() -> void* { return &resource_value; },
        [](void* p) { assert(p == &resource_value); ++resource_value; }};
    auto provider = desc;
    provider.resource = &resource;
    auto factory = nx_protocol_resource(&provider, NX_RESOURCE_BATCH);
    assert(factory && !nx_protocol_resource(&provider, NX_RESOURCE_LISTENERS));
    factory->destroy(factory->create());
    assert(resource_value == 1);
    provider.size = offsetof(nx_protocol_v3, resource);
    assert(!nx_protocol_resource(&provider, NX_RESOURCE_BATCH));
    provider.size = sizeof(provider);
    resource.size = offsetof(nx_resource_v1, destroy);
    assert(!nx_protocol_resource(&provider, NX_RESOURCE_BATCH));
    resource.size = sizeof(resource);
    resource.destroy = nullptr;
    assert(!nx_protocol_resource(&provider, NX_RESOURCE_BATCH));
    uint8_t storage[9]{};
    nx_request_v1 table{NX_REQUEST_ABI, sizeof(nx_request_v1), "probe", 2, 5,
        [](nx_sha224, const uint8_t*, size_t, uint8_t*) { return NX_READY; },
        [](const uint8_t*, const nx_destination*, uint8_t*, size_t, size_t* n) {
            *n = 6;
            return NX_READY;
        },
        [](const uint8_t* data, size_t len, nx_destination*, const uint8_t** ptr, size_t* n) {
            if (len < 3 || data[0] == 0) return NX_READ;
            *ptr = data + data[0];
            *n = 3;
            return NX_READY;
        }};
    request_codec codec(&table);
    nx_destination dst{};
    size_t used = 0;
    input credential;
    storage[0] = 1;
    assert(codec.read(storage, dst, credential, used) == NX_READY && used == 3);
    assert(credential.data() == storage + 1 && credential.size() == 2);
    assert(codec.write(credential, dst, storage, used) == NX_REQUEST_BAD_FRAME && !used);
    storage[0] = 2;
    assert(codec.read(storage, dst, credential, used) == NX_REQUEST_BAD_FRAME && credential.empty() && !used);
    storage[0] = 0;
    assert(codec.read({}, dst, credential, used) == NX_READ && credential.empty() && !used);
    assert(codec.read(storage, dst, credential, used) == NX_REQUEST_BAD_FRAME);
    nx_buffer raw{storage, sizeof(storage), 2, 4};
    buffer b(raw);
    assert(b.valid() && b.data().size() == 4 && b.prepend(3).empty());
    assert(b.prepend(2).size() == 2 && b.append(3).size() == 3);
    assert(b.data().data() == storage && b.consume(1) && b.trim(8));
    assert(!b.consume(1) && !b.trim(1));
    nx_crypto_v1 crypto{};
    crypto.version = NX_CRYPTO_ABI;
    crypto.size = sizeof(crypto);
    crypto.create = [](uint32_t, const uint8_t* ptr, size_t) {
        return reinterpret_cast<nx_aead*>(const_cast<uint8_t*>(ptr));
    };
    crypto.destroy = destroy;
    nx_host_v1 host{};
    host.version = NX_HOST_ABI;
    host.crypto = &crypto;
    assert(!make_key(&host, NX_AES_128_GCM, storage));
    host.size = sizeof(host);
    crypto.size = offsetof(nx_crypto_v1, destroy) + sizeof(crypto.destroy);
    assert(nx_crypto_v1_has_keys(&crypto) && !nx_crypto_v1_valid(&crypto));
    --crypto.size;
    assert(!make_key(&host, NX_AES_128_GCM, storage));
    ++crypto.size;
    { auto k = make_key(&host, NX_AES_128_GCM, storage); assert(k); }
    assert(destroyed == 1);
}
''')
    run(exe)
    run(os.environ.get("CC", "cc"), "-std=c11", *flags,
        ROOT / "tests/fixtures/protocol_datagram.c", "-o", exe)
    run(exe)
    library = tmp / "native.so"
    run(os.environ.get("CC", "cc"), "-std=c11", *flags, "-shared", "-fPIC",
        ROOT / "tests/fixtures/protocol_plugin.c", "-o", library)
    # The standalone mux and filter tables use only SDK definitions and libc, even
    # when the distribution also links its transport into the same module.
    for name in ("anytls", "vless", "snell", "shadowtls"):
        kind = "mux" if name in ("anytls", "vless") else "filter"
        source = tmp / f"{name}_codec.c"
        shutil.copyfile(ROOT / f"src/protocols/proxy/{name}/codec.c", source)
        check = tmp / f"{kind}_{name}"
        run(os.environ.get("CC", "cc"), "-std=c11", *flags,
            ROOT / f"tests/fixtures/protocol_{kind}.c", source, "-o", check)
        run(check)
    if host.with_name("nxd-snell.so").is_file():
        from quic_loopback import free_port
        import socket
        local = tmp / "nxd"
        shutil.copy2(host, local)
        module = tmp / "nxd-snell.so"
        cfg = tmp / "snell.kdl"
        psk = tmp / "snell.psk"
        psk.write_text("0123456789abcdef0123456789abcdef")
        psk.chmod(0o600)
        cfg.write_text(f'''log {{ privacy "verbose"; }}
inbounds {{ socks5 "local" {{ listen host="127.0.0.1" port={free_port(socket.SOCK_STREAM)}; authentication "none"; }}; }}
outbounds {{ direct "direct"; snell "up" {{ server host="127.0.0.1" port=443; version 6; psk-file "{psk}"; }}; }}
routing {{ final "up"; }}
''')
        # Exercise the descriptor, planner and binding gates in order, using
        # a single standalone codec with no native binding.
        fixture = tmp / "snell_provider.c"
        fixture.write_text('''#include <stdlib.h>
#include <string.h>
#define nexus_protocol full_descriptor
#include "snell_codec.c"
#undef nexus_protocol
static const char *scenario;
static const char *plan_for_test(const nx_snell_options *o, nx_snell_plan *p) {
    const char *error = full_descriptor()->filter->prepare_snell(o, p);
    if (error) return error;
    if (!strcmp(scenario, "version")) ++p->version;
    if (!strcmp(scenario, "pool")) p->stream.idle_limit = 10;
    if (!strcmp(scenario, "short-policy")) p->size = offsetof(nx_snell_plan, stream);
    if (!strcmp(scenario, "short-plan")) p->size = offsetof(nx_snell_plan, ping_capacity);
    if (!strcmp(scenario, "framing")) p->framing = NX_SNELL_LEGACY;
    if (!strcmp(scenario, "obfs")) p->obfs = NX_SNELL_OBFS_HTTP;
    if (!strcmp(scenario, "replay")) p->replay_capacity = p->ping_capacity = 16;
    if (!strcmp(scenario, "ping")) p->ping_capacity = 16;
    return NULL;
}
NX_PROTOCOL_EXPORT const nx_protocol_v3 *nexus_protocol(void) {
    static nx_protocol_v3 provider;
    static nx_filter_v1 table;
    static nx_snell_wire_v1 wire;
    scenario = getenv("NX_TEST_SNELL");
    provider = *full_descriptor();
    table = *provider.filter;
    wire = *table.snell_wire;
    table.snell_wire = &wire;
    table.prepare_snell = plan_for_test;
    if (!strcmp(scenario, "short-filter")) table.size = offsetof(nx_filter_v1, prepare_snell);
    if (!strcmp(scenario, "short-wire")) wire.size = offsetof(nx_snell_wire_v1, write_reply);
    if (!strcmp(scenario, "extended")) { ++table.size; ++wire.size; }
    provider.filter = &table;
    return &provider;
}
''')
        run(os.environ.get("CC", "cc"), "-std=c11", *flags, "-shared", "-fPIC", "-Wl,-z,defs",
            fixture, "-o", module)
        for scenarios, error in [
            (("short-filter", "short-wire"), b"invalid Snell transport ABI"),
            (("version", "short-plan", "short-policy", "pool", "framing", "obfs", "replay", "ping"), b"invalid Snell transport plan"),
            (("valid", "extended"), b"missing nx_snell_bind"),
        ]:
            for scenario in scenarios:
                bad = subprocess.run([local, "run", "--config", cfg], capture_output=True, timeout=5,
                                     env={**os.environ, "NX_TEST_SNELL": scenario})
                assert bad.returncode == 1 and error in bad.stderr, (scenario, bad)
    # Build the official codec from a clean directory with the extracted SDK.
    # Its sole entry is public and the host must reject a different descriptor.
    if host.with_name("nxd-trojan.so").is_file():
        from linux_protocol_modules import outbound_config
        from e2e_harness import nexus_process, reload_signal
        from quic_loopback import free_port
        import socket
        local = tmp / "nxd"
        shutil.copy2(host, local)
        codec = tmp / "codec.c"
        shutil.copyfile(ROOT / "src/protocols/proxy/trojan/codec.c", codec)
        module = tmp / "nxd-trojan.so"
        password = tmp / "password"
        password.write_text("test-only-password")
        password.chmod(0o600)
        cfg = tmp / "codec.kdl"
        cert = tmp / "ca.pem"
        run("openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
            "-nodes", "-subj", "/CN=localhost", "-days", "1", "-keyout", tmp / "key.pem", "-out", cert)
        cfg.write_text(outbound_config("trojan", free_port(socket.SOCK_STREAM), password, None, cert))
        shutil.copyfile(library, module)
        bad = subprocess.run([local, "run", "--config", cfg], capture_output=True, timeout=5)
        assert bad.returncode == 1 and b"invalid Trojan protocol ABI" in bad.stderr, bad
        run(os.environ.get("CC", "cc"), "-std=c11", *flags, "-shared", "-fPIC", "-Wl,-z,defs",
            codec, "-o", module)
        check = tmp / "connected-request"
        run(os.environ.get("CC", "cc"), "-std=c11", *flags,
            ROOT / "tests/fixtures/protocol_request_transport.c", module, "-o", check)
        run(check)
        with nexus_process(local, cfg) as proc:
            reload_signal(proc)
        # Exercise installed prefixes independently of the build directory.
        prefix = tmp / "prefix"
        program = prefix / "bin/nxd"
        program.parent.mkdir(parents=True)
        shutil.copy2(host, program)
        for relative in ("bin", "lib64/nexus", "lib/nexus"):
            candidate = prefix / relative / module.name
            candidate.parent.mkdir(parents=True, exist_ok=True)
            # A broken higher-priority module must not silently select a
            # working lower-priority copy. Missing modules also need guidance.
            if relative != "bin":
                candidate.write_bytes(b"broken")
            bad = subprocess.run([program, "run", "--config", cfg], capture_output=True, timeout=5)
            assert bad.returncode == 1 and b"restart nxd" in bad.stderr, bad
            shutil.copy2(module, candidate)
            with nexus_process(program, cfg) as proc:
                reload_signal(proc)
                assert str(candidate.resolve()) in Path(f"/proc/{proc.pid}/maps").read_text()
    if host.with_name("nxd-shadowsocks.so").is_file():
        from bench_ss2022_udp import configs
        from e2e_harness import nexus_process, reload_signal
        local = tmp / "nxd"
        shutil.copy2(host, local)
        codec = tmp / "ss_codec.c"
        shutil.copyfile(ROOT / "src/protocols/proxy/shadowsocks/codec.c", codec)
        module = tmp / "nxd-shadowsocks.so"
        server, _, client, _ = configs(tmp, "aes-128-gcm")
        shutil.copyfile(library, module)
        for cfg in (server, client):
            cfg.write_text('log { privacy "verbose"; }\n' + cfg.read_text())
            bad = subprocess.run([local, "run", "--config", cfg], capture_output=True, timeout=5)
            assert bad.returncode == 1 and b"invalid Shadowsocks session ABI" in bad.stderr, bad
        run(os.environ.get("CC", "cc"), "-std=c11", *flags, "-shared", "-fPIC", "-Wl,-z,defs",
            codec, "-o", module)
        check = tmp / "session"
        run(os.environ.get("CC", "cc"), "-std=c11", *flags, ROOT / "tests/fixtures/protocol_session.c",
            module, "-o", check)
        run(check)
        for cfg in (server, client):
            with nexus_process(local, cfg) as proc:
                reload_signal(proc)
    destination = tmp / 'installed "native"'
    manifest = tmp / "source.json"
    manifest.write_text(json.dumps({"library": "probe", "protocols": [
        {"role": "outbounds", "name": "block", "fields": [{"name": "mode", "type": "enum", "values": ["client", "server"], "default": "client"}]}]}))
    digest = hashlib.sha256(library.read_bytes()).hexdigest()
    install = [sys.executable, sdk / "install.py", library, manifest, destination, "--sha256"]
    run(*install, "0" * 64, ok=False)
    assert not destination.exists()
    installed = Path(run(*install, digest).strip())
    run(*install, digest, ok=False)
    assert (destination / library.name).read_bytes() == library.read_bytes()
    result = run("node", "-e", r'''
const {renderKdl,validate} = require("./editor.js");
const assert = require("node:assert/strict");
const info = validate(JSON.parse(require("node:fs").readFileSync(process.argv[1])));
const p = info.protocols[0];
const values = {tag:"edge",host:"127.0.0.1",port:"443",fields:{mode:"client"}};
assert.throws(() => renderKdl(info,p,{...values, port:"65536"}));
assert.throws(() => validate({...info,library:'x" {}'}));
assert.throws(() => validate({...info,protocols:[p,p]}));
assert.throws(() => validate({...info,path:"relative.so"}));
assert.throws(() => renderKdl(info,p,{...values,fields:{mode:"x\n"}}));
for (const role of ["inbounds","services","endpoints","outbounds"]) {
    const q = {role,fields:[{name:"a",type:"integer"},{name:"b",type:"boolean"}]};
    const data = validate({library:"probe",builtin:"local",protocols:[q]});
    const text = renderKdl(data,q,{...values,fields:{a:"42",b:"true"}});
    assert(text.includes(role + " {") && text.includes("a 42") && text.includes("b #true"));
}
assert.throws(() => renderKdl(info,p,{...values,fields:{mode:"invalid"}}));
const schema = q => validate({...info,protocols:[q]});
for (const field of [
    {type:"enum",values:["a","a"]}, {type:"enum",values:["a"],default:"b"},
    {type:"integer",default:"1"}, {type:"integer",default:1.5},
    {type:"string",secret:true}, {type:"boolean",optional:"yes"}
]) assert.throws(() => schema({...p,fields:[{name:"mode",...field}]}));
for (const common of [["host-tls"], ["unknown"], ["detour","detour"]])
    assert.throws(() => schema({...p,common}));
const q = {...p,common:["host-stream","host-tls","host-password-file","detour"],fields:[
    {name:"count",type:"integer",default:0}, {name:"flag",type:"boolean",default:false},
    {name:"opt",type:"string",optional:true,default:"hint"}
]};
const common = {"host-stream":"direct","host-tls":"localhost","host-password-file":"/private/key",detour:"up"};
const text = renderKdl(schema(q),q,{...values,fields:{opt:""},common});
assert(text.includes("count 0") && text.includes("flag #false") && !text.includes("hint"));
assert(text.includes('host-tls { server-name "localhost"; verify #true; }') &&
       text.includes('host-password-file "/private/key"') && text.includes('detour "up"'));
assert.throws(() => renderKdl(info,q,{...values,common:{...common,"host-password-file":"relative"}}));
console.log(renderKdl(info,p,{...values,fields:{}}));
''', installed, cwd=sdk)
    cfg = tmp / "check.kdl"
    cfg.write_text(result.replace('outbounds {', 'outbounds {\n    direct') + '''inbounds { socks5 "local" { listen host="127.0.0.1" port=1080; authentication "none"; }; }
routing { final "edge"; }
''')
    run(host, "check", "--config", cfg)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("host", type=Path)
    parser.add_argument("--require-modules", action="store_true")
    args = parser.parse_args()
    host = args.host.resolve(strict=True)
    if args.require_modules:
        for module in ("nxd-trojan.so", "nxd-shadowsocks.so"):
            if not host.with_name(module).is_file():
                parser.error(f"expected {module} beside the modular host")
    with TemporaryDirectory() as tmp:
        verify(host, Path(tmp))
    print("SDK archive, C/C++ consumers, installation and rendered KDL passed")
