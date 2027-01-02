"""Check the app's workspace library with neither a running core nor a command-line executable."""

import ctypes as c
import json
import os
import sys
import tempfile
from pathlib import Path


def main():
    library = c.CDLL(str(Path(sys.argv[1]).resolve()))
    assert not hasattr(library, "nexus_core_run_args")
    assert not hasattr(library, "nexus_core_request_stop")
    for suffix in ("check_config_text", "convert_config", "compose_workspace", "compose_raw_kdl_override",
                   "workspace_refresh_subscription", "workspace_export_share", "workspace_import_share",
                   "workspace_open_sync_v2", "workspace_seal_sync_v2"):
        getattr(library, f"nexus_core_{suffix}")

    def call(op, *args, valid=True):
        fn = getattr(library, "nexus_core_" + op)
        fn.argtypes = [c.c_char_p] * len(args) + [c.c_char_p, c.c_size_t, c.POINTER(c.c_size_t), c.c_char_p, c.c_size_t]
        fn.restype = c.c_int
        size = c.c_size_t()
        error = c.create_string_buffer(1024)
        buf = c.create_string_buffer(16384)
        rc = fn(*args, buf, len(buf), c.byref(size), error, len(error))
        assert rc == (0 if valid else -2), (op, rc, error.value)
        assert size.value == len(buf.value)
        result = json.loads(buf.value)
        assert result["ok"] == valid, op
        return result

    with tempfile.TemporaryDirectory() as root:
        os.environ["PATH"] = ""
        # macOS can place temporary files under the system symlink /var.
        secrets = os.fsencode(Path(root).resolve(strict=True) / "secrets")
        blank = b'{"schema_version":2}'
        workspace = json.dumps({
            "schema_version": 2,
            "outbounds": [{
                "id": "edge", "name": "测试🌐", "kind": "protocol",
                "node": {"protocol": "trojan", "server": "edge.example", "port": 443, "password": "demo-only"}
            }]
        }, ensure_ascii=False).encode()
        shared = call("workspace_export_share", workspace, b"edge")
        imported = call("workspace_import_share", blank, shared["uri"].encode(), b"manual")
        assert json.loads(imported["workspace_json"])["outbounds"][0]["name"] == "测试🌐"
        call("workspace_export_share", workspace, b"missing", valid=False)
        sealed = call("workspace_seal_sync_v2", workspace, b"example", b"macOS", secrets)
        opened = call("workspace_open_sync_v2", sealed["envelope_json"].encode(), b"example", secrets)
        assert json.loads(opened["workspace_json"])["outbounds"][0]["node"]["password"] == "demo-only"
        call("workspace_open_sync_v2", sealed["envelope_json"].encode(), b"wrong", secrets, valid=False)
        host = b'{"schema_version":2,"platform":"desktop-macos","inbounds":[{"tag":"local","type":"mixed","listen":"127.0.0.1:1080"}]}'
        composed = call("compose_workspace", workspace, host, secrets, b"edge")
        assert "edge.example" in composed["kdl"]
        assert not list(Path(root).glob("*.json"))
    print("Standalone workspace library passed composition, share, sync and invalid input checks")


if __name__ == "__main__":
    main()
