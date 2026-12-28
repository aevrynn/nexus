"""Exercise the rule CLI against the NXRULES v2 array layout and KDL round trips."""
from pathlib import Path
import struct
import subprocess
import sys

NESTED = b'''or {
    domain-suffix "example.com"
    domain-wildcard "*.corp.internal"
    ip-cidr "203.0.113.0/24"
    and {
        network "tcp"
        port-range "8000-8999"
        not { ip-is-private #true }
    }
}
'''


def convert(binary, source, data, reject=False):
    target = "beve" if source == "kdl" else "kdl"
    result = subprocess.run([binary, "rule", "convert", source, target, "-", "-"],
                            input=data, capture_output=True, timeout=60)
    if reject:
        if result.returncode <= 0 or result.stdout:
            raise ValueError("malformed input accepted or decoder crashed")
    else:
        result.check_returncode()
        return result.stdout


def verify(binary):
    for label in ("nested", 1, 63, 64, 16383, 16384, 300000):
        kdl = NESTED if label == "nested" else (
            ''.join(f'domain-suffix "Test-{i}.example.com"\n' for i in range(label))
        ).encode()
        encoded = convert(binary, "kdl", kdl)
        if encoded[:16] != struct.pack(">8sHHI", b"NXRULES\0", 2, 0, len(encoded) - 16):
            raise ValueError(f"invalid header for {label}")
        count = 1 if label == "nested" else label
        width = 1 if count < 64 else 2 if count < 16384 else 4
        size = ((count << 2) | (width.bit_length() - 1)).to_bytes(width, "little")
        if not encoded.startswith(b"\x05" + size, 16):
            raise ValueError(f"invalid BEVE array size for {label}")
        canonical = convert(binary, "beve", encoded)
        if not canonical or convert(binary, "kdl", canonical) != encoded:
            raise ValueError(f"round trip failed for {label}")
        for bad in (encoded[:-1], encoded + b"\0", encoded[:9] + b"\1" + encoded[10:]):
            convert(binary, "beve", bad, reject=True)
        print(f"BEVE {label}: {len(encoded)} bytes OK")


if __name__ == "__main__":
    verify(Path(sys.argv[1]).resolve(strict=True))
