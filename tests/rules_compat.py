"""Verify Linux CLI compatibility with the a9994f0c (glaze-kdl 0.1.2) encoder."""
import hashlib
from pathlib import Path
import subprocess
import sys

GOLDEN = {
    "nested": "dbc305ce5efcd1f6e69fa757881bc5e8605d1b48a8ea9e3b6b1020a84f2ea070",
    "1": "cb624a28654abd70f3c3eece47bc823797a9b3cea2754381a45b512c77153874",
    "63": "b28bf495590923ae6649dbcab95ebdfe9cccc6b9e7cce5740e504269312052b1",
    "64": "d194c7c2f5149c682c272fdfec3dcca89f6a11be91d5073ce4c3718bd940ebdb",
    "16383": "456e130423533f5452e08053dfac6dcdda4a9dcbc4d5f2f5696741c0a15be1d1",
    "16384": "3bf6236e2059c2dd7983b501ac5d8b84de880d159fcef4c69677f0f4c7bfd076",
    "300000": "c0cba409ff891f7bf5d4f29e1132e64c9556e548079a68658d774cd42f62b5e6",
}
NESTED = b'''schema-version 2
kind "predicate"

or {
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


def verify(binary, previous=None):
    for label, digest in GOLDEN.items():
        kdl = NESTED if label == "nested" else (
            'schema-version 2\nkind "predicate"\n' +
            ''.join(f'domain-suffix "Test-{i}.example.com"\n' for i in range(int(label)))
        ).encode()
        encoded = convert(binary, "kdl", kdl)
        if hashlib.sha256(encoded).hexdigest() != digest:
            raise ValueError(f"wire mismatch for {label}")
        canonical = convert(binary, "beve", encoded)
        if not canonical or convert(binary, "kdl", canonical) != encoded:
            raise ValueError(f"round trip failed for {label}")
        if previous:
            old = convert(previous, "kdl", kdl)
            if old != encoded or convert(previous, "beve", encoded) != canonical or convert(binary, "beve", old) != canonical:
                raise ValueError(f"cross-version mismatch for {label}")
        for bad in (encoded[:-1], encoded+b"\0", encoded[:8]+b"\2"+encoded[9:]):
            convert(binary, "beve", bad, reject=True)
        print(f"BEVE {label}: {len(encoded)} bytes OK")


if __name__ == "__main__":
    verify(*(Path(arg).resolve(strict=True) for arg in sys.argv[1:]))
