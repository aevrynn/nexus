#!/usr/bin/env python3
"""Self-test for tools/nexus-tidy (libnexus-tidy.so) custom clang-tidy checks."""
from __future__ import annotations

import pathlib
import subprocess
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parents[1]
PLUGIN = ROOT / "target" / "nexus-tidy" / "libnexus-tidy.so"
RUNNER = ROOT / "scripts" / "run-clang-tidy.sh"

BAD_CPP = r"""
#include <cassert>
#include <coroutine>
#include <expected>
#include <functional>
#include <unordered_map>

struct Base {
    virtual void foo() {}
    virtual ~Base() = default;
};

struct Derived : virtual Base {};

struct Holder {
    struct Impl { int x = 0; };
};

void uses_banned(int x) {
    assert(x >= 0);
    std::function<int(int)> fn = [](int v) { return v; };
    std::unordered_map<int, int> m;
    (void)fn;
    (void)m;
}

struct Task {
    struct promise_type {
        Task get_return_object() noexcept { return {}; }
        std::suspend_always initial_suspend() noexcept { return {}; }
        std::suspend_always final_suspend() noexcept { return {}; }
        void return_void() noexcept {}
        void unhandled_exception() noexcept {}
    };
};

void may_throw();

Task bad_coro() {
    try {
        try {
            may_throw();
        } catch (int) {}
        co_await std::suspend_always{};
    } catch (...) {}
}

std::expected<int, int> make_exp();
int bad_expected() {
    auto res = make_exp();
    return *res;
}
"""

CLEAN_CPP = r"""
#include <coroutine>
#include <expected>

struct CleanType {
    int x = 0;
    auto value(this CleanType const& self) noexcept -> int { return self.x; }
};

struct Task {
    struct promise_type {
        Task get_return_object() noexcept { return {}; }
        std::suspend_always initial_suspend() noexcept { return {}; }
        std::suspend_always final_suspend() noexcept { return {}; }
        void return_void() noexcept {}
        void unhandled_exception() noexcept {}
    };
};

[[gnu::noinline]] void inner_helper() noexcept {
    try {
        // hoisted out of coroutine
    } catch (...) {}
}

Task clean_coro() {
    try {
        inner_helper();
        co_await std::suspend_always{};
    } catch (...) {}
}

std::expected<int, int> make_exp();
int clean_expected() {
    auto res = make_exp();
    if (!res) return -1;
    auto res2 = make_exp();
    if (res2 && *res2 > 0) return *res2;
    return *res;
}
"""

MOD_A = r"""
export module mod_a;
export struct Item {
    int id = 0;
};
"""

MOD_B_BAD = r"""
export module mod_b;
import mod_a;

export inline auto bad_proj() {
    return &Item::id;
}
"""


def run(cmd: list[str], cwd: pathlib.Path | None = None) -> subprocess.CompletedProcess[str]:
    return subprocess.run(cmd, cwd=cwd, text=True, capture_output=True)


def main() -> int:
    build = run([str(RUNNER), "--build-only"], cwd=ROOT)
    if build.returncode != 0 or not PLUGIN.is_file():
        print("FAIL: could not build libnexus-tidy.so", file=sys.stderr)
        print(build.stdout, build.stderr, file=sys.stderr)
        return 1

    with tempfile.TemporaryDirectory(prefix="nexus-tidy-test-") as td:
        tmp = pathlib.Path(td)
        src_dir = tmp / "src"
        src_dir.mkdir()
        bad_file = src_dir / "bad.cpp"
        clean_file = src_dir / "clean.cpp"
        bad_file.write_text(BAD_CPP, encoding="utf-8")
        clean_file.write_text(CLEAN_CPP, encoding="utf-8")

        res_bad = run([
            "clang-tidy",
            f"--load={PLUGIN}",
            "--checks=-*,nexus-*",
            str(bad_file),
            "--",
            "-std=c++23",
            "-fexceptions",
            "-fcxx-exceptions",
        ])
        out_bad = res_bad.stdout + res_bad.stderr
        expected_checks = [
            "nexus-no-virtual-dispatch",
            "nexus-no-pimpl-impl",
            "nexus-no-std-function",
            "nexus-no-node-hash-map",
            "nexus-no-c-assert",
            "nexus-no-coro-nested-try",
            "nexus-unchecked-expected-access",
        ]
        for chk in expected_checks:
            if chk not in out_bad:
                print(f"FAIL: expected {chk} diagnostic on bad.cpp, got:\n{out_bad}", file=sys.stderr)
                return 1

        res_clean = run([
            "clang-tidy",
            f"--load={PLUGIN}",
            "--checks=-*,nexus-*",
            str(clean_file),
            "--",
            "-std=c++23",
            "-fexceptions",
            "-fcxx-exceptions",
        ])
        out_clean = res_clean.stdout + res_clean.stderr
        if "warning:" in out_clean or "error:" in out_clean:
            print(f"FAIL: unexpected diagnostic on clean.cpp:\n{out_clean}", file=sys.stderr)
            return 1

        # Cross-module member pointer check (.cppm)
        mod_a = src_dir / "mod_a.cppm"
        mod_b = src_dir / "mod_b.cppm"
        pcm_a = tmp / "mod_a.pcm"
        mod_a.write_text(MOD_A, encoding="utf-8")
        mod_b.write_text(MOD_B_BAD, encoding="utf-8")

        pre = run([
            "/usr/bin/clang++",
            "-std=c++23",
            "-x", "c++-module",
            "--precompile",
            str(mod_a),
            "-o", str(pcm_a),
        ])
        if pre.returncode != 0:
            print(f"FAIL: precompiling mod_a.cppm:\n{pre.stderr}", file=sys.stderr)
            return 1

        res_mod = run([
            "clang-tidy",
            f"--load={PLUGIN}",
            "--checks=-*,nexus-no-cross-module-member-ptr",
            str(mod_b),
            "--",
            "-std=c++23",
            "-x", "c++-module",
            f"-fmodule-file=mod_a={pcm_a}",
        ])
        out_mod = res_mod.stdout + res_mod.stderr
        if "nexus-no-cross-module-member-ptr" not in out_mod:
            print(f"FAIL: expected nexus-no-cross-module-member-ptr on mod_b.cppm:\n{out_mod}", file=sys.stderr)
            return 1

    print("PASS: all 8 nexus-tidy plugin checks verified (negative + clean + cross-module).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
