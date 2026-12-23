-- Official BLAKE3 C implementation at the pinned upstream revision.
-- Upstream portable C sources plus the aarch64 NEON guard source.
package = {
  spec = "1", name = "blake3",
  description = "Pinned portable BLAKE3 C sources", licenses = { "Apache-2.0", "CC0-1.0" },
  repo = "https://github.com/BLAKE3-team/BLAKE3", type = "package",
  archs = { "x86_64", "arm64", "aarch64" },
  xpm = {
    linux = { ["1.8.10"] = {
      url = "https://github.com/BLAKE3-team/BLAKE3/archive/5598db50296ffeb363f7fe37e81c99fa5eb35121.tar.gz",
      sha256 = "696dc8e981958d1ebcdd63a1f9b19f0298a897d3c5e55ef7a18704e1b350bef3",
    } },
    macosx = { ref = "linux" },
    windows = { ref = "linux" },
  },
  mcpp = { language = "c++23", import_std = false,
    include_dirs = { "*/c" },
    defines = { "BLAKE3_NO_SSE2", "BLAKE3_NO_SSE41",
                "BLAKE3_NO_AVX2", "BLAKE3_NO_AVX512" },
    generated_files = {
      ["mcpp_generated/blake3_neon_guard.c"] = "#if defined(__aarch64__) || defined(_M_ARM64)\n#include \"blake3_neon.c\"\n#else\ntypedef int blake3_neon_guard_unused;\n#endif\n",
    },
    sources = { "*/c/blake3.c", "*/c/blake3_dispatch.c", "*/c/blake3_portable.c", "mcpp_generated/blake3_neon_guard.c" },
    windows = { cflags = { "-DWIN32_LEAN_AND_MEAN", "-D_CRT_SECURE_NO_WARNINGS" } },
  },
}
