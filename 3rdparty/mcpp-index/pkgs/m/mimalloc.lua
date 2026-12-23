-- Unmodified upstream mimalloc source, pinned archive.
-- Compiled as C++ (upstream MI_USE_CXX=ON) with -fno-builtin-malloc so global
-- operator new/new[] overrides throw std::bad_alloc on OOM instead of abort().
package = {
  spec = "1", name = "mimalloc",
  description = "Pinned mimalloc static global-override allocator", licenses = { "MIT" },
  repo = "https://github.com/microsoft/mimalloc", type = "package",
  archs = { "x86_64", "arm64", "aarch64" },
  xpm = { linux = { ["3.7.3"] = {
    url = "https://github.com/microsoft/mimalloc/archive/refs/tags/v3.7.3.tar.gz",
    sha256 = "c588f4c202a6e009258125f163b4964a435aa2c9abc0f158de2a7c8d2682e684",
  } } },
  mcpp = { language = "c++26", import_std = false,
    include_dirs = { "*/include", "*/src" }, private_include_dirs = { "*/src" },
    defines = { "MI_MALLOC_OVERRIDE=1", "MI_LIBC_MUSL=1", "_DEFAULT_SOURCE" },
    cxxflags = { "-fno-builtin-malloc" },
    generated_files = {
      ["mcpp_generated/mimalloc_static.cpp"] = "#include \"static.c\"\n",
    },
    sources = { "mcpp_generated/mimalloc_static.cpp" },
    targets = { ["mimalloc"] = { kind = "lib" } }, deps = {},
    linux = { ldflags = { "-lpthread", "-lrt" } },
  },
}
