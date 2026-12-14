-- Pinned upstream source (unpatched; all prior Nexus fixes merged upstream).
package = {
  spec = "1", name = "capy", licenses = { "BSL-1.0" },
  description = "Pinned upstream Capy coroutine library", repo = "https://github.com/cppalliance/capy", type = "package",
  xpm = {
    linux = { ["0.2.24"] = { url = "https://github.com/cppalliance/capy/archive/7c807613b4dbb747e0f92fe5951a95387a52cf78.tar.gz", sha256 = "63d009294fd87661f632f84abba77fe39206f303318e71f82fd65d7824473a75" } },
    macosx = { ref = "linux" },
    windows = { ref = "linux" },
  },
  mcpp = { language = "c++23", import_std = false,
    include_dirs = { "*/include", "*" }, private_include_dirs = { "*" },
    sources = { "*/src/**/*.cpp" }, defines = { "BOOST_CAPY_NO_LIB", "BOOST_CAPY_STATIC_LINK" }, cxxflags = { "-DBOOST_CAPY_SOURCE" },
    linux = { ldflags = { "-lpthread" } },
    targets = { ["capy"] = { kind = "lib" } }, deps = {} },
}
