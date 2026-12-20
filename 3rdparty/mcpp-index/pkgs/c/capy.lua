-- Pinned upstream source (unpatched; all prior Nexus fixes merged upstream).
package = {
  spec = "1", name = "capy", licenses = { "BSL-1.0" },
  description = "Pinned upstream Capy coroutine library", repo = "https://github.com/cppalliance/capy", type = "package",
  xpm = {
    linux = { ["0.2.25"] = { url = "https://github.com/cppalliance/capy/archive/41298876bbe8f520ede7f9f7170ff239a92d8b72.tar.gz", sha256 = "c0291e1ed3442042ea91b79e030048f09c39f25bc94c5364469197a8d720b314" } },
    macosx = { ref = "linux" },
    windows = { ref = "linux" },
  },
  mcpp = { language = "c++23", import_std = false,
    include_dirs = { "*/include", "*" }, private_include_dirs = { "*" },
    sources = { "*/src/**/*.cpp" }, defines = { "BOOST_CAPY_NO_LIB", "BOOST_CAPY_STATIC_LINK" }, cxxflags = { "-DBOOST_CAPY_SOURCE" },
    linux = { ldflags = { "-lpthread" } },
    targets = { ["capy"] = { kind = "lib" } }, deps = {} },
}
