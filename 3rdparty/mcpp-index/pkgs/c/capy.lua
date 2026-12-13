-- Pinned upstream source; Nexus consumers apply the verified exact patch.
package = {
  spec = "1", name = "capy", licenses = { "BSL-1.0" },
  description = "Pinned upstream Capy coroutine library", repo = "https://github.com/cppalliance/capy", type = "package",
  xpm = {
    linux = { ["0.2.23"] = { url = "https://github.com/cppalliance/capy/archive/e889acc0639ac0628c516f9b86751877c79f8401.tar.gz", sha256 = "ded8476899357f5c6bedf5cea53852e1836649bc0cf7d549bd5e14d6d6b8ecc7" } },
    macosx = { ref = "linux" },
    windows = { ref = "linux" },
  },
  mcpp = { language = "c++23", import_std = false,
    include_dirs = { "*/include", "*" }, private_include_dirs = { "*" },
    sources = { "*/src/**/*.cpp" }, defines = { "BOOST_CAPY_NO_LIB", "BOOST_CAPY_STATIC_LINK" }, cxxflags = { "-DBOOST_CAPY_SOURCE" },
    linux = { ldflags = { "-lpthread" } },
    targets = { ["capy"] = { kind = "lib" } }, deps = {} },
}
