-- Upstream LLVM libc++ and libc++abi for the private iOS framework runtime.
local source = {
  url = "https://github.com/mcpplibs/libcxx/archive/refs/tags/23.1.3.1.tar.gz",
  sha256 = "e47a563f4adfcf6397fa553016a0d70c127186dfa9abc314df12efa110ad7542",
}

package = {
  spec = "1",
  namespace = "llvm",
  name = "libcxx",
  description = "Private LLVM C++ runtime built for the target",
  licenses = { "Apache-2.0 WITH LLVM-exception" },
  repo = "https://github.com/mcpplibs/libcxx",
  type = "package",
  xpm = {
    linux = { ["23.1.3.1"] = source },
    macosx = { ["23.1.3.1"] = source },
  },
  mcpp = "*/mcpp.toml",
}
