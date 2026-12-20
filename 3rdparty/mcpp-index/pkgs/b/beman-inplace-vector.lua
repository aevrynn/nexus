-- Pinned Beman Project reference implementation of C++26 P0843 std::inplace_vector.
-- Archive checksum pins the bytes independently of GitHub's branch state.
package = {
    spec = "1",
    name = "beman-inplace-vector",
    description = "Pinned Beman inplace_vector (C++26 P0843)",
    licenses = { "Apache-2.0 WITH LLVM-exception" },
    repo = "https://github.com/bemanproject/inplace_vector",
    type = "package",
    xpm = {
        linux = {
            ["0.1.1"] = {
                url = "https://github.com/bemanproject/inplace_vector/archive/2e882c00c555c3f6e80d9fa21d4446ebd0c034af.tar.gz",
                sha256 = "28ca15e3934eb81b7c1cd26492f5bffb3079d91441e2c7e59b3bb33c8f8c4d08",
            },
        },
        macosx = { ref = "linux" },
        windows = { ref = "linux" },
    },
    mcpp = {
        language = "c++23",
        import_std = false,
        include_dirs = { "*/include" },
        generated_files = {
            ["mcpp_generated/nexus_beman_inplace_vector_anchor.c"] = "int nexus_beman_inplace_vector_headers_anchor(void) { return 0; }\n",
        },
        sources = { "mcpp_generated/nexus_beman_inplace_vector_anchor.c" },
        targets = { ["beman-inplace-vector"] = { kind = "lib" } },
        deps = {},
    },
}
