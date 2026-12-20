-- Pinned Glaze KDL/BEVE fork commit (aevrynn/glaze-kdl). The archive checksum
-- pins the bytes independently of GitHub's branch state.
package = {
    spec = "1",
    name = "glaze-kdl",
    description = "Pinned Glaze KDL and BEVE headers",
    licenses = { "MIT" },
    repo = "https://github.com/aevrynn/glaze-kdl",
    type = "package",
    xpm = {
        linux = {
            ["0.1.2"] = {
                url = "https://github.com/aevrynn/glaze-kdl/archive/0cc1e93fa7720debdb657df530177d6b9b78ee89.tar.gz",
                sha256 = "6052cb74b4223a7ab2a0a669f29ec63b69d4711fe83cc5132ca17be6dbfcb287",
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
            ["mcpp_generated/nexus_glaze_kdl_anchor.c"] = "int nexus_glaze_kdl_headers_anchor(void) { return 0; }\n",
        },
        sources = { "mcpp_generated/nexus_glaze_kdl_anchor.c" },
        targets = { ["glaze-kdl"] = { kind = "lib" } },
        deps = {},
    },
}
