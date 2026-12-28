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
            ["0.1.7"] = {
                url = "https://github.com/aevrynn/glaze-kdl/archive/e146da05bc3230c2152c685c17c8ff108c7802cd.tar.gz",
                sha256 = "cb8e85bb8dcdafc4e30101f684b65562a96925ca59ddbd0025e0b8840e471cbf",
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
