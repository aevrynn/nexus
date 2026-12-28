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
            ["0.1.6"] = {
                url = "https://github.com/aevrynn/glaze-kdl/archive/9627ef10ad445e466f70e9047ff96aed8152f7fa.tar.gz",
                sha256 = "a13238dc3bbdb84f71393e02f149964436e8b1bbbea44f0fbf0b68d5780599ab",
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
