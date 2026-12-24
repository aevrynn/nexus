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
            ["0.1.3"] = {
                url = "https://github.com/aevrynn/glaze-kdl/archive/10fd59f5c72a1669660bb1334d3fa4f68f4cddf9.tar.gz",
                sha256 = "c1001589546631e5895e3658e0998e3bda8f556460d5da324fb1156448df4c6c",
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
