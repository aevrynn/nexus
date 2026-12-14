-- Official prebuilt Slint 1.19.1 C++ SDK (Skia + Winit + FemtoVG + Software + slint-compiler).
-- Pure extern "C" Rust FFI (0 C++ mangled symbols exported across the libslint_cpp C ABI boundary;
-- Skia inside libslint_cpp links its own internal libstdc++), so Clang llvm@23.1.6 + libc++ links cleanly.
-- SHA-256 digests pinned from https://github.com/slint-ui/slint/releases/tag/v1.19.1.
-- On Windows (NSIS .exe installer), pass NEXUS_SLINT_DIR / SLINT_DIR pointing to the installed SDK.
package = {
    spec = "1",
    homepage = "https://slint.dev",
    name = "slint-cpp-sdk",
    description = "Official prebuilt Slint 1.19.1 C++ SDK (libslint_cpp, headers, slint-compiler)",
    licenses = { "GPL-3.0-only", "LicenseRef-Slint-Royalty-free-2.0", "LicenseRef-Slint-Software-3.0" },
    repo = "https://github.com/slint-ui/slint",
    type = "package",
    archs = { "x86_64", "aarch64", "arm64" },
    xpm = {
        linux = {
            ["1.19.1"] = {
                x86_64 = {
                    url = "https://github.com/slint-ui/slint/releases/download/v1.19.1/Slint-cpp-1.19.1-Linux-x86_64.tar.gz",
                    sha256 = "fd79df65ab912a27a8877fe1a7d1142f6569d92ac3aa8a35d1e67dfb647d9222",
                },
                aarch64 = {
                    url = "https://github.com/slint-ui/slint/releases/download/v1.19.1/Slint-cpp-1.19.1-Linux-arm64.tar.gz",
                    sha256 = "9e01005fc2174cdfbcef91dc3c860f9971bec4e7226107c2226dd511ffcf46b7",
                },
            },
        },
        macosx = {
            ["1.19.1"] = {
                url = "https://github.com/slint-ui/slint/releases/download/v1.19.1/Slint-cpp-1.19.1-Darwin-arm64.tar.gz",
                sha256 = "1b8c886a8e0c06d256ca24a746c0cd2718fa9872ce87a286c3be792df7409cea",
            },
        },
    },
    mcpp = {
        language = "c++23",
        import_std = false,
        include_dirs = { "include/slint", "*/include/slint" },
        generated_files = {
            ["mcpp_generated/slint_sdk_anchor.c"] = "int nexus_slint_cpp_sdk_anchor(void) { return 0; }\n",
        },
        sources = { "mcpp_generated/slint_sdk_anchor.c" },
        targets = { ["slint-cpp-sdk"] = { kind = "lib" } },
        deps = {},
    },
}
