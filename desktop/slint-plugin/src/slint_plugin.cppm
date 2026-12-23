export module nexus.mplugin.slint;

import std;
import mcpp;

export namespace nexus::mplugin::slint {

struct Options {
    std::string target_name = "nexus-desktop";
    std::vector<std::string> sources{};
    std::string edition = "1.19";
    std::string cpp_namespace = "nexus_ui";
    std::string style = "fluent";
    std::string embed_resources = "embed-files";
    int compilation_units = 16;
    std::vector<std::string> include_paths{};
    std::vector<std::pair<std::string, std::string>> library_paths{};
    std::string translation_domain{};
    bool no_default_translation_context = false;
    std::string scale_factor{};
    std::string bundle_translations{};
    bool windows_gui_subsystem = true;
    std::string dep_name = "slint-cpp-sdk";
    std::string xpkg_namespace = "mcpplibs";
    std::string xpkg_name = "slint-cpp-sdk";
    std::string sdk_version = "1.19.1";
    std::vector<std::string> watch_globs{"ui/**/*.slint", "ui/icons/*.svg", "ui/icons/*.png"};
    std::vector<std::string> extra_linux_rpaths{"$ORIGIN/../lib/nexus-desktop"};
};

namespace detail {

namespace fs = std::filesystem;

inline auto env_str(char const* key) -> std::string {
    char const* v = std::getenv(key);
    return (v && *v) ? std::string(v) : std::string{};
}

inline auto compiler_filename() -> std::string {
#ifdef _WIN32
    return "slint-compiler.exe";
#else
    return "slint-compiler";
#endif
}

inline auto is_valid_sdk_root(fs::path const& root) -> bool {
    std::error_code ec;
    return fs::is_regular_file(root / "bin" / compiler_filename(), ec) &&
           fs::is_regular_file(root / "include" / "slint" / "slint.h", ec);
}

inline auto normalize_sdk_root(fs::path candidate) -> std::optional<fs::path> {
    if (candidate.empty()) return std::nullopt;
    std::error_code ec;
    candidate = fs::weakly_canonical(candidate, ec);
    if (ec) ec.clear();
    if (is_valid_sdk_root(candidate)) return candidate;

    // Accept unstripped archive root containing one Slint-cpp-* child directory.
    if (fs::is_directory(candidate, ec)) {
        for (auto const& entry : fs::directory_iterator(candidate, ec)) {
            if (entry.is_directory(ec) && is_valid_sdk_root(entry.path())) {
                return entry.path();
            }
        }
    }
    return std::nullopt;
}

struct ResolvedSdk {
    fs::path root;
    std::string source_kind; // "env", "override", "payload", "path"
    std::string payload_id;
};

inline auto resolve_sdk(Options const& opts) -> std::optional<ResolvedSdk> {
    std::string const target_os = mcpp::target_os();

    for (char const* var : {"NEXUS_SLINT_DIR", "SLINT_DIR"}) {
        if (auto val = env_str(var); !val.empty()) {
            if (auto found = normalize_sdk_root(fs::path(val))) {
                return ResolvedSdk{*found, "env", ""};
            }
            std::println("build.mcpp: {}='{}' does not contain a valid Slint C++ SDK (bin/{} + include/slint/slint.h)",
                         var, val, compiler_filename());
            return std::nullopt;
        }
    }

    if (!opts.dep_name.empty()) {
        std::string ddir = mcpp::dep_dir(opts.dep_name.c_str());
        if (ddir.empty() && !opts.xpkg_name.empty()) {
            ddir = mcpp::dep_dir(opts.xpkg_name.c_str());
        }
        if (!ddir.empty()) {
            if (auto found = normalize_sdk_root(fs::path(ddir))) {
                return ResolvedSdk{*found, "payload", opts.dep_name};
            }
        }
    }

    if (!opts.xpkg_name.empty()) {
        std::string const xdir = mcpp::xpkg_dir(opts.xpkg_namespace.c_str(), opts.xpkg_name.c_str());
        if (!xdir.empty()) {
            if (auto found = normalize_sdk_root(fs::path(xdir))) {
                std::string const src = mcpp::xpkg_source(opts.xpkg_namespace.c_str(), opts.xpkg_name.c_str());
                std::string const pid = opts.xpkg_namespace + ":" + opts.xpkg_name;
                return ResolvedSdk{*found, src.empty() ? "payload" : src, pid};
            }
        }
    }

    std::vector<fs::path> local_candidates;
    if (auto home = env_str("HOME"); !home.empty()) {
        local_candidates.push_back(fs::path(home) / ".local" / "opt" / ("slint-cpp-" + opts.sdk_version));
    }
    if (target_os == "windows") {
        local_candidates.push_back(fs::path("C:/slint-cpp-" + opts.sdk_version));
        if (auto lad = env_str("LOCALAPPDATA"); !lad.empty()) {
            local_candidates.push_back(fs::path(lad) / ("slint-cpp-" + opts.sdk_version));
        }
    }
    for (auto const& cand : local_candidates) {
        if (auto found = normalize_sdk_root(cand)) {
            return ResolvedSdk{*found, "path", ""};
        }
    }

    return std::nullopt;
}

inline auto configure_runtime_and_link(fs::path const& sdk_root, Options const& opts) -> bool {
    std::string const os = mcpp::target_os();
    std::error_code ec;

    fs::path const inc_dir = sdk_root / "include" / "slint";
    fs::path const lib_dir = sdk_root / "lib";
    mcpp::include_dir(inc_dir.string().c_str());
    mcpp::link_search(lib_dir.string().c_str());

    if (os == "windows") {
        fs::path const dll_lib = lib_dir / "slint_cpp.dll.lib";
        fs::path const plain_lib = lib_dir / "slint_cpp.lib";
        if (fs::is_regular_file(dll_lib, ec)) {
            mcpp::link_lib("slint_cpp.dll");
        } else if (fs::is_regular_file(plain_lib, ec)) {
            mcpp::link_lib("slint_cpp");
        } else {
            std::println("build.mcpp: Slint import library not found under '{}'", lib_dir.string());
            return false;
        }
        fs::path const bin_dll = sdk_root / "bin" / "slint_cpp.dll";
        fs::path const lib_dll = lib_dir / "slint_cpp.dll";
        if (fs::is_regular_file(bin_dll, ec)) {
            mcpp::deploy(bin_dll.string().c_str(), ".");
            mcpp::runtime_search_dir((sdk_root / "bin").string().c_str());
        } else if (fs::is_regular_file(lib_dll, ec)) {
            mcpp::deploy(lib_dll.string().c_str(), ".");
            mcpp::runtime_search_dir(lib_dir.string().c_str());
        }
        if (opts.windows_gui_subsystem && !opts.target_name.empty()) {
            mcpp::windows_subsystem(opts.target_name.c_str(), "windows");
        }
        return true;
    }

    if (os == "macos" || os == "macosx" || os == "darwin") {
        fs::path const dylib = lib_dir / "libslint_cpp.dylib";
        if (!fs::is_regular_file(dylib, ec)) {
            std::println("build.mcpp: missing '{}'", dylib.string());
            return false;
        }
        mcpp::link_lib("slint_cpp");
        mcpp::deploy(dylib.string().c_str(), ".");
        mcpp::link_flag("-Wl,-rpath,@executable_path");
        mcpp::link_flag("-Wl,-rpath,@loader_path");
        return true;
    }

    // Linux / ELF
    fs::path const so = lib_dir / "libslint_cpp.so";
    if (!fs::is_regular_file(so, ec)) {
        std::println("build.mcpp: missing '{}'", so.string());
        return false;
    }
    mcpp::link_lib("slint_cpp");
    mcpp::deploy(so.string().c_str(), ".");
    mcpp::link_flag("-Wl,--enable-new-dtags");
    mcpp::link_flag("-Wl,-rpath,$ORIGIN");
    for (auto const& rp : opts.extra_linux_rpaths) {
        std::string const flag = "-Wl,-rpath," + rp;
        mcpp::link_flag(flag.c_str());
    }
    return true;
}

} // namespace detail

inline auto compile(Options const& opts) -> int {
    namespace fs = std::filesystem;

    mcpp::rerun_if_env_changed("NEXUS_SLINT_DIR");
    mcpp::rerun_if_env_changed("SLINT_DIR");
    mcpp::rerun_if_env_changed("SLINT_STYLE");
    mcpp::rerun_if_env_changed("SLINT_EMBED_RESOURCES");
    mcpp::rerun_if_env_changed("HOME");
    mcpp::rerun_if_env_changed("LOCALAPPDATA");

    for (auto const& glob : opts.watch_globs) {
        mcpp::rerun_if_changed_glob(glob.c_str());
    }

    auto sdk = detail::resolve_sdk(opts);
    if (!sdk) {
        std::println(
            "build.mcpp: Slint v{} C++ SDK not found. Pass `--features gui` on Linux/macOS to auto-fetch "
            "slint-cpp-sdk, set NEXUS_SLINT_DIR or SLINT_DIR, install into ~/.local/opt/slint-cpp-{} "
            "(or C:\\slint-cpp-{} on Windows), or build headless bridge/tests with `mcpp build` / `mcpp test`.",
            opts.sdk_version, opts.sdk_version, opts.sdk_version);
        return 1;
    }

    fs::path const compiler = sdk->root / "bin" / detail::compiler_filename();
    std::string const compiler_str = compiler.string();
    mcpp::decision("tool:nexus.mplugin.slint:slint-compiler", sdk->source_kind.c_str(),
                   compiler_str.c_str(), "", 0, sdk->payload_id.c_str());

    fs::path const out_dir = fs::path(mcpp::out_dir()) / "slint";
    std::error_code ec;
    fs::create_directories(out_dir, ec);
    mcpp::include_dir(out_dir.string().c_str());

    if (!detail::configure_runtime_and_link(sdk->root, opts)) return 1;

    std::string const style = detail::env_str("SLINT_STYLE").empty()
        ? opts.style : detail::env_str("SLINT_STYLE");
    std::string const embed = detail::env_str("SLINT_EMBED_RESOURCES").empty()
        ? opts.embed_resources : detail::env_str("SLINT_EMBED_RESOURCES");
    std::string const domain = opts.translation_domain.empty()
        ? opts.target_name : opts.translation_domain;

    fs::path const manifest = mcpp::manifest_dir();

    for (auto const& rel_src : opts.sources) {
        fs::path abs_src = fs::path(rel_src);
        if (abs_src.is_relative()) abs_src = manifest / abs_src;
        abs_src = fs::weakly_canonical(abs_src, ec);
        if (ec) {
            ec.clear();
            abs_src = manifest / rel_src;
        }
        std::string const stem = abs_src.stem().string();
        std::string const abs_src_str = abs_src.string();
        std::string const header_str = (out_dir / (stem + ".h")).string();
        std::string const depfile_str = (out_dir / (stem + ".d")).string();
        std::string const action_id = "slint-" + stem;
        std::string const desc = "Slint " + rel_src;

        mcpp::action act;
        act.id = action_id.c_str();
        act.role = mcpp::roles::source;
        act.description = desc.c_str();
        act.depfile = depfile_str.c_str();
        act.input(abs_src_str.c_str());
        act.input(compiler_str.c_str());
        act.output(header_str.c_str());

        act.arg(compiler_str.c_str())
           .arg(abs_src_str.c_str())
           .arg("-f").arg("cpp")
           .arg("-o").arg(header_str.c_str())
           .arg("--depfile").arg(depfile_str.c_str());

        if (!style.empty()) {
            act.arg("--style").arg(style.c_str());
        }
        if (!opts.edition.empty()) {
            std::string const ed = "--edition=" + opts.edition;
            act.arg(ed.c_str());
        }
        if (!embed.empty()) {
            std::string const em = "--embed-resources=" + embed;
            act.arg(em.c_str());
        }
        if (!domain.empty()) {
            std::string const td = "--translation-domain=" + domain;
            act.arg(td.c_str());
        }
        if (opts.no_default_translation_context) {
            act.arg("--no-default-translation-context");
        }
        if (!opts.cpp_namespace.empty()) {
            std::string const ns = "--cpp-namespace=" + opts.cpp_namespace;
            act.arg(ns.c_str());
        }
        for (auto const& inc : opts.include_paths) {
            fs::path p(inc);
            if (p.is_relative()) p = manifest / p;
            std::string const p_str = p.string();
            act.arg("-I").arg(p_str.c_str());
        }
        for (auto const& [lib_name, lib_path] : opts.library_paths) {
            std::string const lp = lib_name + "=" + lib_path;
            act.arg("-L").arg(lp.c_str());
        }
        if (!opts.scale_factor.empty()) {
            std::string const sf = "--scale-factor=" + opts.scale_factor;
            act.arg(sf.c_str());
        }
        if (!opts.bundle_translations.empty()) {
            std::string const bt = "--bundle-translations=" + opts.bundle_translations;
            act.arg(bt.c_str());
        }

        int const units = std::max(0, opts.compilation_units);
        for (int i = 1; i <= units; ++i) {
            std::string const cpp_str =
                (out_dir / ("slint_generated_" + stem + "_" + std::to_string(i) + ".cpp")).string();
            act.output(cpp_str.c_str());
            std::string const flag = "--cpp-file=" + cpp_str;
            act.arg(flag.c_str());
        }

        act.submit();
    }

    return 0;
}

} // namespace nexus::mplugin::slint
