module;
#include <dlfcn.h>
export module relay.module_loader;
import std;

export namespace relay {
    // Factory closures and worker-local pools may outlive the configuration.
    // Keep each module resident until process exit, including during reload.
    template<class Fn>
    auto module_entry(char const* name, char const* symbol) -> std::expected<Fn*, std::string> {
        std::error_code ec;
        auto exe = std::filesystem::read_symlink("/proc/self/exe", ec);
        if (ec || !exe.is_absolute()) return std::unexpected("cannot locate executable for protocol module");
        auto dir = exe.parent_path();
        if (dir == "/usr/bin") dir = "/usr/lib/nexus";
        auto file = dir / (std::string(
#ifdef NEXUS_DISTRIBUTION_CLIENT
            "nxp-"
#else
            "nxd-"
#endif
        ) + name + ".so");
        auto handle = dlopen(file.c_str(), RTLD_NOW | RTLD_LOCAL);
        if (!handle) {
            auto reason = dlerror();
            return std::unexpected(reason ? reason : "cannot load protocol module");
        }
        auto entry = reinterpret_cast<Fn*>(dlsym(handle, symbol));
        if (!entry) {
            dlclose(handle);
            return std::unexpected("incompatible protocol module " + file.string());
        }
        return entry;
    }
}
