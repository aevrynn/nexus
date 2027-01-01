module platform.system_proxy;
import std;

namespace platform {
    auto query_system_proxy() -> SystemProxyStatus {
        return {.supported = false, .backend = "unsupported"};
    }

    auto enable_system_proxy(SystemProxyConfig const&) -> std::expected<void, std::string> {
        return std::unexpected("iOS proxy settings must be configured by the packet tunnel provider");
    }

    auto disable_system_proxy() -> std::expected<void, std::string> {
        return std::unexpected("iOS proxy settings must be configured by the packet tunnel provider");
    }
}
