module platform.service_manager;
import std;

namespace platform {
    namespace {
        constexpr char unavailable[] = "iOS does not support installing or controlling system services";
    }

    auto install_service(ServiceSpec const&, std::string const&, bool)
        -> std::expected<std::string, std::string> {
        return std::unexpected(unavailable);
    }

    auto uninstall_service(std::string const&, bool, bool, std::string const&)
        -> std::expected<void, std::string> {
        return std::unexpected(unavailable);
    }

    auto control_service(std::string const&, std::string_view, bool) -> std::expected<void, std::string> {
        return std::unexpected(unavailable);
    }

    auto query_service_status(std::string const&, bool) -> ServiceStatus {
        return {.state = ServiceState::unknown, .backend = "unsupported", .detail = unavailable};
    }
}
