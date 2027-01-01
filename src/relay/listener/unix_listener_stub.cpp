module relay;
import std;
import capy;
import corosio;

namespace relay {
    auto serve_fixed_unix(Session& session, io::io_context&, std::string_view) -> capy::task<> {
        session.close();
        session.done = true;
        co_return;
    }

    auto Server::accept_unix() -> capy::task<> {
        co_return;
    }

    auto Server::set_fixed_unix_target(std::string_view) -> bool {
        return false;
    }

    auto Server::start_unix(std::string_view, unsigned) -> std::expected<void, std::error_code> {
        return std::unexpected(std::make_error_code(std::errc::operation_not_supported));
    }
}
