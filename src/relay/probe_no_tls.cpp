// HTTPS is unavailable when the TLS client is excluded from this build.
module relay;
import std;
import capy;

namespace relay {
    auto Server::probe_tls(Session&, OutboundProbe&) -> capy::task<std::optional<std::uint32_t>> {
        co_return std::nullopt;
    }
}
