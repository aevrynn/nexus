export module quic.connect_udp_target;
import std;

export namespace quic {
    enum class TargetError { invalid_path, invalid_host, invalid_port };
    struct UdpTarget {
        std::string host;
        std::uint16_t port = 0;
    };

    // RFC 9298 fixed well-known URI template (/.well-known/masque/udp/{host}/{port}/).
    // General RFC 6570 templates are not accepted by this parser.
    [[nodiscard]] auto parse_well_known_udp_target(std::string_view path) -> std::expected<UdpTarget, TargetError>;
}
