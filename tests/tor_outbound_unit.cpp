
import std;
import relay.tor_outbound;

template <class T>
inline auto require(T const& cond, std::source_location loc = std::source_location::current()) -> void {
    if (!static_cast<bool>(cond)) { std::cerr << "FAIL " << loc.file_name() << ":" << loc.line() << "\n"; std::exit(1); }
}

int main() {
    relay::tor::Config safe_cfg;
    require(relay::tor::validate_config(safe_cfg).has_value());

    relay::tor::Config remote_cfg{.socks_host = "192.0.2.10"};
    require(!relay::tor::validate_config(remote_cfg).has_value());

    auto greet = relay::tor::build_socks5_greeting(true);
    require(greet == std::vector<std::uint8_t>({0x05, 0x02, 0x00, 0x02}));

    auto iso = *relay::tor::build_socks5_isolation_auth("stream-1", "tok");
    require(iso[0] == 0x01 && iso[1] == 8);

    constexpr std::string_view kOnion = "duckduckgogg42xjoc72x3sjasowoarfbgcmvfimaftt6twagswzczad.onion";
    auto req = *relay::tor::build_socks5_connect_domain(kOnion, 443);
    require(req[0] == 0x05 && req[1] == 0x01 && req[3] == 0x03 && req[4] == kOnion.size());

    auto auth_cmd = *relay::tor::build_control_authenticate({.cookie_hex = "deadbeef0102"});
    require(auth_cmd == "AUTHENTICATE deadbeef0102\r\n");
    require(relay::tor::build_control_newnym() == "SIGNAL NEWNYM\r\n");
    require(*relay::tor::build_control_getinfo("status/bootstrap-phase") == "GETINFO status/bootstrap-phase\r\n");
    require(!relay::tor::build_control_getinfo("bad\r\nSIGNAL SHUTDOWN").has_value());

    auto rep = *relay::tor::parse_control_reply(
        "250-status/bootstrap-phase=NOTICE BOOTSTRAP PROGRESS=100 TAG=done SUMMARY=\"Done\"\r\n250 OK\r\n");
    require(rep.ok && rep.code == 250 && rep.bootstrap_progress == 100);

    std::println("tor-outbound-unit passed");
    return 0;
}
