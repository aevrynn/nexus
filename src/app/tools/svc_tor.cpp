module cli.proxy_services;
import std;
import capy;
import corosio;
import config;
import logging;
import logging.cli;
import platform.ip_address;
import platform.socket_options;
import relay.tor_outbound;

namespace cli {
    namespace {
        using Clock = std::chrono::steady_clock;

        auto resolve_control_eps(corosio::io_context& io, std::string const& host, std::uint16_t port,
            Clock::time_point dl) -> capy::task<std::expected<std::vector<corosio::endpoint>, std::string>> {
            if (auto ip = platform::parse_ip_address(host)) {
                if (ip->size == 4) {
                    corosio::ipv4_address::bytes_type b{};
                    std::copy_n(ip->bytes.begin(), 4, b.begin());
                    co_return std::vector<corosio::endpoint>{corosio::endpoint(corosio::ipv4_address(b), port)};
                }
                co_return std::vector<corosio::endpoint>{corosio::endpoint(corosio::ipv6_address(ip->bytes), port)};
            }
            auto stop = co_await capy::this_coro::stop_token;
            if (stop.stop_requested()) co_return std::unexpected("tor control: resolve canceled");
            corosio::resolver res(io);
            auto [ec, list] = co_await corosio::timeout(res.resolve(host, std::to_string(port)), dl);
            if (ec || list.empty()) co_return std::unexpected("tor control: cannot resolve " + host);
            std::vector<corosio::endpoint> eps;
            for (auto const& ep : list) eps.push_back(ep);
            if (eps.empty()) co_return std::unexpected("tor control: cannot resolve " + host);
            co_return eps;
        }

        auto connect_tcp(corosio::io_context& io, std::string const& host, std::uint16_t port, Clock::time_point dl)
            -> capy::task<std::expected<corosio::tcp_socket, std::string>> {
            auto eps = co_await resolve_control_eps(io, host, port, dl);
            if (!eps) co_return std::unexpected(std::move(eps.error()));
            auto stop = co_await capy::this_coro::stop_token;
            for (auto const& ep : *eps) {
                if (stop.stop_requested() || Clock::now() >= dl) break;
                corosio::tcp_socket sock(io);
                if (sock.open(ep.address().family())) continue;
                if (platform::invoke_protect_fd(static_cast<int>(sock.native_handle())))
                    co_return std::unexpected("tor control: protect_fd failed");
                auto [ce] = co_await corosio::timeout(sock.connect(ep), dl);
                if (!ce) co_return sock;
                if (ce == capy::cond::canceled || capy::is_timeout(ce)) break;
            }
            co_return std::unexpected("tor control: connect failed to " + host + ":" + std::to_string(port));
        }

        auto send_all(corosio::tcp_socket& sock, std::string_view data, Clock::time_point dl) -> capy::task<bool> {
            auto [we, n] = co_await corosio::timeout(capy::write(sock, capy::const_buffer(data.data(), data.size())), dl);
            co_return !we && n == data.size();
        }

        auto recv_reply(corosio::tcp_socket& sock, Clock::time_point dl)
            -> capy::task<std::expected<relay::tor::ControlReply, std::string>> {
            std::string raw;
            std::array<char, 1024> buf{};
            while (raw.size() < 16384) {
                auto [re, n] = co_await corosio::timeout(sock.read_some(capy::mutable_buffer(buf.data(), buf.size())), dl);
                if (n > 0) {
                    raw.append(buf.data(), n);
                    // Final ControlPort reply line has space after 3-digit code and ends with \r\n.
                    if (raw.ends_with("\r\n")) {
                        auto prev = raw.size() >= 3 ? raw.rfind('\n', raw.size() - 3) : std::string::npos;
                        auto last = prev == std::string::npos ? std::string_view(raw) : std::string_view(raw).substr(prev + 1);
                        if (last.size() >= 4 && last[3] == ' ') break;
                    }
                }
                if (re) {
                    if (capy::is_eof(re)) break;
                    if (capy::is_timeout(re) || Clock::now() >= dl) co_return std::unexpected("tor control: read timeout");
                    co_return std::unexpected("tor control: read error");
                }
                if (n == 0) break;
            }
            co_return relay::tor::parse_control_reply(raw);
        }

        auto control_exchange_coro(corosio::io_context& io, relay::tor::Config const& cfg, std::string_view command)
            -> capy::task<std::expected<relay::tor::ControlReply, std::string>> {
            auto auth = relay::tor::build_control_authenticate(cfg);
            if (!auth) co_return std::unexpected(std::move(auth.error()));
            struct Wipe {
                std::string& s;
                ~Wipe() {
                    for (volatile char* p = s.data(); p < s.data() + s.size(); ++p) *p = '\0';
                }
            } wipe{*auth};
            auto dl = Clock::now() + std::chrono::seconds(2);
            auto sock = co_await connect_tcp(io, cfg.control_host, cfg.control_port, dl);
            if (!sock) co_return std::unexpected(std::move(sock.error()));
            if (!co_await send_all(*sock, *auth, dl)) co_return std::unexpected("tor control: AUTHENTICATE send failed");
            auto arep = co_await recv_reply(*sock, dl);
            if (!arep) co_return std::unexpected(std::move(arep.error()));
            if (!arep->ok) co_return std::unexpected(std::format("tor control: AUTHENTICATE rejected ({})", arep->code));
            if (!co_await send_all(*sock, command, dl)) co_return std::unexpected("tor control: command send failed");
            auto crep = co_await recv_reply(*sock, dl);
            if (!crep) co_return std::unexpected(std::move(crep.error()));
            if (!crep->ok) co_return std::unexpected(std::format("tor control: command rejected ({})", crep->code));
            co_return crep;
        }

        auto timed_control_exchange(corosio::io_context& io, relay::tor::Config const& cfg, std::string_view command)
            -> capy::task<std::expected<relay::tor::ControlReply, std::string>> {
            auto work = [](corosio::io_context& ioc, relay::tor::Config const& c, std::string_view cmd)
                -> capy::task<capy::results<std::expected<relay::tor::ControlReply, std::string>>> {
                co_return capy::results<std::expected<relay::tor::ControlReply, std::string>>{
                    {}, co_await control_exchange_coro(ioc, c, cmd)};
            };
            auto [ec, res] = co_await corosio::timeout(work(io, cfg, command), Clock::now() + std::chrono::seconds(3));
            if (ec) co_return std::unexpected("tor control: exchange timed out");
            co_return std::move(res);
        }

        struct TorState {
            relay::tor::Config config;
            std::optional<std::size_t> outbound_index;
            ~TorState() { config.cleanse(); }

            auto control_exchange(std::string_view command) -> std::expected<relay::tor::ControlReply, std::string> {
                corosio::io_context io;
                std::expected<relay::tor::ControlReply, std::string> out =
                    std::unexpected("tor control: exchange did not complete");
                capy::run_async(io.get_executor(),
                    [&](auto res) noexcept { out = std::move(res); },
                    [](std::exception_ptr) noexcept {})(timed_control_exchange(io, config, command));
                io.run();
                return out;
            }
        };
    }

#ifdef NEXUS_PROTOCOL_MODULES
#define init_tor_service nx_tor_service
#define tor_signal_newnym nx_tor_signal
#define tor_query_bootstrap nx_tor_bootstrap
#endif
    auto init_tor_service(config::TorServiceConfig const& cfg, logging::Runtime& logs, TorHooks hooks)
        -> std::expected<ServiceHandle, std::string> {
        relay::tor::Config tc{
            .socks_host = cfg.socks_host,
            .socks_port = cfg.socks_port,
            .control_host = cfg.control_host,
            .control_port = cfg.control_port,
            .control_password = cfg.control_password,
            .cookie_hex = cfg.cookie_hex,
            .isolate_streams = cfg.isolate_streams,
            .allow_remote_socks = cfg.allow_remote_socks,
        };
        if (auto ok = relay::tor::validate_config(tc); !ok)
            return std::unexpected(std::move(ok.error()));

        auto st = std::make_unique<TorState>(TorState{std::move(tc), std::nullopt});
        if (hooks.register_outbound) {
            auto idx = hooks.register_outbound(cfg);
            if (!idx) return std::unexpected("tor outbound registration failed: " + idx.error());
            st->outbound_index = *idx;
        }
        logs.emit(logging::Level::info, logging::Domain::core, 101, {},
            "tor service wired (socks {}:{}, control {}:{}, isolate={})",
            cfg.socks_host, cfg.socks_port, cfg.control_host, cfg.control_port, cfg.isolate_streams);
        return ServiceHandle::create(std::move(st));
    }

    auto tor_signal_newnym(ServiceHandle& h) -> std::expected<void, std::string> {
        if (!h.state) return std::unexpected("tor service not active");
        auto rep = static_cast<TorState*>(h.state.get())->control_exchange(relay::tor::build_control_newnym());
        if (!rep) return std::unexpected(std::move(rep.error()));
        return {};
    }

    auto tor_query_bootstrap(ServiceHandle& h) -> std::expected<int, std::string> {
        if (!h.state) return std::unexpected("tor service not active");
        auto cmd = relay::tor::build_control_getinfo("status/bootstrap-phase");
        if (!cmd) return std::unexpected(std::move(cmd.error()));
        auto rep = static_cast<TorState*>(h.state.get())->control_exchange(*cmd);
        if (!rep) return std::unexpected(std::move(rep.error()));
        return rep->bootstrap_progress.value_or(0);
    }
}
