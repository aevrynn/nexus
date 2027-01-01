// Shared VPN socket setup and peer filtering. Only a protect-path needs
// asynchronous UDP preparation before a caller starts its packet loops.
export module relay:vpn_protection;
import std;
import capy;
import corosio;
import net.operation_token;
import net.udp_connect;
import platform.socket_options;
import :route_interface;
import :session_interface;

export namespace relay::endpoints {
    // A dual-stack socket may report the source as an IPv4-mapped IPv6
    // address. Do not normalize arbitrary native IPv6 peers or ports.
    [[nodiscard]] inline auto vpn_peer_matches(corosio::endpoint const& a, corosio::endpoint const& b) noexcept -> bool {
        if (a.port() != b.port()) return false;
        if (a.is_v6() == b.is_v6()) return a == b;
        auto mapped = (a.is_v6() ? a : b).address().to_v6().to_bytes();
        auto native = (a.is_v6() ? b : a).address().to_v4().to_bytes();
        for (std::size_t i = 0; i < 10; ++i) if (mapped[i]) return false;
        return mapped[10] == 0xff && mapped[11] == 0xff &&
               std::ranges::equal(native, std::span(mapped).subspan(12));
    }

    [[nodiscard]] inline auto is_tcp_psh_packet(std::span<std::uint8_t const> pkt) noexcept -> bool {
        if (pkt.size() < 40) return false;
        auto const ver = pkt[0] >> 4;
        if (ver == 4) {
            if (pkt[9] != 6) return false;
            std::size_t const ihl = static_cast<std::size_t>(pkt[0] & 0x0fu) * 4u;
            return ihl >= 20 && ihl + 14 <= pkt.size() && (pkt[ihl + 13] & 0x08u) != 0;
        }
        return ver == 6 && pkt.size() >= 60 && pkt[6] == 6 && (pkt[53] & 0x08u) != 0;
    }

    [[nodiscard]] inline auto vpn_tx_deadline(std::span<std::uint8_t const> pkt, std::uint64_t now,
                                              std::optional<std::uint64_t> next) noexcept
        -> std::optional<std::uint64_t> {
        if ((!next || now + 25u < *next) && is_tcp_psh_packet(pkt)) return now + 25u;
        return next;
    }

    struct VpnDial {
        Session& session;
        DnsSlot& slot;
        std::stop_source const& host;
        platform::SocketBinding const& binding;
        platform::SocketDeadline deadline;

        [[nodiscard]] auto canceled() const noexcept -> bool {
            return slot.canceled || session.closed || host.stop_requested() || session.stop.stop_requested();
        }

        [[nodiscard]] auto expired() const noexcept -> bool {
            return canceled() || std::chrono::steady_clock::now() >= deadline;
        }

        [[nodiscard]] auto prepare(corosio::udp_socket& socket, corosio::endpoint const& peer) const
            -> std::error_code {
            if (canceled()) return std::make_error_code(std::errc::operation_canceled);
            return net::prepare_udp_socket(socket, peer, binding.configured() ? &binding : nullptr, deadline);
        }

        // Propagate cancellation into a single pending operation. The caller,
        // registration slot and shared host retain independent lifetimes.
        struct Attempt {
            struct Cancel {
                std::stop_source& source;
                auto operator()() const noexcept -> void { source.request_stop(); }
            };
            DnsSlot& slot;
            std::stop_source source;
            std::stop_callback<Cancel> host_stop, session_stop;

            explicit Attempt(VpnDial const& dial)
                : slot(dial.slot), host_stop(dial.host.get_token(), Cancel{source}),
                  session_stop(dial.session.stop.get_token(), Cancel{source}) {
                // L3Tunnel::cancel() uses the same per-dial slot as DNS after
                // its query has drained. Never replace an active DNS operation.
                slot.operation = &source;
                slot.cancel_operation = [](void* p) noexcept { static_cast<std::stop_source*>(p)->request_stop(); };
            }
            ~Attempt() { slot.cancel_operation = nullptr; slot.operation = nullptr; }
        };

        auto wait_until(platform::SocketDeadline until) const -> capy::task<bool> {
            if (expired() || slot.operation || slot.cancel_operation || until >= deadline) co_return false;
            Attempt attempt(*this);
            auto [ec] = co_await net::OperationToken(corosio::delay(until), attempt.source);
            co_return !ec && !attempt.source.stop_requested() && !expired();
        }

        auto protect(corosio::udp_socket& socket, corosio::endpoint const& peer) const
            -> capy::task<std::error_code> {
            if (canceled() || slot.operation || slot.cancel_operation)
                co_return std::make_error_code(std::errc::operation_canceled);

            Attempt attempt(*this);
            auto operation = net::prepare_protected_udp(socket, peer, binding, deadline);
            auto ec = co_await net::OperationToken(std::move(operation), attempt.source);
            if (attempt.source.stop_requested() || canceled()) {
                socket.close();
                co_return std::make_error_code(std::errc::operation_canceled);
            }
            co_return ec;
        }
    };
}
