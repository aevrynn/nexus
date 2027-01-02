module dns.quic_query;
import std;
import platform.wall_clock;
import crypto;
import dns.corosio_query;
import dns.input_budget;
import net.datagram_driver;
import net.udp_connect;
import platform.ip_address;
import platform.socket_options;
import quic.cid_registry;
import quic.connection;
import quic.datagram_port;
import quic.datagram_session;
import quic.transport_memory;
import tls.fingerprint;
import tls.profiles;
import capy;
import corosio;
import ngtcp2;
import quic.client_resumption;
import dns.quic_query_runtime;

namespace dns::doq_detail {
    using Cache = tls::ResumptionCache<8,quic::TransportTicket>;
    struct ResumptionPolicy {
        static constexpr bool supports_early_data = true;
        using Tls = quic::ResumingTlsClient<Cache, tls::PskSteadyClock>;
        // A connection may still be draining when the context service stops.
        using TicketCache = std::shared_ptr<Cache>;

        static auto make_ticket_cache() -> TicketCache {
            return std::make_shared<Cache>();
        }

        class Profile {
            std::array<std::uint8_t, 16> generation_;

        public:
            tls::ClientProfile tls;
            platform::SocketBinding binding;
            std::chrono::milliseconds connect_timeout;
            QuicDnsDatagramFactory datagram;
            bool early_data;
            std::optional<platform::IpAddress> server_ip;

            Profile(tls::ClientProfile identity, platform::SocketBinding socket, std::chrono::milliseconds timeout,
                std::array<std::uint8_t, 16> generation, bool early, QuicDnsDatagramFactory route)
                : generation_(generation), tls(std::move(identity)), binding(std::move(socket)), connect_timeout(timeout), datagram(std::move(route)), early_data(early), server_ip(platform::parse_ip_address(tls.server_name)) {}
            Profile(Profile const&) = delete;
            auto operator=(Profile const&) -> Profile& = delete;

            auto anchors(this Profile const& self) noexcept -> std::span<std::span<std::uint8_t const> const> {
                return self.tls.anchor_views();
            }

            auto scope(this Profile const& self, corosio::endpoint const& peer) noexcept
                -> std::array<std::uint8_t, 39> {
                // Generation, address family, port, 16 address bytes and the IPv6 zone.
                std::array<std::uint8_t, 39> scope{};
                std::ranges::copy(self.generation_, scope.begin());
                std::ranges::copy(quic::ticket_peer_scope(peer), scope.begin() + self.generation_.size());
                return scope;
            }
        };

        static auto make_profile(tls::ClientProfile identity, platform::SocketBinding socket, std::chrono::milliseconds timeout,
            bool early_data, QuicDnsDatagramFactory datagram)
            -> std::expected<std::shared_ptr<Profile const>, std::string> {
            std::array<std::uint8_t, 16> generation{};
            if (!crypto::random_bytes(generation)) return std::unexpected("cannot initialize DoQ ticket scope");
            return std::make_shared<Profile const>(std::move(identity), std::move(socket), timeout, generation, early_data, std::move(datagram));
        }

        static auto initialize_tls(std::optional<Tls>& session, tls::FingerprintHello hello, Profile const& profile,
            corosio::endpoint const& peer, TicketCache const& tickets, bool replayable) -> bool {
            auto now = platform::WallClock::seconds(profile.tls.wall_clock.get());
            auto const& server = profile.tls.server_name;
            auto kind = profile.server_ip ? tls::PeerNameKind::ip : tls::PeerNameKind::dns;
            auto name = profile.server_ip ? profile.server_ip->view() : std::span(reinterpret_cast<std::uint8_t const*>(server.data()), server.size());
            auto setup = quic::ClientResumptionSetup<Cache>::create(std::move(hello.hello), hello.initial_groups(),
                profile.anchors(), kind, name, now, "doq", *tickets, profile.scope(peer), profile.early_data && replayable);
            if (!setup) return false;
            session.emplace(std::move(*setup));
            return true;
        }
    };
}

namespace dns {
    auto stop_quic_queries(corosio::io_context& context) noexcept -> void {
        doq_detail::stop_quic_queries_with<doq_detail::ResumptionPolicy>(context);
    }
    auto resume_quic_queries(corosio::io_context& context) noexcept -> void {
        doq_detail::resume_quic_queries_with<doq_detail::ResumptionPolicy>(context);
    }
    auto make_quic_query(std::string_view server_name, std::string_view ca_file, platform::SocketBinding binding,
        std::chrono::milliseconds connect_timeout, bool early_data, QuicDnsDatagramFactory datagram,
        std::shared_ptr<platform::WallClock> const& clock)
        -> std::expected<detail::ProtectedQuery, std::string> {
        return doq_detail::make_quic_query_with<doq_detail::ResumptionPolicy>(
            server_name, ca_file, std::move(binding), connect_timeout, early_data, std::move(datagram), clock);
    }
}
