// Snell v6 outbound relay (TCP, UDP, connection reuse pool, shaping modes, and detour chaining).
module relay;
import std;
import config;
import snell.record;
import snell.packet;
import snell.v6_profile;
import snell.v6_record;
import snell.v6_async;
import snell.v6_client;
import net.unified_stream;
import capy;
import corosio;
import :snell_common;
import :snell_outbound_core;

namespace relay::snell_detail {
    namespace {
        struct SnellV6Traits {
            static constexpr char const* kLabel = "Snell v6";
            using Owner = snell::v6::ClientOwner;
            using Credential = snell::v6::ClientCredential;
            using TransportSocket = net::UnifiedStreamSocket;
            using Stream = snell::v6::ClientStream<TransportSocket>;
            using Reuse = snell::v6::ClientReuse<TransportSocket>;

            struct Profile : SnellProfileBase<SnellV6Traits> {
                using SnellProfileBase::SnellProfileBase;
            };

            struct DirectTransport {
                TransportSocket& raw;
                DirectTransport(TransportSocket& base, Profile const&) noexcept : raw(base) {}
                auto socket() noexcept -> TransportSocket& { return raw; }
            };

            struct PacketState {
                snell::v6::AsyncPacket<TransportSocket> packets;
                PacketOutput output;
                PacketState(TransportSocket& socket, snell::v6::ClientConnected&& connected)
                    : packets(socket, std::move(connected.reader), std::move(connected.writer), true) {}
                auto cancel() noexcept -> void { packets.cancel(); }
                auto send(snell::Packet const& p, Clock::time_point dl) { return packets.send(p, dl); }
                auto receive(Clock::time_point dl) { return packets.receive(dl); }
            };

            static auto resume_start(TransportSocket& sock, Profile const& profile, Reuse&& reuse,
                                     snell::Request&& req, Clock::time_point dl) {
                return profile.owner.resume_start(sock, std::move(reuse), std::move(req), {}, dl);
            }
        };
    }

    auto make_snell_v6_factory(snell_detail::Options const& cfg, snell_detail::Plan const& plan, TcpSocketOptions const& tcp) -> std::expected<TunnelFactory, std::string> {
        std::optional<std::string_view> user;
        if (cfg.user_file) user = cfg.user_file;
        auto cred = load_v6_client_credential(cfg.psk_file, to_v6_mode(plan), user);
        if (!cred) return std::unexpected(std::move(cred.error()));
        auto profile = std::make_unique<SnellV6Traits::Profile>(
            cfg.host, cfg.port, std::move(*cred), bootstrap(cfg), cfg.timeout_ms, tcp);
        return build_snell_outbound_factory<SnellV6Traits>(cfg, plan.stream, tcp, std::move(profile));
    }
}
