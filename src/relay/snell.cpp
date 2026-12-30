module relay;
import std;
import config;
import snell.record;
import snell.cipher;
import snell.owner;
import snell.client_owner;
import snell.client_start;
import snell.async_record;
import snell.packet;
import snell.async_packet;
import snell.credential_file;
import snell.tls_obfs;
import net.unified_stream;
import capy;
import corosio;
import :snell_common;
import :snell_outbound_core;

namespace relay {
    namespace {
        using namespace snell_detail;

        struct SnellV4Traits {
            static constexpr char const* kLabel = "Snell";
            using Owner = snell::ClientOwner;
            using Credential = snell::Credential;
            using TransportSocket = SnellObfsSocket<net::UnifiedStreamSocket>;
            using Stream = snell::ClientStream<TransportSocket>;
            using Reuse = snell::ClientReuse<TransportSocket>;

            struct Profile : SnellProfileBase<SnellV4Traits> {
                snell::ObfsMode obfs_mode;
                std::string obfs_host, obfs_uri;
                Profile(std::string_view h, std::uint16_t p, snell::Credential&& cred, std::optional<std::size_t> b,
                        std::uint32_t t, TcpSocketOptions const& o, snell::ObfsMode obfs, std::string_view oh, std::string_view ou)
                    : SnellProfileBase(h, p, std::move(cred), b, t, o),
                      obfs_mode(obfs), obfs_host(oh), obfs_uri(ou) {}
            };

            struct DirectTransport {
                TransportSocket obfs;
                DirectTransport(net::UnifiedStreamSocket& base, Profile const& p)
                    : obfs(base, p.obfs_mode, false, p.obfs_host, p.obfs_uri) {}
                auto socket() noexcept -> TransportSocket& { return obfs; }
            };

            struct PacketState {
                using RecordStream = snell::AsyncRecord<TransportSocket, snell::Cipher>;
                RecordStream stream;
                snell::AsyncPacket<RecordStream> packets;
                PacketOutput output;
                PacketState(TransportSocket& socket, snell::ClientConnected&& connected)
                    : stream(socket, std::move(connected.reader), std::move(connected.writer)), packets(stream, true) {}
                auto cancel() noexcept -> void { packets.cancel(); }
                auto send(snell::Packet const& p, Clock::time_point dl) { return packets.send(p, {}, dl); }
                auto receive(Clock::time_point dl) { return packets.receive(dl); }
            };

            static auto resume_start(TransportSocket& sock, Profile const& profile, Reuse&& reuse,
                                     snell::Request&& req, Clock::time_point dl) {
                return profile.owner.resume_start(sock, std::move(reuse), std::move(req), dl);
            }
        };
    }
    auto make_snell_v4_factory(snell_detail::Options const& cfg, snell_detail::Plan const& plan, TcpSocketOptions const& tcp) -> std::expected<TunnelFactory, std::string> {
        auto obfs = static_cast<snell::ObfsMode>(plan.obfs);
        std::optional<std::string_view> user;
        if (cfg.user_file) user = cfg.user_file;
        auto credential = snell::load_credential(cfg.psk_file, user);
        if (!credential) return std::unexpected(std::move(credential.error()));
        auto profile = std::make_unique<SnellV4Traits::Profile>(
            cfg.host, cfg.port, std::move(*credential), bootstrap(cfg), cfg.timeout_ms,
            tcp, obfs, cfg.obfs_host, cfg.obfs_uri);
        return build_snell_outbound_factory<SnellV4Traits>(cfg, plan.stream, tcp, std::move(profile));
    }
}
