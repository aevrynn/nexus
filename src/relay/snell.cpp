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
                Profile(std::string_view h, std::uint16_t p, snell::Credential cred, std::optional<std::size_t> b,
                        std::uint32_t t, TcpSocketOptions o, snell::ObfsMode obfs, std::string_view oh, std::string_view ou)
                    : SnellProfileBase(h, p, std::move(cred), b, t, std::move(o)),
                      obfs_mode(obfs), obfs_host(oh), obfs_uri(ou) {}
            };

            struct DirectTransport {
                TransportSocket obfs;
                DirectTransport(net::UnifiedStreamSocket& base, Profile const& p)
                    : obfs(base, p.obfs_mode, false, p.obfs_host, p.obfs_uri) {}
                auto socket() noexcept -> TransportSocket& { return obfs; }
            };

            struct LazyTransport {
                std::unique_ptr<TransportSocket> obfs;
                auto bind(net::UnifiedStreamSocket& base, Profile const& p) -> void {
                    obfs = std::make_unique<TransportSocket>(base, p.obfs_mode, false, p.obfs_host, p.obfs_uri);
                }
                auto socket() noexcept -> TransportSocket& { return *obfs; }
                auto cancel() noexcept -> void { if (obfs) obfs->cancel(); }
            };

            struct PacketState {
                using RecordStream = snell::AsyncRecord<TransportSocket, snell::Cipher>;
                std::optional<RecordStream> stream;
                std::optional<snell::AsyncPacket<RecordStream>> packets;
                [[nodiscard]] auto active() const noexcept -> bool { return packets.has_value(); }
                auto cancel() noexcept -> void { if (packets) packets->cancel(); }
                auto start(TransportSocket& sock, Profile const& profile, Session& session, Clock::time_point deadline)
                    -> capy::task<TunnelConnectResult> {
                    auto connected = co_await profile.owner.connect(sock, snell::Request{6, {}, "", 0}, {}, deadline);
                    if (session.closed) { sock.cancel(); co_return TunnelConnectResult::failed; }
                    if (!connected) {
                        auto const& e = connected.error();
                        co_return std::holds_alternative<snell::IoError>(e) && std::get<snell::IoError>(e) == snell::IoError::timeout
                            ? TunnelConnectResult::timeout : TunnelConnectResult::failed;
                    }
                    if (!connected->early.empty()) { sock.cancel(); co_return TunnelConnectResult::failed; }
                    stream.emplace(sock, std::move(connected->reader), std::move(connected->writer));
                    packets.emplace(*stream, true);
                    co_return TunnelConnectResult::connected;
                }
                auto send(snell::Packet const& p, Clock::time_point dl) -> capy::task<bool> {
                    co_return bool(co_await packets->send(p, {}, dl));
                }
                auto receive(Clock::time_point dl) { return packets->receive(dl); }
            };

            static auto resume_start(TransportSocket& sock, Profile const& profile, Reuse&& reuse,
                                     snell::Request&& req, Clock::time_point dl) {
                return profile.owner.resume_start(sock, std::move(reuse), std::move(req), dl);
            }
        };
    }

    auto make_snell_factory(config::SnellOutbound const& cfg) -> std::expected<TunnelFactory, std::string> {
        if (cfg.host.empty() || cfg.host.size() > 253 || !cfg.port ||
            !cfg.connect_timeout_ms || cfg.connect_timeout_ms > 3600000 || !cfg.tcp_options.valid())
            return std::unexpected("invalid Snell dial options");
        if (cfg.version == 6) return make_snell_v6_factory(cfg);
        if (cfg.version != 4) return std::unexpected("Snell outbound requires version 4 or 6");
        auto obfs = effective_obfs(cfg.obfs_mode);
        auto visible = [](std::string_view value) {
            return std::ranges::all_of(value, [](unsigned char ch) { return ch > 32 && ch < 127; });
        };
        if ((obfs == snell::ObfsMode::none && (!cfg.obfs_host.empty() || !cfg.obfs_uri.empty())) ||
            (obfs == snell::ObfsMode::tls && !cfg.obfs_uri.empty()) ||
            cfg.obfs_host.size() > 253 || !visible(cfg.obfs_host) ||
            cfg.obfs_uri.size() > 1024 || (!cfg.obfs_uri.empty() && cfg.obfs_uri.front() != '/') || !visible(cfg.obfs_uri))
            return std::unexpected("invalid Snell obfs options");
        std::optional<std::string_view> user;
        if (cfg.user_file) user = *cfg.user_file;
        auto credential = snell::load_credential(cfg.psk_file, user);
        if (!credential) return std::unexpected(credential.error());
        auto profile = std::make_unique<SnellV4Traits::Profile>(
            cfg.host, cfg.port, std::move(*credential), cfg.bootstrap_index, cfg.connect_timeout_ms,
            cfg.tcp_options, obfs, cfg.obfs_host, cfg.obfs_uri);
        return build_snell_outbound_factory<SnellV4Traits>(cfg, std::move(profile));
    }
}
