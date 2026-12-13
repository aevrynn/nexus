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

            struct LazyTransport {
                TransportSocket* raw = nullptr;
                auto bind(TransportSocket& base, Profile const&) noexcept -> void { raw = &base; }
                auto socket() noexcept -> TransportSocket& { return *raw; }
                auto cancel() noexcept -> void {}
            };

            struct PacketState {
                std::optional<snell::v6::AsyncPacket<TransportSocket>> packets;
                [[nodiscard]] auto active() const noexcept -> bool { return packets.has_value(); }
                auto cancel() noexcept -> void { if (packets) packets->cancel(); }
                auto start(TransportSocket& sock, Profile const& profile, Session& session, Clock::time_point deadline)
                    -> capy::task<TunnelConnectResult> {
                    auto connected = co_await profile.owner.open_udp(sock, deadline);
                    if (session.closed) { sock.cancel(); co_return TunnelConnectResult::failed; }
                    if (!connected) {
                        auto const& e = connected.error();
                        co_return std::holds_alternative<snell::IoError>(e) && std::get<snell::IoError>(e) == snell::IoError::timeout
                            ? TunnelConnectResult::timeout : TunnelConnectResult::failed;
                    }
                    packets.emplace(sock, std::move(connected->reader), std::move(connected->writer), true);
                    co_return TunnelConnectResult::connected;
                }
                auto send(snell::Packet const& p, Clock::time_point dl) -> capy::task<bool> {
                    co_return bool(co_await packets->send(p, dl));
                }
                auto receive(Clock::time_point dl) { return packets->receive(dl); }
            };

            static auto resume_start(TransportSocket& sock, Profile const& profile, Reuse&& reuse,
                                     snell::Request&& req, Clock::time_point dl) {
                return profile.owner.resume_start(sock, std::move(reuse), std::move(req), {}, dl);
            }
        };
    }

    auto make_snell_v6_factory(config::SnellOutbound const& cfg) -> std::expected<TunnelFactory, std::string> {
        if (effective_obfs(cfg.obfs_mode) != snell::ObfsMode::none ||
            !cfg.obfs_host.empty() || !cfg.obfs_uri.empty())
            return std::unexpected("Snell v6 does not support obfs options");
        std::optional<std::string_view> user;
        if (cfg.user_file) user = *cfg.user_file;
        auto cred = load_v6_client_credential(cfg.psk_file, to_v6_mode(cfg.mode), user);
        if (!cred) return std::unexpected(cred.error());
        auto profile = std::make_unique<SnellV6Traits::Profile>(
            cfg.host, cfg.port, std::move(*cred), cfg.bootstrap_index, cfg.connect_timeout_ms, cfg.tcp_options);
        return build_snell_outbound_factory<SnellV6Traits>(cfg, std::move(profile));
    }
}
