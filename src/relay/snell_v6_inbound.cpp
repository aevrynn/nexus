// Snell v6 inbound relay (shaping modes, constant-time multi-user table, replay protection, TCP reuse, UDP).
module relay;
import std;
import config;
import snell.record;
import snell.packet;
import snell.replay;
import snell.tls_obfs;
import snell.v6_profile;
import snell.v6_record;
import snell.v6_async;
import snell.v6_server;
import rules;
import capy;
import corosio;
import :snell_common;
import :snell_inbound_core;

namespace relay::snell_detail {
    auto acquire_snell_replay_pair(SnellReplayRegistry& registry, snell::View key, std::uint32_t window,
                                   std::optional<std::size_t> replay_cap = std::nullopt)
        -> std::expected<std::pair<std::shared_ptr<snell::ReplayCache<0>>, std::shared_ptr<snell::ReplayCache<0>>>, std::string>;

    namespace {
        struct SnellV6InboundTraits {
            static constexpr char const* kLabel = "Snell v6";
            using Socket = corosio::tcp_socket;
            using Reader = snell::v6::RecordReader;
            using Writer = snell::v6::RecordWriter;
            using ServerStream = snell::v6::ServerStream<Socket>;

            struct Profile {
                snell::v6::ServerOwner<0> owner;
                Profile(snell::v6::ServerCredential cred, std::uint32_t window,
                        std::shared_ptr<snell::ReplayCache<0>> replay,
                        std::shared_ptr<snell::ReplayCache<0>> ping_replay)
                    : owner(std::move(cred), std::chrono::seconds(window), std::move(replay), std::move(ping_replay)) {}
            };

            struct SocketHolder {
                Socket& sock;
                SocketHolder(Socket& client, Profile const&) noexcept : sock(client) {}
                auto socket() noexcept -> Socket& { return sock; }
            };

            struct PacketState {
                snell::v6::AsyncPacket<Socket> packets;
                PacketState(Socket& s, Reader r, Writer w) : packets(s, std::move(r), std::move(w), false) {}
                auto cancel() noexcept -> void { packets.cancel(); }
                auto receive(Clock::time_point dl) { return packets.receive(dl); }
                auto send(snell::Packet const& p, Clock::time_point dl) -> capy::task<bool> {
                    co_return bool(co_await packets.send(p, dl));
                }
            };

            static auto admit_user(Session& session, Profile const& profile, std::optional<std::size_t> index) -> bool {
                if (!index) return true;
                auto const* table = profile.owner.credential().users();
                if (!table) return true;
                auto name = table->user_name(*index);
                return name.empty() || session.admit_principal(name);
            }

            static auto send_error(Socket& sock, Profile& profile, std::optional<Writer>& writer,
                                   std::uint8_t code, std::string_view msg, Clock::time_point dl) -> capy::task<bool> {
                if (!writer) co_return bool(co_await profile.owner.reply_error(sock, code, msg, dl));
                co_return bool(co_await profile.owner.reply_error_reuse(sock, *writer, code, msg, dl));
            }

            static auto send_pong(Socket& sock, Profile& profile, std::optional<Writer>& writer,
                                  Clock::time_point dl) -> capy::task<bool> {
                static constexpr std::array<std::uint8_t, 1> pong{0x01};
                if (!writer) co_return bool(co_await profile.owner.reply_pong(sock, dl));
                co_return bool(co_await snell::v6::send_stream(sock, *writer, pong, dl));
            }

            static auto send_tunnel_ack(Socket& sock, Profile& profile, std::optional<Writer>& writer,
                                        Clock::time_point dl) -> capy::task<bool> {
                if (!writer) {
                    auto initial = co_await profile.owner.reply_tunnel(sock, {}, dl);
                    if (!initial) co_return false;
                    writer.emplace(std::move(*initial));
                    co_return true;
                }
                co_return bool(co_await profile.owner.reply_tunnel_reuse(sock, *writer, {}, dl));
            }

            static auto parse_early_packet(snell::Bytes const& early) -> std::optional<std::optional<snell::Packet>> {
                if (!early.empty()) return std::nullopt;
                return std::optional<snell::Packet>{};
            }

            static auto receive_next(Socket& sock, Profile& profile, Reader& reader, Session& session,
                                     std::optional<std::size_t>& initial_user, Clock::time_point dl)
                -> capy::task<std::optional<std::pair<snell::Request, snell::Bytes>>> {
                auto next = co_await profile.owner.next_request(sock, reader, dl);
                if (!next || session.closed) co_return std::nullopt;
                if (profile.owner.credential().is_multi_user()) {
                    if (!next->user_index) co_return std::nullopt;
                    if (initial_user && *initial_user != *next->user_index) co_return std::nullopt;
                    if (!initial_user) {
                        initial_user = next->user_index;
                        if (!admit_user(session, profile, initial_user)) co_return std::nullopt;
                    }
                }
                co_return std::pair{std::move(next->request), std::move(next->early)};
            }
        };
    }

    auto make_snell_v6_inbound_factory(config::SnellInbound const& cfg, std::shared_ptr<SnellReplayRegistry> registry)
        -> std::expected<InboundFactory, std::string> {
        if (effective_obfs(cfg.obfs_mode) != snell::ObfsMode::none)
            return std::unexpected("Snell v6 inbound does not support obfs options");
        if (!cfg.replay_window_seconds || cfg.replay_window_seconds > 86400)
            return std::unexpected("invalid Snell replay window");
        if (cfg.replay_cache_capacity && ((*cfg.replay_cache_capacity > 0 && *cfg.replay_cache_capacity < 16) ||
            *cfg.replay_cache_capacity > snell::ReplayCache<0>::kUnlimitedDynamicCap))
            return std::unexpected("invalid Snell replay cache capacity");
        if (!registry) return std::unexpected("Snell replay registry is required");
        auto cred = load_v6_server_credential(cfg);
        if (!cred) return std::unexpected(cred.error());
        auto caches = acquire_snell_replay_pair(*registry, cred->psk(), cfg.replay_window_seconds, cfg.replay_cache_capacity);
        if (!caches) return std::unexpected(caches.error());
        auto profile = std::make_unique<SnellV6InboundTraits::Profile>(
            std::move(*cred), cfg.replay_window_seconds, std::move(caches->first), std::move(caches->second));
        return InboundFactory{[profile = std::move(profile)](
                                  Session& session, corosio::io_context& context, rules::RouteProgram const& policy) {
            return serve_snell_inbound<SnellV6InboundTraits>(session, context, policy, *profile);
        }};
    }
}
