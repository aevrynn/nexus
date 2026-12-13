// Snell v5 inbound relay (none/http/tls obfs, single-user & multi-user table, TCP reuse, UDP)
// plus shared replay registry and version dispatch to Snell v6 inbound.
module relay;
import std;
import config;
import crypto;
import snell.record;
import snell.cipher;
import snell.owner;
import snell.replay;
import snell.tls_obfs;
import snell.server_reply;
import snell.server_stream;
import snell.async_record;
import snell.async_packet;
import snell.packet;
import rules;
import capy;
import corosio;
import :snell_common;
import :snell_inbound_core;

namespace relay {
    struct SnellReplayRegistry {
        using CachePair = std::pair<std::shared_ptr<snell::ReplayCache<0>>, std::shared_ptr<snell::ReplayCache<0>>>;
        struct Entry {
            std::shared_ptr<snell::ReplayCache<0>> replay;
            std::shared_ptr<snell::ReplayCache<0>> ping_replay;
            std::uint32_t window;
            std::size_t cap;
            snell::Bytes psk;
            Entry(snell::View key, std::uint32_t seconds, std::size_t main_cap, std::size_t ping_cap)
                : replay(std::make_shared<snell::ReplayCache<0>>(main_cap)),
                  ping_replay(std::make_shared<snell::ReplayCache<0>>(ping_cap)),
                  window(seconds), cap(main_cap), psk(key.begin(), key.end()) {}
            ~Entry() { crypto::cleanse(psk); }
        };
        std::mutex mutex;
        std::vector<std::unique_ptr<Entry>> entries;
        auto acquire_caches(snell::View key, std::uint32_t window,
                            std::optional<std::size_t> replay_cap = std::nullopt) -> std::expected<CachePair, std::string> {
            std::size_t main_cap = snell::ReplayCache<0>::kDefaultDynamicCap;
            std::size_t ping_cap = 65536;
            if (replay_cap) {
                main_cap = *replay_cap == 0 ? 0
                    : std::clamp<std::size_t>(*replay_cap, 16, snell::ReplayCache<0>::kUnlimitedDynamicCap);
                ping_cap = main_cap == 0 ? 0 : std::clamp<std::size_t>(main_cap / 4, 16, main_cap);
            }
            std::lock_guard lock(mutex);
            auto const now = std::chrono::steady_clock::now();
            std::erase_if(entries, [now](std::unique_ptr<Entry> const& e) {
                return e->replay.use_count() == 1 && e->ping_replay.use_count() == 1 &&
                    e->replay->prune_and_empty(now) && e->ping_replay->prune_and_empty(now);
            });
            for (auto const& entry : entries) {
                if (crypto::constant_time_equal(entry->psk, key)) {
                    if (entry->window != window || entry->cap != main_cap)
                        return std::unexpected("Snell listeners sharing a PSK require the same replay window and capacity");
                    return CachePair{entry->replay, entry->ping_replay};
                }
            }
            auto entry = std::make_unique<Entry>(key, window, main_cap, ping_cap);
            CachePair pair{entry->replay, entry->ping_replay};
            entries.push_back(std::move(entry));
            return pair;
        }
    };

    auto create_snell_replay_registry() -> std::shared_ptr<SnellReplayRegistry> {
        return std::make_shared<SnellReplayRegistry>();
    }

    namespace snell_detail {
        auto acquire_snell_replay_pair(SnellReplayRegistry& registry, snell::View key, std::uint32_t window,
                                       std::optional<std::size_t> replay_cap)
            -> std::expected<std::pair<std::shared_ptr<snell::ReplayCache<0>>, std::shared_ptr<snell::ReplayCache<0>>>, std::string> {
            return registry.acquire_caches(key, window, replay_cap);
        }
    }

    namespace {
        using namespace snell_detail;

        struct SnellV5InboundTraits {
            static constexpr char const* kLabel = "Snell";
            using Socket = SnellObfsSocket<corosio::tcp_socket>;
            using Reader = snell::Record<snell::Cipher>;
            using Writer = snell::Record<snell::Cipher>;
            using ServerStream = snell::ServerStream<Socket>;

            struct Profile {
                snell::ServerOwner<0> owner;
                snell::ObfsMode obfs_mode;
                std::vector<std::string> user_names;
                Profile(snell::Credential c, std::uint32_t window,
                        std::shared_ptr<snell::ReplayCache<0>> replay,
                        std::shared_ptr<snell::ReplayCache<0>> ping_replay,
                        snell::ObfsMode obfs, std::vector<std::string> names)
                    : owner(std::move(c), std::chrono::seconds(window), std::move(replay), std::move(ping_replay)),
                      obfs_mode(obfs), user_names(std::move(names)) {}
            };

            struct SocketHolder {
                Socket sock;
                SocketHolder(corosio::tcp_socket& client, Profile const& p) : sock(client, p.obfs_mode, true) {}
                auto socket() noexcept -> Socket& { return sock; }
            };

            struct PacketState {
                snell::AsyncRecord<Socket, snell::Cipher> records;
                snell::AsyncPacket<decltype(records)> packets;
                PacketState(Socket& s, Reader r, Writer w) : records(s, std::move(r), std::move(w)), packets(records, false) {}
                auto cancel() noexcept -> void { packets.cancel(); }
                auto receive(Clock::time_point dl) { return packets.receive(dl); }
                auto send(snell::Packet const& p, Clock::time_point dl) -> capy::task<bool> {
                    co_return bool(co_await packets.send(p, {}, dl));
                }
            };

            static auto admit_user(Session& session, Profile const& profile, std::optional<std::size_t> index) -> bool {
                if (!index || *index >= profile.user_names.size()) return true;
                auto const& name = profile.user_names[*index];
                return name.empty() || session.admit_principal(name);
            }

            static auto send_error(Socket& sock, Profile& profile, std::optional<Writer>& writer,
                                   std::uint8_t code, std::string_view msg, Clock::time_point dl) -> capy::task<bool> {
                if (!writer) co_return bool(co_await snell::server_error_reply(sock, profile.owner.psk(), code, msg, dl));
                co_return bool(co_await snell::send_record(sock, *writer, snell::encode_error_reply(code, msg), {}, dl));
            }

            static auto send_pong(Socket& sock, Profile& profile, std::optional<Writer>& writer,
                                  Clock::time_point dl) -> capy::task<bool> {
                static constexpr std::array<std::uint8_t, 1> pong{1};
                if (!writer) co_return bool(co_await snell::server_initial_reply(sock, profile.owner.psk(), pong, dl));
                co_return bool(co_await snell::send_record(sock, *writer, pong, {}, dl));
            }

            static auto send_tunnel_ack(Socket& sock, Profile& profile, std::optional<Writer>& writer,
                                        Clock::time_point dl) -> capy::task<bool> {
                if (!writer) {
                    auto initial = co_await snell::server_reply(sock, profile.owner.psk(), dl);
                    if (!initial) co_return false;
                    writer.emplace(std::move(*initial));
                    co_return true;
                }
                snell::Bytes ack{0};
                co_return bool(co_await snell::send_record(sock, *writer, ack, {}, dl));
            }

            static auto parse_early_packet(snell::Bytes const& early) -> std::optional<std::optional<snell::Packet>> {
                if (early.empty()) return std::optional<snell::Packet>{};
                auto p = snell::parse_packet(early, true);
                if (!p) return std::nullopt;
                return std::optional<snell::Packet>(std::move(*p));
            }

            static auto receive_next(Socket& sock, Profile& profile, Reader& reader, Session& session,
                                     std::optional<std::size_t>& initial_user, Clock::time_point dl)
                -> capy::task<std::optional<std::pair<snell::Request, snell::Bytes>>> {
                auto next = co_await snell::receive_record(sock, reader, dl);
                if (!next || next->empty() || session.closed) co_return std::nullopt;
                struct ErasePlain { snell::Bytes& bytes; ~ErasePlain() { crypto::cleanse(bytes); } } erase_plain{*next};
                auto parsed = snell::parse_request(*next);
                if (!parsed) co_return std::nullopt;
                struct EraseIdentity { snell::Request& req; ~EraseIdentity() { crypto::cleanse(req.client_id); } } erase_id{parsed->request};
                if (profile.owner.is_multi_user()) {
                    auto matched = profile.owner.authenticate(parsed->request);
                    if (!matched) co_return std::nullopt;
                    if (initial_user && *initial_user != matched->index) co_return std::nullopt;
                    if (!initial_user) {
                        initial_user = matched->index;
                        if (!admit_user(session, profile, initial_user)) co_return std::nullopt;
                    }
                } else if (!profile.owner.accepts(parsed->request)) {
                    co_return std::nullopt;
                }
                snell::Bytes early(next->begin() + static_cast<std::ptrdiff_t>(parsed->consumed), next->end());
                crypto::cleanse(parsed->request.client_id);
                parsed->request.client_id.clear();
                co_return std::pair{std::move(parsed->request), std::move(early)};
            }
        };
    }

    auto make_snell_inbound_factory(config::SnellInbound const& cfg, std::shared_ptr<SnellReplayRegistry> registry)
        -> std::expected<InboundFactory, std::string> {
        if (!cfg.replay_window_seconds || cfg.replay_window_seconds > 86400)
            return std::unexpected("invalid Snell replay window");
        if (cfg.replay_cache_capacity && ((*cfg.replay_cache_capacity > 0 && *cfg.replay_cache_capacity < 16) ||
            *cfg.replay_cache_capacity > snell::ReplayCache<0>::kUnlimitedDynamicCap))
            return std::unexpected("invalid Snell replay cache capacity");
        if (!registry) return std::unexpected("Snell replay registry is required");
        if (cfg.version == 6) return snell_detail::make_snell_v6_inbound_factory(cfg, std::move(registry));
        if (cfg.version != 5) return std::unexpected("unsupported Snell inbound version (expected 5 or 6)");
        auto obfs = snell_detail::effective_obfs(cfg.obfs_mode);
        auto credential = snell_detail::load_v5_server_credential(cfg);
        if (!credential) return std::unexpected(credential.error());
        auto caches = registry->acquire_caches(credential->psk(), cfg.replay_window_seconds, cfg.replay_cache_capacity);
        if (!caches) return std::unexpected(caches.error());
        std::vector<std::string> names;
        names.reserve(cfg.users.size());
        for (auto const& u : cfg.users) names.push_back(u.name);
        auto profile = std::make_unique<SnellV5InboundTraits::Profile>(
            std::move(*credential), cfg.replay_window_seconds,
            std::move(caches->first), std::move(caches->second), obfs, std::move(names));
        return InboundFactory{[profile = std::move(profile)](
                                  Session& session, corosio::io_context& context, rules::RouteProgram const& policy) {
            return serve_snell_inbound<SnellV5InboundTraits>(session, context, policy, *profile);
        }};
    }
}
