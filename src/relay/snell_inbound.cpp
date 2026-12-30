// Snell v5 inbound relay (none/http/tls obfs, single-user & multi-user table, TCP reuse, UDP)
module relay;
import std;
import config;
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
                Profile(snell::Credential c, std::uint32_t window,
                        std::shared_ptr<snell::ReplayCache<0>> replay,
                        std::shared_ptr<snell::ReplayCache<0>> ping_replay,
                        snell::ObfsMode obfs)
                    : owner(std::move(c), std::chrono::seconds(window), std::move(replay), std::move(ping_replay)),
                      obfs_mode(obfs) {}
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
                auto send(snell::Packet p, Clock::time_point dl) {
                    return packets.send(p, {}, dl);
                }
            };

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

            static auto parse_early_packet(snell::Bytes& early) -> std::optional<std::optional<snell::ReceivedPacket>> {
                if (early.empty()) return std::optional<snell::ReceivedPacket>{};
                auto p = snell::parse_packet(std::move(early), true);
                if (!p) return std::nullopt;
                return std::optional<snell::ReceivedPacket>(std::move(*p));
            }
        };
    }
    auto make_snell_v5_factory(snell_detail::Options const& cfg, snell_detail::Plan const& plan, SnellReplayRegistry& registry)
        -> std::expected<InboundFactory, std::string> {
        auto obfs = static_cast<snell::ObfsMode>(plan.obfs);
        auto credential = snell_detail::load_v5_server_credential(cfg);
        if (!credential) return std::unexpected(credential.error());
        auto caches = snell_detail::acquire_snell_replay_pair(registry, credential->psk(), cfg.replay_seconds, plan);
        if (!caches) return std::unexpected(caches.error());
        auto profile = std::make_unique<SnellV5InboundTraits::Profile>(
            std::move(*credential), cfg.replay_seconds,
            std::move(caches->first), std::move(caches->second), obfs);
        return InboundFactory{[profile = std::move(profile)](
                                  Session& session, corosio::io_context& context, rules::RouteProgram const& policy) {
            return serve_snell_inbound<SnellV5InboundTraits>(session, context, policy, *profile);
        }};
    }
}
