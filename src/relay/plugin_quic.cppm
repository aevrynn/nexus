// QUIC packet engine for worker-owned C plugins. No private socket or event loop.
module;
#include "../../include/nexus/protocol_runtime.h"
module relay:plugin_quic;
import std;
import corosio;
import crypto;
import ngtcp2;
import quic.connection;
import quic.endpoint_path;
import quic.tls_client;
import quic.transport_memory;
import quic.transport_options;
import tls.certificate_trust;
import tls.fingerprint;
import tls.profiles;
import platform.ip_address;
import platform.wall_clock;
import relay.session_quota;

namespace relay::plugin::quic_client {
    namespace n = ::ngtcp2;
    using Bytes = std::span<std::uint8_t const>;
    inline auto timestamp() noexcept -> std::uint64_t {
        using namespace std::chrono;
        return static_cast<std::uint64_t>(duration_cast<nanoseconds>(steady_clock::now().time_since_epoch()).count());
    }
    struct Verify {
        tls::ClientProfile const& profile;
        auto operator()(std::span<Bytes const> chain) const -> std::expected<void, tls::CertificateTrustError> {
            auto const& name = profile.server_name;
            auto ip = platform::parse_ip_address(name);
            auto identity = ip ? ip->view() : Bytes(reinterpret_cast<std::uint8_t const*>(name.data()), name.size());
            return tls::verify_server_certificate_chain(chain, profile.anchors,
                ip ? tls::PeerNameKind::ip : tls::PeerNameKind::dns, identity,
                platform::calibrated_wall_seconds(), profile.certificate_pins);
        }
    };

    struct Client {
        using Tls = quic::TlsClient<Verify>;
        using Connection = quic::Connection<Tls, Client>;
        SessionQuota::Lease quota;
        quic::EndpointPath path;
        nx_quic_event event;
        void* user;
        bool ready = false, failed = false;
        struct Stream {
            std::uint64_t unread = 0;
            bool finished = false, closed = false;
        };
        std::map<std::int64_t, Stream> streams;
        quic::NativeTransportMemory<> memory;
        std::optional<Tls> handshake;
        std::optional<Connection> connection;

        Client(SessionQuota::Lease lease, corosio::endpoint local, corosio::endpoint peer,
               nx_quic_event callback, void* context, std::size_t limit)
            : quota(std::move(lease)), path(local, peer), event(callback), user(context), memory(limit) {}

        auto start(tls::ShapedClientProfile const& identity, quic::TransportOptions const& options) -> bool {
            auto const& p = identity.profile();
            if (p.alpn.size() != 1) return false;
            std::array<std::string_view, 1> protocols{p.alpn.front()};
            std::optional<std::string_view> sni;
            if (!platform::parse_ip_address(p.server_name)) sni = p.server_name;
            auto config = tls::make_profile_fingerprint_config(identity.fingerprint(), p.key_share,
                p.hybrid_only, tls::HandshakeTransport::quic);
            auto hello = tls::make_fingerprint_hello(sni, protocols, config, tls::HandshakeTransport::quic, Bytes{}, {}, false);
            if (!hello) return false;
            handshake.emplace(std::move(hello->hello), hello->initial_groups(), Verify{p}, protocols.front());
            connection.emplace(*handshake, *this);
            using Profile = quic::TransportProfile<0, 262144>;
            auto settings = Profile::settings(options);
            auto params = Profile::parameters(options);
            std::array<std::uint8_t, 24> ids;
            if (!settings || !params || !crypto::random_bytes(ids)) return false;
            n::ngtcp2_cid src{}, dst{};
            n::ngtcp2_cid_init(&src, ids.data(), 8);
            n::ngtcp2_cid_init(&dst, ids.data() + 8, 16);
            settings->initial_ts = timestamp();
            return !connection->start(false, dst, src, path.native(), *settings, *params, memory.transport());
        }

        auto signal(std::uint32_t type, std::int64_t id = -1, std::uint64_t offset = 0,
                    Bytes data = {}, std::uint64_t code = 0) -> int {
            return event(user, type, id, offset, data.data(), data.size(), code) ? n::err_callback_failure : 0;
        }
        auto handshake_complete(Connection& c) -> int {
            if (!handshake->complete()) return n::err_callback_failure;
            ready = true;
            auto peer = n::ngtcp2_conn_get_remote_transport_params2(c.native());
            return signal(NX_QUIC_READY, -1, 0, {}, peer ? peer->max_datagram_frame_size : 0);
        }
        auto handshake_confirmed(Connection&) -> int { return signal(NX_QUIC_CONFIRMED); }
        auto connection_closed(Connection&, int) noexcept -> void {}
        auto add_connection_id(Connection&, n::ngtcp2_cid const&, n::ngtcp2_stateless_reset_token const&) -> int { return 0; }
        auto remove_connection_id(Connection&, n::ngtcp2_cid const&) -> int { return 0; }
        auto stream_limit(Connection&, bool bidi, std::uint64_t limit) -> int {
            return signal(NX_QUIC_WRITABLE, bidi ? -1 : -2, limit);
        }
        auto stream_limit(Connection&, std::int64_t id, std::uint64_t limit, void*) -> int {
            return signal(NX_QUIC_WRITABLE, id, limit);
        }
        auto stream_data(Connection&, std::uint32_t flags, std::int64_t id, std::uint64_t off, Bytes data, void*) -> int {
            streams[id].unread += data.size();
            return signal(NX_QUIC_DATA | ((flags & n::stream_data_flag_fin) ? NX_QUIC_FIN : 0u), id, off, data);
        }
        auto stream_acked(Connection&, std::int64_t id, std::uint64_t off, std::uint64_t length, void*) -> int {
            return signal(NX_QUIC_ACK, id, off, {}, length);
        }
        auto stream_close(Connection& c, std::uint32_t, std::int64_t id, std::uint64_t rx, std::uint64_t tx, void*) -> int {
            auto it = streams.find(id);
            if (it != streams.end()) {
                if (it->second.unread) it->second.closed = true;
                else streams.erase(it);
            }
            if (id & 1) {
                if (id & 2) n::ngtcp2_conn_extend_max_streams_uni(c.native(), 1);
                else n::ngtcp2_conn_extend_max_streams_bidi(c.native(), 1);
            }
            return signal(NX_QUIC_CLOSED, id, rx, {}, tx);
        }
        auto stream_reset(Connection&, std::int64_t id, std::uint64_t final_size, std::uint64_t code, void*) -> int {
            return signal(NX_QUIC_RESET, id, final_size, {}, code);
        }
        auto stop_sending(Connection&, std::int64_t id, std::uint64_t code, void*) -> int {
            return signal(NX_QUIC_STOP, id, 0, {}, code);
        }
        auto datagram(Connection&, Bytes data) -> int { return signal(NX_QUIC_DATAGRAM, -1, 0, data); }

        auto execute(nx_quic_op& op, std::uint64_t now) -> bool {
            op.accepted = 0;
            op.produced = op.consumed = 0;
            auto& c = *connection;
            auto native = c.native();
            if (!native || (op.length && !op.data)) return false;
            if (op.kind == NX_QUIC_INPUT) {
                if (!op.length || op.length > 65535 || c.read(path.native(), nullptr, {op.data, op.length}, now)) return false;
                op.accepted = 1;
                return true;
            }
            if (op.kind != NX_QUIC_FLUSH && !ready) return true;
            bool bidi = op.kind == NX_QUIC_OPEN_BIDI;
            if (bidi || op.kind == NX_QUIC_OPEN_UNI) {
                op.stream = -1;
                auto error = bidi ? n::ngtcp2_conn_open_bidi_stream(native, &op.stream, nullptr)
                                  : n::ngtcp2_conn_open_uni_stream(native, &op.stream, nullptr);
                if (error) return error == n::err_stream_id_blocked;
                streams.try_emplace(op.stream);
                op.accepted = 1;
                return true;
            }
            if (op.kind == NX_QUIC_CONSUME || op.kind == NX_QUIC_ABORT) {
                auto it = streams.find(op.stream);
                if (it == streams.end()) return true;
                if (op.kind == NX_QUIC_CONSUME) {
                    if (op.value > it->second.unread) return false;
                    if (!it->second.closed && n::ngtcp2_conn_extend_max_stream_offset(native, op.stream, op.value)) return false;
                    n::ngtcp2_conn_extend_max_offset(native, op.value);
                    it->second.unread -= op.value;
                    if (it->second.closed && !it->second.unread) streams.erase(it);
                } else {
                    if (it->second.closed || op.value >= (std::uint64_t{1} << 62)) return true;
                    if (n::ngtcp2_conn_shutdown_stream(native, 0, op.stream, op.value)) return false;
                }
                op.accepted = 1;
                return true;
            }
            if (!op.packet || op.capacity < 1500) return false;
            std::span packet(op.packet, op.capacity);
            n::ngtcp2_vec vec{const_cast<std::uint8_t*>(op.data), op.length};
            if (op.kind == NX_QUIC_FLUSH) {
                auto result = c.write_packet(packet, nullptr, nullptr, now);
                if (!result) return false;
                op.produced = *result;
                op.accepted = 1;
            } else if (op.kind == NX_QUIC_SEND_DATAGRAM) {
                auto peer = n::ngtcp2_conn_get_remote_transport_params2(native);
                if (!peer || !peer->max_datagram_frame_size || op.length > 65535) return true;
                auto result = c.write_datagram(packet, nullptr, nullptr, op.value, {&vec, 1}, now);
                if (!result) return c.active() && result.error() == n::err_invalid_argument;
                op.produced = result->packet_bytes;
                if (result->accepted) { op.accepted = 1; op.consumed = op.length; }
            } else if (op.kind == NX_QUIC_SEND || op.kind == NX_QUIC_SEND_FIN) {
                auto it = streams.find(op.stream);
                if (it == streams.end() || it->second.closed || it->second.finished || (op.stream & 3) == 3) return true;
                auto fin = op.kind == NX_QUIC_SEND_FIN;
                auto result = c.write_stream(packet, nullptr, nullptr, op.stream, {&vec, 1}, fin, now);
                if (!result) return c.active() && result.error() == n::err_stream_data_blocked;
                op.produced = result->packet_bytes;
                if (result->stream_bytes >= 0) {
                    op.consumed = static_cast<std::size_t>(result->stream_bytes);
                    op.accepted = 1;
                    if (fin && op.consumed == op.length) it->second.finished = true;
                }
            } else return false;
            if (op.produced) n::ngtcp2_conn_update_pkt_tx_time(native, now);
            return c.active();
        }

        auto step(std::span<nx_quic_op> ops, std::uint32_t& delay) -> bool {
            auto now = timestamp();
            if (auto next = connection->expiry(); next && *next <= now && connection->expire(now)) return false;
            for (auto& op : ops) if (!execute(op, now)) return false;
            delay = UINT32_MAX;
            if (auto next = connection->expiry()) {
                auto ns = *next > now ? *next - now : 0;
                delay = static_cast<std::uint32_t>(std::min<std::uint64_t>(UINT32_MAX - 1, ns / 1000000 + (ns % 1000000 != 0)));
            }
            return true;
        }
    };

    struct Registry {
        std::map<std::uint64_t, std::unique_ptr<Client>> sessions;
        std::uint64_t next = 1;
        bool busy = false;

        auto create(SessionQuota::Lease lease, tls::ShapedClientProfile const& profile,
                    corosio::endpoint local, corosio::endpoint peer, std::uint32_t timeout,
                    nx_quic_event event, void* user) -> std::uint64_t {
            if (busy || !next || !timeout || !event || !local.port() || !peer.port()) return 0;
            quic::TransportOptions options;
            options.enable_datagrams = true;
            options.handshake_timeout = std::chrono::milliseconds(timeout);
            if (!options.valid()) return 0;
            auto client = std::make_unique<Client>(std::move(lease), local, peer, event, user, options.native_bytes);
            if (!client->start(profile, options)) return 0;
            sessions.emplace(next, std::move(client));
            return next++;
        }
        auto step(std::uint64_t id, nx_quic_op* ops, std::size_t count, std::uint32_t* delay) noexcept -> bool {
            if (busy || (!ops && count) || !delay) return false;
            auto it = sessions.find(id);
            if (it == sessions.end() || it->second->failed) return false;
            busy = true;
            auto& client = *it->second;
            try { client.failed = !client.step({ops, count}, *delay); }
            catch (...) { client.failed = true; }
            busy = false;
            return !client.failed;
        }
    };
}
