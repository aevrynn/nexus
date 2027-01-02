// QUIC packet engine for worker-owned C plugins. No private socket or event loop.
module;
#include "../../../include/nexus/protocol_runtime.h"
module relay:plugin_quic;
import std;
import corosio;
import crypto;
import ngtcp2;
import quic.connection;
import quic.endpoint_path;
import quic.tls_client;
import quic.tls_server;
import quic.cid_registry;
import relay.plugin;
import :server_interface;
import quic.native_memory;
import tls.schedule;
import :plugin_h3;
import nghttp3;
import quic.http3;
import quic.transport_options;
import quic.pmtud_native;
import tls.certificate_trust;
import tls.fingerprint;
import tls.profiles;
import platform.ip_address;
import platform.wall_clock;
import relay.session_quota;

namespace relay::plugin::quic_host {
    namespace n = ::ngtcp2;
    using Bytes = std::span<std::uint8_t const>;
    inline auto timestamp() noexcept -> std::uint64_t {
        using namespace std::chrono;
        return static_cast<std::uint64_t>(duration_cast<nanoseconds>(steady_clock::now().time_since_epoch()).count());
    }
    struct Verify {
        tls::ClientProfile const& profile;
        std::optional<platform::IpAddress> ip;
        auto operator()(std::span<Bytes const> chain) const -> std::expected<void, tls::CertificateTrustError> {
            auto const& name = profile.server_name;
            auto identity = ip ? ip->view() : Bytes(reinterpret_cast<std::uint8_t const*>(name.data()), name.size());
            return tls::verify_server_certificate_chain(chain, profile.anchors,
                ip ? tls::PeerNameKind::ip : tls::PeerNameKind::dns, identity,
                platform::WallClock::seconds(profile.wall_clock.get()), profile.certificate_pins);
        }
    };

    // Dispatch only during the TLS flight. Packet processing, stream
    // bookkeeping and ngtcp2 callbacks share one concrete instantiation.
    struct Handshake {
        using SharedHandshakeTransport = void;
        using Outgoing = quic::TlsClient<Verify>;
        std::variant<Outgoing, quic::TlsServer> tls;
        template<class... Args>
        explicit Handshake(Args&&... args) : tls(std::forward<Args>(args)...) {}
        template<class Transport>
        auto start(Transport& t) -> int {
            return std::visit([&](auto& h) { return h.start(t); }, tls);
        }
        template<class Transport>
        auto receive(Transport& t, n::ngtcp2_encryption_level level, std::uint64_t off, Bytes bytes) -> int {
            return std::visit([&](auto& h) { return h.receive(t, level, off, bytes); }, tls);
        }
        auto complete() const -> bool {
            return std::visit([](auto const& h) { return h.complete(); }, tls);
        }
    };

    struct Session;
    using Sessions = std::map<std::uint64_t, std::unique_ptr<Session>>;
    struct Listener {
        quic::CidRegistry<0, quic::server_cid_slots> ids;
        // Null until admission commits. CID lifetime is tied to the stable
        // map node, avoiding a second tree lookup per shared-port packet.
        std::vector<Sessions::value_type const*> handles;
    };
    struct Registration {
        Listener* listener = nullptr;
        quic::SessionHandle owner{};
        ~Registration() {
            if (!listener) return;
            if (owner.slot < listener->handles.size()) listener->handles[owner.slot] = nullptr;
            (void)listener->ids.release(owner);
        }
    };

    using Pool = std::multimap<std::uint64_t, Sessions::iterator>;

    struct Session {
        using Connection = quic::Connection<Handshake, Session>;
        Registration registration;
        SessionQuota::Lease quota;
        quic::EndpointPath path;
        nx_quic_event event;
        void* user;
        bool ready = false, failed = false, closing = false, h3_alpn = false;
        bool brutal = false;
        std::optional<Pool::iterator> published;
        std::uint64_t now_ns = 0;
        struct Stream {
            std::uint64_t unread = 0;
            bool finished = false, closed = false;
        };
        std::map<std::int64_t, Stream> streams;
        quic::NativeMemory<> memory;
        std::unique_ptr<Bootstrap> bootstrap;
        std::optional<Handshake> handshake;
        std::optional<Connection> connection;

        Session(SessionQuota::Lease lease, corosio::endpoint local, corosio::endpoint peer,
               nx_quic_event callback, void* context, std::size_t limit)
            : quota(std::move(lease)), path(local, peer), event(callback), user(context), memory(limit) {}

        auto start(tls::ShapedClientProfile const& identity, quic::TransportOptions const& options) -> bool {
            auto const& p = identity.profile();
            if (p.alpn.size() != 1) return false;
            h3_alpn = p.alpn.front() == "h3";
            std::array<std::string_view, 1> protocols{p.alpn.front()};
            std::optional<std::string_view> sni;
            auto ip = platform::parse_ip_address(p.server_name);
            if (!ip) sni = p.server_name;
            auto config = tls::make_profile_fingerprint_config(identity.fingerprint(), p.key_share,
                p.hybrid_only, tls::HandshakeTransport::quic);
            auto hello = tls::make_fingerprint_hello(sni, protocols, config, tls::HandshakeTransport::quic, Bytes{}, {}, false);
            if (!hello) return false;
            handshake.emplace(std::in_place_type<Handshake::Outgoing>, std::move(hello->hello), hello->initial_groups(), Verify{p, ip}, protocols.front());
            return initialize(options, nullptr);
        }

        auto accept(QuicServerIdentity const& identity, quic::TransportOptions const& options,
                    Listener& listener, n::ngtcp2_pkt_hd const& initial) -> bool {
            auto owner = listener.ids.reserve();
            if (!owner) return false;
            registration.listener = &listener;
            registration.owner = *owner;
            if (listener.handles.size() <= owner->slot) listener.handles.resize(std::size_t{owner->slot} + 1);
            if (!listener.ids.insert(*owner, {initial.dcid.data, initial.dcid.datalen})) return false;
            h3_alpn = identity.alpn == "h3";
            handshake.emplace(std::in_place_type<quic::TlsServer>, identity.credential, identity.alpn);
            return initialize(options, &initial);
        }

        auto initialize(quic::TransportOptions const& options, n::ngtcp2_pkt_hd const* initial) -> bool {
            connection.emplace(*handshake, *this);
            using Profile = quic::TransportProfile<0, 262144>;
            auto settings = Profile::settings(options);
            auto params = Profile::parameters(options);
            std::array<std::uint8_t, 24> ids;
            if (!settings || !params || !crypto::random_bytes(ids)) return false;
            n::ngtcp2_cid src{}, dst{};
            n::ngtcp2_cid_init(&src, ids.data(), 8);
            if (initial) {
                if (!registration.listener->ids.insert(registration.owner, {src.data, src.datalen})) return false;
                params->original_dcid = initial->dcid;
                params->original_dcid_present = 1;
                dst = initial->scid;
            } else n::ngtcp2_cid_init(&dst, ids.data() + 8, 16);
            settings->initial_ts = timestamp();
            return !connection->start(initial != nullptr, dst, src, path.native(), *settings, *params, memory.transport());
        }

        auto signal(std::uint32_t type, std::int64_t id = -1, std::uint64_t offset = 0,
                    Bytes data = {}, std::uint64_t code = 0) -> int {
            return event(user, type, id, offset, data.data(), data.size(), code) ? n::err_callback_failure : 0;
        }
        auto handshake_complete(Connection& c) -> int {
            if (!handshake->complete()) return n::err_callback_failure;
            if (bootstrap && bootstrap->start(c.native(), c.server(), memory.http3())) return n::err_callback_failure;
            ready = true;
            auto peer = n::ngtcp2_conn_get_remote_transport_params2(c.native());
            return signal(NX_QUIC_READY, -1, 0, {}, peer ? peer->max_datagram_frame_size : 0);
        }
        auto handshake_confirmed(Connection&) -> int { return signal(NX_QUIC_CONFIRMED); }
        auto connection_closed(Connection&, int) noexcept -> void {}
        auto add_connection_id(Connection&, n::ngtcp2_cid const& id, n::ngtcp2_stateless_reset_token const&) -> int {
            if (registration.listener && !registration.listener->ids.insert(registration.owner, {id.data, id.datalen}))
                return n::err_callback_failure;
            return 0;
        }
        auto remove_connection_id(Connection&, n::ngtcp2_cid const& id) -> int {
            if (registration.listener) (void)registration.listener->ids.remove(registration.owner, {id.data, id.datalen});
            return 0;
        }
        auto stream_limit(Connection&, bool bidi, std::uint64_t limit) -> int {
            return signal(NX_QUIC_WRITABLE, bidi ? -1 : -2, limit);
        }
        auto stream_limit(Connection&, std::int64_t id, std::uint64_t limit, void*) -> int {
            if (bootstrap && Bootstrap::owns(id)) return bootstrap->h3.unblock(id);
            return signal(NX_QUIC_WRITABLE, id, limit);
        }
        auto stream_data(Connection&, std::uint32_t flags, std::int64_t id, std::uint64_t off, Bytes data, void*) -> int {
            if (bootstrap && Bootstrap::owns(id))
                return bootstrap->input(id, data, flags & n::stream_data_flag_fin, now_ns);
            streams[id].unread += data.size();
            return signal(NX_QUIC_DATA | ((flags & n::stream_data_flag_fin) ? NX_QUIC_FIN : 0u), id, off, data);
        }
        auto stream_acked(Connection&, std::int64_t id, std::uint64_t off, std::uint64_t length, void*) -> int {
            if (bootstrap && Bootstrap::owns(id)) return bootstrap->h3.acknowledged(id, length);
            return signal(NX_QUIC_ACK, id, off, {}, length);
        }
        auto stream_close(Connection& c, std::uint32_t flags, std::int64_t id, std::uint64_t rx, std::uint64_t tx, void*) -> int {
            auto it = streams.find(id);
            if (it != streams.end()) {
                if (it->second.unread) it->second.closed = true;
                else streams.erase(it);
            }
            if (bool(id & 1) != c.server()) {
                if (id & 2) n::ngtcp2_conn_extend_max_streams_uni(c.native(), 1);
                else n::ngtcp2_conn_extend_max_streams_bidi(c.native(), 1);
            }
            if (bootstrap && Bootstrap::owns(id)) return bootstrap->h3.close_stream(flags, id, rx, tx);
            return signal(NX_QUIC_CLOSED, id, rx, {}, tx);
        }
        auto stream_reset(Connection&, std::int64_t id, std::uint64_t final_size, std::uint64_t code, void*) -> int {
            if (bootstrap && Bootstrap::owns(id)) return bootstrap->h3.shutdown_read(id);
            return signal(NX_QUIC_RESET, id, final_size, {}, code);
        }
        auto stop_sending(Connection&, std::int64_t id, std::uint64_t code, void*) -> int {
            if (bootstrap && Bootstrap::owns(id)) { bootstrap->h3.shutdown_write(id); return 0; }
            return signal(NX_QUIC_STOP, id, 0, {}, code);
        }
        auto datagram(Connection&, Bytes data) -> int { return signal(NX_QUIC_DATAGRAM, -1, 0, data); }

        auto open(bool bidi) -> std::expected<std::int64_t, int> {
            if (!bidi && bootstrap) return std::unexpected(n::err_stream_id_blocked);
            auto native = connection->native();
            std::int64_t id = -1;
            int error = bidi ? n::ngtcp2_conn_open_bidi_stream(native, &id, nullptr)
                             : n::ngtcp2_conn_open_uni_stream(native, &id, nullptr);
            if (error) return std::unexpected(error);
            streams.try_emplace(id);
            return id;
        }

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
            if (op.kind == NX_QUIC_SHUTDOWN) {
                if (!op.packet || op.capacity < 1500 || op.value >= (std::uint64_t{1} << 62)) return false;
                n::ngtcp2_ccerr error{};
                n::ngtcp2_ccerr_default(&error);
                if (ready) n::ngtcp2_ccerr_set_application_error(&error, op.value, nullptr, 0);
                auto result = c.write_close({op.packet, op.capacity}, nullptr, nullptr, error, now);
                if (!result || !*result) return false;
                op.produced = *result;
                op.accepted = 1;
                closing = true;
                return true;
            }
            if (op.kind != NX_QUIC_FLUSH && !ready) return true;
            if (op.kind == NX_QUIC_RATE || op.kind == NX_QUIC_RATE_NO_COMPENSATION) {
                int error = op.value ? quic::nexus_ngtcp2_set_brutal(native, op.value, op.kind == NX_QUIC_RATE, now)
                                     : brutal ? quic::nexus_ngtcp2_restore_cc(native, now) : 0;
                if (!error) { brutal = op.value != 0; op.accepted = 1; }
                return true;
            }
            if (op.kind == NX_QUIC_OPEN_BIDI || op.kind == NX_QUIC_OPEN_UNI) {
                auto result = open(op.kind == NX_QUIC_OPEN_BIDI);
                op.stream = result.value_or(-1);
                op.accepted = result.has_value();
                return result || result.error() == n::err_stream_id_blocked;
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
                auto result = bootstrap && ready ? bootstrap->flush(c, packet, now)
                                                 : c.write_packet(packet, nullptr, nullptr, now);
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
                if (it == streams.end() || it->second.closed || it->second.finished || (op.stream & 3) == (c.server() ? 2 : 3)) return true;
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

        auto export32(Bytes label, Bytes context, std::uint8_t* output) const -> bool {
            if (!ready || label.empty() || label.size() > 249 || !output) return false;
            return std::visit([&](auto const& h) {
                auto master = h.exporter_master();
                if (!master) return false;
                auto value = tls::export_keying_material(master->hash, master->secret,
                    {reinterpret_cast<char const*>(label.data()), label.size()}, context, 32);
                if (!value || value->view().size() != 32) return false;
                std::copy_n(value->view().data(), 32, output);
                return true;
            }, handshake->tls);
        }

        auto step(std::span<nx_quic_op> ops, std::uint32_t& delay) -> bool {
            auto now = now_ns = timestamp();
            if (auto next = connection->expiry(); next && *next <= now && connection->expire(now)) return false;
            for (auto& op : ops) {
                if (op.kind == NX_QUIC_SHUTDOWN && &op != &ops.back()) return false;
                if (!execute(op, now)) return false;
            }
            delay = UINT32_MAX;
            if (closing) return true;
            if (auto next = connection->expiry()) {
                auto ns = *next > now ? *next - now : 0;
                delay = static_cast<std::uint32_t>(std::min<std::uint64_t>(UINT32_MAX - 1, ns / 1000000 + (ns % 1000000 != 0)));
            }
            return true;
        }
    };

    struct Registry {
        // Registrations release their CIDs before the listener is destroyed.
        std::unique_ptr<Listener> listener;
        Sessions sessions;
        Pool pool;
        std::uint64_t next = 1;
        bool busy = false;

        auto clear() noexcept -> void {
            pool.clear();
            sessions.clear();
            listener.reset();
        }

        auto state(std::uint64_t id) const noexcept -> std::uint32_t {
            if (busy) return NX_QUIC_UNKNOWN;
            auto it = sessions.find(id);
            if (it == sessions.end()) return NX_QUIC_UNKNOWN;
            auto const& s = *it->second;
            if (s.closing) return NX_QUIC_CLOSING;
            if (!s.failed) return s.ready ? NX_QUIC_ACTIVE : NX_QUIC_HANDSHAKING;
            switch (s.connection->terminal_error()) {
            case n::err_draining: return NX_QUIC_PEER_CLOSED;
            case n::err_handshake_timeout: return NX_QUIC_HANDSHAKE_TIMEOUT;
            default: return NX_QUIC_FAILED;
            }
        }
        auto find(std::uint64_t id) noexcept -> Session* {
            if (busy) return nullptr;
            auto it = sessions.find(id);
            return it == sessions.end() || it->second->failed || it->second->closing ? nullptr : it->second.get();
        }

        auto withdraw(Session& session) noexcept -> void {
            if (session.published) {
                pool.erase(*session.published);
                session.published.reset();
            }
        }
        auto close(std::uint64_t id) noexcept -> bool {
            if (busy) return false;
            auto it = sessions.find(id);
            if (it == sessions.end()) return false;
            withdraw(*it->second);
            sessions.erase(it);
            return true;
        }
        auto publish(std::uint64_t id, std::uint64_t key) -> bool {
            if (busy) return false;
            auto it = sessions.find(id);
            if (it == sessions.end()) return false;
            auto& s = *it->second;
            if (s.failed || s.closing || !s.ready || s.connection->server()) return false;
            if (!key) { withdraw(s); return true; }
            if (s.published) return (*s.published)->first == key;
            if (s.bootstrap && (!s.bootstrap->received || !s.bootstrap->submitted)) return false;
            s.published = pool.emplace(key, it);
            return true;
        }
        auto acquire(std::uint64_t key, corosio::endpoint peer, std::int64_t& stream) noexcept -> std::uint64_t {
            if (busy || !key) return 0;
            auto [it, end] = pool.equal_range(key);
            if (it == end) return 0;
            auto now = timestamp();
            while (it != end) {
                auto owner = (it++)->second;
                auto& s = *owner->second;
                if (quic::EndpointPath::endpoint(s.path.native().remote) != peer) continue;
                // Only the session driver can process expiry and rearm its timer.
                if (auto expiry = s.connection->expiry(); expiry && *expiry <= now) continue;
                try {
                    auto result = s.open(true);
                    if (result) { stream = *result; return owner->first; }
                    if (result.error() == n::err_stream_id_blocked) continue;
                } catch (...) {}
                s.failed = true;
                withdraw(s);
            }
            return 0;
        }

        static auto options(quic::CongestionControl cc, std::uint32_t timeout) -> quic::TransportOptions {
            quic::TransportOptions result;
            result.cc = cc;
            result.enable_datagrams = true;
            result.handshake_timeout = std::chrono::milliseconds(timeout);
            return result;
        }

        auto accept(Server& server, QuicServerIdentity const& identity, corosio::endpoint local,
                    corosio::endpoint peer, Bytes packet, std::uint32_t timeout,
                    nx_quic_event event, void* user, int& created) -> std::uint64_t {
            if (busy || !local.port() || !peer.port() || packet.empty()) return 0;
            n::ngtcp2_version_cid parsed{};
            if (n::ngtcp2_pkt_decode_version_cid(&parsed, packet.data(), packet.size(), 8)) return 0;
            if (listener) {
                if (auto known = listener->ids.find({parsed.dcid, parsed.dcidlen})) {
                    auto* it = listener->handles[known->slot];
                    if (!it || it->second->closing || it->second->failed) return 0;
                    auto const& path = it->second->path.native();
                    return quic::EndpointPath::endpoint(path.local) == local &&
                           quic::EndpointPath::endpoint(path.remote) == peer ? it->first : 0;
                }
            }
            n::ngtcp2_pkt_hd initial{};
            if (!next || !timeout || !event || packet.size() < 1200 || parsed.version != n::proto_ver_v1 ||
                n::ngtcp2_accept(&initial, packet.data(), packet.size())) return 0;
            auto opts = options(identity.congestion, timeout);
            if (!opts.valid()) return 0;
            auto lease = server.acquire_session();
            if (!lease) return 0;
            if (!listener) listener = std::make_unique<Listener>();
            auto session = std::make_unique<Session>(std::move(*lease), local, peer, event, user, opts.native_bytes);
            if (!session->accept(identity, opts, *listener, initial)) return 0;
            auto slot = session->registration.owner.slot;
            listener->handles[slot] = std::addressof(*sessions.emplace_hint(sessions.end(), next, std::move(session)));
            created = 1;
            return next++;
        }

        auto create(Server& server, QuicClientIdentity const& identity,
                    corosio::endpoint local, corosio::endpoint peer, std::uint32_t timeout,
                    nx_quic_event event, void* user) -> std::uint64_t {
            if (busy || !next || !timeout || !event || !local.port() || !peer.port()) return 0;
            auto opts = options(identity.congestion, timeout);
            if (!opts.valid()) return 0;
            auto lease = server.acquire_session();
            if (!lease) return 0;
            auto client = std::make_unique<Session>(std::move(*lease), local, peer, event, user, opts.native_bytes);
            if (!client->start(identity.tls, opts)) return 0;
            sessions.emplace_hint(sessions.end(), next, std::move(client));
            return next++;
        }
        auto step(std::uint64_t id, nx_quic_op* ops, std::size_t count, std::uint32_t* delay) noexcept -> bool {
            if (busy || (!ops && count) || !delay) return false;
            auto* session = find(id);
            if (!session) return false;
            busy = true;
            try { session->failed = !session->step({ops, count}, *delay); }
            catch (...) { session->failed = true; }
            busy = false;
            if (session->failed || session->closing) withdraw(*session);
            return !session->failed;
        }
    };
}
