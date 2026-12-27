// Routed VLESS XUDP inbound adapter backed by net::stream_datagrams::Server + ordered_datagram_router.
module relay:vless_xudp_routed;
import std;
import containers.flat_hash_map;
import containers.flat_id_map;
import net.datagram_frame;
import net.stream_datagrams;
import :stream_datagrams;
import net.udp_socket;
import rules;
import xudp;
import capy;
import corosio;
import :types;
import :route_interface;
import :session_interface;
import :internal_decls;

namespace relay::vless_mux {
    namespace xudp_detail {
        struct XudpAddrKey {
            std::uint8_t family = 0;
            std::uint8_t length = 0;
            std::uint16_t port = 0;
            std::array<std::uint8_t, 16> bytes{};
            auto operator==(XudpAddrKey const&) const noexcept -> bool = default;
        };
        struct XudpAddrHash {
            auto operator()(XudpAddrKey const& k) const noexcept -> std::size_t {
                std::size_t h = (std::size_t{k.family} << 24) | (std::size_t{k.length} << 16) | k.port;
                for (std::size_t i = 0; i < k.length; ++i) h = (h * 1315423911u) ^ k.bytes[i];
                return h;
            }
        };

        inline auto to_proxy_addr(xudp::Address const& a) noexcept -> net::ProxyAddress {
            net::ProxyAddress out{};
            out.family = a.family == xudp::Family::ipv4 ? net::ProxyAddressFamily::ipv4
                       : a.family == xudp::Family::ipv6 ? net::ProxyAddressFamily::ipv6
                                                        : net::ProxyAddressFamily::domain;
            out.length = a.length;
            out.port = a.port;
            std::copy_n(a.bytes.begin(), a.length, out.bytes.begin());
            return out;
        }

        inline auto to_xudp_addr(net::ProxyAddress const& a) noexcept -> xudp::Address {
            xudp::Address out{};
            out.family = a.family == net::ProxyAddressFamily::ipv4 ? xudp::Family::ipv4
                       : a.family == net::ProxyAddressFamily::ipv6 ? xudp::Family::ipv6
                                                                   : xudp::Family::domain;
            out.length = a.length;
            out.port = a.port;
            std::copy_n(a.bytes.begin(), a.length, out.bytes.begin());
            return out;
        }

        inline auto make_addr_key(net::ProxyAddress const& a) noexcept -> std::optional<XudpAddrKey> {
            if (a.family == net::ProxyAddressFamily::domain || (a.length != 4 && a.length != 16)) return {};
            XudpAddrKey k{static_cast<std::uint8_t>(a.family == net::ProxyAddressFamily::ipv4 ? 4 : 6), a.length, a.port, {}};
            std::copy_n(a.bytes.begin(), a.length, k.bytes.begin());
            return k;
        }

        struct XudpSessions {
            Session& session;
            struct SessionEntry {
                net::ProxyAddress addr;
                std::optional<XudpAddrKey> reply_key;
            };
            containers::FlatIdMap<std::uint16_t, SessionEntry> sessions;
            containers::FlatHashMap<XudpAddrKey, std::uint16_t, XudpAddrHash> reply_routes;
            std::uint16_t latest_session = 0;
            bool has_session = false;
            // The routed sockets are shared by all IDs. Once a second session
            // or destination occurs, a numeric source cannot be mapped back to
            // one original name, even if the other ID subsequently retires.
            bool single_domain = false, opened = false;

            // Share the decoder and admission loop across transports returning
            // the same read operation. Keep custom awaiters (e.g. gRPC) intact.
            template<class Read>
            auto upload(DatagramAssociation& state, void* owner, Read (*read)(void*, std::span<std::uint8_t>))
                -> capy::task<capy::results<>> {
                using namespace std::chrono_literals;
                struct Guard {
                    Session& session;
                    DatagramAssociation& st;
                    ~Guard() { session.close(); st.cancel(); }
                } guard{session, state};
                xudp::Decoder decoder(65535);
                std::array<std::uint8_t, 16384> buf;
                while (!session.closed) {
                    auto n = co_await read(owner, buf);
                    if (!n || !*n || *n > buf.size()) break;
                    std::size_t offset = 0;
                    while (offset < *n && !session.closed) {
                        auto fed = decoder.feed(std::span(buf).subspan(offset, *n - offset));
                        offset += fed.consumed;
                        if (fed.status == xudp::Status::incomplete) break;
                        if (fed.status != xudp::Status::ready) { session.close(); break; }
                        auto frame = decoder.frame();
                        if (!frame) { session.close(); break; }
                        if (frame->kind == xudp::Kind::end) {
                            single_domain = false;
                            auto const ended_sid = frame->session;
                            if (auto sit = sessions.find(ended_sid); sit != sessions.end()) {
                                if (sit->second.reply_key) {
                                    if (auto rit = reply_routes.find(*sit->second.reply_key);
                                        rit != reply_routes.end() && rit->second == ended_sid)
                                        reply_routes.erase(rit);
                                }
                                sessions.erase(sit);
                            }
                            if (has_session && latest_session == ended_sid) {
                                if (sessions.empty()) has_session = false;
                                else latest_session = sessions.begin()->first;
                            }
                            (void)decoder.consume();
                            continue;
                        }
                        if (frame->kind == xudp::Kind::keepalive) {
                            (void)decoder.consume();
                            continue;
                        }
                        net::ProxyAddress dest{};
                        if (frame->address) {
                            dest = to_proxy_addr(*frame->address);
                            auto new_key = make_addr_key(dest);
                            auto& entry = sessions[frame->session];
                            if (entry.reply_key && (!new_key || *entry.reply_key != *new_key)) {
                                if (auto rit = reply_routes.find(*entry.reply_key);
                                    rit != reply_routes.end() && rit->second == frame->session)
                                    reply_routes.erase(rit);
                            }
                            if (!opened) {
                                single_domain = frame->kind == xudp::Kind::open && !frame->global_id &&
                                    dest.family == net::ProxyAddressFamily::domain;
                                opened = true;
                            } else if (single_domain && (frame->kind == xudp::Kind::open ||
                                       frame->session != latest_session || entry.addr != dest)) single_domain = false;
                            if (frame->kind == xudp::Kind::open || !entry.addr.port) entry.addr = dest;
                            entry.reply_key = new_key;
                            latest_session = frame->session;
                            has_session = true;
                            if (new_key) reply_routes.insert_or_assign(*new_key, frame->session);
                        } else if (auto it = sessions.find(frame->session); it != sessions.end()) {
                            dest = it->second.addr;
                            latest_session = frame->session;
                            has_session = true;
                        } else {
                            (void)decoder.consume();
                            continue;
                        }
                        if (frame->has_data && !frame->payload.empty()) {
                            auto received = Clock::now();
                            auto dl = received + DatagramAssociation::Packet::budget;
                            while (!session.closed && Clock::now() < dl &&
                                   (state.pending.size() >= 64 || state.pending_bytes + frame->payload.size() > 1024 * 1024)) {
                                state.space_wake.clear();
                                if (state.pending.size() < 64 && state.pending_bytes + frame->payload.size() <= 1024 * 1024) break;
                                (void)co_await corosio::timeout(state.space_wake.wait(), std::min(dl, Clock::now() + 250ms));
                            }
                            if (session.closed) break;
                            if (Clock::now() < dl) {
                                state.pending.push_back({dest, {frame->payload.begin(), frame->payload.end()}, received});
                                state.pending_bytes += frame->payload.size();
                                state.notify_pending();
                            }
                        }
                        (void)decoder.consume();
                    }
                }
                co_return capy::results<>{};
            }
        };

        template<class MuxStream>
        struct XudpPacketStream : XudpSessions {
            static constexpr bool native_packets = true;
            MuxStream& lower;

            XudpPacketStream(Session& owner, MuxStream& stream) : XudpSessions{owner, {}, {}}, lower(stream) {}

            auto upload_task(DatagramAssociation& state) -> capy::task<capy::results<>> {
                return upload(state, &lower, +[](void* owner, std::span<std::uint8_t> bytes) {
                    return static_cast<MuxStream*>(owner)->read(bytes);
                });
            }

            auto send_packet(net::ProxyAddress const& address, std::span<std::uint8_t const> payload) -> capy::task<bool> {
                if (session.closed || !has_session) co_return false;
                std::uint16_t sid = latest_session;
                if (auto key = make_addr_key(address)) {
                    if (auto it = reply_routes.find(*key); it != reply_routes.end()) sid = it->second;
                }
                xudp::Frame reply{};
                reply.session = sid;
                reply.kind = xudp::Kind::data;
                reply.has_data = true;
                // Direct and tunnel readers validate the source before this call.
                if (!single_domain || address.family == net::ProxyAddressFamily::domain ||
                    address.port != sessions.begin()->second.addr.port)
                    reply.address = to_xudp_addr(address);
                reply.payload = payload;
                auto wire = xudp::encode(reply);
                if (!wire) co_return false;
                co_return co_await lower.write(*wire);
            }
        };
    }

    template<class MuxStream>
    auto serve_xudp_routed(Session& session, corosio::io_context& context,
                           rules::RouteProgram const& policy, MuxStream& stream) -> capy::task<> {
        session.begin_traffic(TrafficProtocol::xudp, 0);
        session.select_traffic_path(ConnectPath::datagrams);
        session.relaying = true;
        session.touched = Clock::now();
        UdpDomainResolver resolver{session, context};
        auto source = source_endpoint(session, session.ordered_tcp || policy.needs_source() || session.dns_requirements().source);
        auto router = ordered_datagram_router(session, context, source);
        xudp_detail::XudpPacketStream<MuxStream> adapter{session, stream};
        net::stream_datagrams::Server state(session, context, adapter, policy, resolver,
            net::DatagramFraming{}, net::ProxyAddress{}, source, std::move(router));
        struct Guard {
            Session& session;
            decltype(state)& st;
            ~Guard() { session.close(); st.cancel(); }
        } guard{session, state};
        (void)co_await net::stream_datagrams::run(state);
    }
}
