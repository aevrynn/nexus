module;
#include "../../../include/nexus/protocol_http_datagram.h"
module relay:modern_h3_datagrams;
import std;
import :http_h3_stream_io;
import relay.principal_limits;
import relay.session_quota;
import :http_h3_connect;
import net.datagram_frame;
import net.udp_connect;
import rules;
import nghttp3;
import capy;
import corosio;
import :types;
import :traffic_interface;
import :tunnel_facade;
import :session_interface;
import :internal_decls;
import :server_interface;
import :http_inbound_helpers;

namespace relay::http_inbound {
    template<class H3H>
    auto send_h3_status(H3H& h, std::string_view code, Clock::time_point until) -> capy::task<> {
        std::array<nghttp3::nghttp3_nv, 2> fields{
            http_stream::h3_nv(":status", code), http_stream::h3_nv("content-length", "0")};
        if (h.respond(fields, false)) (void)co_await h.finish_local({}, until);
    }

    struct DatagramDestination {
        net::ProxyAddress address;
        std::string host;
        std::optional<corosio::endpoint> literal;
    };

    auto udp_destination(nx_destination const& input) -> std::optional<DatagramDestination> {
        if (input.network != NX_UDP || !input.port || !input.length) return {};
        DatagramDestination target;
        target.address.port = input.port;
        target.address.length = input.length;
        std::copy_n(input.host, input.length, target.address.bytes.begin());
        if (input.family == 4 && input.length == 4) {
            corosio::ipv4_address::bytes_type bytes{};
            std::copy_n(input.host, 4, bytes.begin());
            target.literal.emplace(corosio::ipv4_address(bytes), input.port);
            target.address.family = net::ProxyAddressFamily::ipv4;
        } else if (input.family == 6 && input.length == 16) {
            corosio::ipv6_address::bytes_type bytes{};
            std::copy_n(input.host, 16, bytes.begin());
            target.literal.emplace(corosio::ipv6_address(bytes), input.port);
            target.address.family = net::ProxyAddressFamily::ipv6;
        } else if (input.family == 0) {
            target.address.family = net::ProxyAddressFamily::domain;
            target.host.assign(reinterpret_cast<char const*>(input.host), input.length);
        } else return {};
        if (target.literal) target.host = target.literal->address().to_string();
        return target;
    }

    template<class H3H>
    auto run_datagram_direct(Session& child, Session& parent, corosio::io_context& context,
                                H3H& h, corosio::endpoint peer, Clock::time_point until) -> capy::task<> {
        std::stop_callback sc_parent(parent.stop.get_token(), [&]() noexcept { child.close(); });
        corosio::udp_socket udp(context);
        std::stop_callback sc_child(child.stop.get_token(), [&]() noexcept { udp.close(); h.cancel(); });
        if (child.closed) co_return;
        auto* binding = child.direct_tcp_options ? &child.direct_tcp_options->binding : nullptr;
        auto setup = binding && !binding->protect_path.empty()
            ? co_await net::prepare_protected_udp(udp, peer, *binding, until)
            : net::prepare_udp_socket(udp, peer, binding, until);
        if (child.closed) co_return;
        if (setup) {
            co_await send_h3_status(h, "502", until);
            co_return;
        }
        if (!h.accept_datagrams()) co_return;
        child.select_traffic_path(ConnectPath::direct);
        child.relaying = true;
        auto up = [&]() -> capy::task<capy::results<>> {
            while (!child.closed && !parent.closed) {
                auto pkt = co_await h.recv_datagram(Clock::now() + std::chrono::seconds(120));
                if (!pkt) break;
                auto credit = child.reserve_principal_datagram(true, pkt->size());
                if (!credit) continue;
                credit->submit();
                auto [ec, n] = co_await udp.send_to(capy::const_buffer(pkt->data(), pkt->size()), peer);
                credit->complete(n);
                if (ec || n != pkt->size()) break;
                child.touched = parent.touched = Clock::now();
                child.count_traffic(true, n, false);
            }
            child.close();
            co_return capy::results<>{};
        };
        auto dn = [&]() -> capy::task<capy::results<>> {
            std::array<std::uint8_t, 65536> buf{};
            while (!child.closed && !parent.closed) {
                corosio::endpoint from;
                auto [ec, n] = co_await udp.recv_from(capy::mutable_buffer(buf.data(), buf.size()), from);
                if (ec) break;
                if (from != peer) continue;
                auto credit = child.reserve_principal_datagram(false, n);
                if (!credit) continue;
                if (!h.send_datagram(std::span(buf).first(n))) break;
                credit->complete(n);
                child.touched = parent.touched = Clock::now();
                child.count_traffic(false, n, false);
            }
            child.close();
            co_return capy::results<>{};
        };
        (void)co_await capy::when_all(up(), dn());
    }

    template<class H3H>
    auto run_datagram_tunnel(Session& child, Session& parent, corosio::io_context& context, std::size_t outbound,
                                H3H& h, net::ProxyAddress const& pa, Clock::time_point until) -> capy::task<> {
        std::stop_callback sc_parent(parent.stop.get_token(), [&]() noexcept { child.close(); });
        std::stop_callback sc_child(child.stop.get_token(), [&]() noexcept {
            if (child.tunnel) child.tunnel->cancel();
            h.cancel();
        });
        if (child.closed || !child.tunnel_factories || outbound < 2 || outbound - 2 >= child.tunnel_factories->size()) {
            co_await send_h3_status(h, "502", until); co_return;
        }
        child.tunnel = (*child.tunnel_factories)[outbound - 2](child, context, false);
        if (!child.tunnel) { co_await send_h3_status(h, "502", until); co_return; }
        auto pt = child.tunnel->packet_transport();
        if (pt.kind != net::PacketTransportKind::framed && !pt.native) {
            co_await send_h3_status(h, "502", until); co_return;
        }
        auto framing = pt.framing;
        if (co_await child.tunnel->connect_packets(pa, until) != TunnelConnectResult::connected) {
            co_await send_h3_status(h, "502", until); co_return;
        }
        if (pt.preface) {
            net::PacketPreface preface;
            auto req = preface.write(*pt.preface, pa, false);
            if (req.empty() || !co_await child.tunnel->send(req)) { co_await send_h3_status(h, "502", until); co_return; }
        }
        if (!h.accept_datagrams()) co_return;
        child.select_traffic_path(ConnectPath::tunnel);
        child.relaying = true;
        auto up = [&]() -> capy::task<capy::results<>> {
            std::vector<std::uint8_t> wire;
            while (!child.closed && !parent.closed) {
                auto pkt = co_await h.recv_datagram(Clock::now() + std::chrono::seconds(120));
                if (!pkt) break;
                auto credit = child.reserve_principal_datagram(true, pkt->size());
                if (!credit) continue;
                if (!pt.native && !net::encode_datagram_into(wire, framing, pa, *pkt)) break;
                credit->submit();
                auto sent = pt.native ? co_await pt.native.send(pa, *pkt) : co_await child.tunnel->send(wire);
                if (!sent) break;
                credit->complete(pkt->size());
                child.touched = parent.touched = Clock::now();
                child.count_traffic(true, pkt->size(), true, outbound);
            }
            child.close();
            co_return capy::results<>{};
        };
        auto deliver = [&](std::span<std::uint8_t const> payload) {
            auto credit = child.reserve_principal_datagram(false, payload.size());
            if (!credit) return true;
            if (!h.send_datagram(payload)) return false;
            credit->complete(payload.size());
            child.count_traffic(false, payload.size(), true, outbound);
            return true;
        };
        auto native_dn = [&]() -> capy::task<capy::results<>> {
            while (!child.closed && !parent.closed) {
                auto packet = co_await pt.native.receive();
                if (!packet || child.closed || parent.closed) break;
                if (!packet->destination.matches(pa)) continue;
                if (!deliver(packet->payload)) break;
                child.touched = parent.touched = Clock::now();
            }
            child.close();
            co_return capy::results<>{};
        };
        auto dn = [&]() -> capy::task<capy::results<>> {
            std::array<std::uint8_t, 65536> buf{};
            net::DatagramDecoder dec(framing, pa);
            while (!child.closed && !parent.closed) {
                auto n = co_await child.tunnel->read(buf);
                if (!n || !*n) break;
                auto span = std::span(buf).first(*n);
                while (!span.empty()) {
                    auto step = dec.next(span);
                    span = span.subspan(step.consumed);
                    if (step.status == net::DatagramStatus::accepted) {
                        if (!deliver(step.payload)) {
                            child.close();
                            co_return capy::results<>{};
                        }
                    } else if (step.status != net::DatagramStatus::incomplete) {
                        child.close();
                        co_return capy::results<>{};
                    }
                }
                child.touched = parent.touched = Clock::now();
            }
            child.close();
            co_return capy::results<>{};
        };
        (void)co_await capy::when_all(up(), pt.native ? native_dn() : dn());
    }

    template<class H3H>
    auto serve_datagram_stream(Server& server, Session& parent, corosio::io_context& context,
                                  H3H& h, nx_destination const& destination,
                                  std::optional<std::string_view> auth_user, Clock::time_point until) -> capy::task<> {
        auto target = udp_destination(destination);
        if (!target) { co_await send_h3_status(h, "400", until); co_return; }
        auto lease = parent.quota ? parent.quota->try_acquire() : std::nullopt;
        if (parent.quota && !lease) { co_await send_h3_status(h, "503", until); co_return; }
        Session child(context);
        child.quota = std::move(lease);
        init_multiplexed_child(child, parent, until);
        bool admitted = auth_user
            ? child.admit_principal(*auth_user, PrincipalResource::stream)
            : child.admit_principal_child(parent);
        if (!admitted) { co_await send_h3_status(h, "403", until); co_return; }
        child.begin_traffic(TrafficProtocol::http3_udp, target->address.port);
        child.select_traffic_path(ConnectPath::datagrams);
        auto const& policy = parent.route_snapshot ? parent.route_snapshot->matcher : server.routing_policy();
        rules::MatchInput mi{.port = target->address.port, .network = rules::Network::udp, .auth_user = child.auth_user};
        if (target->literal) mi.ip = target->host;
        else mi.domain = target->host;
        if (child.inbound) mi.inbound = *child.inbound;
        auto matched = policy.match(child.ingress.apply(mi));
        if (!matched || *matched == 1) { co_await send_h3_status(h, "403", until); co_return; }
        if (*matched == 0) {
            if (target->literal) {
                if (!valid_destination(*target->literal)) { co_await send_h3_status(h, "403", until); co_return; }
                co_await run_datagram_direct(child, parent, context, h, *target->literal, until);
                co_return;
            }
            auto eps = co_await resolve_udp_domain(child, context, target->host, target->address.port, until,
                                                   child.datagram_source ? &*child.datagram_source : nullptr);
            if (!eps || eps->empty()) { co_await send_h3_status(h, "502", until); co_return; }
            std::optional<corosio::endpoint> chosen_direct;
            std::optional<std::size_t> rerouted_tunnel;
            bool any_rejected = false;
            for (auto const& cand : *eps) {
                if (!valid_destination(cand)) { any_rejected = true; continue; }
                auto ip_text = cand.address().to_string();
                auto rmi = mi;
                rmi.ip = ip_text;
                auto rm = policy.match(child.ingress.apply(rmi));
                if (!rm || *rm == 1) { any_rejected = true; continue; }
                if (*rm >= 2) { rerouted_tunnel = *rm; break; }
                chosen_direct = cand;
                break;
            }
            if (rerouted_tunnel) {
                co_await run_datagram_tunnel(child, parent, context, *rerouted_tunnel, h, target->address, until);
            } else if (chosen_direct) {
                co_await run_datagram_direct(child, parent, context, h, *chosen_direct, until);
            } else {
                co_await send_h3_status(h, any_rejected ? "403" : "502", until);
            }
        } else co_await run_datagram_tunnel(child, parent, context, *matched, h, target->address, until);
    }
}
