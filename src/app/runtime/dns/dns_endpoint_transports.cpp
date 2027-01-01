module cli.dns_endpoint_transports;
import std;
import capy;
import corosio;
import config;
import cli.mesh_outbound;
import dns.corosio_query;
import dns.input_budget;
import dns.message;
import functional;
import net.datagram_frame;
import platform.ip_address;
import platform.socket_options;
import relay;
import rules;

namespace cli {
    namespace {
        using namespace endpoint_dns_wire;

        struct VpnDnsRegistry {
            mutable std::mutex mu;
            VpnDnsGenLookup lookup;
            VpnDnsRevisionFn rev_fn = nullptr;
            bool custom_hook = false;
            std::atomic<std::uint64_t> hook_epoch{1};
        };

        auto vpn_dns_registry() -> VpnDnsRegistry& {
            static VpnDnsRegistry reg;
            return reg;
        }

        auto resolve_bound_server(corosio::io_context& context, EndpointDnsBinding const& binding) noexcept
            -> relay::Server* {
            if (!binding.require_outbounds) return relay::Server::from_context(context);
            auto pinned = binding.outbounds.lock();
            if (!pinned) return nullptr;
            relay::ScopedDnsOutboundsSelector select(pinned.get(), true);
            return relay::Server::from_context(context);
        }

        auto make_nxdomain_response(dns::QueryMessage const& query, std::uint16_t id)
            -> std::expected<dns::Response, dns::detail::UdpError> {
            auto wire = dns::make_query(id, query.question);
            if (!wire) return std::unexpected(dns::detail::UdpError::invalid_query);
            (*wire)[2] = 0x81; (*wire)[3] = 0x83;
            if (query.edns) { (*wire)[11] = 1; wire->insert(wire->end(), {0x00, 0x00, 0x29, 0x04, 0xd0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}); }
            auto parsed = dns::parse_owned_response(std::move(*wire), id, query.question);
            return parsed ? std::expected<dns::Response, dns::detail::UdpError>(std::move(*parsed))
                          : std::unexpected(dns::detail::UdpError::protocol);
        }

        auto make_local_mesh_response(mesh_outbound::DnsQueryPlan const& plan,
                                           dns::QueryMessage const& query, std::uint16_t id)
            -> std::expected<dns::Response, dns::detail::UdpError> {
            auto wire = dns::make_query(id, query.question);
            if (!wire) return std::unexpected(dns::detail::UdpError::invalid_query);
            (*wire)[2] = 0x81; (*wire)[3] = 0x80;
            std::uint16_t count = 0;
            auto const ttl = plan.ttl_s ? plan.ttl_s : 600u;
            if (query.question.type == 1 || query.question.type == 255) {
                for (auto const& a : plan.ipv4) {
                    if (count >= 32) break;
                    wire->insert(wire->end(), {0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01});
                    append_be32(*wire, ttl); append_be16(*wire, 4);
                    wire->insert(wire->end(), a.begin(), a.end()); ++count;
                }
            }
            if (query.question.type == 28 || query.question.type == 255) {
                for (auto const& a : plan.ipv6) {
                    if (count >= 64) break;
                    wire->insert(wire->end(), {0xc0, 0x0c, 0x00, 0x1c, 0x00, 0x01});
                    append_be32(*wire, ttl); append_be16(*wire, 16);
                    wire->insert(wire->end(), a.begin(), a.end()); ++count;
                }
            }
            if (query.question.type == 12 || query.question.type == 255) {
                for (auto const& target : plan.ptr_targets) {
                    if (count >= 64) break;
                    std::vector<std::uint8_t> rdata;
                    if (!encode_dns_labels(target, rdata) || rdata.size() > 255) continue;
                    wire->insert(wire->end(), {0xc0, 0x0c, 0x00, 0x0c, 0x00, 0x01});
                    append_be32(*wire, ttl); append_be16(*wire, static_cast<std::uint16_t>(rdata.size()));
                    wire->insert(wire->end(), rdata.begin(), rdata.end()); ++count;
                }
            }
            (*wire)[6] = static_cast<std::uint8_t>(count >> 8); (*wire)[7] = static_cast<std::uint8_t>(count & 0xff);
            if (query.edns) { (*wire)[11] = 1; wire->insert(wire->end(), {0x00, 0x00, 0x29, 0x04, 0xd0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}); }
            auto parsed = dns::parse_owned_response(std::move(*wire), id, query.question);
            return parsed ? std::expected<dns::Response, dns::detail::UdpError>(std::move(*parsed))
                          : std::unexpected(dns::detail::UdpError::protocol);
        }

        // Initiates/warms a cold L3 VPN endpoint tunnel so PUSH_REPLY / CSTP DNS is published before first query fails.
        auto warm_endpoint_tunnel(corosio::io_context& context, relay::Server& server, std::size_t outbound,
                                  std::chrono::steady_clock::time_point deadline, std::stop_token stop)
            -> capy::task<std::optional<dns::detail::UdpError>> {
            using Error = dns::detail::UdpError;
            if (stop.stop_requested()) co_return Error::canceled;
            if (std::chrono::steady_clock::now() >= deadline) co_return Error::timeout;
            auto lease = server.acquire_session();
            if (!lease) co_return Error::budget_exhausted;
            relay::Session session(context); server.attach_session(session, std::move(*lease)); session.relaying = true;
            std::unique_ptr<relay::PacketTunnel> tunnel;
            auto cancel_all = [&]() noexcept { if (tunnel) tunnel->cancel(); if (session.tunnel) session.tunnel->cancel(); session.close(); };
            struct Guard { relay::Session& s; std::unique_ptr<relay::PacketTunnel>& t; ~Guard() { if (t) t->cancel(); if (s.tunnel) s.tunnel->cancel(); s.close(); } } guard{session, tunnel};
            std::stop_callback stop_cb(stop, cancel_all);
            tunnel = server.open_packet_tunnel(session, outbound);
            if (!tunnel) co_return Error::transport;
            net::ProxyAddress probe{net::ProxyAddressFamily::ipv4, {127, 0, 0, 1}, 4, 53};
            auto conn = co_await tunnel->connect_until(probe, deadline);
            if (stop.stop_requested()) co_return Error::canceled;
            if (conn != relay::PacketConnectResult::connected)
                co_return conn == relay::PacketConnectResult::timeout ? Error::timeout : Error::transport;
            co_return std::nullopt;
        }

        // Routes endpoint DNS TCP fallback strictly through the endpoint's userspace tunnel.
        auto query_tunnel_tcp(corosio::io_context& context, relay::Server& server, std::size_t outbound,
                              corosio::endpoint ep, dns::QueryMessage const& query, dns::Bytes const& encoded,
                              std::uint16_t id, std::chrono::steady_clock::time_point deadline,
                              dns::InputBudget& budget, std::stop_token stop)
            -> capy::task<std::expected<dns::Response, dns::detail::UdpError>> {
            using Error = dns::detail::UdpError;
            auto lease = server.acquire_session();
            if (!lease) co_return std::unexpected(Error::budget_exhausted);
            relay::Session session(context); server.attach_session(session, std::move(*lease)); session.relaying = true;
            auto cancel_all = [&]() noexcept { if (session.tunnel) session.tunnel->cancel(); session.close(); };
            struct Guard { relay::Session& s; ~Guard() { if (s.tunnel) s.tunnel->cancel(); s.close(); } } guard{session};
            std::stop_callback stop_cb(stop, cancel_all);
            auto conn = co_await server.open_stream(session, outbound, ep, deadline);
            if (stop.stop_requested()) co_return std::unexpected(Error::canceled);
            if (conn != relay::PacketConnectResult::connected || !session.tunnel)
                co_return std::unexpected(conn == relay::PacketConnectResult::timeout ? Error::timeout : Error::transport);
            std::vector<std::uint8_t> frame; frame.reserve(2 + encoded.size());
            append_be16(frame, static_cast<std::uint16_t>(encoded.size()));
            frame.insert(frame.end(), encoded.begin(), encoded.end());
            auto [send_to, sent] = co_await await_with_deadline(session.tunnel->send(frame), deadline, cancel_all);
            if (stop.stop_requested()) co_return std::unexpected(Error::canceled);
            if (send_to || !sent || !*sent) co_return std::unexpected(send_to ? Error::timeout : Error::transport);
            std::vector<std::uint8_t> rx; std::array<std::uint8_t, 4096> chunk{};
            auto read_more = [&]() -> capy::task<std::optional<Error>> {
                auto [rd_to, rd_res] = co_await await_with_deadline(session.tunnel->read(chunk), deadline, cancel_all);
                if (stop.stop_requested()) co_return Error::canceled;
                if (rd_to) co_return Error::timeout;
                if (!rd_res || !*rd_res) co_return Error::transport;
                if (**rd_res == 0) co_return Error::truncated;
                rx.insert(rx.end(), chunk.begin(), chunk.begin() + **rd_res);
                co_return std::nullopt;
            };
            while (rx.size() < 2) if (auto err = co_await read_more()) co_return std::unexpected(*err);
            std::size_t const expected_len = (std::size_t(rx[0]) << 8u) | rx[1];
            if (expected_len < 12) co_return std::unexpected(Error::protocol);
            while (rx.size() - 2 < expected_len) if (auto err = co_await read_more()) co_return std::unexpected(*err);
            std::optional<dns::InputBudget::Lease> budget_lease;
            if (&budget != &dns::default_upstream_receive_budget()) {
                budget_lease = budget.acquire(expected_len);
                if (!budget_lease) co_return std::unexpected(Error::budget_exhausted);
            }
            dns::Bytes wire(rx.begin() + 2, rx.begin() + 2 + expected_len);
            auto parsed = dns::parse_owned_response(std::move(wire), id, query.question);
            if (!parsed) co_return std::unexpected(Error::protocol);
            co_return std::move(*parsed);
        }

        // Routes endpoint DNS UDP (with responder validation & tunneled TCP fallback on TC) strictly through the tunnel.
        auto query_tunnel_endpoint(corosio::io_context& context, relay::Server& server, std::size_t outbound,
                                   corosio::endpoint ep, dns::QueryMessage const& query, std::uint16_t id,
                                   std::chrono::steady_clock::time_point deadline, dns::InputBudget& budget,
                                   std::stop_token stop)
            -> capy::task<std::expected<dns::Response, dns::detail::UdpError>> {
            using Error = dns::detail::UdpError;
            if (stop.stop_requested()) co_return std::unexpected(Error::canceled);
            if (std::chrono::steady_clock::now() >= deadline) co_return std::unexpected(Error::timeout);
            dns::QueryMessage wired = query;
            wired.id = id;
            auto encoded = dns::encode_query(wired);
            if (!encoded || encoded->size() > 65535) co_return std::unexpected(Error::invalid_query);

            std::expected<dns::Response, Error> udp_res = std::unexpected(Error::transport);
            bool truncated = false;
            {
                auto lease = server.acquire_session();
                if (!lease) co_return std::unexpected(Error::budget_exhausted);
                relay::Session session(context); server.attach_session(session, std::move(*lease)); session.relaying = true;
                std::unique_ptr<relay::PacketTunnel> tunnel;
                auto cancel_all = [&]() noexcept { if (tunnel) tunnel->cancel(); if (session.tunnel) session.tunnel->cancel(); session.close(); };
                struct Guard { relay::Session& s; std::unique_ptr<relay::PacketTunnel>& t; ~Guard() { if (t) t->cancel(); if (s.tunnel) s.tunnel->cancel(); s.close(); } } guard{session, tunnel};
                std::stop_callback stop_cb(stop, cancel_all);
                tunnel = server.open_packet_tunnel(session, outbound);
                if (!tunnel) co_return std::unexpected(Error::transport);
                auto target = endpoint_to_proxy_address(ep);
                auto conn = co_await tunnel->connect_until(target, deadline);
                if (stop.stop_requested()) co_return std::unexpected(Error::canceled);
                if (conn != relay::PacketConnectResult::connected)
                    co_return std::unexpected(conn == relay::PacketConnectResult::timeout ? Error::timeout : Error::transport);
                auto pt = tunnel->transport();
                if (pt.needs_uot_request) co_return std::unexpected(Error::transport);
                auto pkt = net::encode_datagram(pt.framing, target, *encoded);
                if (!pkt) co_return std::unexpected(Error::invalid_query);
                auto [tx_to, tx_ok] = co_await await_with_deadline(tunnel->send(*pkt), deadline, cancel_all);
                if (stop.stop_requested()) co_return std::unexpected(Error::canceled);
                if (tx_to || !tx_ok || !*tx_ok) co_return std::unexpected(tx_to ? Error::timeout : Error::transport);
                net::DatagramDecoder decoder(pt.framing, target);
                std::array<std::uint8_t, 8192> buf{};
                bool got = false;
                std::size_t attempts = 0;
                while (!got && !truncated) {
                    auto [rd_to, rd_res] = co_await await_with_deadline(tunnel->read(buf), deadline, cancel_all);
                    if (stop.stop_requested()) co_return std::unexpected(Error::canceled);
                    if (rd_to) co_return std::unexpected(Error::timeout);
                    if (!rd_res || !*rd_res || **rd_res == 0) co_return std::unexpected(Error::transport);
                    auto span = std::span(buf).first(**rd_res);
                    while (!span.empty()) {
                        auto dg = decoder.next(span);
                        span = span.subspan(dg.consumed);
                        if (dg.status == net::DatagramStatus::accepted) {
                            if (++attempts > 64) co_return std::unexpected(Error::response_limit);
                            if (!same_responder(dg.destination, target)) continue;
                            std::optional<dns::InputBudget::Lease> budget_lease;
                            if (&budget != &dns::default_upstream_receive_budget()) {
                                budget_lease = budget.acquire(dg.payload.size());
                                if (!budget_lease) co_return std::unexpected(Error::budget_exhausted);
                            }
                            auto parsed = dns::parse_owned_response(dns::Bytes(dg.payload.begin(), dg.payload.end()), id, query.question);
                            if (parsed) { udp_res = std::move(*parsed); got = true; break; }
                            if (parsed.error() == dns::MessageError::truncated) { truncated = true; break; }
                        } else if (dg.status != net::DatagramStatus::incomplete) {
                            co_return std::unexpected(Error::protocol);
                        }
                    }
                }
            }
            if (truncated || (udp_res && (udp_res->flags & 0x0200u) != 0)) {
                auto tcp_res = co_await query_tunnel_tcp(context, server, outbound, ep, query, *encoded, id, deadline, budget, stop);
                if (tcp_res) co_return std::move(*tcp_res);
                co_return std::unexpected(tcp_res.error());
            }
            co_return udp_res;
        }

        auto forward_to_endpoints(corosio::io_context& context, EndpointDnsBinding const& binding,
                                  std::span<corosio::endpoint const> endpoints, dns::QueryMessage const& query,
                                  std::uint16_t id, std::chrono::steady_clock::time_point deadline,
                                  dns::InputBudget& budget, std::stop_token stop, bool direct_os = false,
                                  std::string_view bind_iface = {})
            -> capy::task<std::expected<dns::Response, dns::detail::UdpError>> {
            using Error = dns::detail::UdpError;
            if (stop.stop_requested()) co_return std::unexpected(Error::canceled);
            if (std::chrono::steady_clock::now() >= deadline) co_return std::unexpected(Error::timeout);
            relay::Server* server = direct_os ? nullptr : resolve_bound_server(context, binding);
            if (endpoints.empty() || (direct_os ? bind_iface.empty() : (!server || !binding.outbound_index || *binding.outbound_index < 2)))
                co_return std::unexpected(Error::transport);
            Error last = Error::transport;
            for (auto const& ep : endpoints) {
                if (stop.stop_requested()) co_return std::unexpected(Error::canceled);
                if (std::chrono::steady_clock::now() >= deadline) co_return std::unexpected(Error::timeout);
                std::expected<dns::Response, Error> res = std::unexpected(Error::transport);
                if (direct_os) {
                    platform::SocketBinding sb{};
                    if (bind_iface.size() >= sb.bind_interface.size()) co_return std::unexpected(Error::transport);
                    std::copy_n(bind_iface.data(), bind_iface.size(), sb.bind_interface.data());
                    dns::detail::FallbackQuery fq(context, false, &budget, nullptr, &sb);
                    std::stop_callback sc(stop, [&]() noexcept { fq.cancel(); });
                    res = co_await fq.query_borrowed(ep, query, deadline, id);
                } else {
                    res = co_await query_tunnel_endpoint(context, *server, *binding.outbound_index, ep, query, id, deadline, budget, stop);
                }
                if (res) co_return std::move(*res);
                if (stop.stop_requested()) co_return std::unexpected(Error::canceled);
                last = res.error();
            }
            co_return std::unexpected(last);
        }

        auto publish_mesh_dns_routes(mesh_outbound::DnsRouteObservation const& observer,
                                     dns::Response const& response,dns::Question const& question,
                                     std::chrono::steady_clock::time_point deadline,std::stop_token stop)
            -> capy::task<std::expected<void,dns::detail::UdpError>> {
            using Error=dns::detail::UdpError;
            if (response.rcode) co_return std::expected<void,Error>{};
            auto parsed=dns::detail::address_chain(response,question);
            if (!parsed) co_return std::unexpected(Error::transport);
            if (parsed->addresses.empty()) co_return std::expected<void,Error>{};
            std::vector<mesh_outbound::DnsRouteAnswer> answers;
            answers.reserve(parsed->addresses.size());
            for (auto const& address:parsed->addresses)
                answers.push_back({{.bytes=address.bytes,.size=address.size},parsed->ttl.value_or(0)});
            auto ticket=observer.submit(answers);
            if (!ticket) co_return std::unexpected(Error::transport);
            struct Release {
                mesh_outbound::DnsRouteObservation const& observer;
                std::uint64_t ticket;
                ~Release() { observer.release(ticket); }
            } release{observer,ticket};
            capy::async_event wait;
            auto interval=std::chrono::milliseconds(2);
            for (;;) {
                if (stop.stop_requested()) co_return std::unexpected(Error::canceled);
                auto status=observer.result(ticket,answers);
                if (status>0) co_return std::expected<void,Error>{};
                if (status<0) co_return std::unexpected(Error::transport);
                auto now=std::chrono::steady_clock::now();
                if (now>=deadline) co_return std::unexpected(Error::timeout);
                auto [ec]=co_await corosio::timeout(wait.wait(),std::min(deadline,now+interval));
                if (ec && !capy::is_timeout(ec)) co_return std::unexpected(Error::canceled);
                interval=std::min(interval*2,std::chrono::milliseconds(32));
            }
        }

        auto prepare_mesh_dns(config::DnsServer const& server, EndpointDnsBinding binding)
            -> std::expected<dns::detail::ProtectedQuery, std::string> {
            if (server.endpoint_tag.empty())
                return std::unexpected("Mesh DNS server requires endpoint tag");
            auto tag = server.endpoint_tag;
            bool accept_default = server.accept_default_resolvers;
            bool accept_search = server.accept_search_domain;
            return dns::detail::ProtectedQuery{
                [tag = std::move(tag), accept_default, accept_search, binding = std::move(binding)](
                    corosio::io_context& context, corosio::endpoint, dns::QueryMessage const& query,
                    std::uint16_t id, std::chrono::steady_clock::time_point deadline,
                    dns::InputBudget& budget, std::stop_token stop)
                    -> capy::task<std::expected<dns::Response, dns::detail::UdpError>> {
                    using Error = dns::detail::UdpError;
                    if (stop.stop_requested()) co_return std::unexpected(Error::canceled);
                    auto plan = mesh_outbound::resolve_dns_query(
                        tag, query.question.name, query.question.type, accept_default, accept_search,
                        binding.config_generation);
                    switch (plan.action) {
                    case mesh_outbound::DnsAction::not_ready: co_return std::unexpected(Error::transport);
                    case mesh_outbound::DnsAction::no_default_resolvers:
                    case mesh_outbound::DnsAction::nxdomain: co_return make_nxdomain_response(query, id);
                    case mesh_outbound::DnsAction::answer_local: {
                        auto response=make_local_mesh_response(plan,query,id);
                        if (response && plan.observation) {
                            auto installed=co_await publish_mesh_dns_routes(*plan.observation,*response,query.question,deadline,stop);
                            if (!installed) co_return std::unexpected(installed.error());
                        }
                        co_return response;
                    }
                    case mesh_outbound::DnsAction::forward: {
                        std::optional<dns::Response> last_nx;
                        std::string last_nx_qname;
                        Error last_err = Error::transport;
                        auto orig_norm = normalize_label(query.question.name);
                        for (auto const& step : plan.forwards) {
                            std::vector<corosio::endpoint> eps; eps.reserve(step.upstreams.size());
                            for (auto const& u : step.upstreams) if (auto ep = ip_to_endpoint(u.address, u.port)) eps.push_back(*ep);
                            if (eps.empty()) continue;
                            dns::QueryMessage fwd = query;
                            fwd.question.name = step.query_name;
                            auto res = co_await forward_to_endpoints(context, binding, eps, fwd, id, deadline, budget, stop, plan.system_mode, plan.system_tun_interface);
                            if (!res) {
                                if (res.error() == Error::canceled || res.error() == Error::timeout)
                                    co_return std::unexpected(res.error());
                                last_err = res.error();
                                continue;
                            }
                            bool expanded = normalize_label(step.query_name) != orig_norm;
                            if (res->rcode != 3) {
                                if (plan.observation) {
                                    auto installed=co_await publish_mesh_dns_routes(*plan.observation,*res,fwd.question,deadline,stop);
                                    if (!installed) co_return std::unexpected(installed.error());
                                }
                                if (expanded) co_return reanchor_search_response(*res, step.query_name, query, id);
                                co_return std::move(*res);
                            }
                            last_nx.emplace(std::move(*res));
                            last_nx_qname = step.query_name;
                        }
                        if (last_nx) {
                            if (normalize_label(last_nx_qname) != orig_norm) {
                                if (auto re = reanchor_search_response(*last_nx, last_nx_qname, query, id)) co_return std::move(*re);
                            } else co_return std::move(*last_nx);
                            co_return make_nxdomain_response(query, id);
                        }
                        co_return std::unexpected(last_err);
                    }
                    }
                    co_return std::unexpected(Error::transport);
                }
            };
        }

        auto prepare_vpn_dns(config::DnsServer const& server, EndpointDnsBinding binding)
            -> std::expected<dns::detail::ProtectedQuery, std::string> {
            if (server.endpoint_tag.empty())
                return std::unexpected("VPN DNS server requires endpoint tag");
            auto kind = server.kind;
            auto tag = server.endpoint_tag;
            bool accept_default = server.accept_default_resolvers;
            bool accept_search = server.accept_search_domain;
            return dns::detail::ProtectedQuery{
                [kind, tag = std::move(tag), accept_default, accept_search, binding = std::move(binding)](
                    corosio::io_context& context, corosio::endpoint, dns::QueryMessage const& query,
                    std::uint16_t id, std::chrono::steady_clock::time_point deadline,
                    dns::InputBudget& budget, std::stop_token stop)
                    -> capy::task<std::expected<dns::Response, dns::detail::UdpError>> {
                    using Error = dns::detail::UdpError;
                    if (stop.stop_requested()) co_return std::unexpected(Error::canceled);
                    auto snap = lookup_vpn_dns(kind, tag, binding.config_generation, &context, false);
                    if (!snap || snap->servers.empty()) {
                        if (auto* server = resolve_bound_server(context, binding);
                            server && binding.outbound_index && *binding.outbound_index >= 2) {
                            auto warm = co_await warm_endpoint_tunnel(context, *server, *binding.outbound_index, deadline, stop);
                            if (stop.stop_requested()) co_return std::unexpected(Error::canceled);
                            if (warm == Error::timeout) co_return std::unexpected(Error::timeout);
                            if (warm == Error::budget_exhausted) co_return std::unexpected(Error::budget_exhausted);
                        }
                        snap = lookup_vpn_dns(kind, tag, binding.config_generation, &context, true);
                    }
                    if (!snap || snap->servers.empty()) co_return std::unexpected(Error::transport);
                    bool const has_search = has_nonempty_search_domains(snap->search_domains);
                    if ((snap->is_default || !has_search) && !accept_default)
                        co_return make_nxdomain_response(query, id);
                    std::vector<corosio::endpoint> eps; eps.reserve(snap->servers.size());
                    for (auto const& s : snap->servers) if (auto ep = ip_to_endpoint(s.address, s.port)) eps.push_back(*ep);
                    if (eps.empty()) co_return std::unexpected(Error::transport);
                    auto orig_norm = normalize_label(query.question.name);
                    if (accept_search && !orig_norm.empty() && !orig_norm.contains('.') && has_search) {
                        std::optional<dns::Response> last_nx;
                        std::string last_nx_qname;
                        Error last_err = Error::transport;
                        for (auto const& sd : snap->search_domains) {
                            auto sd_norm = normalize_label(sd);
                            if (sd_norm.empty()) continue;
                            dns::QueryMessage fwd = query;
                            fwd.question.name = orig_norm + "." + sd_norm;
                            auto res = co_await forward_to_endpoints(context, binding, eps, fwd, id, deadline, budget, stop);
                            if (!res) {
                                if (res.error() == Error::canceled || res.error() == Error::timeout)
                                    co_return std::unexpected(res.error());
                                last_err = res.error();
                                continue;
                            }
                            if (res->rcode != 3) co_return reanchor_search_response(*res, fwd.question.name, query, id);
                            last_nx.emplace(std::move(*res));
                            last_nx_qname = std::move(fwd.question.name);
                        }
                        if (last_nx) {
                            if (auto re = reanchor_search_response(*last_nx, last_nx_qname, query, id)) co_return std::move(*re);
                            co_return make_nxdomain_response(query, id);
                        }
                        co_return std::unexpected(last_err);
                    }
                    if (!accept_default && !domain_matches_search(orig_norm, snap->search_domains))
                        co_return make_nxdomain_response(query, id);
                    co_return co_await forward_to_endpoints(context, binding, eps, query, id, deadline, budget, stop);
                }
            };
        }
    }

    auto ensure_mesh_dns_metadata_hook() noexcept -> void { static std::once_flag once; std::call_once(once, []() noexcept { mesh_outbound::set_dns_metadata_change_hook(&notify_endpoint_dns_metadata_changed); }); }
    auto register_vpn_dns_lookup(VpnDnsLookup lookup) -> void {
        { auto& reg = vpn_dns_registry(); std::lock_guard lk(reg.mu); reg.lookup = [fn = std::move(lookup)](config::DnsServerKind k, std::string_view t, std::uint64_t, void const*, bool) mutable { return fn ? fn(k, t) : std::nullopt; }; reg.rev_fn = nullptr; reg.custom_hook = true; reg.hook_epoch.fetch_add(1, std::memory_order_release); }
        notify_endpoint_dns_metadata_changed();
    }
    auto register_vpn_dns_bridge_lookup(VpnDnsGenLookup lookup, VpnDnsRevisionFn rev_fn) -> void {
        { auto& reg = vpn_dns_registry(); std::lock_guard lk(reg.mu); reg.lookup = std::move(lookup); reg.rev_fn = rev_fn; reg.custom_hook = false; reg.hook_epoch.fetch_add(1, std::memory_order_release); }
        notify_endpoint_dns_metadata_changed();
    }
    auto clear_vpn_dns_lookup() noexcept -> void {
        { auto& reg = vpn_dns_registry(); std::lock_guard lk(reg.mu); reg.lookup = {}; reg.rev_fn = nullptr; reg.custom_hook = false; reg.hook_epoch.fetch_add(1, std::memory_order_release); }
        notify_endpoint_dns_metadata_changed();
    }
    auto lookup_vpn_dns(config::DnsServerKind kind, std::string_view endpoint_tag, std::uint64_t config_generation,
                        void const* executor_id, bool allow_fallback) -> std::optional<VpnDnsSnapshotData> {
        VpnDnsGenLookup fn; { auto& reg = vpn_dns_registry(); std::lock_guard lk(reg.mu); fn = reg.lookup; }
        return fn ? fn(kind, endpoint_tag, config_generation, executor_id, allow_fallback) : std::nullopt;
    }

    auto endpoint_dns_metadata_epoch() noexcept -> std::uint64_t {
        auto& reg = vpn_dns_registry();
        VpnDnsRevisionFn rev_fn = nullptr;
        { std::lock_guard lk(reg.mu); if (reg.custom_hook) return 0; rev_fn = reg.rev_fn; }
        std::uint64_t const h = reg.hook_epoch.load(std::memory_order_acquire);
        std::uint64_t const v = rev_fn ? rev_fn() : 0u;
        std::uint64_t const t = mesh_outbound::dns_metadata_epoch();
        std::uint64_t mixed = (h * 0x9e3779b97f4a7c15ull) ^ (v * 0xbf58476d1ce4e5b9ull) ^ (t * 0x94d049bb133111ebull);
        return mixed == 0 ? 1u : mixed;
    }

    auto collect_active_dns_context(config::DnsRouting const& routing, std::uint64_t config_generation)
        -> ActiveDnsContextSnapshot {
        ActiveDnsContextSnapshot out;
        struct PendingAddr { std::size_t name_idx; rules::ProgramAddress addr; };
        struct PendingDomain { std::size_t name_idx; std::size_t domain_idx; };
        std::vector<PendingAddr> addrs;
        std::vector<PendingDomain> domains;
        auto push_str = [&](std::string s) -> std::size_t {
            out.owned_strings.push_back(std::move(s));
            return out.owned_strings.size() - 1;
        };
        for (auto const& srv : routing.servers) {
            auto name_idx = push_str(srv.name);
            if (srv.kind == config::DnsServerKind::standard && srv.upstream && srv.upstream->host.empty()) {
                rules::ProgramAddress pa{};
                pa.bytes = srv.upstream->address;
                pa.size = srv.upstream->ipv6 ? 16 : 4;
                addrs.push_back({name_idx, pa});
            } else if (srv.kind == config::DnsServerKind::mesh) {
                auto meta = mesh_outbound::dns_metadata(srv.endpoint_tag, config_generation);
                for (auto const& ip_text : meta.server_addresses) {
                    std::string_view host = ip_text;
                    if (auto hp = platform::split_host_port(ip_text, false)) host = hp->host;
                    if (auto ip = platform::parse_ip_address(host))
                        addrs.push_back({name_idx, rules::ProgramAddress{ip->bytes, ip->size}});
                }
                for (auto const& dom : meta.search_domains)
                    if (!dom.empty()) domains.push_back({name_idx, push_str(dom)});
            } else if (config::uses_ip_lease(srv.kind)) {
                if (auto snap = lookup_vpn_dns(srv.kind, srv.endpoint_tag, config_generation)) {
                    for (auto const& ep : snap->servers)
                        if (ep.address.size == 4 || ep.address.size == 16)
                            addrs.push_back({name_idx, rules::ProgramAddress{ep.address.bytes, ep.address.size}});
                    for (auto const& dom : snap->search_domains)
                        if (!dom.empty()) domains.push_back({name_idx, push_str(dom)});
                }
            }
        }
        out.server_addresses.reserve(addrs.size());
        for (auto const& item : addrs) out.server_addresses.push_back({out.owned_strings[item.name_idx], item.addr});
        out.search_domains.reserve(domains.size());
        for (auto const& item : domains)
            out.search_domains.push_back({out.owned_strings[item.name_idx], out.owned_strings[item.domain_idx]});
        return out;
    }

    auto prepare_endpoint_dns_transport(config::DnsServer const& server, EndpointDnsBinding binding)
        -> std::expected<dns::detail::ProtectedQuery, std::string> {
        binding.kind = server.kind;
        binding.endpoint_tag = server.endpoint_tag;
        switch (server.kind) {
        case config::DnsServerKind::mesh: return prepare_mesh_dns(server, std::move(binding));
        case config::DnsServerKind::plugin:
        case config::DnsServerKind::openvpn:
        case config::DnsServerKind::openconnect: return prepare_vpn_dns(server, std::move(binding));
        default: return std::unexpected("unsupported endpoint DNS server kind");
        }
    }
}
