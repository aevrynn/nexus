// Private UDP ordered routing implementation for proxy runtime.
module relay;
import std;
import net.udp_socket;
import capy;
import corosio;
import dns.message;
import dns.reverse;
import net.datagram_frame;
import net.ordered_datagram;
import net.udp_domain_cache;
import platform.ip_address;
import rules;
import sniff.route_tcp;
import sniff.tcp;
import sniff.udp_quic;
import sniff.route_udp;

namespace relay {
    auto ordered_datagram_router(Session& session, corosio::io_context& context, std::optional<net::UdpEndpoint> source,
        std::optional<bool> fakeip_alias, bool skip_proxy_resolve)
        -> net::stream_datagrams::OrderedRouter {
        return [&session, &context, source, fakeip_alias, skip_proxy_resolve](net::ProxyAddress const& target, std::span<std::uint8_t const> payload, Clock::time_point received,
            Clock::time_point& deadline, net::stream_datagrams::OrderedSniffer const& inspect)
            -> capy::task<std::optional<net::stream_datagrams::OrderedSelection>> {
            auto const* ordered = session.ordered_tcp;
            if (!ordered || !ordered->udp || session.closed || !target.port || target.length > target.bytes.size() || Clock::now() >= deadline) co_return std::nullopt;
            auto const& policy = *ordered;
            rules::ProgramInput input{.port = target.port, .network = rules::Network::udp};
            session.fill_program_input(input);
            if (policy.program.has_dns_hijack()) input.dns_query = dns::parse_query(payload).has_value();
            input = session.ingress.apply(input);
            if (fakeip_alias == false) input.domain_absent[static_cast<std::size_t>(rules::DomainSource::fakeip)] = true;
            if (source) {
                input.source_port = source->port;
                input.source_ip_bytes = std::span(source->address).first(source->family == 4 ? 4 : 16);
            }
            std::string address, sniffed, sniffed_client;
            std::optional<dns::ReverseName> reverse_name;
            // Keep the original literal in the packet until a resolution
            // replaces it, including a resolve action after sniffing.
            bool use_literal = target.family != net::ProxyAddressFamily::domain;
            std::vector<corosio::endpoint> endpoints;
            sniff::RouteCandidates candidates;
            if (!use_literal) {
                address.assign(reinterpret_cast<char const*>(target.bytes.data()), target.length);
                if (fakeip_alias == true) {
                    input.fakeip_domain = address;
                    input.domain_absent[static_cast<std::size_t>(rules::DomainSource::explicit_target)] = true;
                } else {
                    if (!rules::valid_domain(address)) co_return std::nullopt;
                    input.explicit_domain = address;
                }
                input.domain_absent[static_cast<std::size_t>(rules::DomainSource::reverse_dns)] = true;
            } else {
                if (target.family == net::ProxyAddressFamily::ipv4 && target.length == 4) {
                    address = platform::format_ipv4(std::span(target.bytes).first<4>());
                } else if (target.family == net::ProxyAddressFamily::ipv6 && target.length == 16) {
                    address = platform::format_ipv6(std::span(target.bytes).first<16>());
                } else co_return std::nullopt;
                input.ip = address;
                input.domain_absent[static_cast<std::size_t>(rules::DomainSource::explicit_target)] = true;
                if (session.reverse_cache) {
                    dns::Address rev_addr{};
                    rev_addr.size = target.length;
                    std::copy_n(target.bytes.begin(), target.length, rev_addr.bytes.begin());
                    auto now_ms = static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(
                        received.time_since_epoch()).count());
                    if (auto found = session.reverse_cache->lookup(session.reverse_view, rev_addr, now_ms)) {
                        reverse_name = *found; input.reverse_domain = reverse_name->view();
                    } else input.domain_absent[static_cast<std::size_t>(rules::DomainSource::reverse_dns)] = true;
                } else input.domain_absent[static_cast<std::size_t>(rules::DomainSource::reverse_dns)] = true;
            }
            auto const original_ip = input.ip;
            rules::RouteDestination destination;
            bool keep_literal = false, resolved_sniff = false;
            auto resolve = [&](std::optional<std::string_view> target_domain, ResolveOverride ov = {}) -> capy::task<bool> {
                if (!target_domain) co_return true;
                policy::DnsContext dns{.network = rules::Network::udp};
                if (source) { dns.source_port = source->port; dns.source_ip_bytes = std::span(source->address).first(source->family == 4 ? 4 : 16); }
                auto result = co_await resolve_destination(session, context, std::string(*target_domain), target.port, deadline, dns, ov);
                if (!result || session.closed || Clock::now() >= deadline) co_return false;
                if (!candidates.replace_literal(*result, input)) co_return false;
                use_literal = false;
                endpoints = std::move(*result); co_return true;
            };
            rules::ProgramCursor cursor;
            std::size_t selected = policy.fallback;
            std::optional<std::size_t> route_rule;
            net::stream_datagrams::RouteIdleTimeout idle;
            auto capture_override = [&](rules::ProgramAction const& act) {
                idle.apply(act);
                destination.apply(act);
            };
            input.route_mode = session.active_route_mode();
            if (input.route_mode == rules::RouteMode::rule || policy.program.has_dns_hijack()) for (;;) {
                auto step = cursor.poll(policy.program, input); if (!step) co_return std::nullopt;
                if (step->kind == rules::ProgramPreflightKind::uncertain) {
                    if (policy.unknown_policy != sniff::UnknownRoutePolicy::skip || !cursor.skip_unknown(step->rule_index)) co_return std::nullopt;
                    continue;
                }
                if (step->kind == rules::ProgramPreflightKind::exhausted) break;
                auto action = *step->step;
                if (action.action.kind == rules::ProgramActionKind::hijack_dns) {
                    if (auto timeout = action.action.connect_timeout_ms) {
                        deadline = std::min(deadline, received + std::chrono::milliseconds(timeout));
                        if (Clock::now() >= deadline) co_return std::nullopt;
                    }
                    if (!source || fakeip_alias == true) co_return std::nullopt;
                    auto credit = session.reserve_principal_datagram(true, payload.size());
                    if (!credit) co_return std::nullopt;
                    credit->submit();
                    auto reply = co_await hijack_dns_query(session, context, payload, *source, deadline);
                    credit->complete(payload.size());
                    if (!reply) co_return std::nullopt;
                    session.count_traffic(true, payload.size());
                    co_return net::stream_datagrams::OrderedSelection{.outbound = 0, .rule = action.rule_index,
                        .dns_reply = std::move(reply), .idle_timeout_ms = idle.resolve(input.protocol, target.port)};
                }
                if (action.action.kind == rules::ProgramActionKind::reject ||
                    action.action.kind == rules::ProgramActionKind::route ||
                    action.action.kind == rules::ProgramActionKind::bypass) {
                    if (input.route_mode != rules::RouteMode::rule) break;
                    if (action.action.kind == rules::ProgramActionKind::reject) co_return std::nullopt;
                    if (auto timeout = action.action.connect_timeout_ms) {
                        deadline = std::min(deadline, received + std::chrono::milliseconds(timeout));
                        if (Clock::now() >= deadline) co_return std::nullopt;
                    }
                    capture_override(action.action);
                    selected = action.action.outbound;
                    route_rule = action.rule_index;
                    break;
                }
                if (input.route_mode == rules::RouteMode::rule) {
                    if (auto timeout = action.action.connect_timeout_ms) {
                        deadline = std::min(deadline, received + std::chrono::milliseconds(timeout));
                        if (Clock::now() >= deadline) co_return std::nullopt;
                    }
                }
                if (action.action.kind == rules::ProgramActionKind::route_options) {
                    if (input.route_mode == rules::RouteMode::rule) capture_override(action.action);
                    if (!cursor.complete(action)) co_return std::nullopt;
                } else if (action.action.kind == rules::ProgramActionKind::resolve) {
                    auto lookup = rules::RouteDestination::lookup_domain(input);
                    resolved_sniff = lookup && !rules::RouteDestination::original_domain(input);
                    keep_literal = original_ip && action.action.route_only;
                    if (!co_await resolve(lookup, resolve_options(action.action)) || !cursor.complete(action)) co_return std::nullopt;
                } else if (action.action.kind == rules::ProgramActionKind::sniff) {
                    sniff::UdpSniffer sniffer{action.action.sniff_protocols};
                    if (action.action.sniff_override_destination && input.route_mode == rules::RouteMode::rule)
                        destination.override_sniffed = true;
                    auto query = sniffer.allows(rules::Protocol::dns) ? dns::parse_query(payload)
                        : std::expected<dns::QueryMessage, dns::MessageError>(std::unexpected(dns::MessageError::truncated));
                    input.sniffed_domain.reset();
                    if (query) {
                        input.protocol = rules::Protocol::dns;
                        if (rules::valid_domain(query->question.name)) {
                            sniffed = std::move(query->question.name); input.sniffed_domain = sniffed;
                        }
                    } else if (auto protocol = sniffer.inspect(payload)) {
                        sniff::apply_udp_protocol(input, *protocol);
                    } else if (sniffer.allows(rules::Protocol::quic)) {
                        auto to_ms = action.action.sniff_timeout_ms ? std::chrono::milliseconds(action.action.sniff_timeout_ms) : policy.sniff_timeout;
                        auto quic = co_await inspect(std::min(deadline, Clock::now() + to_ms), policy.sniff_max_packets, policy.sniff_max_bytes);
                        if (quic.status == sniff::QuicProbeStatus::matched) {
                            input.protocol = rules::Protocol::quic;
                            if (quic.domain) {
                                sniffed = std::move(*quic.domain); input.sniffed_domain = sniffed;
                            }
                            if (quic.client) {
                                sniffed_client = std::move(*quic.client); input.client = sniffed_client;
                            }
                        }
                    }
                    if (!cursor.complete(action)) co_return std::nullopt;
                } else co_return std::nullopt;
                if (session.closed || Clock::now() >= deadline) co_return std::nullopt;
            }
            auto domain = destination.domain(input);
            auto host = domain.value_or(original_ip.value_or(""));
            if (auto ov = session.mode_override_outbound(host, true)) {
                selected = *ov; route_rule.reset();
            } else if (session.route_snapshot)
                selected = session.route_snapshot->matcher.choose_outbound(selected, host, true);
            if (selected == 1) co_return std::nullopt;
            auto const port = destination.dial_port(target.port);
            auto& ov_addr = destination.address;
            bool const remote = skip_proxy_resolve && selected >= 2;
            net::stream_datagrams::OrderedSelection result{.outbound = selected, .rule = route_rule,
                .resolved_port = destination.port,
                .replaced_address = ov_addr || destination.sniffed(input) || (resolved_sniff && !keep_literal),
                .idle_timeout_ms = idle.resolve(input.protocol, target.port)};
            if (ov_addr) {
                if (remote) result.resolved_port = port;
                if (auto literal = platform::parse_ip_address(*ov_addr)) {
                    net::UdpEndpoint peer{literal->size == 4 ? std::uint8_t{4} : std::uint8_t{6}, {}, port};
                    std::copy_n(literal->bytes.begin(), literal->size, peer.address.begin());
                    result.candidates.push_back(peer);
                    co_return result;
                }
                if (remote) {
                    result.resolved_domain = std::move(*ov_addr);
                    co_return result;
                }
                policy::DnsContext dns{.network = rules::Network::udp};
                if (source) { dns.source_port = source->port; dns.source_ip_bytes = std::span(source->address).first(source->family == 4 ? 4 : 16); }
                auto resolved = co_await resolve_destination(session, context, *ov_addr, port, deadline, dns);
                if (!resolved || session.closed || Clock::now() >= deadline) co_return std::nullopt;
                result.candidates = net::to_udp_endpoints(*resolved);
                co_return result;
            }
            if (remote && domain) {
                result.resolved_domain.emplace(*domain);
                result.resolved_port = port;
            } else if (domain && (!candidates.view() || (destination.sniffed(input) && !resolved_sniff)) && !co_await resolve(domain)) {
                co_return std::nullopt;
            }
            // A port-only override can also reuse an original IP when an
            // earlier resolution produced no candidates and no name remains.
            if (!domain && (use_literal || keep_literal || (destination.port && endpoints.empty() && original_ip))) {
                net::UdpEndpoint peer{target.length == 4 ? std::uint8_t{4} : std::uint8_t{6}, {}, port};
                std::copy_n(target.bytes.begin(), target.length, peer.address.begin());
                result.candidates.push_back(peer);
            } else {
                result.candidates = net::to_udp_endpoints(endpoints);
                if (destination.port || (remote && domain))
                    for (auto& peer : result.candidates) peer.port = port;
            }
            co_return result;
        };
    }
}
