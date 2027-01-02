// Associated UDP driver, QUIC sniffing, resolution, and ordered routing.
module relay;
import :session_internal;
import :session_udp_alias_tunnel;
import std;
import capy;
import corosio;
import dns.message;
import dns.reverse;
import net.lazy_readers;
import net.udp_domain_cache;
import platform.ip_address;
import relay.request_backend;
import rules;
import sniff.route_tcp;
import sniff.tcp;
import sniff.udp_quic;
import sniff.route_udp;
import net.udp_association;
import net.associated_udp_direct;
import net.associated_udp_ingress;
import net.associated_udp_route;

namespace relay {
    namespace session_udp_detail {
        namespace {
            auto udp_control(Session& session, net::associated_udp::UdpIngress& ingress) -> capy::task<capy::results<>> {
                std::array<std::uint8_t, 256> buffer{};
                try {
                    while (!session.closed) {
                        auto [error, count] = co_await session.client.read_some(capy::mutable_buffer(buffer.data(), buffer.size()));
                        if (error || !count) break;
                    }
                    session.close();
                    ingress.wake();
                    co_return capy::results<>{};
                } catch (...) { session.close(); ingress.wake(); throw; }
            }

            auto udp_drive(Session& session, io::io_context& context, net::associated_udp::UdpIngress& ingress,
                UdpResolution& resolution, DatagramTunnels& datagram_tunnels) -> capy::task<capy::results<>> {
                using namespace std::chrono_literals;
                try {
                    while (!session.closed) {
                        net::associated_udp::UdpIngressStep report;
                        bool busy = false;
                        for (unsigned batch = 0; batch < 64 && !session.closed; ++batch) {
                            auto result = ingress.step();
                            if (!result || result->output_error) { session.close(); break; }
                            report = *result;
                            if (result->forwarded || result->delivered) session.touched = Clock::now();
                            if (resolution.active && !resolution.canceled && Clock::now() >= resolution.deadline) {
                                resolution.canceled = true;
                                if (session.cancel_dns) session.cancel_dns(session.dns_operation);
                            }
#ifdef NEXUS_ENABLE_FAKEIP
                            if (datagram_tunnels.aliases) datagram_tunnels.aliases->expire(Clock::now());
#endif
                            if (datagram_tunnels.active_deadline && Clock::now() >= *datagram_tunnels.active_deadline) {
                                session.close(); datagram_tunnels.cancel(); break;
                            }
                            busy = (result->input && !result->input_backpressured && !result->route_pending && !result->tunnel_pending) ||
                                result->forwarded || result->delivered || result->output_dropped || result->input_error.has_value();
                            if (!busy) break;
                        }
                        if (session.closed) break;
                        auto deadline = datagram_tunnels.active_deadline.value_or(Clock::time_point::max());
                        if (resolution.active && !resolution.canceled) deadline = std::min(deadline, resolution.deadline);
                        auto ready = co_await ingress.wait(context, report, deadline);
                        if (!ready) { session.close(); break; }
                    }
                    datagram_tunnels.cancel(); ingress.close();
                    co_return capy::results<>{};
                } catch (...) { datagram_tunnels.cancel(); ingress.close(); session.close(); throw; }
            }

            auto udp_inspect_quic(Session& session, net::associated_udp::UdpIngress& ingress, UdpResolution& resolution,
                std::chrono::milliseconds timeout) -> capy::task<sniff::QuicProbeResult> {
                using namespace std::chrono_literals;
                auto metadata = ingress.route_metadata();
                if (!metadata) co_return sniff::QuicProbeResult{};
                if (metadata->quic_inspected) co_return sniff::QuicProbeResult{
                    metadata->quic_matched ? sniff::QuicProbeStatus::matched : sniff::QuicProbeStatus::unknown,
                    metadata->quic_domain};
                auto packet = ingress.pending_route(); auto source = ingress.pending_route_source();
                if (!packet || !source) co_return sniff::QuicProbeResult{};
                sniff::QuicProbeResult classification;
                auto const max_packets = session.ordered_tcp ? session.ordered_tcp->sniff_max_packets : 16u;
                auto const max_bytes = session.ordered_tcp ? session.ordered_tcp->sniff_max_bytes : static_cast<std::uint32_t>(sniff::kDefaultSniffMaxCryptoBytes);
                std::vector<std::size_t> members;
                auto limit = std::min(resolution.deadline, Clock::now() + timeout);
                if (auto probe = sniff::make_quic_probe(max_bytes)) {
                    auto initial = probe->feed(packet->data);
                    if (initial.status == sniff::QuicProbeStatus::matched) classification = std::move(initial);
                    else if (initial.status == sniff::QuicProbeStatus::waiting) {
                        ingress.set_route_lookahead_limits(max_packets, max_bytes ? std::max<std::size_t>(256 * 1024, std::size_t(max_bytes) * 4) : 0);
                        if (!ingress.begin_route_lookahead()) { session.close(); co_return sniff::QuicProbeResult{}; }
                        struct Collect { net::associated_udp::UdpIngress& ingress; ~Collect() { ingress.end_route_lookahead(); } } collect{ingress};
                        std::size_t index = 0;
                        while (!session.closed && !resolution.canceled && Clock::now() < limit) {
                            ingress.changed().clear();
                            auto next = ingress.lookahead_route(index);
                            if (!next) {
                                if (ingress.route_lookahead_full()) break;
                                auto [error] = co_await corosio::timeout(ingress.changed().wait(), limit);
                                if (error && !capy::is_timeout(error)) session.close();
                                continue;
                            }
                            auto current = index++;
                            auto const& target = next->packet;
                            if (Clock::now() >= next->deadline || next->source != *source || target.family != packet->family ||
                                target.port != packet->port || target.address_length != packet->address_length ||
                                !std::equal(target.address.begin(), target.address.begin() + target.address_length, packet->address.begin())) continue;
                            if (max_packets != 0 && members.size() >= max_packets) break;
                            auto observed = probe->feed(target.data);
                            if (observed.status == sniff::QuicProbeStatus::unrelated) continue;
                            // Unknown includes an authenticated conflicting fragment;
                            // it must not be independently re-sniffed during replay.
                            members.push_back(current); limit = std::min(limit, next->deadline);
                            if (observed.status == sniff::QuicProbeStatus::matched) { classification = std::move(observed); break; }
                            if (observed.status == sniff::QuicProbeStatus::unknown) break;
                        }
                    }
                }
                if (session.closed || resolution.canceled) co_return sniff::QuicProbeResult{};
                if (Clock::now() >= limit) classification = {};
                auto matched = classification.status == sniff::QuicProbeStatus::matched;
                if (!ingress.remember_route_sniff(classification.domain, matched)) {
                    session.close(); co_return sniff::QuicProbeResult{};
                }
                for (auto member_idx : members) {
                    auto member = ingress.lookahead_route(member_idx);
                    if (member && Clock::now() < member->deadline &&
                        !ingress.remember_lookahead_sniff(member_idx, classification.domain, matched)) {
                        session.close(); co_return sniff::QuicProbeResult{};
                    }
                }
                co_return classification;
            }

            auto udp_ordered(Session& session, io::io_context& context, net::associated_udp::UdpIngress& ingress,
                UdpResolution& resolution, rules::RouteProgram const& fallback_policy) -> capy::task<capy::results<>> {
                using namespace std::chrono_literals;
                try {
                    std::string address, sniffed, sniffed_client;
                    std::vector<io::endpoint> endpoints;
                    net::UdpDomainCache domain_cache;
                    while (!session.closed) {
                        ingress.changed().clear();
                        if (!ingress.pending_route()) (void)ingress.replay_deferred();
                        auto packet = ingress.pending_route(); auto peer = ingress.pending_route_source();
                        if (!packet || !peer) { auto [error] = co_await ingress.changed().wait(); if (error) session.close(); continue; }
                        auto metadata = ingress.route_metadata();
                        if (!metadata || Clock::now() >= metadata->deadline) { ingress.discard_route(); continue; }
                        resolution = {true, false, metadata->deadline};
                        if (ingress.pending_direct()) {
                            if (co_await ingress.send_pending_direct(context, session.closed)) session.touched = Clock::now();
                            ingress.discard_route();
                            resolution.active = false;
                            continue;
                        }
                        net::sync_udp_domain_cache(domain_cache, session);
                        auto source = *peer;
                        auto const* ordered = session.ordered_tcp;
                        rules::RouteProgram const& program = ordered ? ordered->program : fallback_policy;
                        auto const fallback = ordered ? ordered->fallback : fallback_policy.default_outbound();
                        auto const unknown_policy = ordered ? ordered->unknown_policy : sniff::UnknownRoutePolicy::skip;
                        auto const sniff_timeout = ordered ? ordered->sniff_timeout : std::chrono::milliseconds(300);
                        rules::ProgramInput input{.port = packet->port, .network = rules::Network::udp,
                            .source_port = source.port, .source_ip_bytes = std::span(source.address).first(source.family == 4 ? 4 : 16),
                            .inbound = session.inbound ? session.inbound : fallback_policy.inbound(), .auth_user = session.auth_user};
                        session.fill_program_input(input);
                        auto routed_packet = *packet;
#ifdef NEXUS_ENABLE_FAKEIP
                        std::shared_ptr<UdpFakeIpLease> lease;
                        if (session.fakeip) {
                            std::shared_ptr<UdpFakeIpLease> owner;
                            if (packet->family != 0) owner = std::make_shared<UdpFakeIpLease>();
                            auto translated = udp_fakeip_target(session, *packet);
                            if (!translated) { ingress.discard_route(); resolution.active = false; continue; }
                            if (translated->target) {
                                owner->target = std::move(translated->target);
                                routed_packet = udp_fakeip_domain(*packet, translated->request);
                                if (ordered) {
                                    input.fakeip_domain = owner->target->mapping().domain;
                                    input.domain_absent[static_cast<std::size_t>(rules::DomainSource::explicit_target)] = true;
                                } else {
                                    input.explicit_domain = owner->target->mapping().domain;
                                    input.domain_absent[static_cast<std::size_t>(rules::DomainSource::fakeip)] = true;
                                }
                                lease = std::move(owner);
                            } else input.domain_absent[static_cast<std::size_t>(rules::DomainSource::fakeip)] = true;
                        }
#endif
                        address.clear(); sniffed.clear(); sniffed_client.clear(); endpoints.clear();
                        rules::RouteDestination destination;
                        sniff::RouteCandidates candidates;
                        io::endpoint literal;
                        if (routed_packet.family == 0) {
                            if (!input.fakeip_domain && !input.explicit_domain) {
                                address.assign(reinterpret_cast<char const*>(routed_packet.address.data()), routed_packet.address_length);
                                if (!rules::valid_domain(address)) { ingress.discard_route(); resolution.active = false; continue; }
                                input.explicit_domain = address;
                            }
                        } else {
                            if (packet->family == 4) {
                                io::ipv4_address::bytes_type bytes{}; std::copy_n(packet->address.begin(), 4, bytes.begin());
                                literal = {io::ipv4_address(bytes), packet->port};
                                address = platform::format_ipv4(bytes);
                            } else {
                                io::ipv6_address::bytes_type bytes{}; std::copy_n(packet->address.begin(), 16, bytes.begin());
                                literal = {io::ipv6_address(bytes), packet->port};
                                address = platform::format_ipv6(bytes);
                            }
                            input.ip = address; endpoints.push_back(literal);
                            input.domain_absent[static_cast<std::size_t>(rules::DomainSource::explicit_target)] = true;
                        }
                        auto const original_ip = input.ip;
                        bool keep_literal = false, resolved_sniff = false;
                        auto resolve = [&](std::optional<std::string_view> target_domain, ResolveOverride ov = {}) -> capy::task<bool> {
                            if (!target_domain) co_return true;
                            bool bypass = destination.address || resolved_sniff || ov.disable_cache.value_or(false) ||
                                ov.strategy.has_value() || ov.server.has_value() ||
                                ov.client_subnet.has_value() || ov.rewrite_ttl.has_value();
                            if (!bypass) {
                                if (auto cached = domain_cache.lookup(*target_domain, packet->port); !cached.empty()) {
                                    auto eps = net::to_corosio_endpoints(cached);
                                    if (!eps.empty() && candidates.replace_literal(eps, input)) {
                                        endpoints = std::move(eps);
                                        co_return true;
                                    }
                                }
                            }
                            auto result = co_await resolve_destination(session, context, std::string(*target_domain), packet->port, resolution.deadline,
                                {.network = rules::Network::udp, .source_port = source.port, .source_ip_bytes = std::span(source.address).first(source.family == 4 ? 4 : 16)}, ov);
                            if (!result || resolution.canceled || session.closed || Clock::now() >= resolution.deadline) co_return false;
                            if (!candidates.replace_literal(*result, input)) co_return false;
                            if (!bypass) {
                                if (auto eps = net::to_udp_endpoints(*result); !eps.empty())
                                    domain_cache.store(*target_domain, packet->port, std::move(eps));
                            }
                            endpoints = std::move(*result); co_return true;
                        };
                        rules::ProgramCursor cursor;
                        if (program.has_dns_hijack()) input.dns_query = dns::parse_query(packet->data).has_value();
                        input.route_mode = session.active_route_mode();
                        std::size_t selected = fallback; bool valid = true;
                        bool udp_disable_unmapping = false;
                        std::optional<std::size_t> route_rule;
                        if (input.route_mode == rules::RouteMode::rule || program.has_dns_hijack()) for (;;) {
                            auto step = cursor.poll(program, input);
                            if (!step) { valid = false; break; }
                            if (step->kind == rules::ProgramPreflightKind::uncertain) {
                                if (!ordered && rules::RouteDestination::original_domain(input) && !input.ip && !candidates.view()) {
                                    if (!co_await resolve(rules::RouteDestination::original_domain(input))) { valid = false; break; }
                                    continue;
                                }
                                if (unknown_policy != sniff::UnknownRoutePolicy::skip || !cursor.skip_unknown(step->rule_index)) { valid = false; break; }
                                continue;
                            }
                            if (step->kind == rules::ProgramPreflightKind::exhausted) break;
                            auto action = *step->step;
                            if (action.action.kind == rules::ProgramActionKind::hijack_dns) {
                                if (auto timeout = action.action.connect_timeout_ms) {
                                    resolution.deadline = ingress.limit_route(std::chrono::milliseconds(timeout));
                                    if (Clock::now() >= resolution.deadline) { valid = false; break; }
                                }
                                auto response = co_await hijack_dns_query(session, context, packet->data, source, resolution.deadline);
                                while (response && !session.closed && !resolution.canceled && Clock::now() < resolution.deadline) {
                                    auto queued = ingress.reply_route(*response);
                                    if (!queued || *queued != net::associated_udp::UdpReplyStatus::busy) break;
                                    auto [error] = co_await io::timeout(ingress.wait_reply_space(),resolution.deadline);
                                    if (error) {
                                        if (!capy::is_timeout(error)) session.close();
                                        break;
                                    }
                                }
                                valid = false; break;
                            }
                            if (action.action.kind == rules::ProgramActionKind::reject ||
                                action.action.kind == rules::ProgramActionKind::route ||
                                action.action.kind == rules::ProgramActionKind::bypass) {
                                if (input.route_mode != rules::RouteMode::rule) break;
                                if (action.action.kind == rules::ProgramActionKind::reject) { valid = false; break; }
                                if (auto timeout = action.action.connect_timeout_ms) {
                                    resolution.deadline = ingress.limit_route(std::chrono::milliseconds(timeout));
                                    if (Clock::now() >= resolution.deadline) { valid = false; break; }
                                }
                                destination.apply(action.action);
                                if (action.action.udp_disable_domain_unmapping) udp_disable_unmapping = true;
                                selected = action.action.outbound;
                                route_rule = action.rule_index;
                                break;
                            }
                            if (input.route_mode == rules::RouteMode::rule) {
                                if (auto timeout = action.action.connect_timeout_ms) {
                                    resolution.deadline = ingress.limit_route(std::chrono::milliseconds(timeout));
                                    if (Clock::now() >= resolution.deadline) { valid = false; break; }
                                }
                            }
                            if (action.action.kind == rules::ProgramActionKind::route_options) {
                                if (input.route_mode == rules::RouteMode::rule) {
                                    destination.apply(action.action);
                                    udp_disable_unmapping |= action.action.udp_disable_domain_unmapping;
                                }
                                if (!cursor.complete(action)) { valid = false; break; }
                            } else if (action.action.kind == rules::ProgramActionKind::resolve) {
                                auto lookup = rules::RouteDestination::lookup_domain(input);
                                resolved_sniff = lookup && !rules::RouteDestination::original_domain(input);
                                keep_literal = original_ip && action.action.route_only;
                                if (!co_await resolve(lookup, resolve_options(action.action)) || !cursor.complete(action)) { valid = false; break; }
                            } else if (action.action.kind == rules::ProgramActionKind::sniff) {
                                // Incomplete or unrecognized payloads retain unknown
                                // metadata for the configured policy to handle.
                                sniff::UdpSniffer sniffer{action.action.sniff_protocols};
                                if (action.action.sniff_override_destination && input.route_mode == rules::RouteMode::rule)
                                    destination.override_sniffed = true;
                                auto query = sniffer.allows(rules::Protocol::dns) ? dns::parse_query(packet->data)
                                    : std::expected<dns::QueryMessage, dns::MessageError>(std::unexpected(dns::MessageError::truncated));
                                input.sniffed_domain.reset();
                                if (query) {
                                    input.protocol = rules::Protocol::dns;
                                    if (rules::valid_domain(query->question.name)) {
                                        sniffed = std::move(query->question.name); input.sniffed_domain = sniffed;
                                    }
                                } else if (auto protocol = sniffer.inspect(packet->data)) {
                                    sniff::apply_udp_protocol(input, *protocol);
                                } else if (sniffer.allows(rules::Protocol::quic)) {
                                    auto to_ms = action.action.sniff_timeout_ms ? std::chrono::milliseconds(action.action.sniff_timeout_ms) : sniff_timeout;
                                    auto quic = co_await udp_inspect_quic(session, ingress, resolution, to_ms);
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
                                if (!cursor.complete(action)) { valid = false; break; }
                            } else { valid = false; break; }
                            if (session.closed || resolution.canceled || Clock::now() >= resolution.deadline) { valid = false; break; }
                        }
                        auto domain = destination.domain(input);
                        if (valid) {
                            auto host = domain.value_or(original_ip.value_or(""));
                            if (auto ov = session.mode_override_outbound(host, true)) {
                                selected = *ov; route_rule.reset();
                            } else if (session.route_snapshot)
                                selected = session.route_snapshot->matcher.choose_outbound(selected, host, true);
                            else
                                selected = fallback_policy.choose_outbound(selected, host, true);
                        }
                        if (valid && selected != 1) {
                            auto const port = destination.dial_port(packet->port);
                            if (destination.address) {
                                domain = *destination.address;
                                if (auto ip = platform::parse_ip_address(*domain)) {
                                    endpoints.assign(1, route_endpoint(*ip, port));
                                    domain.reset();
                                } else valid = co_await resolve(domain);
                            } else if (domain && (!candidates.view() || (destination.sniffed(input) && !resolved_sniff))) {
                                valid = co_await resolve(domain);
                            } else if (keep_literal && !domain && candidates.view()) {
                                endpoints.assign(1, literal);
                            }
                            if (destination.port) for (auto& ep : endpoints) ep = io::endpoint(ep.address(), port);
                        }
#ifdef NEXUS_ENABLE_FAKEIP
                        if (lease && !udp_disable_unmapping) {
                            if (valid && selected != 1 && !resolution.canceled && !session.closed)
                                co_await udp_send_alias(session, context, ingress, resolution, routed_packet, endpoints, lease,
                                    route_rule, selected, destination.port);
                            valid = false;
                        }
#endif
                        if (valid && selected != 1 && !resolution.canceled && !session.closed) {
                            bool delivered = false, send_failed = false;
                            for (auto const& endpoint : endpoints) {
                                if (endpoint.address().is_v6() && endpoint.address().to_v6().scope_id()) continue;
                                net::associated_udp::UdpPeer candidate{endpoint.address().is_v4() ? std::uint8_t{4} : std::uint8_t{6}, {}, endpoint.port()};
                                if (candidate.family == 4) { auto bytes = endpoint.address().to_v4().to_bytes(); std::ranges::copy(bytes, candidate.address.begin()); }
                                else { auto bytes = endpoint.address().to_v6().to_bytes(); std::ranges::copy(bytes, candidate.address.begin()); }
                                while (!session.closed && !resolution.canceled && Clock::now() < resolution.deadline) {
                                    auto sent = co_await ingress.send_selected(context, session.closed, candidate, selected, route_rule,
                                        destination.address || destination.sniffed(input) || (resolved_sniff && !keep_literal),
                                        destination.port);
                                    if (sent) { delivered = true; session.touched = Clock::now(); break; }
                                    auto error = std::get_if<std::error_code>(&sent.error());
                                    if (!error || (*error != std::errc::resource_unavailable_try_again && *error != std::errc::interrupted)) {
                                        send_failed = true; break;
                                    }
                                    auto [delay_error] = co_await io::delay(5ms); if (delay_error) session.close();
                                }
                                if (!ingress.pending_route() || session.closed || resolution.canceled) break;
                            }
                            if (!delivered && send_failed && domain && !destination.address && !destination.sniffed(input)) domain_cache.invalidate(*domain, packet->port);
                        }
                        ingress.discard_route(); resolution.active = false;
                    }
                    co_return capy::results<>{};
                } catch (...) { session.close(); throw; }
            }
        }
    }

    namespace session_detail {
        auto udp_associate(Session& session, io::io_context& context, rules::RouteProgram const& policy,
                           net::ProxyAddress const& request, plugin::ProxyRequest const& request_api,
                           TrafficProtocol traffic) -> capy::task<> {
            using namespace session_udp_detail;
            auto remote = accepted_peer(session.client); auto local = accepted_local(session.client);
            bool ipv6 = remote.address().is_v6();
            if (!remote.port() || local.address().is_v6() != ipv6 || request.family == net::ProxyAddressFamily::domain ||
                (ipv6 && (remote.address().to_v6().scope_id() || local.address().to_v6().scope_id()))) {
                (void)co_await reply(request_api, session, 8); session.close(); session.done = true; co_return;
            }
            auto const hint_type = request.family == net::ProxyAddressFamily::ipv4 ? std::uint8_t{4} : std::uint8_t{6};
            net::associated_udp::UdpPeer tcp{ipv6 ? std::uint8_t{6} : std::uint8_t{4}, {}, remote.port()}, hint{hint_type, {}, request.port};
            net::associated_udp::UdpPeer bind{tcp.family, {}, 0};
            if (ipv6) {
                auto remote_bytes = remote.address().to_v6().to_bytes(); auto local_bytes = local.address().to_v6().to_bytes();
                std::ranges::copy(remote_bytes, tcp.address.begin()); std::ranges::copy(local_bytes, bind.address.begin());
            } else {
                auto remote_bytes = remote.address().to_v4().to_bytes(); auto local_bytes = local.address().to_v4().to_bytes();
                std::ranges::copy(remote_bytes, tcp.address.begin()); std::ranges::copy(local_bytes, bind.address.begin());
            }
            std::copy_n(request.bytes.begin(), request.length, hint.address.begin());
            auto association = net::associated_udp::UdpAssociation::create(tcp, hint, request_api);
            if (!association) { (void)co_await reply(request_api, session, 2); session.close(); session.done = true; co_return; }
            session.begin_traffic(traffic, 0);
            session.select_traffic_path(ConnectPath::datagrams);
            net::associated_udp::UdpIngress ingress(*association, policy, true, true, session.auth_user,
                session.direct_tcp_options ? &session.direct_tcp_options->binding : nullptr,
                true, net::associated_udp::UdpTrafficDelivery{&session, [](void* owner, bool upstream, std::size_t size, std::size_t outbound) noexcept {
                    static_cast<Session*>(owner)->count_traffic(upstream, size, outbound != 0, outbound);
                }},
                {&session, [](void* owner, bool, net::associated_udp::UdpSelection const& route) noexcept {
                    auto& current = *static_cast<Session*>(owner);
                    current.record_datagram_route(bool(current.ordered_tcp),
                        {route.target, route.outbound, route.rule, route.predicate});
                }});
            if (!session.ordered_tcp && !policy.has_dns_hijack() &&
                !policy.uses_source_uid() && !policy.uses_process() &&
#ifdef NEXUS_ENABLE_FAKEIP
                !session.fakeip &&
#endif
                !session.find_process && !session.network_monitor && !session.extras &&
                !session.source_uid && !session.source_gid && !session.source_interface &&
                !session.reverse_cache)
                ingress.set_inline_ip_route(true);
            if (session.principal) ingress.set_byte_budget(session.principal->bytes());
#ifdef NEXUS_ENABLE_FAKEIP
            if (session.fakeip) {
                ingress.set_destination_filter(session.fakeip, [](void const* context, net::associated_udp::UdpPeer const& target) noexcept {
                    auto const& owner = *static_cast<dns::FakeIpShared const*>(context);
                    auto address = std::span(target.address).first(target.family == 4 ? 4 : 16);
                    try { return bool(dns::validate_fakeip_resolution(owner, address)); }
                    catch (...) { return false; }
                });
            }
#endif
            DatagramTunnels datagram_tunnels;
            UdpResolution resolution;
            auto endpoint = ingress.open(bind);
            if (!endpoint) { (void)co_await reply(request_api, session, 1); session.close(); session.done = true; co_return; }
            io::endpoint bound;
            if (ipv6) bound = {io::ipv6_address(endpoint->address), endpoint->port};
            else {
                io::ipv4_address::bytes_type bytes{}; std::copy_n(endpoint->address.begin(), 4, bytes.begin());
                bound = {io::ipv4_address(bytes), endpoint->port};
            }
            if (session.resources && session.resources->udp_advertise.port())
                bound = {session.resources->udp_advertise.address(), endpoint->port};
            if (!co_await reply(request_api, session, 0, bound)) {
                ingress.close(); session.close(); session.done = true; co_return;
            }
            session.relaying = true;
            std::stop_callback stop(session.stop.get_token(),[&]() noexcept {
                ingress.wake();
                ingress.interrupt_replies();
            });
            try {
                std::vector<capy::task<capy::results<>>> tasks;
                tasks.reserve(5);
                tasks.push_back(udp_control(session, ingress));
                tasks.push_back(udp_drive(session, context, ingress, resolution, datagram_tunnels));
                tasks.push_back(udp_ordered(session, context, ingress, resolution, policy));
                tasks.push_back(datagram_tunnel_sender(session, context, ingress, datagram_tunnels));
                if (session.tunnel_factories && !session.tunnel_factories->empty())
                    tasks.push_back(datagram_tunnels.readers.run([&session, &ingress, &datagram_tunnels](std::size_t index) {
                        return datagram_tunnel_reader(session, ingress, datagram_tunnels, index);
                    }));
                (void)co_await capy::when_all(std::move(tasks));
            } catch (...) { datagram_tunnels.cancel(); ingress.close(); session.close(); session.done = true; throw; }
            ingress.close(); association->close(); session.close(); session.done = true;
        }
    }
}
