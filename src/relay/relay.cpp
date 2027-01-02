module relay;
import proxy.v5;
import std;
#ifdef NEXUS_ENABLE_FAKEIP
import dns.fakeip_shared;
#endif
import config;
import relay.plugin;
import capy;
import rules;
import rules.rule_input;
import http.connect;
import dns.message;
import relay.dns_backend;
import dns.local_config;
import corosio;
import relay.dns_state;

namespace relay {
    using namespace std::chrono_literals;
    auto Server::set_fixed_tcp_target(std::string_view host,std::uint16_t port) -> bool {
        if (running || (listener && listener->is_open()) || !sessions.empty() || !workers.empty() ||
            host.empty() || host.size()>253 || !port) return false;
        auto authority=host.contains(':') ? "["+std::string(host)+"]:"+std::to_string(port) :
            std::string(host)+":"+std::to_string(port);
        auto parsed=http::parse_destination_authority(authority);
        if (parsed.status!=http::ConnectStatus::accepted) return false;
        fixed_tcp_target=http::connect_target(parsed);
        return true;
    }

    auto Server::set_plugin(config::PluginSpec const& spec, plugin::ListenerResources* resources,
                            TrafficProtocol tcp, TrafficProtocol udp) -> std::expected<void, std::string> {
        if (running || !sessions.empty() || !workers.empty()) return std::unexpected("drain the listener before changing plugins");
        if (inbound_plugin) return std::unexpected("listener plugin already configured");
        auto profile = plugin::load(spec, true, false, false, nullptr, resources, nullptr, nullptr, wall_clock);
        if (!profile) return std::unexpected(profile.error());
        if ((*profile)->local_accept && principal_policy())
            return std::unexpected("local stream factory does not support user limits");
#ifdef MCPP_FEATURE_PACKET_ROUTING
        if ((*profile)->packets) keyed_directory = make_listener_directory(**profile);
#endif
        plugin_tcp = tcp;
        plugin_udp = udp;
        inbound_plugin = std::move(*profile);
        return {};
    }

    auto Server::serve_session(std::unique_ptr<Session> session) -> capy::task<> {
        auto const& policy=session->route_snapshot ? session->route_snapshot->matcher : this->policy;
#ifdef MCPP_FEATURE_STREAM_ADMISSION
        if (inbound_type==Inbound::admission) {
            co_await (borrowed_stream_admission ? *borrowed_stream_admission : stream_admission)(*session,context,policy);
            co_return;
        }
#endif
#ifdef NEXUS_HTTP_SERVER
        if (inbound_type==Inbound::http && http_modern_tcp_enabled) {
            co_await (borrowed_http_modern_inbound ? *borrowed_http_modern_inbound : http_modern_inbound)(*session,context,policy);
            co_return;
        }
#endif
        if (inbound_type==Inbound::plugin) {
            if (inbound_plugin->request) {
                if (session->needs_source_owner(policy)) co_await session->inspect_source_owner(context, policy);
                co_await handshake(*session, context, policy, ProxyHandshake::plugin, credentials, inbound_plugin->request,
                                   {plugin_tcp, plugin_udp});
                co_return;
            }
            co_await serve_plugin(*session, context, policy, *inbound_plugin, plugin_tcp, plugin_udp, keyed_directory.get());
            co_return;
        }
        if (inbound_type==Inbound::fixed_tcp) {
            if (!fixed_unix_target.empty()) co_await serve_fixed_unix(*session,context,fixed_unix_target);
            else co_await serve_fixed_tcp(*session,context,policy,*fixed_tcp_target);
            co_return;
        }
        if (inbound_type==Inbound::redirect || inbound_type==Inbound::tproxy) {
            co_await serve_transparent_tcp(*session,context,policy,bound_listener,
                inbound_type==Inbound::tproxy,redirect_tcp_dns,tcp_setup_observer());
            if (auto* observer = tcp_setup_observer()) observer->finished(*session, true);
            co_return;
        }
        if (session->needs_source_owner(policy)) co_await session->inspect_source_owner(context, policy);
        auto mode=inbound_type==Inbound::mixed ? ProxyHandshake::mixed :
            inbound_type==Inbound::http ? ProxyHandshake::http : ProxyHandshake::plugin;
        co_await handshake(*session, context, policy, mode, credentials, proxy_request,
                           {TrafficProtocol::plugin, TrafficProtocol::plugin_udp});
    }

    auto Server::bind_shared_dns(SharedDnsGeneration& generation,std::size_t group,std::size_t reader_base)
        -> std::expected<void,std::error_code> {
        if (running || (listener && listener->is_open()) || !sessions.empty() || !workers.empty())
            return std::unexpected(std::make_error_code(std::errc::operation_in_progress));
        if (!generation.cache().supports_binding(group,reader_base,1) || generation.registry().sealed())
            return std::unexpected(std::make_error_code(std::errc::invalid_argument));
        std::vector<dns_shared::ViewRegistry::Profile> profiles;
        DnsRouting local{{DnsServer{}},{},0};
        auto const& routing=dns_routing ? *dns_routing : local;
        try {
            profiles.reserve(routing.servers.size());
            for (std::size_t index=0;index<routing.servers.size();++index) {
                auto profile=generation.registry().register_profile(routing,index);
                if (!profile) return std::unexpected(std::make_error_code(std::errc::invalid_argument));
                profiles.push_back(*profile);
            }
        } catch (std::bad_alloc const&) { return std::unexpected(std::make_error_code(std::errc::not_enough_memory)); }
#ifdef NEXUS_DNS_RESPONSE
        auto has_response_program=policy::dns_has_response_program(routing.rules);
        auto* response_cache=has_response_program ? generation.ensure_response_cache() : nullptr;
        if (has_response_program && !response_cache)
            return std::unexpected(std::make_error_code(std::errc::not_enough_memory));
#endif
        dns.reset();
        if (owned_dns_generation.get()!=&generation) owned_dns_generation.reset();
        dns_group=&generation.cache(); dns_group_index=group; dns_reader_base=reader_base;
        dns_coordinator=&generation.coordinator(); dns_view_registry=&generation.registry();
#ifdef NEXUS_DNS_RESPONSE
        dns_response_cache=response_cache;
#endif
        dns_local_registry=&generation.local_registry();
        dns_profiles=std::move(profiles); dns_optimistic=routing.optimistic_cache_seconds!=0;
        return {};
    }

    auto Server::clear_dns_caches() noexcept -> void {
        auto ms=std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now().time_since_epoch()).count();
        auto now_ms=ms<0 ? std::uint64_t{0} : static_cast<std::uint64_t>(ms);
        if (dns_group) (void)dns_group->clear(now_ms);
#ifdef NEXUS_DNS_RESPONSE
        if (dns_response_cache) (void)dns_response_cache->clear();
#endif
        if (dns_wire_clear_epoch) dns_wire_clear_epoch->fetch_add(1,std::memory_order_release);
    }

#ifdef NEXUS_ENABLE_FAKEIP
    auto Server::protects_fakeip(std::span<std::uint8_t const> address) const -> bool {
        if (!fakeip) return false;
        auto protected_address=fakeip->contains(address);
        return !protected_address || *protected_address;
    }

    auto Server::set_fakeip(std::shared_ptr<dns::FakeIpShared> owner,std::uint64_t view)
        -> std::expected<void,std::error_code> {
        if (running || (listener && listener->is_open()) || !sessions.empty() || !workers.empty())
            return std::unexpected(std::make_error_code(std::errc::operation_in_progress));
        if (!owner || !owner->sealed()) return std::unexpected(std::make_error_code(std::errc::invalid_argument));
        fakeip=std::move(owner); fakeip_view=view;
        return {};
    }
#endif
    auto Server::set_reverse_cache(std::shared_ptr<dns::ReverseCache> owner)
        -> std::expected<void,std::error_code> {
        if (running || (listener && listener->is_open()) || !sessions.empty() || !workers.empty())
            return std::unexpected(std::make_error_code(std::errc::operation_in_progress));
        reverse_cache=std::move(owner);
        return {};
    }

    auto Server::set_block_rules(std::string_view data, RuleFormat format) -> std::expected<void, std::string> {
        return set_route(data,format,RouteAction::block,!outbound_factories().empty() ? RouteAction::proxy : RouteAction::direct);
    }
    auto Server::set_route(std::optional<std::string_view> data, RuleFormat format,
                           RouteAction action, RouteAction fallback) -> std::expected<void, std::string> {
        if (data) {
            RouteRule rule{*data,format,action};
            return set_routes(std::span(&rule,1),fallback);
        }
        return set_routes({},fallback);
    }
    auto Server::set_routes(std::span<RouteRule const> input, RouteAction fallback) -> std::expected<void, std::string> {
        auto valid=[](RouteAction action) { return action==RouteAction::direct || action==RouteAction::block || action==RouteAction::proxy; };
        if (!valid(fallback) || std::ranges::any_of(input,[&](auto const& rule) { return !valid(rule.action); }))
            return std::unexpected("invalid route action");
        std::vector<IndexedRouteRule> indexed;
        indexed.reserve(input.size());
        for (auto const& rule : input) indexed.push_back({rule.data,rule.format,static_cast<std::size_t>(rule.action)});
        return set_indexed_routes(indexed,static_cast<std::size_t>(fallback));
    }

    auto Server::set_proxy_request(std::string const& library, std::string_view selector)
        -> std::expected<void, std::string> {
        if (running || (listener && listener->is_open()) || !sessions.empty() || !workers.empty())
            return std::unexpected("stop the server before changing its proxy request module");
        auto request = plugin::load_proxy_request(library, selector);
        if (!request) return std::unexpected(std::move(request.error()));
        proxy_request = *request;
        return {};
    }

    auto Server::set_listener_credentials(std::string_view username, std::string_view password)
        -> std::expected<void, std::string> {
        if (this->running || (this->listener && this->listener->is_open()) || !this->sessions.empty() || !this->workers.empty())
            return std::unexpected("stop the server before changing authentication");
        auto valid = [](std::string_view value) {
            return !value.empty() && value.size() <= 255 && std::all_of(value.begin(), value.end(),
                [](unsigned char c) { return c >= 32 && c <= 126; });
        };
        if (!valid(username) || !valid(password)) return std::unexpected("credentials must be 1..255 printable ASCII bytes");
        Credentials result;
        std::copy(username.begin(), username.end(), result.username.begin());
        std::copy(password.begin(), password.end(), result.password.begin());
        result.username_size = static_cast<std::uint8_t>(username.size());
        result.password_size = static_cast<std::uint8_t>(password.size());
        this->credentials = result;
        return {};
    }

    auto Server::clear_listener_credentials() -> std::expected<void, std::string> {
        if (this->running || (this->listener && this->listener->is_open()) || !this->sessions.empty() || !this->workers.empty())
            return std::unexpected("stop the server before changing authentication");
        this->credentials.reset();
        return {};
    }

    auto Server::set_dns_routing(DnsRouting routing) -> std::expected<void,std::error_code> {
        if (this->running || (this->listener && this->listener->is_open()) || !this->sessions.empty() || !this->workers.empty())
            return std::unexpected(std::make_error_code(std::errc::operation_in_progress));
        if (this->max_bootstrap_index && *this->max_bootstrap_index>=routing.resolver_count())
            return std::unexpected(std::make_error_code(std::errc::invalid_argument));
        if (routing.servers.empty() || routing.final>=routing.servers.size())
            return std::unexpected(std::make_error_code(std::errc::invalid_argument));
        if (std::ranges::any_of(routing.view_finals,[&](auto index) {
            return index>=routing.servers.size();
        })) return std::unexpected(std::make_error_code(std::errc::invalid_argument));
        if (routing.strategy!=DnsStrategy::automatic && routing.strategy!=DnsStrategy::prefer_ipv4 &&
            routing.strategy!=DnsStrategy::prefer_ipv6 && routing.strategy!=DnsStrategy::ipv4_only && routing.strategy!=DnsStrategy::ipv6_only)
            return std::unexpected(std::make_error_code(std::errc::invalid_argument));
        for (auto& rule : routing.rules) {
            if (!policy::normalize_dns_rule(rule,routing.servers.size()))
                return std::unexpected(std::make_error_code(std::errc::invalid_argument));
        }
        if (!policy::validate_dns_response_tags(routing.rules) || !policy::validate_dns_concurrency(routing.rules))
            return std::unexpected(std::make_error_code(std::errc::invalid_argument));
        auto valid_dns_tag = [](std::string_view tag) noexcept {
            return tag.size() <= 128 && std::ranges::all_of(tag, [](unsigned char c) {
                return std::isalnum(c) || c == '-' || c == '_' || c == '.';
            });
        };
        auto valid_search_dom = [](std::string_view dom) {
            if (dom.ends_with('.')) dom.remove_suffix(1);
            if (dom.starts_with('.')) dom.remove_prefix(1);
            return !dom.empty() && dom.size() <= 253 && rules::normalize_rule({"domain-suffix", std::string(dom)}).has_value();
        };
        for (auto const& item : routing.active_server_addresses)
            if (!valid_dns_tag(item.server) || (item.address.size != 4 && item.address.size != 16))
                return std::unexpected(std::make_error_code(std::errc::invalid_argument));
        for (auto const& item : routing.active_search_domains)
            if (!valid_dns_tag(item.server) || !valid_search_dom(item.domain))
                return std::unexpected(std::make_error_code(std::errc::invalid_argument));
        std::vector<policy::DependencyEdge> dependencies;
        dependencies.reserve(routing.servers.size());
        for (std::size_t i=0;i<routing.servers.size();++i) {
            auto const& server=routing.servers[i];
            if (!valid_dns_tag(server.name) ||
                std::ranges::any_of(server.search_domains, [&](auto const& d) { return !valid_search_dom(d); }))
                return std::unexpected(std::make_error_code(std::errc::invalid_argument));
            if (server.host.empty()) {
                if (server.resolver) return std::unexpected(std::make_error_code(std::errc::invalid_argument));
                continue;
            }
            auto hostname=server.host;
            if (hostname.ends_with('.')) hostname.pop_back();
            if (!server.port || !server.resolver || *server.resolver>=routing.servers.size() ||
                !rules::normalize_rule({"domain-suffix",hostname}))
                return std::unexpected(std::make_error_code(std::errc::invalid_argument));
            dependencies.push_back({i,*server.resolver});
        }
        if (!policy::validate_dependencies(routing.servers.size(),dependencies))
            return std::unexpected(std::make_error_code(std::errc::invalid_argument));
        this->dns_routing=std::move(routing);
        this->dns.reset();
        dns_coordinator=nullptr; dns_view_registry=nullptr; dns_profiles.clear();
        dns_group=nullptr; dns_local_registry=nullptr; owned_dns_generation.reset();
        return {};
    }

    auto Server::set_direct_connect_timeout(std::uint32_t timeout_ms) -> std::expected<void,std::string> {
        if (running || (listener && listener->is_open()) || !sessions.empty() || !workers.empty())
            return std::unexpected("stop the server before changing the outbound");
        if (!timeout_ms || timeout_ms>3600000) return std::unexpected("invalid connect timeout");
        direct_connect_timeout_ms=timeout_ms;
        return {};
    }


}
