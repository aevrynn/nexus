module plugin.tailscale.magic_dns;
import std;
import plugin.tailscale.services;
import plugin.tailscale.name_index;
import plugin.tailscale.derp;
import plugin.tailscale.json;
import plugin.tailscale.control_messages;
import plugin.tailscale.snapshot;

namespace tailscale::magic_dns {
    namespace {
        auto parse_endpoint(std::string_view raw, bool use_with_exit_node) -> std::optional<ResolverEndpoint> {

            JsonText address{};

            auto port=::tailscale::wire::dns_endpoint({raw.data(),raw.size()},&address);
            if (!port || !address.data || !address.size) return std::nullopt;
            return ResolverEndpoint{std::string(address.data,address.size),port,use_with_exit_node};
        }

        // One temporary owner per DNS update. A route can span batches.
        // No borrowed field or module storage survives the callback.
        struct DnsUpdate {
            DnsConfig config;
            std::vector<ResolverEndpoint>* group=nullptr;

            auto append(DnsItem const& item) -> bool {
                if (item.kind==wire_dns_proxy) { config.proxied=item.flag; return true; }
                auto raw=json::view(item.name);
                std::string unescaped;
                if (raw.contains('\\')) {
                    if (!json::decode(unescaped,raw)) return false;
                    raw=unescaped;
                }
                switch (item.kind) {
                case wire_dns_domain: case wire_dns_cert: {
                    auto name=normalize_name(raw);
                    if (name.empty()) return true;
                    if (item.kind==wire_dns_domain) config.search_domains.push_back(std::move(name));
                    else if (std::ranges::find(config.cert_domains,name)==config.cert_domains.end())
                        config.cert_domains.push_back(std::move(name));
                    return true;
                }
                case wire_dns_route: {
                    auto name=normalize_name(raw);
                    group=nullptr;
                    if (!name.empty())
                        group=&config.split_routes.insert_or_assign(std::move(name),std::vector<ResolverEndpoint>{}).first->second;
                    return true;
                }
                case wire_dns_record: {
                    auto name=normalize_name(raw);
                    if (name.empty() || !item.value.size) return true;
                    auto& record=config.extra_records.emplace_back();
                    record.name=std::move(name);
                    if (!json::decode(record.type,json::view(item.type)) ||
                        !json::decode(record.value,json::view(item.value))) return false;
                    for (auto& c:record.type) if (c>='a' && c<='z') c=static_cast<char>(c-'a'+'A');
                    return true;
                }
                case wire_dns_resolver: case wire_dns_backup: case wire_dns_legacy: case wire_dns_route_server: {
                    auto* list=item.kind==wire_dns_route_server ? group :
                        item.kind==wire_dns_backup ? &config.fallback_resolvers : &config.resolvers;
                    if (!list) return true;
                    auto ep=parse_endpoint(raw,item.flag);
                    if (ep && (item.kind!=wire_dns_legacy || std::ranges::find(*list,*ep)==list->end()))
                        list->push_back(std::move(*ep));
                    return true;
                }
                default: return false;
                }
            }
            static auto receive(void* owner,DnsItem const* items,std::size_t count) noexcept -> int {
                auto& update=*static_cast<DnsUpdate*>(owner);
                try {
                    for (auto const& item:std::span(items,count)) if (!update.append(item)) return wire_json;
                    return 0;
                } catch (...) { return wire_limit; }
            }
        };

        auto short_label(std::string_view fqdn) -> std::string {
            auto dot = fqdn.find('.');
            return std::string(dot == std::string_view::npos ? fqdn : fqdn.substr(0, dot));
        }

        auto append_peer_records(snapshot::Peer const& peer, std::string_view suffix,
                                 NameIndex<HostRecord>& by_fqdn,
                                 NameIndex<std::string>& by_short) -> void {
            if (!peer.machine_authorized || peer.expired || peer.dns_name.empty()) return;
            auto fqdn = normalize_name(peer.dns_name);
            if (fqdn.empty()) return;
            if (!fqdn.contains('.') && !suffix.empty()) {
                fqdn.push_back('.');
                fqdn.append(suffix);
            }
            HostRecord rec;
            rec.fqdn = fqdn;
            rec.short_name = short_label(fqdn);
            for (auto const& addr : peer.addresses) {
                if (addr.family == 4 && addr.bits == 32) {
                    std::array<std::uint8_t, 4> v4{};
                    std::copy_n(addr.address.begin(), 4, v4.begin());
                    rec.ipv4.push_back(v4);
                } else if (addr.family == 6 && addr.bits == 128) {
                    rec.ipv6.push_back(addr.address);
                }
            }
            if (rec.ipv4.empty() && rec.ipv6.empty()) return;
            if (!rec.short_name.empty()) by_short.try_emplace(rec.short_name, rec.fqdn);
            by_fqdn.insert_or_assign(rec.fqdn, std::move(rec));
        }

        auto filter_answers(HostRecord const& rec, QueryType qtype, ResolveResult& out) -> void {
            out.authoritative_local = true;
            if (qtype == QueryType::a || qtype == QueryType::any) out.ipv4 = rec.ipv4;
            if (qtype == QueryType::aaaa || qtype == QueryType::any) out.ipv6 = rec.ipv6;
        }

    }

    auto RouteIndex::build(DnsConfig const& config) -> void {
        auto capacity=config.split_routes.size()+3;
        labels_.clear(); rules_.clear(); groups_.clear();
        labels_.reserve(capacity);
        rules_.reserve(capacity);
        groups_.reserve(capacity);
        auto add=[&](std::string label,std::uint8_t kind,std::vector<ResolverEndpoint> const* group) {
            auto const& name=labels_.emplace_back(std::move(label));
            rules_.push_back({name.data(),name.size(),kind,group && std::ranges::any_of(*group,&ResolverEndpoint::use_with_exit_node)});
            groups_.push_back(group);
        };
        if (config.proxied && !config.magic_dns_suffix.empty())
            add(normalize_name(config.magic_dns_suffix),wire_dns_local,nullptr);
        for (auto const& [domain,servers]:config.split_routes) {
            auto name=normalize_name(domain);
            if (!name.empty()) add(std::move(name),servers.empty() ? wire_dns_local : wire_dns_split,&servers);
        }
        if (!config.resolvers.empty()) add({},wire_dns_default,&config.resolvers);
        if (!config.fallback_resolvers.empty()) add({},wire_dns_fallback,&config.fallback_resolvers);
    }

    auto RouteIndex::match(std::string_view name,bool defaults,bool via_exit,bool local) const noexcept -> DnsMatch {

        return ::tailscale::wire::dns_route(name.data(),name.size(),rules_.data(),rules_.size(),defaults,via_exit,local);
    }

    auto RouteIndex::servers(DnsMatch selection) const -> std::vector<ResolverEndpoint> {
        if (selection.slot>=groups_.size() || !groups_[selection.slot]) return {};
        auto const& list=*groups_[selection.slot];
        if (!selection.exit_only) return list;
        std::vector<ResolverEndpoint> filtered;
        for (auto const& ep:list) if (ep.use_with_exit_node) filtered.push_back(ep);
        return filtered;
    }

    auto lookup_via_host(std::string_view norm, std::string_view suffix) noexcept
        -> std::optional<std::array<std::uint8_t, 16>> {

        std::array<std::uint8_t,16> ip;
        if (!::tailscale::wire::via_host(norm.data(),norm.size(),suffix.data(),suffix.size(),ip.data()))
            return std::nullopt;
        return ip;
    }

    auto normalize_name(std::string_view name) -> std::string {
        while (!name.empty() && (name.front() == ' ' || name.front() == '\t')) name.remove_prefix(1);
        while (!name.empty() && (name.back() == ' ' || name.back() == '\t' || name.back() == '.'))
            name.remove_suffix(1);
        std::string out(name.size(), '\0');
        for (std::size_t i = 0; i < name.size(); ++i) {
            unsigned char c = static_cast<unsigned char>(name[i]);
            out[i] = (c >= 'A' && c <= 'Z') ? static_cast<char>(c - 'A' + 'a') : static_cast<char>(c);
        }
        return out;
    }

    auto apply_dns_delta(std::optional<DnsConfig>& target, cm::JsonField dns_config,
                         cm::JsonField domain) noexcept -> std::expected<void, cm::Failure> {
        if (dns_config.presence == cm::Presence::missing && domain.presence == cm::Presence::missing)
            return {};
        try {
            std::optional<std::string> parsed_domain;
            if (domain.presence == cm::Presence::value) {
                std::string dom;
                if (!json::read(dom,json::trim(domain.json)))
                    return std::unexpected(cm::Failure{cm::Error::schema});
                parsed_domain = normalize_name(dom);
            }

            if (dns_config.presence == cm::Presence::value) {

                DnsUpdate next;
                auto rc=::tailscale::wire::read_dns({dns_config.json.data(),dns_config.json.size()},DnsUpdate::receive,&next);
                if (rc) return std::unexpected(cm::Failure{rc==wire_limit ? cm::Error::limit : cm::Error::schema});
                auto& suffix=next.config.magic_dns_suffix;
                if (parsed_domain) suffix=std::move(*parsed_domain);
                else if (domain.presence==cm::Presence::missing && target) suffix=target->magic_dns_suffix;
                if (suffix.empty() && !next.config.search_domains.empty()) suffix=next.config.search_domains.front();
                target=std::move(next.config);
            } else if (dns_config.presence == cm::Presence::null_value) {
                if (parsed_domain) {
                    DnsConfig cleared;
                    cleared.magic_dns_suffix = std::move(*parsed_domain);
                    target = std::move(cleared);
                } else {
                    target.reset();
                }
            } else {
                // DNSConfig omitted: preserve existing resolvers/routes/search_domains/proxied.
                if (parsed_domain) {
                    if (!target) target.emplace();
                    target->magic_dns_suffix = std::move(*parsed_domain);
                } else if (domain.presence == cm::Presence::null_value && target) {
                    target->magic_dns_suffix = target->search_domains.empty()
                        ? std::string{} : target->search_domains.front();
                }
            }
            return {};
        } catch (...) {
            return std::unexpected(cm::Failure{cm::Error::limit});
        }
    }

    auto parse_dns_config(cm::JsonField dns_config, cm::JsonField domain) noexcept
        -> std::expected<std::optional<DnsConfig>, cm::Failure> {
        if (dns_config.presence != cm::Presence::value && domain.presence != cm::Presence::value)
            return std::nullopt;
        std::optional<DnsConfig> out;
        auto applied = apply_dns_delta(out, dns_config, domain);
        if (!applied) return std::unexpected(applied.error());
        return out;
    }

    auto Resolver::update(DnsConfig config, std::span<snapshot::Peer const> peers,
                          snapshot::Peer const* self) -> std::uint64_t {
        auto snap = std::make_shared<Snapshot>();
        snap->config = std::move(config);
        snap->routes.build(snap->config);
        auto count=peers.size()+(self ? 1 : 0);
        snap->by_fqdn.reserve(count);
        snap->by_short.reserve(count);
        if (self) append_peer_records(*self, snap->config.magic_dns_suffix, snap->by_fqdn, snap->by_short);
        for (auto const& peer : peers)
            append_peer_records(peer, snap->config.magic_dns_suffix, snap->by_fqdn, snap->by_short);
        std::lock_guard lock(mutex_);
        snap->generation = ++generation_;
        current_ = std::move(snap);
        return generation_;
    }

    auto Resolver::clear() noexcept -> void {
        std::lock_guard lock(mutex_);
        current_.reset();
    }

    auto Resolver::ready() const noexcept -> bool {
        std::lock_guard lock(mutex_);
        return current_ != nullptr;
    }

    auto Resolver::generation() const noexcept -> std::uint64_t {
        std::lock_guard lock(mutex_);
        return current_ ? current_->generation : 0;
    }

    auto Resolver::magic_dns_suffix() const -> std::string {
        std::shared_ptr<Snapshot const> snap;
        { std::lock_guard lock(mutex_); snap = current_; }
        return snap ? snap->config.magic_dns_suffix : std::string{};
    }

    auto Resolver::proxied() const noexcept -> bool {
        std::lock_guard lock(mutex_);
        return current_ && current_->config.proxied;
    }

    auto Resolver::resolve(std::string_view qname, QueryType qtype) const -> ResolveResult {
        std::shared_ptr<Snapshot const> snap;
        { std::lock_guard lock(mutex_); snap = current_; }
        ResolveResult out;
        if (!snap) return out;
        auto norm = normalize_name(qname);
        if (norm.empty()) return out;

        if (auto via = lookup_via_host(norm, snap->config.magic_dns_suffix)) {
            out.authoritative_local = true;
            if (qtype == QueryType::aaaa || qtype == QueryType::any) out.ipv6.push_back(*via);
            return out;
        }
        if (auto it = snap->by_fqdn.find(norm); it != snap->by_fqdn.end()) {
            filter_answers(it->second, qtype, out);
            return out;
        }
        if (snap->config.proxied && !norm.contains('.')) {
            if (auto sit = snap->by_short.find(norm); sit != snap->by_short.end()) {
                if (auto fit = snap->by_fqdn.find(sit->second); fit != snap->by_fqdn.end()) {
                    filter_answers(fit->second, qtype, out);
                    return out;
                }
            }
        }
        auto decision=snap->routes.match(norm,true,false);
        if (decision.kind==wire_dns_local) {
            out.authoritative_local = true;
            out.nxdomain = true;
            return out;
        }
        out.upstreams = snap->routes.servers(decision);
        return out;
    }

    auto Resolver::select_upstreams(std::string_view qname, bool via_exit_node) const
        -> std::vector<ResolverEndpoint> {
        std::shared_ptr<Snapshot const> snap;
        { std::lock_guard lock(mutex_); snap = current_; }
        if (!snap) return {};
        auto norm = normalize_name(qname);
        if (norm.empty()) return {};
        return snap->routes.servers(snap->routes.match(norm,true,via_exit_node,false));
    }
}
