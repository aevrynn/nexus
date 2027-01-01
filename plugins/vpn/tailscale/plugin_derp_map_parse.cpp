module plugin.tailscale.derp_selector;
import std;
import plugin.tailscale.services;
import plugin.tailscale.control_messages;
import plugin.tailscale.control_json;
import plugin.tailscale.json;

namespace tailscale::derp_selector {
    auto valid_ip_literal(std::string_view text, std::uint8_t expected_size) noexcept -> bool {
        auto ip = ParseScope::parse_ip(text);
        return ip && ip->size == expected_size && std::ranges::any_of(ip->view(), [](auto b) { return b != 0; });
    }

    // Mirrors tls::ClientProfile::validate() (IP literal or RFC 1123/SNI DNS hostname)
    // so broken DERPMap entries fail closed at parse time instead of spinning TLS setup.
    auto is_valid_derp_tls_host(std::string_view host) noexcept -> bool {
        if (host.empty() || host.size() > 253) return false;
        if (ParseScope::parse_ip(host).has_value()) return true;
        bool only_numeric = true;
        std::size_t start = 0;
        for (std::size_t i = 0; i <= host.size(); ++i) {
            if (i == host.size() || host[i] == '.') {
                auto label = host.substr(start, i - start);
                if (label.empty() || label.size() > 63 || label.front() == '-' || label.back() == '-') return false;
                start = i + 1;
                continue;
            }
            unsigned char c = static_cast<unsigned char>(host[i]);
            if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-')) return false;
            if (!(c >= '0' && c <= '9')) only_numeric = false;
        }
        return !only_numeric;
    }

    namespace detail {
        using Raw = json::Raw;
        struct DerpMapJson { Raw HomeParams, Regions, omitDefaultRegions;
            static constexpr std::array<std::string_view,3> names{"HomeParams","Regions","omitDefaultRegions"};
            auto members(this DerpMapJson& self) noexcept -> std::array<Raw*,names.size()> {
                return {&self.HomeParams,&self.Regions,&self.omitDefaultRegions};
            }
        };
        struct HomeParamsJson { Raw RegionScore;
            static constexpr std::array<std::string_view,1> names{"RegionScore"};
            auto members(this HomeParamsJson& self) noexcept -> std::array<Raw*,names.size()> {
                return {&self.RegionScore};
            }
        };
        struct DerpRegionJson {
            Raw RegionID, RegionCode, RegionName, Latitude, Longitude, Avoid, NoMeasureNoHome, Nodes;

            static constexpr std::array<std::string_view,8> names{"RegionID","RegionCode","RegionName","Latitude","Longitude","Avoid","NoMeasureNoHome","Nodes"};
            auto members(this DerpRegionJson& self) noexcept -> std::array<Raw*,names.size()> {
                return {&self.RegionID,&self.RegionCode,&self.RegionName,&self.Latitude,&self.Longitude,&self.Avoid,&self.NoMeasureNoHome,&self.Nodes};
            }
        };
        struct DerpNodeJson {
            Raw Name, RegionID, HostName, CertName, IPv4, IPv6, STUNPort, STUNOnly, DERPPort;
            Raw InsecureForTests, STUNTestIP, CanPort80;

            static constexpr std::array<std::string_view,12> names{"Name","RegionID","HostName","CertName","IPv4","IPv6","STUNPort","STUNOnly","DERPPort","InsecureForTests","STUNTestIP","CanPort80"};
            auto members(this DerpNodeJson& self) noexcept -> std::array<Raw*,names.size()> {
                return {&self.Name,&self.RegionID,&self.HostName,&self.CertName,&self.IPv4,&self.IPv6,&self.STUNPort,&self.STUNOnly,&self.DERPPort,&self.InsecureForTests,&self.STUNTestIP,&self.CanPort80};
            }
        };
    }

    namespace {
        namespace cm = control_messages;
        using detail::Raw;

        using control_json::read;
        using control_json::field;
        static_assert(max_regions == json::control_field_limit);

        auto fail(cm::Error e) noexcept -> std::unexpected<cm::Failure> {
            return std::unexpected(cm::Failure{e});
        }

        auto parse_region_key(std::string_view key) noexcept -> std::optional<std::uint16_t> {
            if (key.empty() || key.front() == '0') return std::nullopt;
            std::uint16_t id = 0;
            auto [end, ec] = std::from_chars(key.data(), key.data() + key.size(), id);
            if (ec != std::errc{} || end != key.data() + key.size() || id == 0) return std::nullopt;
            return id;
        }

        auto read_bool_opt(Raw const& raw, bool& out) -> bool {
            auto f = field(raw);
            return f.presence != cm::Presence::value || read(out, f.json);
        }

        auto read_str_opt(Raw const& raw, std::size_t limit) -> std::expected<std::string_view, cm::Failure> {
            auto f = field(raw);
            if (f.presence != cm::Presence::value) return std::string_view{};
            if (f.json.size() > limit + 2) return fail(cm::Error::limit);
            std::string_view out;
            if (!read(out, f.json) || out.contains('\\')) return fail(cm::Error::schema);
            return out;
        }

        auto is_hex64(std::string_view s) noexcept -> bool {
            if (s.size() != 64) return false;
            for (char c : s) {
                bool ok = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
                if (!ok) return false;
            }
            return true;
        }

        auto is_valid_cert_name(std::string_view cert) noexcept -> bool {
            if (cert.empty()) return true;
            constexpr std::string_view prefix = "sha256-raw:";
            if (cert.starts_with(prefix)) return is_hex64(cert.substr(prefix.size()));
            return is_valid_derp_tls_host(cert);
        }

        auto parse_node(std::uint16_t region_id, Raw const& raw) -> std::expected<DerpNodeSpec, cm::Failure> {
            auto node_f = field(raw);
            if (node_f.presence != cm::Presence::value) return fail(cm::Error::schema);
            detail::DerpNodeJson nwire{};
            if (auto result = control_json::read_object(nwire, node_f.json); !result) return std::unexpected(result.error());
            std::uint16_t node_rid = 0;
            if (!read(node_rid, field(nwire.RegionID).json) || node_rid != region_id)
                return fail(cm::Error::schema);
            std::int32_t derp_port = 0, stun_port = 0;
            if (field(nwire.DERPPort).presence == cm::Presence::value &&
                (!read(derp_port, field(nwire.DERPPort).json) || derp_port < 0 || derp_port > 65535))
                return fail(cm::Error::schema);
            if (field(nwire.STUNPort).presence == cm::Presence::value &&
                (!read(stun_port, field(nwire.STUNPort).json) || stun_port < -1 || stun_port > 65535))
                return fail(cm::Error::schema);
            bool insecure = false, stun_only = false, can80 = false;
            if (!read_bool_opt(nwire.InsecureForTests, insecure) ||
                !read_bool_opt(nwire.STUNOnly, stun_only) ||
                !read_bool_opt(nwire.CanPort80, can80))
                return fail(cm::Error::schema);

            auto name = read_str_opt(nwire.Name, 64);
            auto host = read_str_opt(nwire.HostName, 253);
            auto cert = read_str_opt(nwire.CertName, 253);
            auto ipv4 = read_str_opt(nwire.IPv4, 64);
            auto ipv6 = read_str_opt(nwire.IPv6, 64);
            auto stun_ip = read_str_opt(nwire.STUNTestIP, 64);
            if (!name || !host || !cert || !is_valid_cert_name(*cert) || !ipv4 || !ipv6 || !stun_ip)
                return fail(cm::Error::schema);
            // An omitted HostName is valid only with a concrete, family-correct address.
            // A malformed nonempty name must never silently change TLS identity.
            if (host->empty()) {
                if (valid_ip_literal(*ipv4, 4)) *host = *ipv4;
                else if (valid_ip_literal(*ipv6, 16)) *host = *ipv6;
            }
            if (!is_valid_derp_tls_host(*host)) return fail(cm::Error::schema);

            DerpNodeSpec spec;
            spec.name = name->empty() ? std::string(*host) : std::string(*name);
            spec.region_id = region_id;
            spec.host_name = std::string(*host);
            spec.cert_name = std::string(*cert);
            spec.ipv4 = std::string(*ipv4);
            spec.ipv6 = std::string(*ipv6);
            spec.derp_port = derp_port == 0 ? default_derp_port : static_cast<std::uint16_t>(derp_port);
            spec.stun_port = stun_port == 0 ? default_stun_port : stun_port;
            spec.stun_only = stun_only;
            spec.insecure_for_tests = insecure;
            spec.can_port_80 = can80;
            spec.stun_test_ip = std::string(*stun_ip);
            return spec;
        }
    }

    auto DerpNodeSpec::pinned_cert_sha256() const noexcept -> std::optional<std::string_view> {
        constexpr std::string_view prefix = "sha256-raw:";
        if (!cert_name.starts_with(prefix)) return std::nullopt;
        auto digest = std::string_view(cert_name).substr(prefix.size());
        return is_hex64(digest) ? std::optional(digest) : std::nullopt;
    }

    auto DerpNodeSpec::effective_tls_server_name() const noexcept -> std::string_view {
        return (cert_name.empty() || cert_name.starts_with("sha256-raw:")) ? host_name : cert_name;
    }

    auto DerpNodeSpec::can_serve_derp(bool allow_insecure_for_tests) const noexcept -> bool {
        if (stun_only || (insecure_for_tests && !allow_insecure_for_tests)) return false;
        if (!ipv4.empty() && !ipv6.empty() && !valid_ip_literal(ipv4, 4) && !valid_ip_literal(ipv6, 16))
            return false;
        return is_valid_derp_tls_host(host_name) && is_valid_cert_name(cert_name);
    }

    auto DerpRegionSpec::can_serve_derp(bool allow_insecure_for_tests) const noexcept -> bool {
        return std::ranges::any_of(nodes, [&](auto const& n) { return n.can_serve_derp(allow_insecure_for_tests); });
    }

    auto DerpRegionSpec::can_serve_home(bool allow_insecure_for_tests) const noexcept -> bool {
        return !avoid && !no_measure_no_home && can_serve_derp(allow_insecure_for_tests);
    }

    auto DerpMap::score_for(std::uint16_t region_id) const noexcept -> double {
        auto it = region_scores.find(region_id);
        return (it != region_scores.end() && it->second > 0.0 && std::isfinite(it->second)) ? it->second : 1.0;
    }

    auto apply_derp_map_delta(DerpMap& target, cm::JsonField input) noexcept
        -> std::expected<bool, cm::Failure> {
        if (input.presence != cm::Presence::value) return false;
        try {
            detail::DerpMapJson wire{};
            if (auto result = control_json::read_object(wire, input.json); !result) return std::unexpected(result.error());

            // Stage only supplied fields. The live map stays intact until
            // validation of both scores and regions has succeeded.
            std::optional<decltype(target.region_scores)> scores;
            bool changed = false;

            if (auto hf = field(wire.HomeParams); hf.presence == cm::Presence::value) {
                detail::HomeParamsJson hp{};
                if (auto result = control_json::read_object(hp, hf.json); !result) return std::unexpected(result.error());
                if (auto sf = field(hp.RegionScore); sf.presence == cm::Presence::value) {
                    control_json::Fields raw_scores;
                    if (auto result = control_json::read_unique(raw_scores, sf.json); !result) return std::unexpected(result.error());
                    std::map<std::uint16_t, double> parsed_scores;
                    for (auto const& [k, v] : raw_scores) {
                        auto rid = parse_region_key(k);
                        double sc = 0.0;
                        if (!rid || !read(sc, field(v).json)) return fail(cm::Error::schema);
                        if (sc > 0.0 && std::isfinite(sc)) parsed_scores[*rid] = sc;
                    }
                    if (target.region_scores != parsed_scores) {
                        scores.emplace(std::move(parsed_scores));
                        changed = true;
                    }
                }
            }

            bool omit_defaults = target.omit_default_regions;
            if (!read_bool_opt(wire.omitDefaultRegions, omit_defaults)) return fail(cm::Error::schema);

            if (auto rf_all = field(wire.Regions); rf_all.presence == cm::Presence::value) {
                control_json::Fields raw_regions;
                if (auto result = control_json::read_unique(raw_regions, rf_all.json); !result) return std::unexpected(result.error());
                std::map<std::uint16_t, DerpRegionSpec> parsed_regions;
                std::size_t total_nodes = 0;

                for (auto const& [key, val] : raw_regions) {
                    auto id = parse_region_key(key);
                    if (!id) return fail(cm::Error::schema);
                    auto rf = field(val);
                    if (rf.presence == cm::Presence::null_value) continue;
                    if (rf.presence != cm::Presence::value) return fail(cm::Error::schema);
                    detail::DerpRegionJson rwire{};
                    if (auto result = control_json::read_object(rwire, rf.json); !result) return std::unexpected(result.error());
                    std::uint16_t region_id = 0;
                    if (!read(region_id, field(rwire.RegionID).json) || region_id != *id)
                        return fail(cm::Error::schema);
                    auto rcode = read_str_opt(rwire.RegionCode, 64);
                    auto rname = read_str_opt(rwire.RegionName, 128);
                    bool avoid = false, no_measure = false;
                    if (!rcode || !rname || !read_bool_opt(rwire.Avoid, avoid) ||
                        !read_bool_opt(rwire.NoMeasureNoHome, no_measure))
                        return fail(cm::Error::schema);

                    DerpRegionSpec region{*id, std::string(*rcode), std::string(*rname), avoid, no_measure, {}};
                    if (auto nf = field(rwire.Nodes); nf.presence == cm::Presence::value) {
                        json::Items raw_nodes;
                        if (!json::read_items(raw_nodes, nf.json, max_nodes_per_region)) return fail(cm::Error::schema);
                        region.nodes.reserve(raw_nodes.size());
                        for (auto const& rn : raw_nodes) {
                            if (field(rn).presence == cm::Presence::null_value) continue;
                            auto parsed = parse_node(*id, rn);
                            if (!parsed) return std::unexpected(parsed.error());
                            if (++total_nodes > max_total_nodes) return fail(cm::Error::limit);
                            region.nodes.push_back(std::move(*parsed));
                        }
                    }
                    parsed_regions.emplace(*id, std::move(region));
                }
                if (target.regions != parsed_regions || target.omit_default_regions != omit_defaults) {
                    target.regions = std::move(parsed_regions);
                    target.omit_default_regions = omit_defaults;
                    changed = true;
                }
            }
            if (scores) target.region_scores = std::move(*scores);
            return changed;
        } catch (...) {
            return fail(cm::Error::limit);
        }
    }
}
