module tailscale.derp_selector;
import std;
import containers.flat_hash_map;
import containers.inplace_vector;
import glaze;
import platform.ip_address;
import tailscale.control_messages;

namespace tailscale::derp_selector {
    auto valid_ip_literal(std::string_view text, std::uint8_t expected_size) noexcept -> bool {
        auto ip = platform::parse_ip_address(text);
        return ip && ip->size == expected_size && std::ranges::any_of(ip->view(), [](auto b) { return b != 0; });
    }

    // Mirrors tls::ClientProfile::validate() (IP literal or RFC 1123/SNI DNS hostname)
    // so broken DERPMap entries fail closed at parse time instead of spinning TLS setup.
    auto is_valid_derp_tls_host(std::string_view host) noexcept -> bool {
        if (host.empty() || host.size() > 253) return false;
        if (platform::parse_ip_address(host).has_value()) return true;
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
        using Raw = glaze::raw_json_view;
        struct DerpMapJson { Raw HomeParams, Regions, omitDefaultRegions; };
        struct HomeParamsJson { Raw RegionScore; };
        struct DerpRegionJson {
            Raw RegionID, RegionCode, RegionName, Latitude, Longitude, Avoid, NoMeasureNoHome, Nodes;
        };
        struct DerpNodeJson {
            Raw Name, RegionID, HostName, CertName, IPv4, IPv6, STUNPort, STUNOnly, DERPPort;
            Raw InsecureForTests, STUNTestIP, CanPort80;
        };
    }

    namespace {
        namespace cm = control_messages;
        using detail::Raw;

        struct GlazeOptions : glaze::opts {
            bool validate_trailing_whitespace = true;
            bool validate_skipped = true;
        };

        inline constexpr auto strict_opts = [] {
            GlazeOptions o{};
            o.null_terminated = false;
            o.error_on_unknown_keys = true;
            return o;
        }();

        auto fail(cm::Error e) noexcept -> std::unexpected<cm::Failure> {
            return std::unexpected(cm::Failure{e});
        }

        auto trim(std::string_view s) noexcept -> std::string_view {
            auto ws = [](char c) { return c == ' ' || c == '\t' || c == '\r' || c == '\n'; };
            while (!s.empty() && ws(s.front())) s.remove_prefix(1);
            while (!s.empty() && ws(s.back())) s.remove_suffix(1);
            return s;
        }

        auto presence_of(Raw const& raw) noexcept -> cm::JsonField {
            auto v = trim(raw.str);
            return {v.empty() ? cm::Presence::missing : v == "null" ? cm::Presence::null_value : cm::Presence::value, v};
        }

        template<class T>
        auto read_strict(T& value, std::string_view json) -> bool {
            return !glaze::read<strict_opts>(value, json);
        }

        auto unique_object(std::string_view json) -> std::expected<void, cm::Failure> {
            containers::inplace_vector<std::pair<std::string_view, Raw>, 64> fields;
            if (!read_strict(fields, json)) return fail(cm::Error::json);
            for (std::size_t i = 0; i < fields.size(); ++i) {
                if (fields[i].first.contains('\\')) return fail(cm::Error::schema);
                for (std::size_t j = 0; j < i; ++j) {
                    if (fields[i].first == fields[j].first) return fail(cm::Error::duplicate);
                }
            }
            return {};
        }

        auto parse_region_key(std::string_view key) noexcept -> std::optional<std::uint16_t> {
            if (key.empty() || key.front() == '0') return std::nullopt;
            std::uint16_t id = 0;
            auto [end, ec] = std::from_chars(key.data(), key.data() + key.size(), id);
            if (ec != std::errc{} || end != key.data() + key.size() || id == 0) return std::nullopt;
            return id;
        }

        auto read_bool_opt(Raw const& raw, bool& out) -> bool {
            auto f = presence_of(raw);
            return f.presence != cm::Presence::value || read_strict(out, f.json);
        }

        auto read_str_opt(Raw const& raw, std::size_t limit) -> std::expected<std::string_view, cm::Failure> {
            auto f = presence_of(raw);
            if (f.presence != cm::Presence::value) return std::string_view{};
            if (f.json.size() > limit + 2) return fail(cm::Error::limit);
            std::string_view out;
            if (!read_strict(out, f.json) || out.contains('\\')) return fail(cm::Error::schema);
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
            auto node_f = presence_of(raw);
            if (node_f.presence != cm::Presence::value) return fail(cm::Error::schema);
            if (auto u = unique_object(node_f.json); !u) return std::unexpected(u.error());
            detail::DerpNodeJson nwire;
            if (!read_strict(nwire, node_f.json)) return fail(cm::Error::schema);
            std::uint16_t node_rid = 0;
            if (!read_strict(node_rid, presence_of(nwire.RegionID).json) || node_rid != region_id)
                return fail(cm::Error::schema);
            std::int32_t derp_port = 0, stun_port = 0;
            if (presence_of(nwire.DERPPort).presence == cm::Presence::value &&
                (!read_strict(derp_port, presence_of(nwire.DERPPort).json) || derp_port < 0 || derp_port > 65535))
                return fail(cm::Error::schema);
            if (presence_of(nwire.STUNPort).presence == cm::Presence::value &&
                (!read_strict(stun_port, presence_of(nwire.STUNPort).json) || stun_port < -1 || stun_port > 65535))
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
            if (auto u = unique_object(input.json); !u) return std::unexpected(u.error());
            detail::DerpMapJson wire;
            if (!read_strict(wire, input.json)) return fail(cm::Error::schema);

            // Stage only supplied fields. The live map stays intact until
            // validation of both scores and regions has succeeded.
            std::optional<decltype(target.region_scores)> scores;
            bool changed = false;

            if (auto hf = presence_of(wire.HomeParams); hf.presence == cm::Presence::value) {
                if (auto u = unique_object(hf.json); !u) return std::unexpected(u.error());
                detail::HomeParamsJson hp;
                if (!read_strict(hp, hf.json)) return fail(cm::Error::schema);
                if (auto sf = presence_of(hp.RegionScore); sf.presence == cm::Presence::value) {
                    if (auto u = unique_object(sf.json); !u) return std::unexpected(u.error());
                    containers::inplace_vector<std::pair<std::string_view, Raw>, max_regions> raw_scores;
                    if (!read_strict(raw_scores, sf.json)) return fail(cm::Error::schema);
                    containers::FlatHashMap<std::uint16_t, double> parsed_scores;
                    for (auto const& [k, v] : raw_scores) {
                        auto rid = parse_region_key(k);
                        double sc = 0.0;
                        if (!rid || !read_strict(sc, presence_of(v).json)) return fail(cm::Error::schema);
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

            if (auto rf_all = presence_of(wire.Regions); rf_all.presence == cm::Presence::value) {
                if (auto u = unique_object(rf_all.json); !u) return std::unexpected(u.error());
                containers::inplace_vector<std::pair<std::string_view, Raw>, max_regions> raw_regions;
                if (!read_strict(raw_regions, rf_all.json)) return fail(cm::Error::schema);
                std::map<std::uint16_t, DerpRegionSpec> parsed_regions;
                std::size_t total_nodes = 0;

                for (auto const& [key, val] : raw_regions) {
                    auto id = parse_region_key(key);
                    if (!id) return fail(cm::Error::schema);
                    auto rf = presence_of(val);
                    if (rf.presence == cm::Presence::null_value) continue;
                    if (rf.presence != cm::Presence::value) return fail(cm::Error::schema);
                    if (auto u = unique_object(rf.json); !u) return std::unexpected(u.error());
                    detail::DerpRegionJson rwire;
                    std::uint16_t region_id = 0;
                    if (!read_strict(rwire, rf.json) ||
                        !read_strict(region_id, presence_of(rwire.RegionID).json) || region_id != *id)
                        return fail(cm::Error::schema);
                    auto rcode = read_str_opt(rwire.RegionCode, 64);
                    auto rname = read_str_opt(rwire.RegionName, 128);
                    bool avoid = false, no_measure = false;
                    if (!rcode || !rname || !read_bool_opt(rwire.Avoid, avoid) ||
                        !read_bool_opt(rwire.NoMeasureNoHome, no_measure))
                        return fail(cm::Error::schema);

                    DerpRegionSpec region{*id, std::string(*rcode), std::string(*rname), avoid, no_measure, {}};
                    if (auto nf = presence_of(rwire.Nodes); nf.presence == cm::Presence::value) {
                        containers::inplace_vector<Raw, max_nodes_per_region> raw_nodes;
                        if (!read_strict(raw_nodes, nf.json)) return fail(cm::Error::schema);
                        region.nodes.reserve(raw_nodes.size());
                        for (auto const& rn : raw_nodes) {
                            if (presence_of(rn).presence == cm::Presence::null_value) continue;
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
