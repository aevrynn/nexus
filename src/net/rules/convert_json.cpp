module rules.convert_external;
import std;
import rules.regex;
import rules.srs_domain;

namespace rules {
    namespace {
        enum class Conversion : std::uint8_t {
            text, lower, suffix, adguard, port, range, query_type, bssid, regex, interface_address
        };
        struct Field {
            std::string_view key;
            std::uint8_t group;
            Conversion conversion = Conversion::text;
        };
        // Values in the same group are ORed, groups are ANDed in slot order.
        // Slots 14/15 hold booleans and 17..20 are keyed by interface type.
        constexpr Field fields[]{
            {"adguard_domain",1,Conversion::adguard},
            {"default_interface_address",16},
            {"domain",1,Conversion::lower},
            {"domain_keyword",1,Conversion::lower},
            {"domain_regex",1,Conversion::regex},
            {"domain_suffix",1,Conversion::suffix},
            {"ip_cidr",1},
            {"network",0},
            {"network_type",13,Conversion::lower},
            {"package_name",9},
            {"package_name_regex",10,Conversion::regex},
            {"port",3,Conversion::port},
            {"port_range",3,Conversion::range},
            {"process_name",6},
            {"process_path",7},
            {"process_path_regex",8,Conversion::regex},
            {"protocol",21},
            {"query_type",5,Conversion::query_type},
            {"source_interface",22},
            {"source_ip_cidr",4},
            {"source_port",2,Conversion::port},
            {"source_port_range",2,Conversion::range},
            {"wifi_bssid",12,Conversion::bssid},
            {"wifi_ssid",11},
        };
        static_assert(std::ranges::is_sorted(fields, {}, &Field::key));
        auto find_field(std::string_view key) noexcept -> Field const* {
            auto it=std::ranges::lower_bound(fields,key,{},&Field::key);
            return it!=std::end(fields) && it->key==key ? it : nullptr;
        }

        struct JsonParser {
            std::string_view src;
            std::size_t pos = 0;
            std::size_t nodes = 0;

            auto take_node(std::size_t n = 1) -> std::expected<void, Error> {
                if (nodes + n > max_rules) return std::unexpected(Error{ErrorCode::limit, "rule count exceeds limit"});
                nodes += n;
                return {};
            }

            auto skip_ws() noexcept -> void {
                while (pos < src.size() && (src[pos] == ' ' || src[pos] == '\t' || src[pos] == '\n' || src[pos] == '\r'))
                    ++pos;
            }
            auto peek() noexcept -> char { skip_ws(); return pos < src.size() ? src[pos] : '\0'; }
            auto take(char ch) noexcept -> bool {
                skip_ws();
                if (pos >= src.size() || src[pos] != ch) return false;
                ++pos;
                return true;
            }
            static auto fail(std::string msg) -> std::unexpected<Error> {
                return std::unexpected(Error{ErrorCode::syntax, std::move(msg)});
            }

            auto read_string() -> std::expected<std::string, Error> {
                if (!take('"')) return fail("expected JSON string");
                std::string out;
                while (pos < src.size()) {
                    char c = src[pos++];
                    if (c == '"') return out;
                    if (static_cast<unsigned char>(c) < 0x20) return fail("unescaped JSON control character");
                    if (c != '\\') { out.push_back(c); continue; }
                    if (pos >= src.size()) return fail("truncated JSON escape");
                    char esc = src[pos++];
                    switch (esc) {
                    case '"': case '\\': case '/': out.push_back(esc); break;
                    case 'b': out.push_back('\b'); break;
                    case 'f': out.push_back('\f'); break;
                    case 'n': out.push_back('\n'); break;
                    case 'r': out.push_back('\r'); break;
                    case 't': out.push_back('\t'); break;
                    case 'u': {
                        if (pos + 4 > src.size()) return fail("truncated JSON unicode escape");
                        unsigned cp = 0;
                        auto [end, ec] = std::from_chars(src.data() + pos, src.data() + pos + 4, cp, 16);
                        if (ec != std::errc{} || end != src.data() + pos + 4) return fail("invalid JSON unicode escape");
                        pos += 4;
                        if (cp < 0x80) out.push_back(static_cast<char>(cp));
                        else if (cp < 0x800) {
                            out.push_back(static_cast<char>(0xc0 | (cp >> 6)));
                            out.push_back(static_cast<char>(0x80 | (cp & 0x3f)));
                        } else {
                            out.push_back(static_cast<char>(0xe0 | (cp >> 12)));
                            out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3f)));
                            out.push_back(static_cast<char>(0x80 | (cp & 0x3f)));
                        }
                        break;
                    }
                    default: return fail("invalid JSON escape sequence");
                    }
                }
                return fail("unterminated JSON string");
            }

            auto read_bool() -> std::expected<bool, Error> {
                skip_ws();
                if (src.substr(pos).starts_with("true")) { pos += 4; return true; }
                if (src.substr(pos).starts_with("false")) { pos += 5; return false; }
                return fail("expected JSON boolean");
            }

            auto read_uint() -> std::expected<std::uint64_t, Error> {
                skip_ws();
                auto start = pos;
                while (pos < src.size() && src[pos] >= '0' && src[pos] <= '9') ++pos;
                if (pos == start) return fail("expected non-negative JSON integer");
                std::uint64_t v = 0;
                auto [end, ec] = std::from_chars(src.data() + start, src.data() + pos, v);
                if (ec != std::errc{} || end != src.data() + pos) return fail("JSON integer out of range");
                return v;
            }

            auto skip_value(unsigned depth) -> std::expected<void, Error> {
                if (depth > 64) return fail("JSON nesting too deep");
                char c = peek();
                if (c == '"') return read_string().transform([](auto const&) {});
                if (c == 't' || c == 'f') return read_bool().transform([](auto) {});
                if (c == 'n') {
                    if (!src.substr(pos).starts_with("null")) return fail("invalid JSON literal");
                    pos += 4; return {};
                }
                if (c == '[') {
                    ++pos;
                    if (take(']')) return {};
                    for (;;) {
                        if (auto ok = skip_value(depth + 1); !ok) return ok;
                        if (take(']')) return {};
                        if (!take(',')) return fail("expected ',' or ']' in JSON array");
                    }
                }
                if (c == '{') {
                    ++pos;
                    if (take('}')) return {};
                    for (;;) {
                        if (!read_string()) return fail("expected JSON key");
                        if (!take(':')) return fail("expected ':' in JSON object");
                        if (auto ok = skip_value(depth + 1); !ok) return ok;
                        if (take('}')) return {};
                        if (!take(',')) return fail("expected ',' or '}' in JSON object");
                    }
                }
                if (c == '-' || (c >= '0' && c <= '9')) {
                    if (src[pos] == '-') ++pos;
                    while (pos < src.size() && std::string_view("0123456789.eE+-").contains(src[pos])) ++pos;
                    return {};
                }
                return fail("unexpected token in JSON value");
            }

            auto read_element(bool also_int) -> std::expected<std::string, Error> {
                if (peek() == '"') return read_string();
                if (also_int) return read_uint().transform([](auto v) { return std::to_string(v); });
                return fail("expected string element");
            }
            auto read_values(std::vector<Rule>* target, std::string const& type, Conversion conversion,
                bool lenient, std::string_view interface_name = {}) -> std::expected<void, Error>;
        };

        auto lower_ascii(std::string& text) -> void {
            for (auto& c : text) if (c >= 'A' && c <= 'Z') c = static_cast<char>(c + ('a' - 'A'));
        }

        auto qtype_value(std::string_view text) -> std::optional<std::string> {
            unsigned v = 0;
            auto [end, ec] = std::from_chars(text.data(), text.data() + text.size(), v);
            if (ec == std::errc{} && end == text.data() + text.size() && v > 0 && v <= 65535) return std::string(text);
            std::string up(text);
            for (auto& c : up) if (c >= 'a' && c <= 'z') c = static_cast<char>(c - ('a' - 'A'));
            if (up == "A") return "1"; if (up == "NS") return "2"; if (up == "CNAME") return "5";
            if (up == "SOA") return "6"; if (up == "PTR") return "12"; if (up == "MX") return "15";
            if (up == "TXT") return "16"; if (up == "AAAA") return "28"; if (up == "SRV") return "33";
            if (up == "SVCB") return "64"; if (up == "HTTPS") return "65";
            return std::nullopt;
        }

        auto negate_rule(Rule&& child) -> Rule {
            Rule result{"not", {}, {}};
            result.children.push_back(std::move(child));
            return result;
        }

        auto make_suffix_rule(std::string value) -> Rule {
            lower_ascii(value);
            if (value.starts_with('.')) {
                value.erase(0, 1);
                Rule result{"and", {}, {}};
                result.children.reserve(2);
                result.children.push_back({"domain-suffix", value, {}});
                result.children.push_back(negate_rule({"domain", std::move(value), {}}));
                return result;
            }
            return Rule{"domain-suffix", std::move(value), {}};
        }

        auto JsonParser::read_values(std::vector<Rule>* target, std::string const& type, Conversion conversion,
            bool lenient, std::string_view interface_name) -> std::expected<void, Error> {
            bool const list=take('[');
            if (list && take(']')) return {};
            bool const integers=conversion==Conversion::port || conversion==Conversion::query_type;
            for (;;) {
                auto element=read_element(integers);
                if (!element) return std::unexpected(std::move(element.error()));
                // Unknown interface types still require syntactically valid string values.
                if (target) {
                    auto& val=*element;
                    switch (conversion) {
                    case Conversion::suffix:
                        if (auto ok=take_node(val.starts_with('.') ? 4 : 1); !ok) return ok;
                        target->push_back(make_suffix_rule(std::move(val)));
                        break;
                    case Conversion::adguard: {
                        auto conv=srs_detail::convert_adguard_domain_line(val,lenient);
                        if (!conv) return std::unexpected(std::move(conv.error()));
                        if (!*conv) break;
                        if (auto ok=take_node((*conv)->type=="and" ? 4 : 1); !ok) return ok;
                        target->push_back(std::move(**conv));
                        break;
                    }
                    default:
                        if (conversion==Conversion::lower) lower_ascii(val);
                        else if (conversion==Conversion::range) {
                            auto colon=val.find(':');
                            if (colon!=std::string::npos) {
                                if (colon+1==val.size()) val.append("65535");
                                if (!colon) val.insert(0,"1");
                                std::ranges::replace(val,':','-');
                            }
                        } else if (conversion==Conversion::query_type || conversion==Conversion::bssid) {
                            bool query=conversion==Conversion::query_type;
                            auto converted=query ? qtype_value(val) : srs_detail::normalize_bssid(val);
                            if (!converted) {
                                if (lenient) break;
                                return std::unexpected(Error{ErrorCode::schema,
                                    (query ? "unsupported query_type: " : "invalid wifi_bssid: ") + val});
                            }
                            val=std::move(*converted);
                        } else if (conversion==Conversion::regex && lenient && !BoundedRegex::compile(val)) break;
                        else if (conversion==Conversion::interface_address) {
                            val.insert(0,":");
                            val.insert(0,interface_name);
                        }
                        if (auto ok=take_node(); !ok) return ok;
                        target->push_back({type,std::move(val),{}});
                    }
                }
                if (!list || take(']')) return {};
                if (!take(',')) return fail("expected ',' or ']' in JSON array");
            }
        }

        auto parse_rule_object(JsonParser& p, unsigned depth, bool lenient)
            -> std::expected<std::optional<Rule>, Error> {
            if (depth > max_rule_depth) return std::unexpected(Error{ErrorCode::limit, "rule nesting exceeds limit"});
            if (!p.take('{')) return JsonParser::fail("expected JSON rule object");
            std::string rtype = "default", mode;
            bool invert = false;
            std::vector<Rule> logical_children;
            std::array<std::vector<Rule>, 23> groups;
            if (!p.take('}')) {
                for (;;) {
                    auto key = p.read_string();
                    if (!key) return std::unexpected(std::move(key.error()));
                    if (!p.take(':')) return JsonParser::fail("expected ':' in JSON rule");
                    if (*key == "type") {
                        auto v = p.read_string(); if (!v) return std::unexpected(std::move(v.error())); rtype = std::move(*v);
                    } else if (*key == "mode") {
                        auto v = p.read_string(); if (!v) return std::unexpected(std::move(v.error())); mode = std::move(*v);
                    } else if (*key == "invert") {
                        auto v = p.read_bool(); if (!v) return std::unexpected(std::move(v.error())); invert = *v;
                    } else if (*key == "network_is_expensive" || *key == "network_is_constrained") {
                        auto v = p.read_bool(); if (!v) return std::unexpected(std::move(v.error()));
                        if (*v) {
                            if (auto ok = p.take_node(); !ok) return std::unexpected(std::move(ok.error()));
                            bool exp = *key == "network_is_expensive";
                            groups[exp ? 14 : 15].push_back({exp ? "network-is-expensive" : "network-is-constrained", "true", {}});
                        }
                    } else if (*key == "network_interface_address") {
                        if (!p.take('{')) return JsonParser::fail("expected JSON object for network_interface_address");
                        if (!p.take('}')) {
                            for (;;) {
                                auto ifk = p.read_string(); if (!ifk) return std::unexpected(std::move(ifk.error()));
                                if (!p.take(':')) return JsonParser::fail("expected ':' in network_interface_address");
                                lower_ascii(*ifk);
                                auto nt = parse_network_type(*ifk);
                                auto target = nt ? &groups[17u + static_cast<unsigned>(*nt)] : nullptr;
                                if (auto ok = p.read_values(target, "network-interface-address", Conversion::interface_address,
                                        lenient, *ifk); !ok) return std::unexpected(std::move(ok.error()));
                                if (!nt && !lenient) return std::unexpected(Error{ErrorCode::schema, "invalid network_interface_address type: " + *ifk});
                                if (p.take('}')) break;
                                if (!p.take(',')) return JsonParser::fail("expected ',' or '}' in network_interface_address");
                            }
                        }
                    } else if (*key == "rules") {
                        if (!p.take('[')) return JsonParser::fail("expected JSON logical rules array");
                        if (!p.take(']')) {
                            for (;;) {
                                auto child = parse_rule_object(p, depth + 1, lenient);
                                if (!child) return std::unexpected(std::move(child.error()));
                                if (*child) logical_children.push_back(std::move(**child));
                                if (p.take(']')) break;
                                if (!p.take(',')) return JsonParser::fail("expected ',' in JSON logical rules array");
                            }
                        }
                    } else if (auto field = find_field(*key)) {
                        std::ranges::replace(*key, '_', '-');
                        if (auto ok = p.read_values(&groups[field->group], *key, field->conversion, lenient); !ok)
                            return std::unexpected(std::move(ok.error()));
                    } else if (lenient) {
                        if (auto ok = p.skip_value(depth + 1); !ok) return std::unexpected(std::move(ok.error()));
                    } else {
                        return std::unexpected(Error{ErrorCode::schema, "unsupported JSON rule key: " + *key});
                    }
                    if (p.take('}')) break;
                    if (!p.take(',')) return JsonParser::fail("expected ',' or '}' in JSON rule");
                }
            }
            Rule out;
            if (rtype == "logical") {
                if (mode != "and" && mode != "or") return std::unexpected(Error{ErrorCode::schema, "logical rule requires mode and/or"});
                if (logical_children.empty()) { if (lenient) return std::optional<Rule>{}; return JsonParser::fail("empty logical rule"); }
                if (auto ok = p.take_node(); !ok) return std::unexpected(std::move(ok.error()));
                out = logical_children.size() == 1 ? std::move(logical_children.front()) : Rule{std::move(mode), {}, std::move(logical_children)};
            } else {
                if (rtype != "default") return std::unexpected(Error{ErrorCode::schema, "unsupported JSON rule type: " + rtype});
                std::vector<Rule> parts;
                for (auto& g : groups) {
                    if (g.empty()) continue;
                    if (g.size() == 1) { parts.push_back(std::move(g.front())); continue; }
                    if (auto ok = p.take_node(); !ok) return std::unexpected(std::move(ok.error()));
                    parts.push_back(Rule{"or", {}, std::move(g)});
                }
                if (parts.empty()) {
                    if (lenient) return std::optional<Rule>{};
                    return JsonParser::fail("empty JSON rule");
                }
                // The parser charges explicit logical rules even when folded.
                // normalize_set counts the final tree including implicit ANDs.
                out = parts.size() == 1 ? std::move(parts.front()) : Rule{"and", {}, std::move(parts)};
            }
            if (invert) {
                if (auto ok = p.take_node(); !ok) return std::unexpected(std::move(ok.error()));
                return std::optional<Rule>{negate_rule(std::move(out))};
            }
            return std::optional<Rule>{std::move(out)};
        }
    }

    auto parse_json_ruleset(std::string_view input, bool lenient) -> std::expected<RuleSet, Error> {
        if (input.size() > max_input_bytes) return std::unexpected(Error{ErrorCode::limit, "JSON rule-set exceeds 256 MiB"});
        JsonParser p{input, 0};
        RuleSet set{};
        if (p.peek() == '[') {
            p.take('[');
            if (!p.take(']')) {
                for (;;) {
                    auto r = parse_rule_object(p, 1, lenient);
                    if (!r) return std::unexpected(std::move(r.error()));
                    if (*r) set.rules.push_back(std::move(**r));
                    if (p.take(']')) break;
                    if (!p.take(',')) return JsonParser::fail("expected ',' in JSON rule array");
                }
            }
        } else {
            if (!p.take('{')) return JsonParser::fail("expected JSON rule-set object");
            bool rules_seen = false;
            if (!p.take('}')) {
                for (;;) {
                    auto key = p.read_string();
                    if (!key) return std::unexpected(std::move(key.error()));
                    if (!p.take(':')) return JsonParser::fail("expected ':' in JSON rule-set");
                    if (*key == "version") {
                        auto v = p.read_uint();
                        if (!v || *v < 1 || *v > 5) return std::unexpected(Error{ErrorCode::schema, "unsupported JSON rule-set version"});
                    } else if (*key == "rules") {
                        rules_seen = true;
                        if (!p.take('[')) return JsonParser::fail("expected JSON rules array");
                        if (!p.take(']')) {
                            for (;;) {
                                auto r = parse_rule_object(p, 1, lenient);
                                if (!r) return std::unexpected(std::move(r.error()));
                                if (*r) set.rules.push_back(std::move(**r));
                                if (p.take(']')) break;
                                if (!p.take(',')) return JsonParser::fail("expected ',' in JSON rules array");
                            }
                        }
                    } else if (lenient) {
                        if (auto ok = p.skip_value(1); !ok) return std::unexpected(std::move(ok.error()));
                    } else {
                        return std::unexpected(Error{ErrorCode::schema, "unsupported JSON rule-set key: " + *key});
                    }
                    if (p.take('}')) break;
                    if (!p.take(',')) return JsonParser::fail("expected ',' or '}' in JSON rule-set");
                }
            }
            if (!rules_seen) return JsonParser::fail("JSON rule-set missing rules array");
        }
        p.skip_ws();
        if (p.pos != input.size()) return JsonParser::fail("trailing data after JSON rule-set");
        return normalize_set(std::move(set));
    }
}
