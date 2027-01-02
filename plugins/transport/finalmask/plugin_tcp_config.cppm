module;
#include <nexus/protocol_stream_transform.h>
export module plugin.finalmask.tcp_config;
import std;
import plugin.finalmask.options;
import plugin.sdk.bytes;

export namespace nexus::finalmask {
    using Byte = std::uint8_t;
    struct Fragment {
        bool tls_hello = false;
        Range writes{1, 1};
        Range length{10, 50};
        Range interval{};
        std::uint32_t max_split = 0;
    };

    struct Prefix {
        std::vector<Byte> delimiter;
        std::vector<std::uint16_t> overlap;
        std::size_t strip = 0;
    };

    struct TcpProfile {
        nx_key_services_v1 const* crypto = nullptr;
        std::vector<Byte> prefix;
        std::vector<Prefix> receive;
        std::optional<Fragment> fragment;
    };

    auto tcp_profile(nx_key_services_v1 const*, nx_options_v1 const*) -> std::unique_ptr<TcpProfile>;
}

module :private;

namespace nexus::finalmask {
    namespace {
        auto parse_fragment(nx_option_node const& item, Fragment& fragment) -> bool {
            for (auto const& property : std::span(item.properties, item.property_count)) {
                auto name = view(property.name);
                auto text = string(property.value);
                if (name == "packets" && text) {
                    if (*text == "tlshello") fragment.tls_hello = true;
                    else {
                        auto selected = range(*text, 65535);
                        if (!selected || !selected->from) return false;
                        fragment.writes = *selected;
                    }
                } else if (name == "length" && text) {
                    auto length = range(*text, 65535);
                    if (!length || !length->from) return false;
                    fragment.length = *length;
                } else if (name == "interval-ms" && text) {
                    auto interval = range(*text, 60000);
                    if (!interval) return false;
                    fragment.interval = *interval;
                } else if (name == "max-split") {
                    auto splits = integer(property.value, 65535);
                    if (!splits) return false;
                    fragment.max_split = *splits;
                } else return false;
            }
            return true;
        }

        auto hex(nx_option_value const& value, std::vector<Byte>& bytes) -> bool {
            auto text = string(value);
            if (!text || text->empty() || text->size() % 2 || text->size() > 8192) return false;
            bytes.resize(text->size() / 2);
            return nexus::bytes::decode_hex_exact(*text, bytes);
        }

        auto make_overlap(Prefix& input) -> void {
            auto const& delimiter = input.delimiter;
            input.overlap.resize(delimiter.size());
            std::uint16_t length = 0;
            for (std::size_t i = 1; i < delimiter.size(); ++i) {
                while (length && delimiter[i] != delimiter[length]) length = input.overlap[length - 1];
                if (delimiter[i] == delimiter[length]) ++length;
                input.overlap[i] = length;
            }
        }

        auto parse_header(nx_option_node const& item, TcpProfile& profile) -> bool {
            auto fields = std::span(item.properties, item.property_count);
            std::string_view type = "raw";
            for (auto const& property : fields) {
                if (view(property.name) != "type") continue;
                auto text = string(property.value);
                if (!text) return false;
                type = *text;
                break;
            }
            Prefix input;
            std::vector<Byte> prefix;
            if (type == "http") {
                std::string_view host = "www.example.com", path = "/";
                bool response = false;
                for (auto const& property : fields) {
                    auto key = view(property.name);
                    if (key == "type") continue;
                    auto text = string(property.value);
                    if (!text || text->empty() || text->size() > 4096 ||
                        std::ranges::any_of(*text, [](unsigned char ch) { return ch <= 0x20 || ch >= 0x7f; }))
                        return false;
                    if (key == "host") host = *text;
                    else if (key == "path" && text->starts_with('/')) path = *text;
                    else if (key == "role" && (*text == "request" || *text == "response")) response = *text == "response";
                    else return false;
                }
                std::string header;
                if (response) {
                    header = "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nConnection: keep-alive\r\n\r\n";
                } else {
                    constexpr std::string_view suffix =
                        "\r\nUser-Agent: Mozilla/5.0\r\nAccept: */*\r\nConnection: keep-alive\r\n\r\n";
                    header.reserve(16 + path.size() + host.size() + suffix.size());
                    header.append("GET ").append(path).append(" HTTP/1.1\r\nHost: ").append(host).append(suffix);
                }
                prefix.assign(header.begin(), header.end());
                input.delimiter = {'\r', '\n', '\r', '\n'};
            } else if (type == "raw") {
                for (auto const& property : fields) {
                    auto key = view(property.name);
                    if (key == "type") continue;
                    if (key == "prefix-hex" && hex(property.value, prefix)) continue;
                    if (key == "recv-delimiter-hex" && hex(property.value, input.delimiter)) continue;
                    if (key == "strip-bytes") {
                        auto size = integer(property.value, 16384);
                        if (!size) return false;
                        input.strip = *size;
                    } else return false;
                }
                if (prefix.empty() && input.delimiter.empty() && !input.strip) return false;
            } else return false;
            if (profile.prefix.size() + prefix.size() > 65536) return false;
            profile.prefix.insert(profile.prefix.end(), prefix.begin(), prefix.end());
            if (!input.delimiter.empty() || input.strip) {
                make_overlap(input);
                profile.receive.push_back(std::move(input));
            }
            return true;
        }
    }

    auto tcp_profile(nx_key_services_v1 const* crypto, nx_options_v1 const* options) -> std::unique_ptr<TcpProfile> {
        if (!nx_key_services_valid(crypto) || !nx_options_valid(options) || !options->count || options->count > 32)
            return {};
        auto profile = std::make_unique<TcpProfile>();
        profile->crypto = crypto;
        for (auto const& item : std::span(options->nodes, options->count) | std::views::reverse) {
            auto name = view(item.name);
            bool valid = !item.tag.data && !item.argument_count && !item.child_count &&
                         item.property_count <= 5 && (!item.property_count || item.properties);
            if (valid) {
                if (name == "header") valid = parse_header(item, *profile);
                else if (name == "fragment") {
                    Fragment fragment;
                    valid = parse_fragment(item, fragment);
                    if (!profile->fragment) profile->fragment = fragment;
                } else valid = false;
            }
            if (!valid) {
                nx_options_error_at(options, item.name);
                return {};
            }
        }
        return profile;
    }
}
