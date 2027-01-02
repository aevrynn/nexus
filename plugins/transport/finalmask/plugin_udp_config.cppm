module;
#include <nexus/protocol_datagram_transform.h>
export module plugin.finalmask.udp_config;
import std;
import plugin.sdk.bytes;

export namespace nexus::finalmask {
    struct Range {
        std::uint32_t from = 0;
        std::uint32_t to = 0;
        [[nodiscard]] constexpr auto empty() const noexcept -> bool { return from == 0 && to == 0; }
        [[nodiscard]] constexpr auto valid() const noexcept -> bool { return from <= to; }
        auto operator==(Range const&) const -> bool = default;
    };

    enum class UdpMaskKind : std::uint8_t { salamander, header, noise };
    enum class UdpHeaderKind : std::uint8_t { dtls, srtp, utp, wechat_video, wireguard, dns };

    struct UdpHeaderConfig {
        UdpHeaderKind kind = UdpHeaderKind::dtls;
        std::string dns_domain{"www.baidu.com"};
        auto operator==(UdpHeaderConfig const&) const -> bool = default;
    };

    struct UdpSalamanderConfig {
        std::vector<std::uint8_t> password;
        auto operator==(UdpSalamanderConfig const&) const -> bool = default;
    };

    struct UdpNoiseItem {
        std::vector<std::uint8_t> fixed;
        Range rand_len{0, 0};
        std::uint8_t byte_min = 0;
        std::uint8_t byte_max = 255;
        Range delay_ms{0, 0};
        auto operator==(UdpNoiseItem const&) const -> bool = default;
    };

    struct UdpNoiseConfig {
        std::vector<UdpNoiseItem> items;
        Range reset_seconds{0, 0};
        auto operator==(UdpNoiseConfig const&) const -> bool = default;
    };

    struct UdpMaskEntry {
        UdpMaskKind kind = UdpMaskKind::header;
        UdpHeaderConfig header{};
        UdpSalamanderConfig salamander{};
        UdpNoiseConfig noise{};
        auto operator==(UdpMaskEntry const&) const -> bool = default;
    };


    struct UdpProfile {
        nx_key_services_v1 const* crypto = nullptr;
        std::vector<UdpMaskEntry> stages;
        std::uint16_t headroom = 0;
        bool noise = false;

        ~UdpProfile() {
            for (auto& stage : stages) nexus::bytes::cleanse(stage.salamander.password);
        }
    };

    auto udp_profile(nx_key_services_v1 const*, nx_options_v1 const*) -> std::unique_ptr<UdpProfile>;
}

module :private;

namespace nexus::finalmask {
    namespace {
        auto view(nx_option_text value) noexcept -> std::string_view {
            return value.data ? std::string_view(value.data, value.size) : std::string_view{};
        }

        auto string(nx_option_value const& value) noexcept -> std::optional<std::string_view> {
            if (value.kind != NX_OPTION_STRING || !value.text.data || value.tag.data) return {};
            return view(value.text);
        }

        auto range(std::string_view value, std::uint32_t maximum) noexcept -> std::optional<Range> {
            auto parse = [maximum](std::string_view input) -> std::optional<std::uint32_t> {
                if (input.empty()) return {};
                std::uint32_t number = 0;
                auto [end, error] = std::from_chars(input.data(), input.data() + input.size(), number);
                if (error != std::errc{} || end != input.data() + input.size() || number > maximum) return {};
                return number;
            };
            auto dash = value.find('-');
            auto low = parse(value.substr(0, dash));
            if (!low) return {};
            auto high = dash == value.npos ? low : parse(value.substr(dash + 1));
            if (!high || *high < *low) return {};
            return Range{*low, *high};
        }

        auto valid_name(std::string_view host) noexcept -> bool {
            if (host.empty() || host.size() > 253) return false;
            for (auto label_range : host | std::views::split('.')) {
                auto label = std::string_view(label_range.begin(), label_range.end());
                if (label.empty() || label.size() > 63 || !std::ranges::all_of(label, [](char c) {
                    return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-';
                })) return false;
            }
            return true;
        }

        auto noise_item(nx_option_node const& item, UdpNoiseItem& output) -> bool {
            if (view(item.name) != "packet" || item.tag.data || item.argument_count || item.child_count) return false;
            if (item.property_count > 3 || (!item.properties && item.property_count)) return false;
            unsigned source = 0;
            bool byte_range = false, delay = false;
            for (auto const& property : std::span(item.properties, item.property_count)) {
                auto text = string(property.value);
                if (!text) return false;
                auto key = view(property.name);
                if (key == "hex" || key == "str" || key == "rand") {
                    if (source++ || text->empty()) return false;
                    if (key == "hex") {
                        if (text->size() % 2 || text->size() > 2800) return false;
                        output.fixed.resize(text->size() / 2);
                        if (!nexus::bytes::decode_hex_exact(*text, output.fixed)) return false;
                    } else if (key == "str") {
                        if (text->size() > 1400) return false;
                        output.fixed.assign(text->begin(), text->end());
                    } else {
                        auto length = range(*text, 1400);
                        if (!length || !length->to) return false;
                        output.rand_len = *length;
                    }
                } else if (key == "byte-range" && !std::exchange(byte_range, true)) {
                    auto bytes = range(*text, 255);
                    if (!bytes) return false;
                    output.byte_min = static_cast<std::uint8_t>(bytes->from);
                    output.byte_max = static_cast<std::uint8_t>(bytes->to);
                } else if (key == "delay-ms" && !std::exchange(delay, true)) {
                    auto interval = range(*text, 10000);
                    if (!interval) return false;
                    output.delay_ms = *interval;
                } else return false;
            }
            return source == 1;
        }

        auto header(nx_option_node const& node, UdpProfile& profile, UdpMaskEntry& stage) -> bool {
            if (node.child_count || node.property_count < 1 || node.property_count > 2) return false;
            std::string_view type, domain;
            for (auto const& property : std::span(node.properties, node.property_count)) {
                auto value = string(property.value);
                if (!value || value->empty()) return false;
                auto key = view(property.name);
                if (key == "type" && type.empty()) type = *value;
                else if (key == "domain" && domain.empty()) domain = *value;
                else return false;
            }
            constexpr std::array<std::pair<std::string_view, std::uint8_t>, 6> lengths{{
                {"dtls", 13}, {"srtp", 4}, {"utp", 4}, {"wechat-video", 13}, {"wireguard", 4}, {"dns", 0},
            }};
            auto match = std::ranges::find_if(lengths, [&](auto field) { return field.first == type; });
            if (match == lengths.end()) return false;
            stage.header.kind = static_cast<UdpHeaderKind>(match - lengths.begin());
            if (type == "dns") {
                if (!domain.empty()) {
                    if (!valid_name(domain)) return false;
                    stage.header.dns_domain = domain;
                }
                profile.headroom += static_cast<std::uint16_t>(18 + stage.header.dns_domain.size());
            } else {
                if (!domain.empty()) return false;
                profile.headroom += match->second;
            }
            return true;
        }

        auto salamander(nx_options_v1 const& options, nx_option_node const& node, UdpProfile& profile,
                        UdpMaskEntry& stage) -> bool {
            if (node.child_count || node.property_count != 1) return false;
            auto const& property = node.properties[0];
            auto key = view(property.name);
            auto text = string(property.value);
            if (!text) return false;
            if (key == "password-file") {
                nx_option_text contents{};
                if (nx_options_file(&options, &property.value, &contents) || !contents.data) return false;
                text = view(contents);
                if (text->ends_with('\n')) text->remove_suffix(1);
#ifdef _WIN32
                if (text->ends_with('\r')) text->remove_suffix(1);
#endif
            } else if (key != "password") return false;
            if (text->size() < 4 || text->size() > 1024) return false;
            stage.kind = UdpMaskKind::salamander;
            stage.salamander.password.assign(text->begin(), text->end());
            profile.headroom += 8;
            return true;
        }

        auto noise(nx_option_node const& node, UdpProfile& profile, UdpMaskEntry& stage) -> bool {
            if (!node.child_count || node.child_count > 32 || !node.children || node.property_count > 1) return false;
            stage.kind = UdpMaskKind::noise;
            if (node.property_count) {
                auto const& property = node.properties[0];
                auto text = string(property.value);
                auto reset = text ? range(*text, 86400) : std::nullopt;
                if (view(property.name) != "reset-s" || !reset) return false;
                stage.noise.reset_seconds = *reset;
            }
            stage.noise.items.reserve(node.child_count);
            for (auto const& item : std::span(node.children, node.child_count)) {
                auto& packet = stage.noise.items.emplace_back();
                if (!noise_item(item, packet)) return false;
            }
            profile.noise = true;
            return true;
        }
    }

    auto udp_profile(nx_key_services_v1 const* crypto, nx_options_v1 const* options) -> std::unique_ptr<UdpProfile> {
        if (!nx_key_services_valid(crypto) || !nx_options_valid(options) || !options->count || options->count > 32)
            return {};
        auto result = std::make_unique<UdpProfile>();
        result->crypto = crypto;
        result->stages.reserve(options->count);
        for (auto const& node : std::span(options->nodes, options->count)) {
            auto& stage = result->stages.emplace_back();
            auto type = view(node.name);
            bool valid = !node.tag.data && !node.argument_count && (!node.property_count || node.properties);
            if (valid) {
                if (type == "header") valid = header(node, *result, stage);
                else if (type == "salamander") valid = salamander(*options, node, *result, stage);
                else if (type == "noise") valid = noise(node, *result, stage);
                else valid = false;
            }
            if (!valid || result->headroom > 300) {
                nx_options_error_at(options, node.name);
                return {};
            }
        }
        return result;
    }
}
