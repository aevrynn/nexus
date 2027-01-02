module;
#include <nexus/protocol_packet_stream.h>
#include <nexus/protocol_keyed.h>
export module plugin.vless.options;
import std;
import plugin.vless.wire;
import plugin.vless.encryption;

export namespace nexus::vless {
    [[nodiscard]] inline auto str(nx_option_text t) noexcept -> std::string_view {
        return t.data ? std::string_view(t.data, t.size) : std::string_view{};
    }

    [[nodiscard]] inline auto scalar(nx_option_node const& node) noexcept -> std::optional<std::string_view> {
        if (node.tag.data || node.property_count || node.child_count || node.argument_count != 1 ||
            !node.arguments || node.arguments[0].tag.data || node.arguments[0].kind != NX_OPTION_STRING) return {};
        return str(node.arguments[0].text);
    }

    [[nodiscard]] inline auto uuid(std::string_view id, UserId& result) noexcept -> bool {
        if (id.size() != 36) return false;
        std::size_t pos = 0;
        for (auto& byte : result) {
            if ((pos == 8 || pos == 13 || pos == 18 || pos == 23) && id[pos++] != '-') return false;
            auto begin = id.data() + pos;
            auto [end, ec] = std::from_chars(begin, begin + 2, byte, 16);
            if (ec != std::errc{} || end != begin + 2) return false;
            pos += 2;
        }
        return true;
    }

    // A management thread can prepare many independent outbounds sharing
    // one private file. Discard its parsed identifier on leaving this batch.
    class Batch {
        std::map<std::string, encryption::Secret<16>, std::less<>> identifiers_;

    public:
        Batch() = default;
        Batch(Batch const&) = delete;
        auto operator=(Batch const&) -> Batch& = delete;

        [[nodiscard]] static auto read(nx_options_v1 const& options, nx_option_value const& file,
                                       encryption::Secret<16>& key, nx_key_services_v1 const& api,
                                       Batch* batch) -> bool {
            if (!options.passwords || !options.read_file || file.kind != NX_OPTION_STRING ||
                file.file >= options.passwords->count) return false;
            auto path = str(file.text);
            if (path.empty()) batch = nullptr;
            if (batch) {
                auto i = batch->identifiers_.find(path);
                if (i != batch->identifiers_.end()) {
                    key.data = i->second.data;
                    return true;
                }
            }
            nx_option_text contents{};
            if (nx_options_password(&options, &file, &contents) || !uuid(str(contents), key.data)) return false;
            if (batch) {
                auto saved = batch->identifiers_.try_emplace(std::string(path), api).first;
                saved->second.data = key.data;
            }
            return true;
        }
    };

    struct User {
        encryption::Secret<16> key;
        std::string name;
        bool vision{};
        explicit User(nx_key_services_v1 const& services) : key(services) {}
    };

    class Users {
        nx_key_services_v1 const& services_;
        std::vector<User> users_;
        std::vector<std::uint32_t> index_;
        std::array<Byte, 16> seed_{};

        [[nodiscard]] auto slot(this Users const& self, std::span<Byte const, 16> key) noexcept
            -> std::optional<std::size_t> {
            std::uint64_t hash;
            if (self.services_.siphash24(self.seed_.data(), encryption::view(key), &hash)) return {};
            auto mask = self.index_.size() - 1;
            auto pos = static_cast<std::size_t>(hash) & mask;
            while (auto i = self.index_[pos]) {
                if (self.services_.equal(self.users_[i - 1].key.data.data(), key.data(), 16)) break;
                pos = (pos + 1) & mask;
            }
            return pos;
        }

    public:
        explicit Users(nx_key_services_v1 const& api) : services_(api) {}
        [[nodiscard]] auto front(this Users const& self) noexcept -> User const& { return self.users_.front(); }
        [[nodiscard]] auto find(this Users const& self, std::span<Byte const, 16> key) noexcept -> User const* {
            if (self.users_.size() == 1)
                return self.services_.equal(self.front().key.data.data(), key.data(), 16) ? &self.front() : nullptr;
            auto pos = self.slot(key);
            return pos && self.index_[*pos] ? &self.users_[self.index_[*pos] - 1] : nullptr;
        }
        [[nodiscard]] auto accepts_vision(this Users const& self) noexcept -> bool {
            return std::ranges::any_of(self.users_, &User::vision);
        }
        [[nodiscard]] auto load(this Users& self, nx_options_v1 const& options, nx_option_node const& auth,
                                bool server, bool default_flow, Batch* batch) -> bool {
            if (auth.tag.data || auth.argument_count || auth.property_count || !auth.children ||
                !auth.child_count || auth.child_count >= (std::size_t{1} << 30) || (!server && auth.child_count != 1))
                return false;
            self.users_.reserve(auth.child_count);
            if (auth.child_count > 1) {
                self.index_.resize(std::bit_ceil(auth.child_count * 2));
                if (!encryption::random(self.services_, self.seed_)) return false;
            }
            std::vector<std::string_view> names;
            if (server) names.reserve(auth.child_count);
            for (auto const& node : std::span(auth.children, auth.child_count)) {
                auto& user = self.users_.emplace_back(self.services_);
                user.vision = default_flow;
                nx_option_value const* file = nullptr;
                if (server) {
                    if (str(node.name) != "user" || node.tag.data || node.child_count || node.argument_count != 1 ||
                        !node.arguments || node.arguments[0].tag.data || node.arguments[0].kind != NX_OPTION_STRING ||
                        !node.properties) return false;
                    auto name = str(node.arguments[0].text);
                    if (name.empty() || name.size() > 255 ||
                        std::ranges::any_of(name, [](unsigned char c) { return c < 32 || c == 127; })) return false;
                    user.name = name;
                    names.emplace_back(name);
                    bool flow = false;
                    for (auto const& prop : std::span(node.properties, node.property_count)) {
                        if (prop.value.tag.data || prop.value.kind != NX_OPTION_STRING) return false;
                        if (str(prop.name) == "uuid-file" && !file) file = &prop.value;
                        else if (str(prop.name) == "flow" && !std::exchange(flow, true)) {
                            auto value = str(prop.value.text);
                            if (!value.empty() && value != vision_flow) return false;
                            user.vision = !value.empty();
                        } else return false;
                    }
                } else {
                    if (str(node.name) != "uuid-file" || !scalar(node)) return false;
                    file = node.arguments;
                }
                if (!file || !Batch::read(options, *file, user.key, self.services_, batch)) {
                    nx_options_error(&options, "uuid-file");
                    return false;
                }
                if (!self.index_.empty()) {
                    auto pos = self.slot(user.key.data);
                    if (!pos || self.index_[*pos]) return false;
                    self.index_[*pos] = static_cast<std::uint32_t>(self.users_.size());
                }
            }
            std::ranges::sort(names);
            return std::ranges::adjacent_find(names) == names.end();
        }
    };

    struct Profile {
        nx_key_services_v1 const& services;
        Users users;
        bool inbound, udp;
        std::uint32_t packet_mode = NX_ASSOC_SHARED;
        std::unique_ptr<encryption::Config> encryption;
        std::uint32_t requirements{};

        Profile(nx_key_services_v1 const& api, bool server, bool packets)
            : services(api), users(api), inbound(server), udp(packets) {}

        [[nodiscard]] auto load(this Profile& self, nx_options_v1 const& options, Batch* batch) -> bool {
            nx_option_node const* auth = nullptr;
            bool vision = false, encoding = false, crypt = false;
            for (auto const& node : std::span(options.nodes, options.count)) {
                auto name = str(node.name);
                auto value = scalar(node);
                if (name == "authentication" && !auth) auth = &node;
                else if (name == "flow" && !vision && value && *value == vision_flow) vision = true;
                else if (name == "packet-encoding" && !self.inbound && value && !std::exchange(encoding, true)) {
                    if (*value == "fixed") self.packet_mode = NX_ASSOC_FIXED;
                    else if (*value == "packetaddr") self.packet_mode = NX_ASSOC_ADDRESSED;
                    else if (*value != "xudp") { nx_options_error(&options, "packet-encoding"); return false; }
                } else if (name == (self.inbound ? "decryption" : "encryption") && value && !std::exchange(crypt, true)) {
                    if (value->empty() || *value == "none") continue;
                    self.encryption = std::make_unique<encryption::Config>(self.services, self.inbound);
                    if (!self.encryption->load(*value)) { nx_options_error_at(&options, node.name); return false; }
                } else { nx_options_error_at(&options, node.name); return false; }
            }
            if (!auth || !self.users.load(options, *auth, self.inbound, vision, batch)) {
                nx_options_error(&options, "authentication");
                return false;
            }
            if (!self.encryption) self.requirements = NX_REQUIRE_TLS_OR_HTTP_CHANNEL;
            else self.requirements = NX_REQUIRE_NO_HTTP_TUNNEL | NX_REQUIRE_NO_HTTP_CHANNEL;
            if (self.packet_mode != NX_ASSOC_SHARED) self.requirements |= NX_REQUIRE_NO_HTTP_TUNNEL | NX_REQUIRE_NO_HTTP_CHANNEL;
            if (self.users.accepts_vision()) {
                if (self.encryption || self.packet_mode != NX_ASSOC_SHARED) {
                    nx_options_error(&options, "flow");
                    return false;
                }
                self.requirements = NX_REQUIRE_TLS | NX_REQUIRE_TLS13 | NX_REQUIRE_DETACHABLE |
                                    NX_REQUIRE_NO_CARRIER_TRANSFORM | NX_REQUIRE_NO_MUX;
            }
            return true;
        }
    };
}
