module;
#include <nexus/protocol_keyed.h>
#include <nexus/protocol_quic_profile.h>
export module plugin.tuic.profile;
import std;

export namespace tuic_plugin {
    using Byte = std::uint8_t;
    using Bytes = std::span<Byte const>;
    using Uuid = std::array<Byte, 16>;

    struct User {
        std::string name;
        Uuid uuid{};
        std::vector<Byte> password;
    };

    // Credentials never leave this configuration. The index borrows one
    // immutable array, populated once before any worker sees it.
    class Profile {
        std::vector<std::uint32_t> index_;
        std::array<Byte, 16> seed_{};

        [[nodiscard]] auto bucket(this Profile const& self, Bytes uuid) noexcept
            -> std::optional<std::size_t> {
            std::uint64_t hash;
            if (self.keys.siphash24(self.seed_.data(), {uuid.data(), uuid.size()}, &hash)) return {};
            return hash & (self.index_.size() - 1);
        }
    public:
        nx_key_services_v1 const& keys;
        std::vector<User> users;
        bool server, udp = true, over_stream = false, early = false;
        std::uint32_t handshake_ms = 10000;
        explicit Profile(nx_key_services_v1 const& services, bool inbound) : keys(services), server(inbound) {}
        Profile(Profile const&) = delete;
        auto operator=(Profile const&) -> Profile& = delete;
        ~Profile() {
            for (auto& user : users) {
                keys.host->crypto->cleanse(user.uuid.data(), user.uuid.size());
                keys.host->crypto->cleanse(user.password.data(), user.password.size());
            }
            keys.host->crypto->cleanse(seed_.data(), seed_.size());
        }

        [[nodiscard]] auto seal(this Profile& self) -> bool {
            if (self.users.empty()) return false;
            if (!self.server) return self.users.size() == 1;
            if (self.users.size() > std::numeric_limits<std::uint32_t>::max() ||
                self.keys.host->secure_random(self.seed_.data(), self.seed_.size())) return false;
            self.index_.resize(std::bit_ceil(self.users.size() * 2));
            for (std::size_t i = 0; i < self.users.size(); ++i) {
                auto const& user = self.users[i];
                auto pos = self.bucket(user.uuid);
                if (!pos) return false;
                for (; self.index_[*pos]; *pos = (*pos + 1) & (self.index_.size() - 1)) {
                    auto const& prior = self.users[self.index_[*pos] - 1];
                    if (self.keys.equal(prior.uuid.data(), user.uuid.data(), user.uuid.size())) return false;
                }
                self.index_[*pos] = static_cast<std::uint32_t>(i + 1);
            }
            return true;
        }

        [[nodiscard]] auto find(this Profile const& self, Bytes uuid) noexcept -> User const* {
            auto pos = self.bucket(uuid);
            if (!pos) return nullptr;
            for (; self.index_[*pos]; *pos = (*pos + 1) & (self.index_.size() - 1)) {
                auto const& user = self.users[self.index_[*pos] - 1];
                if (self.keys.equal(user.uuid.data(), uuid.data(), uuid.size())) return &user;
            }
            return nullptr;
        }
    };

    inline constexpr nx_quic_window full{1024ULL * (262144 + 16384), 1024, 1024, 262144, 32768};
    inline constexpr nx_quic_window initial{16384, 4, 8, 16384, 4096};
    inline constexpr nx_quic_window increase{
        full.data - initial.data, full.bidi_streams - initial.bidi_streams,
        full.uni_streams - initial.uni_streams, full.bidi_bytes - initial.bidi_bytes,
        full.uni_bytes - initial.uni_bytes
    };
}

namespace tuic_plugin {
    using Node = nx_option_node;
    using Value = nx_option_value;

    auto text(nx_option_text value) noexcept -> std::string_view {
        return {value.data, value.size};
    }

    auto scalar(Node const& n) noexcept -> Value const* {
        return !n.tag.data && !n.child_count && !n.property_count && n.argument_count == 1 &&
            !n.arguments->tag.data ? n.arguments : nullptr;
    }

    auto secret(nx_options_v1 const& options, Value const* value) -> std::optional<std::string_view> {
        if (!value || value->tag.data || value->kind != NX_OPTION_STRING) return {};
        auto path = text(value->text);
        nx_option_text raw{};
        if (path.contains('\0') || !std::filesystem::path(path).is_absolute() ||
            nx_options_password(&options, value, &raw)) return {};
        return text(raw);
    }

    auto load_user(nx_options_v1 const& options, User& user, Value const* id, Value const* password) -> bool {
        auto uuid = secret(options, id);
        auto pass = secret(options, password);
        if (!uuid || uuid->size() != 36 || !pass) return false;
        auto next = uuid->data();
        for (std::size_t i = 0; i < user.uuid.size(); ++i) {
            if ((i == 4 || i == 6 || i == 8 || i == 10) && *next++ != '-') return false;
            auto [end, ec] = std::from_chars(next, next + 2, user.uuid[i], 16);
            if (ec != std::errc{} || end != next + 2) return false;
            next = end;
        }
        user.password.assign(pass->begin(), pass->end());
        return true;
    }

    auto parse_auth(nx_options_v1 const& options, Node const& n, Profile& profile) -> bool {
        if (n.tag.data || n.argument_count || n.property_count || !n.child_count) return false;
        auto children = std::span(n.children, n.child_count);
        if (!profile.server) {
            if (children.size() != 2) return false;
            auto const& uuid = children[text(children.front().name) != "uuid-file"];
            auto const& password = children[text(children.front().name) == "uuid-file"];
            return text(uuid.name) == "uuid-file" && text(password.name) == "password-file" &&
                load_user(options, profile.users.emplace_back(), scalar(uuid), scalar(password));
        }
        std::set<std::string_view> names;
        profile.users.reserve(children.size());
        for (auto const& child : children) {
            if (text(child.name) != "user" || child.tag.data || child.child_count || child.argument_count != 1 ||
                child.arguments->kind != NX_OPTION_STRING || child.arguments->tag.data || child.property_count != 2) return false;
            auto name = text(child.arguments->text);
            if (name.empty() || name.size() > 255 || name.contains('\0') || !names.insert(name).second) return false;
            auto properties = std::span(child.properties, child.property_count);
            auto first = text(properties.front().name) == "uuid-file";
            auto const& uuid = properties[!first];
            auto const& password = properties[first];
            auto& user = profile.users.emplace_back();
            user.name.assign(name);
            if (text(uuid.name) != "uuid-file" || text(password.name) != "password-file" ||
                !load_user(options, user, &uuid.value, &password.value)) return false;
        }
        return true;
    }

    auto parse_option(nx_options_v1 const& options, Node const& n, Profile& profile,
                      nx_quic_settings& settings) -> bool {
        auto name = text(n.name);
        if (name == "authentication") return parse_auth(options, n, profile);
        auto* value = scalar(n);
        if (!value) return false;
        if (value->kind == NX_OPTION_BOOL) {
            if (name == "zero-rtt-handshake") profile.early = value->boolean;
            else if (name == "udp-over-stream" && !profile.server) profile.over_stream = value->boolean;
            else if (name == "udp" && profile.server) profile.udp = value->boolean;
            else return false;
            return true;
        }
        if (name == "congestion-control" && value->kind == NX_OPTION_STRING) {
            auto cc = text(value->text);
            if (cc == "reno") settings.congestion = NX_QUIC_RENO;
            else if (cc == "bbr") settings.congestion = NX_QUIC_BBR;
            else if (cc != "cubic") return false;
            return true;
        }
        if (value->kind != NX_OPTION_UINT && (value->kind != NX_OPTION_INT || value->i64 <= 0)) return false;
        auto v = value->kind == NX_OPTION_UINT ? value->u64 : static_cast<std::uint64_t>(value->i64);
        if (!v) return false;
        if (name == "heartbeat-ms" && !profile.server && v <= 3600000) settings.keepalive_ms = v;
        else if (name == "handshake-timeout-ms" && v <= 3600000) settings.handshake_ms = v;
        else if (name == "idle-timeout-ms" && v <= 86400000) settings.idle_ms = v;
        else if (name == "native-bytes" && v >= 65536 && v <= 1024ULL * 1024 * 1024) settings.native_bytes = v;
        else return false;
        return true;
    }
}

export namespace tuic_plugin {
    auto prepare(nx_host_v1 const* host, std::uint32_t role, nx_options_v1 const* options,
                 nx_quic_settings* settings) noexcept -> void* try {
        auto* keys = nx_host_keys(host);
        if (!keys || !nx_options_valid(options) || !settings ||
            (role != NX_INBOUND && role != NX_OUTBOUND)) return nullptr;
        auto profile = std::make_unique<Profile>(*keys, role == NX_INBOUND);
        *settings = {
            .flags = NX_QUIC_DATAGRAMS | NX_QUIC_STREAMS | NX_QUIC_POOL_TCP | NX_QUIC_POOL_UDP,
            .congestion = NX_QUIC_CUBIC, .retry = NX_QUIC_RETRY_AUTO, .retry_burst = 64, .retry_rate = 50,
            .handshake_ms = 10000, .idle_ms = 30000, .keepalive_ms = 10000,
            .native_bytes = 8 * 1024 * 1024, .retry_threshold = 4, .unauthenticated_limit = 32,
            .initial = profile->server ? initial : full, .alpn = {"h3", 2}
        };
        std::set<std::string_view> seen;
        for (auto const& n : std::span(options->nodes, options->count)) {
            if (!seen.insert(text(n.name)).second || !parse_option(*options, n, *profile, *settings)) {
                nx_options_error_at(options, n.name);
                return nullptr;
            }
        }
        if (!profile->seal()) {
            nx_options_error(options, "authentication");
            return nullptr;
        }
        profile->handshake_ms = settings->handshake_ms;
        if (profile->server) settings->flags |= NX_QUIC_DEFER_CREDIT | NX_QUIC_LISTENER;
        if (profile->early) settings->flags |= NX_QUIC_ZERO_RTT;
        return profile.release();
    } catch (std::filesystem::filesystem_error const&) {
        nx_options_error(options, "path");
        return nullptr;
    }
}
