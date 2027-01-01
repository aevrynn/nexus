module;
#include <nexus/protocol_keyed.h>
#include <nexus/protocol_options.h>
export module plugin.snell.config;
import std;
import plugin.snell.crypto;
import plugin.snell.identity;
import plugin.snell.replay;

export namespace snell {
    enum class Obfs : Byte { none, http, tls };

    struct Config {
        Services const& services;
        bool const server, udp;
        bool reuse = false;
        Format format = Format::legacy;
        Obfs obfs = Obfs::none;
        std::string host, uri;
        std::vector<Byte> psk, user;
        std::optional<Directory> users;
        std::optional<Profile> shape;
        std::shared_ptr<History> replay;

        Config(Services const& api, bool inbound, bool packets) noexcept : services(api), server(inbound), udp(packets) {}
        Config(Config const&) = delete;
        ~Config() {
            cleanse(services, psk);
            cleanse(services, user);
            if (shape) services.host->crypto->cleanse(reinterpret_cast<Byte*>(&*shape), sizeof(Profile));
        }
        [[nodiscard]] auto authenticate(this Config const& self, View id) noexcept -> Result<Identity> {
            if (self.users) return self.users->authenticate(id);
            if (!self.user.empty() && (id.size() != self.user.size() ||
                !self.services.equal(id.data(), self.user.data(), id.size()))) return std::unexpected(Error::authentication);
            return Identity{};
        }
    };

    [[nodiscard]] auto configure(Services const*, std::uint32_t role, std::uint32_t mode,
                                 nx_options_v1 const*, void* listeners) -> void*;
}

namespace snell {
    namespace {
        using Node = nx_option_node;
        using Value = nx_option_value;
        struct FieldError {
            nx_option_text field;
            bool conflict = false;
            FieldError(nx_option_text name) noexcept : field(name) {}
            FieldError(char const* name, bool shared = false) noexcept
                : field{name, std::char_traits<char>::length(name)}, conflict(shared) {}
        };
        using Status = std::expected<void, FieldError>;

        auto text(nx_option_text t) noexcept -> std::string_view {
            return t.data ? std::string_view(t.data, t.size) : std::string_view{};
        }
        auto string(Value const& v) noexcept -> std::string_view {
            return v.kind == NX_OPTION_STRING && !v.tag.data ? text(v.text) : std::string_view{};
        }
        auto number(Value const& v) noexcept -> std::optional<std::uint64_t> {
            if (v.kind == NX_OPTION_UINT) return v.u64;
            if (v.kind == NX_OPTION_INT && v.i64 >= 0) return static_cast<std::uint64_t>(v.i64);
            return {};
        }
        auto scalar(Node const& n) noexcept -> Value const* {
            if (n.tag.data || n.property_count || n.child_count || n.argument_count != 1 ||
                !n.arguments || n.arguments->tag.data) return nullptr;
            return n.arguments;
        }
        auto visible(std::string_view s, std::size_t limit) noexcept -> bool {
            return !s.empty() && s.size() <= limit &&
                std::ranges::all_of(s, [](unsigned char c) { return c > 32 && c < 127; });
        }
        auto user_path(Node const& n) noexcept -> std::expected<Value const*, FieldError> {
            if (!n.child_count && n.property_count == 1 && n.properties) {
                if (text(n.properties->name) != "user-file") return std::unexpected(n.properties->name);
                return &n.properties->value;
            }
            if (n.child_count == 1 && !n.property_count && n.children) {
                if (text(n.children->name) != "user-file") return std::unexpected(n.children->name);
                return scalar(*n.children);
            }
            return std::unexpected("user-file");
        }
        [[nodiscard]] auto secret(nx_options_v1 const& options, Value const* v) noexcept -> std::optional<View> {
            nx_option_text contents;
            if (!v || v->tag.data || nx_options_password(&options, v, &contents)) return {};
            return View(reinterpret_cast<Byte const*>(contents.data), contents.size);
        }

        [[nodiscard]] auto load_users(Config& cfg, Node const& block, nx_options_v1 const& options) -> Status {
            if (!cfg.server || cfg.users || !cfg.user.empty() || block.tag.data || block.property_count ||
                block.argument_count || !block.child_count || !block.children) return std::unexpected("users");
            auto& directory = cfg.users.emplace(cfg.services);
            if (!directory.allocate(block.child_count)) return std::unexpected("users");
            std::vector<std::string_view> names;
            names.reserve(block.child_count);
            for (auto const& u : std::span(block.children, block.child_count)) {
                if (text(u.name) != "user" || u.tag.data || u.argument_count != 1 || !u.arguments)
                    return std::unexpected("users");
                auto name = string(*u.arguments);
                if (name.empty() || name.size() > 255 || name.contains('\0')) return std::unexpected("users");
                auto path = user_path(u);
                if (!path) return std::unexpected(path.error());
                auto key = secret(options, *path);
                if (!key || !directory.add(name, *key)) return std::unexpected("user-file");
                names.push_back(name);
            }
            std::ranges::sort(names);
            if (std::ranges::adjacent_find(names) != names.end()) return std::unexpected("users");
            return {};
        }

        [[nodiscard]] auto parse(Config& cfg, nx_options_v1 const& options, Listeners* listeners) -> Status {
            auto const legacy = cfg.server ? 5u : 4u;
            auto version = legacy;
            ReplayPolicy replay;
            bool version_seen = false, mode = false, obfs = false, reuse = false, window = false, capacity = false;
            for (auto const& n : std::span(options.nodes, options.count)) {
                auto key = text(n.name);
                if (key == "users") {
                    if (auto r = load_users(cfg, n, options); !r) return r;
                    continue;
                }
                auto v = scalar(n);
                if (!v) return std::unexpected(n.name);
                if (key == "version") {
                    auto value = number(*v);
                    if (std::exchange(version_seen, true) || !value || (*value != legacy && *value != 6))
                        return std::unexpected("version");
                    version = static_cast<unsigned>(*value);
                } else if (key == "psk-file" || key == "user-file") {
                    auto& dest = key == "psk-file" ? cfg.psk : cfg.user;
                    if (!dest.empty() || (key != "psk-file" && cfg.users))
                        return std::unexpected(key == "psk-file" ? "psk-file" : "user-file");
                    auto value = secret(options, v);
                    if (!value) return std::unexpected(key == "psk-file" ? "psk-file" : "user-file");
                    dest.assign(value->begin(), value->end());
                } else if (key == "mode") {
                    if (std::exchange(mode, true)) return std::unexpected("mode");
                    auto value = string(*v);
                    if (value == "default") cfg.format = Format::shaped;
                    else if (value == "unshaped") cfg.format = Format::unshaped;
                    else if (value == "unsafe-raw") cfg.format = Format::raw;
                    else return std::unexpected("mode");
                } else if (key == "obfs-mode") {
                    if (std::exchange(obfs, true)) return std::unexpected("obfs-mode");
                    auto value = string(*v);
                    if (value == "http") cfg.obfs = Obfs::http;
                    else if (value == "tls") cfg.obfs = Obfs::tls;
                    else if (value != "none") return std::unexpected("obfs-mode");
                } else if (!cfg.server && key == "obfs-host") {
                    auto value = string(*v);
                    if (!cfg.host.empty() || !visible(value, 253)) return std::unexpected("obfs-host");
                    cfg.host = value;
                } else if (!cfg.server && key == "obfs-uri") {
                    auto value = string(*v);
                    if (!cfg.uri.empty() || !visible(value, 1024) || value.front() != '/') return std::unexpected("obfs-uri");
                    cfg.uri = value;
                } else if (!cfg.server && key == "reuse") {
                    if (std::exchange(reuse, true) || v->kind != NX_OPTION_BOOL || v->boolean > 1)
                        return std::unexpected("reuse");
                    cfg.reuse = v->boolean;
                } else if (cfg.server && key == "replay-window-seconds") {
                    auto value = number(*v);
                    if (std::exchange(window, true) || !value || !*value || *value > 86400)
                        return std::unexpected("replay-window-seconds");
                    replay.seconds = static_cast<std::uint32_t>(*value);
                } else if (cfg.server && key == "replay-cache-capacity") {
                    auto value = number(*v);
                    if (std::exchange(capacity, true) || !value || (*value && *value < 16) || *value > 2147483647)
                        return std::unexpected("replay-cache-capacity");
                    replay.capacity = static_cast<std::uint32_t>(*value);
                } else return std::unexpected(n.name);
            }
            if (cfg.psk.empty() || (version == 6 && cfg.psk.size() < 12)) return std::unexpected("psk-file");
            if (version != 6 && mode) return std::unexpected("mode");
            if (version == 6 && obfs) return std::unexpected("obfs-mode");
            if (cfg.obfs == Obfs::none && !cfg.host.empty()) return std::unexpected("obfs-host");
            if (cfg.obfs != Obfs::http && !cfg.uri.empty()) return std::unexpected("obfs-uri");
            if (version == 6 && !mode) cfg.format = Format::shaped;
            if (cfg.format == Format::shaped) {
                std::array<Byte, 32> digest;
                Wipe wipe{cfg.services, digest};
                if (cfg.services.blake2b_256(key_view(profile_seed), key_view(cfg.psk), digest.data()))
                    return std::unexpected("psk-file");
                cfg.shape.emplace(digest);
            }
            if (cfg.server) {
                if (!listeners) return std::unexpected("listeners");
                auto entry = listeners->acquire(cfg.services, cfg.psk, replay);
                if (!entry) {
                    if (entry.error() == Error::window) return std::unexpected(FieldError("replay-window-seconds", true));
                    if (entry.error() == Error::capacity) return std::unexpected(FieldError("replay-cache-capacity", true));
                    return std::unexpected("listeners");
                }
                cfg.replay = std::move(*entry);
            }
            return {};
        }
    }

    auto configure(Services const* services, std::uint32_t role, std::uint32_t mode,
                   nx_options_v1 const* options, void* listeners) -> void* {
        if (!nx_key_services_valid(services) || !nx_options_valid(options) ||
            (role != NX_INBOUND && role != NX_OUTBOUND) || (mode && mode != NX_PACKET_STREAM)) return nullptr;
        auto cfg = std::make_unique<Config>(*services, role == NX_INBOUND, mode == NX_PACKET_STREAM);
        if (auto r = parse(*cfg, *options, static_cast<Listeners*>(listeners)); !r) {
            if (r.error().conflict) nx_options_conflict(options, r.error().field.data);
            else nx_options_error_at(options, r.error().field);
            return nullptr;
        }
        return cfg.release();
    }
}
