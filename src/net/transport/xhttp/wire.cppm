module;
#include "../../../../include/nexus/protocol_http_channel.h"
export module xhttp.wire;
import std;
import xhttp.config;

export namespace xhttp {
    enum class WireError { path };
    using Field=std::pair<std::string,std::string>;

    [[nodiscard]] constexpr auto path_byte(char c) noexcept -> bool {
        return (c>='a' && c<='z') || (c>='A' && c<='Z') || (c>='0' && c<='9') ||
            c=='-' || c=='_' || c=='.' || c=='~';
    }

    [[nodiscard]] inline auto normalize_path(std::string_view path) -> std::expected<std::string,WireError> {
        if (path.empty() || path.front()!='/' || path.size()>1024) return std::unexpected(WireError::path);
        auto rest=path.substr(1);
        while (!rest.empty()) {
            auto split=rest.find('/');
            auto segment=rest.substr(0,split);
            if (segment.empty() || segment=="." || segment==".." || !std::ranges::all_of(segment,path_byte))
                return std::unexpected(WireError::path);
            if (split==rest.npos) break;
            rest.remove_prefix(split+1);
        }
        auto result=std::string(path);
        if (path.back()!='/') result.push_back('/');
        return result;
    }

    using Wire = nx_http_channel_v1;
    using Header = nx_http_field;
    using Incoming = nx_channel_incoming;
    [[nodiscard]] inline auto wire(nx_protocol_v4 const* api) noexcept -> Wire const* {
        auto* channel = nx_protocol_http_channel(api);
        return nx_http_channel_valid(channel) ? channel : nullptr;
    }
    [[nodiscard]] inline auto view(nx_http_text value) noexcept -> std::string_view {
        return value.data ? std::string_view(value.data, value.size) : std::string_view{};
    }
    [[nodiscard]] inline auto text(std::string_view value) noexcept -> nx_http_text {
        return {value.data(), value.size()};
    }
    [[nodiscard]] inline auto version(HttpVersion protocol) noexcept -> std::uint8_t {
        return static_cast<std::uint8_t>(std::to_underlying(protocol) + 1);
    }
    struct Limits {
        std::size_t post_bytes{}, buffer_bytes{};
        std::uint16_t buffered_posts{}, sessions{};
        std::chrono::milliseconds post_interval{}, pair_timeout{};
    };
    struct MuxLimits {
        void const* policy{};
        std::uint16_t concurrency{}, connections{};
    };
    struct Channel {
        Endpoint endpoint;
        std::vector<Field> headers;
        std::unique_ptr<void, void (*)(void*)> policy{nullptr, nullptr};
        Limits limits;
        MuxLimits mux;
        std::uint8_t mode{};
    };
    [[nodiscard]] inline auto bind(Wire const& api, Profile const& cfg, nx_options_v1 const* options,
                                   bool inbound, bool authenticated) -> std::expected<Channel, std::string> {
        auto upload = version(cfg.endpoint.version);
        auto download = cfg.download ? version(cfg.download->endpoint.version) : upload;
        std::vector<Header> headers;
        headers.reserve(cfg.headers.size());
        for (auto const& [name, value] : cfg.headers) headers.push_back({text(name), text(value)});
        nx_channel_config input{options, headers.data(), headers.size(), inbound ? NX_INBOUND : NX_OUTBOUND,
                                 upload, download, cfg.download.has_value(), authenticated};
        nx_channel_plan plan{};
        if (api.prepare(&input, &plan) || !plan.policy)
            return std::unexpected("HTTP channel configuration rejected");
        Channel channel;
        channel.policy = {plan.policy, api.release};
        if (!plan.max_body || plan.max_body > 8 * 1024 * 1024 || plan.buffer_bytes < plan.max_body ||
            plan.buffer_bytes > 64 * 1024 * 1024 || !plan.window || plan.window > 256 ||
            !plan.sessions || plan.sessions > 1024 || !plan.connections || plan.connections > 64 ||
            !plan.concurrency || plan.concurrency > 256 || plan.interval_ms > 1000 ||
            plan.pair_timeout_ms < 100 || plan.pair_timeout_ms > 120000)
            return std::unexpected("HTTP channel limits exceed the transport budget");
        channel.endpoint = cfg.endpoint;
        channel.headers = cfg.headers;
        channel.limits = {plan.max_body, plan.buffer_bytes, plan.window, plan.sessions,
                          std::chrono::milliseconds(plan.interval_ms), std::chrono::milliseconds(plan.pair_timeout_ms)};
        channel.mux = {plan.policy, plan.concurrency, plan.connections};
        channel.mode = plan.mode;
        return channel;
    }
    [[nodiscard]] inline auto format(Channel const& p, Endpoint const& ep, bool secure) noexcept -> nx_channel_format {
        return {text(ep.path), text(ep.authority), p.policy.get(), version(ep.version),
                secure || ep.version == HttpVersion::http3};
    }
    [[nodiscard]] inline auto session_id(Wire const& api, std::array<std::uint8_t, 16> const& random) -> std::string {
        std::string key;
        key.resize_and_overwrite(NX_CHANNEL_KEY_MAX, [&](char* data, std::size_t capacity) noexcept -> std::size_t {
            std::size_t count = 0;
            if (api.session(random.data(), data, &count) || count > capacity || count > NX_CHANNEL_KEY_MAX) return 0;
            return count;
        });
        return key;
    }
    [[nodiscard]] inline auto id(Incoming const& request) noexcept -> std::string_view {
        return {request.key, request.key_size};
    }
    [[nodiscard]] inline auto valid_header(std::string_view name,std::string_view value) noexcept -> bool {
        constexpr std::string_view punctuation="!#$%&'*+-.^_`|~";
        constexpr std::array forbidden{"host","connection","transfer-encoding","content-length","upgrade",
            "keep-alive","proxy-connection","te","trailer"};
        return !name.empty() && name.size()<=64 && !std::ranges::contains(forbidden,name) &&
            std::ranges::all_of(name,[&](char c) {return (c>='a' && c<='z') ||
                (c>='0' && c<='9') || punctuation.contains(c);}) && value.size()<=2048 &&
            std::ranges::all_of(value,[](unsigned char c){return c>=32 && c<127;});
    }

    [[nodiscard]] inline auto safe(nx_http_text value) noexcept -> bool {
        return (!value.size || value.data) && value.size <= 81920 &&
               view(value).find_first_of(std::string_view("\r\n\0", 3)) == std::string_view::npos;
    }
    [[nodiscard]] inline auto equal(std::string_view a, std::string_view b) noexcept -> bool {
        auto lower = [](char c) { return c >= 'A' && c <= 'Z' ? c + 'a' - 'A' : int(c); };
        return std::ranges::equal(a, b, std::ranges::equal_to{}, lower, lower);
    }

    // Borrow the HTTP codec's fields until synchronous inspection. Most
    // requests fit the inline array. A long header list grows only once.
    class Head {
        Wire const& api_;
        nx_http_message head_{};
        std::array<Header, 16> local_;
        std::vector<Header> extra_;

        static auto assign(nx_http_text& slot, std::string_view value) noexcept -> bool {
            if (slot.data || value.empty()) return false;
            slot = text(value);
            return true;
        }
        static auto closing(std::string_view value) noexcept -> bool {
            for (auto part : value | std::views::split(',')) {
                std::string_view token(part);
                auto begin = token.find_first_not_of(" \t");
                if (begin == token.npos) continue;
                if (equal(token.substr(begin, token.find_last_not_of(" \t") - begin + 1), "close")) return true;
            }
            return false;
        }
    public:
        explicit Head(Wire const& api) noexcept : api_(api) {}
        auto start(this Head& self, Channel const& profile, std::string_view line = {}) noexcept -> bool {
            self.head_ = {.version = version(profile.endpoint.version)};
            self.extra_.clear();
            if (self.head_.version != 1) return line.empty();
            if (!line.ends_with(" HTTP/1.1")) return false;
            line.remove_suffix(9);
            auto space = line.find(' ');
            if (space == line.npos || !space) return false;
            auto target = line.substr(space + 1);
            if (!target.starts_with('/') || std::ranges::any_of(target, [](unsigned char c) {
                    return c <= 32 || c >= 127 || c == '#';
                })) return false;
            self.head_.method = text(line.substr(0, space));
            self.head_.target = text(target);
            return true;
        }
        auto add(this Head& self, std::string_view name, std::string_view value) -> bool {
            if (name.empty()) return false;
            auto& m = self.head_;
            if (m.version != 1 && name.front() == ':') {
                if (name == ":method") return assign(m.method, value);
                if (name == ":path") return assign(m.target, value);
                if (name == ":authority") return assign(m.authority, value);
                if (name == ":scheme") { m.secure = value == "https"; return assign(m.scheme, value); }
                if (name == ":protocol") return assign(m.protocol, value);
                return false;
            }
            if (m.version == 1) {
                if (equal(name, "host")) return assign(m.authority, value);
                if (equal(name, "transfer-encoding") || equal(name, "expect") || equal(name, "upgrade")) return false;
                if (equal(name, "connection") && closing(value)) m.close = true;
            }
            if (equal(name, "content-length")) {
                if (m.has_length || value.empty()) return false;
                auto end = value.data() + value.size();
                auto parsed = std::from_chars(value.data(), end, m.length);
                if (parsed.ec != std::errc{} || parsed.ptr != end || !std::in_range<std::size_t>(m.length)) return false;
                m.has_length = true;
            }
            Header field{text(name), text(value)};
            if (m.count < self.local_.size()) self.local_[m.count] = field;
            else {
                if (self.extra_.empty()) {
                    self.extra_.reserve(self.local_.size() * 2);
                    self.extra_.append_range(self.local_);
                }
                self.extra_.push_back(field);
            }
            ++m.count;
            return true;
        }
        [[nodiscard]] auto finish(this Head const& self, Channel const& profile, bool remote_end) noexcept
            -> std::optional<Incoming> {
            auto message = self.head_;
            message.headers = self.extra_.empty() ? self.local_.data() : self.extra_.data();
            message.remote_end = remote_end;
            auto f = format(profile, profile.endpoint, message.secure);
            Incoming parsed{};
            if (self.api_.inspect(&f, &message, &parsed) || parsed.kind > NX_CHANNEL_PACKET ||
                parsed.key_size > sizeof(parsed.key) || bool(parsed.kind) != bool(parsed.key_size) ||
                parsed.has_length != message.has_length || parsed.length != message.length || parsed.close != message.close)
                return {};
            return parsed;
        }
    };

    class Message {
        std::string storage_;
        nx_channel_message output_{};
    public:
        Message() = default;
        Message(Message const&) = delete;
        template<class Generate>
        auto render(this Message& self, Generate generate) -> nx_http_message const* {
            auto& out = self.output_;
            out = {};
            if (generate(&out) || out.used > 128 * 1024) return nullptr;
            self.storage_.resize(out.used);
            out.storage = self.storage_.data();
            out.capacity = self.storage_.size();
            if (generate(&out) || out.used != self.storage_.size()) return nullptr;
            auto const& m = out.message;
            if (m.count > NX_CHANNEL_FIELDS_MAX || (m.count && m.headers != out.fields)) return nullptr;
            for (auto const& item : std::span(m.headers, m.count))
                if (!safe(item.name) || !item.name.size || !safe(item.value)) return nullptr;
            return &m;
        }
    };

    inline auto append_field(std::string& output, Header const& field) -> void {
        output.append("\r\n");
        bool start = true;
        for (char c : view(field.name)) {
            output.push_back(start && c >= 'a' && c <= 'z' ? static_cast<char>(c - 'a' + 'A') : c);
            start = c == '-';
        }
        output.append(": ").append(view(field.value));
    }
}
