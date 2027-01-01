module;
#include "../../../include/nexus/protocol_http.h"
module relay:http_stream;
import std;
import config;
import http.header;
import http.connect;
import http2.headers;
import socks5;
import :types;

namespace relay::http_stream {
    using Message = nx_http_message;
    using Field = nx_http_field;
    using Attempt = nx_http_attempt;
    enum class Retry { stop = NX_HTTP_RETRY_STOP, retire = NX_HTTP_RETRY_RETIRE, skip = NX_HTTP_RETRY_SKIP, expired = NX_HTTP_EXPIRED };
    enum class Action { abort = -1, request = NX_HTTP_REQUEST, admit = NX_HTTP_ADMIT, dial = NX_HTTP_DIAL,
                        reply = NX_HTTP_REPLY, local = NX_HTTP_LOCAL, relay = NX_HTTP_RELAY };
    enum class Event : std::uint32_t { start = NX_HTTP_START, response = NX_HTTP_RESPONSE, admitted = NX_HTTP_ADMITTED,
                                       dialed = NX_HTTP_DIALED, replied = NX_HTTP_REPLIED, denied = NX_HTTP_DENIED };

    constexpr auto text(std::string_view value) noexcept -> nx_http_text { return {value.data(), value.size()}; }
    constexpr auto view(nx_http_text value) noexcept -> std::string_view {
        return value.size ? std::string_view{value.data, value.size} : std::string_view{};
    }
    constexpr auto header_ci_equal(std::string_view name, std::string_view lower) noexcept -> bool {
        return name.size() == lower.size() && std::ranges::equal(name, lower, {}, [](char c) {
            return c >= 'A' && c <= 'Z' ? static_cast<char>(c - 'A' + 'a') : c;
        });
    }

    [[nodiscard]] auto parse_connect_authority(std::string_view) -> std::optional<socks5::Request>;

    // The HTTP provider keeps one keyed credential index per listener.
    // The published profile never holds plaintext listener passwords.
    class Profile {
        struct Tag {
            std::array<std::uint8_t, 32> bytes;
            ~Tag();
        };
        struct User { std::string name; Tag tag; };
        std::vector<User> users_;
        std::vector<std::size_t> buckets_;
        std::array<std::uint8_t, 32> key_{};
        std::string authorization_;
        nx_http_stream_v1 const* api_ = nullptr;
        void* instance_ = nullptr;

        [[nodiscard]] auto bind(this Profile& self, config::PluginSpec const& spec, std::uint32_t role,
                                std::uint32_t versions, std::size_t native_bytes) -> std::expected<void, std::string>;
        [[nodiscard]] auto tag(this Profile const& self, std::span<std::uint8_t const> credentials) noexcept -> std::optional<Tag>;
        [[nodiscard]] auto bucket(this Profile const& self, Tag const& tag) noexcept -> std::size_t;
        friend class Channel;
    public:
        nx_http_plan plan{.fields = 1, .reused_open_ms = 3000, .handshake_ms = 10000,
                          .io_ms = 300000, .close_ms = 30000, .pool_idle_ms = 120000};
        Profile() = default;
        Profile(Profile const&) = delete;
        auto operator=(Profile const&) -> Profile& = delete;
        ~Profile();
        [[nodiscard]] static auto client(config::TcpProxyOutbound const&) -> std::expected<std::unique_ptr<Profile>, std::string>;
        [[nodiscard]] static auto server(config::HttpInbound const&, std::optional<Credentials> const&)
            -> std::expected<std::unique_ptr<Profile>, std::string>;
        [[nodiscard]] auto extension(this Profile const& self) noexcept -> bool { return self.api_ != nullptr; }
        [[nodiscard]] auto authenticating(this Profile const& self) noexcept -> bool { return !self.users_.empty(); }
        [[nodiscard]] auto authorization(this Profile const& self) noexcept -> std::string_view { return self.authorization_; }
        [[nodiscard]] auto verify(this Profile const& self, std::string_view value) noexcept -> std::optional<std::string_view>;
        [[nodiscard]] auto retry(this Profile const& self, Attempt const&) noexcept -> Retry;
    };

    template<class T, std::size_t Inline>
    class Storage {
        std::array<T, Inline> local_;
        std::unique_ptr<T[]> extra_;
    public:
        explicit Storage(std::size_t count) {
            if (count > Inline) extra_ = std::make_unique_for_overwrite<T[]>(count);
        }
        auto data(this Storage& self) noexcept -> T* { return self.extra_ ? self.extra_.get() : self.local_.data(); }
    };

    struct Input {
        Storage<Field, 4> fields;
        Message message{};
        explicit Input(std::span<http2::Header const> headers, std::uint8_t version,
                       bool remote_end, unsigned status = 0);
        explicit Input(std::string_view request);
        Input(Input const&) = delete;
        auto operator=(Input const&) -> Input& = delete;
        [[nodiscard]] auto field(this Input const& self, std::string_view name) noexcept -> std::string_view;
    };

    struct Output {
        Storage<Field, 4> fields;
        Storage<char, 32> storage;
        nx_http_output data{};
        std::array<char, 3> status;
        std::array<char, 20> length;
        explicit Output(Profile const& profile) : fields(profile.plan.fields), storage(profile.plan.bytes) {}
        Output(Output const&) = delete;
        auto operator=(Output const&) -> Output& = delete;
        auto response(this Output& self, std::uint16_t code, std::string_view challenge = {}) noexcept -> void;
        [[nodiscard]] auto body(this Output const& self) noexcept -> std::span<std::uint8_t const> {
            return {reinterpret_cast<std::uint8_t const*>(self.data.message.body.data), self.data.message.body.size};
        }
        [[nodiscard]] auto wire_count(this Output const& self) noexcept -> std::size_t {
            auto const& m = self.data.message;
            auto pseudo = m.status ? 1u : 1u + bool(m.protocol.size) + bool(m.scheme.size) +
                                               bool(m.authority.size) + bool(m.target.size);
            return m.count + pseudo + bool(m.has_length);
        }
        template<class T, class Build>
        [[nodiscard]] auto wire(this Output& self, Storage<T, 8>& scratch, Build build) -> std::span<T const> {
            auto const& m = self.data.message;
            auto* values = scratch.data();
            std::size_t count = 0;
            auto append = [&](std::string_view name, std::string_view value) { values[count++] = build(name, value); };
            if (m.status) {
                auto [end, ec] = std::to_chars(self.status.data(), self.status.data() + self.status.size(), m.status);
                if (ec != std::errc{}) return {};
                append(":status", {self.status.data(), end});
            } else {
                append(":method", view(m.method));
                if (m.protocol.size) append(":protocol", view(m.protocol));
                if (m.scheme.size) append(":scheme", view(m.scheme));
                if (m.authority.size) append(":authority", view(m.authority));
                if (m.target.size) append(":path", view(m.target));
            }
            for (auto const& f : std::span(m.headers, m.count)) append(view(f.name), view(f.value));
            if (m.has_length) {
                auto [end, ec] = std::to_chars(self.length.data(), self.length.data() + self.length.size(), m.length);
                if (ec != std::errc{}) return {};
                append("content-length", {self.length.data(), end});
            }
            return {values, count};
        }
    };

    class WriteBuffer {
        std::unique_ptr<std::uint8_t[]> memory_;
        std::size_t capacity_ = 0, size_ = 0;
    public:
        auto clear(this WriteBuffer& self) noexcept -> void { self.size_ = 0; }
        auto size(this WriteBuffer const& self) noexcept -> std::size_t { return self.size_; }
        auto empty(this WriteBuffer const& self) noexcept -> bool { return !self.size_; }
        auto data(this WriteBuffer& self) noexcept -> std::uint8_t* { return self.memory_.get(); }
        auto bytes(this WriteBuffer& self) noexcept -> std::span<std::uint8_t const> { return {self.data(), self.size_}; }
        auto reserve(this WriteBuffer& self, std::size_t n) -> void {
            if (n <= self.capacity_) return;
            self.memory_ = std::make_unique_for_overwrite<std::uint8_t[]>(n);
            self.capacity_ = n;
        }
        auto commit(this WriteBuffer& self, std::size_t n) noexcept -> void { self.size_ = n; }
        auto assign(this WriteBuffer& self, std::span<std::uint8_t const> bytes) -> void {
            self.reserve(bytes.size());
            if (!bytes.empty()) std::memcpy(self.data(), bytes.data(), bytes.size());
            self.commit(bytes.size());
        }
    };

    // A stream owns its session. The profile belongs to its parent
    // connection and is destroyed only after all streams have drained.
    class Channel {
        Profile const* profile_ = nullptr;
        nx_http_session session_{};
        bool write_filter_ = false, read_filter_ = false;
    public:
        struct Decoded { std::size_t consumed, written; };
        Channel() = default;
        Channel(Channel const&) = delete;
        auto operator=(Channel const&) -> Channel& = delete;
        Channel(Channel&& other) noexcept
            : profile_(std::exchange(other.profile_, nullptr)), session_(other.session_),
              write_filter_(other.write_filter_), read_filter_(other.read_filter_) {}
        ~Channel() {
            if (profile_ && profile_->api_->close) profile_->api_->close(profile_->instance_, &session_);
        }
        [[nodiscard]] auto start(this Channel& self, Profile const& profile, Message const& message, Output& out) -> Action;
        [[nodiscard]] auto next(this Channel& self, Event event, Output& out, bool ordered = false,
                                Message const* message = nullptr) -> Action;
        [[nodiscard]] auto request(this Channel& self, Profile const& profile, std::uint8_t version,
                                   std::string_view authority, Output& out) -> bool;
        [[nodiscard]] auto response(this Channel& self, std::span<http2::Header const> headers,
                                    std::uint8_t version, bool remote_end, Output& out, unsigned status = 0) -> bool;
        [[nodiscard]] auto writing(this Channel const& self) noexcept -> bool { return self.write_filter_; }
        [[nodiscard]] auto reading(this Channel const& self) noexcept -> bool { return self.read_filter_; }
        [[nodiscard]] auto expansion(this Channel const& self) noexcept -> std::size_t {
            return self.write_filter_ ? self.profile_->plan.expansion : 0;
        }
        [[nodiscard]] auto encode(this Channel& self, std::span<std::uint8_t const> input, WriteBuffer& output) -> bool;
        [[nodiscard]] auto decode(this Channel& self, std::span<std::uint8_t const> input,
                                  std::span<std::uint8_t> output) noexcept -> std::optional<Decoded> {
            if (self.read_filter_) return self.filtered(input, output);
            auto n = std::min(input.size(), output.size());
            if (n && input.data() != output.data()) std::memmove(output.data(), input.data(), n);
            return Decoded{n, n};
        }
        [[nodiscard]] auto finish(this Channel& self) noexcept -> bool;
    private:
        [[nodiscard]] auto filtered(this Channel& self, std::span<std::uint8_t const> input,
                                    std::span<std::uint8_t> output) noexcept -> std::optional<Decoded>;
    };
}
