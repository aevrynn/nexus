module;
#include <nexus/protocol_http_channel.h>
export module plugin.xhttp.http;
import std;
import plugin.xhttp.http_state;
import plugin.xhttp.http_options;

namespace nexus::xhttp::channel {
    using namespace std::string_view_literals;
    constexpr auto key_size = 36u;
    constexpr auto marker = "?x_padding="sv;
    constexpr auto hex = "0123456789abcdef"sv;

    [[nodiscard]] auto text(std::string_view value) noexcept -> nx_http_text { return {value.data(), value.size()}; }
    [[nodiscard]] auto view(nx_http_text value) noexcept -> std::string_view {
        return value.data ? std::string_view(value.data, value.size) : std::string_view{};
    }
    [[nodiscard]] auto safe(nx_http_text value) noexcept -> bool {
        return (!value.size || value.data) && view(value).find_first_of("\r\n\0"sv) == std::string_view::npos;
    }
    [[nodiscard]] auto valid(nx_channel_format const& f) noexcept -> bool {
        return f.policy && f.version && f.version <= 3 && f.authority.size <= 65535 && safe(f.authority);
    }
    [[nodiscard]] auto policy(nx_channel_format const& f) noexcept -> Policy const& {
        return *static_cast<Policy const*>(f.policy);
    }
    [[nodiscard]] auto ascii_equal(std::string_view a, std::string_view b) noexcept -> bool {
        auto lower = [](char c) { return c >= 'A' && c <= 'Z' ? c + 'a' - 'A' : int(c); };
        return std::ranges::equal(a, b, std::ranges::equal_to{}, lower, lower);
    }
    [[nodiscard]] auto hostname(std::string_view value) noexcept -> std::string_view {
        if (value.starts_with('[')) {
            auto end = value.find(']');
            return end == value.npos ? value : value.substr(0, end + 1);
        }
        auto end = value.find(':');
        return end == value.rfind(':') ? value.substr(0, end) : value;
    }
    [[nodiscard]] auto session(std::uint8_t const* random, char* key, std::size_t* written) noexcept -> int {
        if (!random || !key || !written) return -1;
        auto output = std::span(key, key_size);
        std::size_t n = 0;
        for (std::size_t i = 0; i != 16; ++i) {
            if (i == 4 || i == 6 || i == 8 || i == 10) output[n++] = '-';
            auto b = random[i];
            if (i == 6) b = (b & 15) | 64;
            if (i == 8) b = (b & 63) | 128;
            output[n++] = hex[b >> 4];
            output[n++] = hex[b & 15];
        }
        *written = n;
        return NX_READY;
    }
    [[nodiscard]] auto valid_id(std::string_view id) noexcept -> bool {
        if (id.size() != key_size || id[14] != '4' || !"89ab"sv.contains(id[19])) return false;
        for (std::size_t i = 0; i != id.size(); ++i) {
            if (i == 8 || i == 13 || i == 18 || i == 23) {
                if (id[i] != '-') return false;
            } else {
                auto c = id[i];
                if (!(c >= '0' && c <= '9') && !(c >= 'a' && c <= 'f')) return false;
            }
        }
        return true;
    }

    [[nodiscard]] auto valid_padding(nx_channel_format const& f, nx_http_message const& m) noexcept -> bool {
        auto const& settings = policy(f);
        auto name = settings.placement == Placement::referer ? "referer"sv :
                    settings.placement == Placement::header ? std::string_view(settings.field) : ""sv;
        std::optional<std::string_view> value;
        if (!name.empty()) {
            for (auto const& field : std::span(m.headers, m.count)) {
                if (!ascii_equal(view(field.name), name)) continue;
                if (value || !safe(field.value)) return false;
                value = view(field.value);
            }
        }
        if (settings.placement != Placement::header) {
            auto url = value.value_or(view(m.target));
            value.reset();
            if (auto pos = url.find('?'); pos != url.npos) {
                for (auto component : url.substr(pos + 1) | std::views::split('&')) {
                    auto kv = std::string_view(component);
                    if (!kv.starts_with(marker.substr(1))) continue;
                    if (value) return false;
                    value = kv.substr(marker.size() - 1);
                }
            }
        }
        auto padding = value.value_or(""sv);
        return padding.size() >= settings.minimum && padding.size() <= settings.maximum &&
            std::ranges::all_of(padding, [](char c) {
                return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z');
            });
    }

    struct Route {
        Kind kind;
        std::string_view key;
        std::uint64_t sequence{};
    };
    [[nodiscard]] auto classify(nx_channel_format const& f, nx_http_message const& m) noexcept -> std::optional<Route> {
        auto path = view(m.target);
        path = path.substr(0, path.find('?'));
        auto const& settings = policy(f);
        if (!path.starts_with(settings.upload_path)) return {};
        path.remove_prefix(settings.upload_path.size());
        auto mode = settings.mode;
        auto method = view(m.method);
        if (path.empty()) {
            if (method != "POST" || m.version == 1 || (mode != Mode::automatic && mode != Mode::duplex)) return {};
            return Route{Kind::duplex, {}};
        }
        if (mode == Mode::duplex) return {};
        auto key = path.substr(0, key_size);
        if (!valid_id(key)) return {};
        path.remove_prefix(key_size);
        if (method == "GET") {
            if (!path.empty() || m.length || !m.remote_end) return {};
            return Route{Kind::download, key};
        }
        if (method != "POST") return {};
        if (path.empty()) {
            if (m.version == 1 || mode == Mode::packet) return {};
            return Route{Kind::upload, key};
        }
        if (mode == Mode::split || !path.starts_with('/') || (!m.has_length && m.version == 1) ||
            (m.has_length && (!m.length || m.length > settings.max_body))) return {};
        path.remove_prefix(1);
        if (path.empty() || path.size() > 20 || (path.size() > 1 && path.front() == '0')) return {};
        std::uint64_t sequence = 0;
        auto end = path.data() + path.size();
        auto result = std::from_chars(path.data(), end, sequence);
        if (result.ec != std::errc{} || result.ptr != end || sequence == last) return {};
        return Route{Kind::packet, key, sequence};
    }

    [[nodiscard]] auto inspect(nx_channel_format const* f, nx_http_message const* m, nx_channel_incoming* out)
        noexcept -> int {
        if (!f || !m || !out || !valid(*f) || f->version != m->version || (m->count && !m->headers) ||
            !safe(m->method) || !safe(m->target) || !safe(m->authority) || !std::in_range<std::size_t>(m->length) ||
            (m->version == 1 && !m->authority.size) ||
            (f->authority.size && !ascii_equal(hostname(view(f->authority)), hostname(view(m->authority)))) ||
            !valid_padding(*f, *m)) return -1;
        auto route = classify(*f, *m);
        if (!route) return -1;
        *out = {.key_size = route->key.size(), .sequence = route->sequence, .length = static_cast<std::size_t>(m->length),
                .kind = static_cast<std::uint8_t>(route->kind), .has_length = m->has_length, .close = m->close};
        std::ranges::copy(route->key, out->key);
        return NX_READY;
    }

    // Measure and render in the same order. Only the request target, dynamic
    // padding and decimal lengths need storage beyond borrowed field views.
    class Builder {
        nx_channel_message& out_;
    public:
        explicit Builder(nx_channel_message& output) : out_(output) {
            out_.message = {.headers = out_.fields};
            out_.used = 0;
        }
        [[nodiscard]] auto reserve(this Builder& self, std::size_t size) noexcept -> bool {
            self.out_.used = size;
            return self.out_.storage && self.out_.capacity >= size;
        }
        auto add(this Builder& self, std::string_view name, std::string_view value) noexcept -> void {
            self.out_.fields[self.out_.message.count++] = {text(name), text(value)};
        }
    };
    [[nodiscard]] auto pad_size(nx_channel_format const& f, std::uint64_t entropy) noexcept -> std::size_t {
        auto const& p = policy(f);
        return p.minimum + entropy % (p.maximum - p.minimum + 1u);
    }

    // Standalone fields borrow immutable padding through synchronous HTTP
    // submission. Query and Referer padding must be contiguous with the URL.
    [[nodiscard]] auto padding_field(nx_channel_format const& f, std::uint64_t entropy) noexcept -> std::string_view {
        static constexpr auto padding = [] {
            std::array<char, Policy::max_padding> result;
            result.fill('X');
            return result;
        }();
        return {padding.data(), pad_size(f, entropy)};
    }

    [[nodiscard]] auto request(nx_channel_format const* f, nx_channel_request const* q,
                               nx_channel_message* out) noexcept -> int {
        if (!f || !q || !out || !valid(*f) || q->kind > NX_CHANNEL_PACKET ||
            (q->kind && !valid_id(view(q->key)))) return -1;
        auto const& settings = policy(*f);
        auto kind = static_cast<Kind>(q->kind);
        std::array<char, 20> digits;
        std::string_view sequence;
        if (kind == Kind::packet) {
            if (q->sequence == last || !q->bytes || q->bytes > settings.max_body) return -1;
            auto end = std::to_chars(digits.data(), digits.data() + digits.size(), q->sequence).ptr;
            sequence = {digits.data(), end};
        }
        auto target = std::string_view(kind == Kind::download && !settings.download_path.empty() ?
                                       settings.download_path : settings.upload_path);
        auto base = target.size() + (q->kind ? key_size : 0) + (sequence.empty() ? 0 : sequence.size() + 1);
        auto header = settings.placement == Placement::header;
        auto referer = settings.placement == Placement::referer;
        auto pad = header ? 0 : pad_size(*f, q->entropy);
        auto scheme = f->secure ? "https"sv : "http"sv;
        auto extra = referer ? scheme.size() + 3 + f->authority.size : 0;
        auto needed = header ? (q->kind ? base : 0) : extra + base + marker.size() + pad;
        std::array<char, 20> body_digits;
        std::string_view length;
        if (kind == Kind::packet) {
            auto end = std::to_chars(body_digits.data(), body_digits.data() + body_digits.size(), q->bytes).ptr;
            length = {body_digits.data(), end};
            needed += length.size();
        }
        Builder builder(*out);
        if (!builder.reserve(needed)) return out->storage ? -1 : NX_READY;
        auto dest = out->storage;
        auto append = [&](std::string_view s) { dest = std::ranges::copy(s, dest).out; };
        if (referer) {
            append(scheme);
            append("://");
            append(view(f->authority));
        }
        // The Referer contains the complete request target before its
        // padding query. Both views can reference that single copy.
        if (!header || q->kind) {
            auto start = dest;
            append(target);
            if (q->kind) append(view(q->key));
            if (!sequence.empty()) { *dest++ = '/'; append(sequence); }
            target = {start, dest};
        }
        if (header) builder.add(settings.field, padding_field(*f, q->entropy));
        else {
            append(marker);
            dest = std::fill_n(dest, pad, 'X');
            if (referer) builder.add("referer", {out->storage, dest});
            else target = {out->storage, dest};
        }
        auto& m = out->message;
        m.method = text(kind == Kind::download ? "GET"sv : "POST"sv);
        m.target = text(target);
        m.authority = f->authority;
        m.scheme = text(scheme);
        m.version = f->version;
        m.secure = f->secure;
        m.close = kind == Kind::download && f->version == 1;
        if (!settings.no_grpc && (kind == Kind::duplex || kind == Kind::upload))
            builder.add("content-type", "application/grpc");
        if (kind == Kind::packet) {
            m.has_length = true;
            m.length = q->bytes;
            auto field = dest;
            append(length);
            builder.add("content-length", {field, dest});
        }
        return NX_READY;
    }

    [[nodiscard]] auto reply(nx_channel_format const* f, unsigned status, int body, int close,
                             std::uint64_t entropy, nx_channel_message* out) noexcept -> int {
        if (!f || !out || !valid(*f) || (status != 200 && status != 400 && status != 409 && status != 503)) return -1;
        Builder builder(*out);
        if (!out->storage) return NX_READY;
        out->message.version = f->version;
        out->message.status = static_cast<std::uint16_t>(status);
        out->message.close = bool(close);
        builder.add("x-padding", padding_field(*f, entropy));
        if (body) {
            builder.add("content-type", "text/event-stream");
            builder.add("x-accel-buffering", "no");
            builder.add("cache-control", "no-store");
        }
        return NX_READY;
    }
}

export namespace nexus::xhttp::channel {
    inline constexpr nx_http_channel_v2 api{
            NX_HTTP_CHANNEL_ABI, sizeof(nx_http_channel_v2),
            prepare, [](void* p) { delete static_cast<Policy*>(p); },
            session, request, reply, inspect, attach, admit, consume, progress, next_open, begin_post, post_reply,
            [](void const* policy, std::uint16_t concurrency) noexcept -> void* {
                if (!policy || !concurrency) return nullptr;
                auto limits = static_cast<Policy const*>(policy)->pool;
                limits.concurrency = std::min(limits.concurrency, concurrency);
                return new Pool(limits);
            },
            [](void* p) { delete static_cast<Pool*>(p); },
            [](void* p, std::uint64_t now, std::uint64_t ready, nx_channel_ticket* ticket, int* created) {
                if (!p || !ticket || !created) return -1;
                return static_cast<Pool*>(p)->acquire(now, ready, *ticket, *created);
            },
            [](void* p, nx_channel_ticket ticket, std::uint64_t now) {
                return p ? static_cast<Pool*>(p)->status(ticket, now) : 0u;
            },
            [](void* p, nx_channel_ticket ticket, std::uint64_t now, unsigned action) {
                return p ? static_cast<Pool*>(p)->update(ticket, now, action) : -1;
            }
    };
}
