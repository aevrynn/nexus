module;
#include <nexus/protocol_control_http.h>
export module plugin.ssmapi;
import std;
import plugin.sdk.bytes;

namespace ssmapi {
    using Request = nx_control_http_request;
    using Text = std::string_view;
    using Count = std::uint64_t;

    auto view(Text text) noexcept -> nx_option_text { return {text.data(), text.size()}; }
    auto text(nx_option_text field) noexcept -> Text {
        return field.size ? Text{field.data, field.size} : Text{};
    }

    auto valid_name(Text name) noexcept -> bool {
        return !name.empty() && name.size() <= 255 && std::ranges::all_of(name, [](unsigned char c) {
            return c >= 0x21 && c <= 0x7e && c != '/';
        });
    }

    // Decode the suffix once and keep '+' literal. A slash is invalid
    // even when it arrived percent-encoded.
    auto path_name(Text segment, std::span<char, 255> storage) noexcept -> Text {
        if (!segment.contains('%')) return valid_name(segment) ? segment : Text{};
        std::size_t n = 0;
        while (!segment.empty()) {
            if (n == storage.size()) return {};
            auto c = segment.front();
            segment.remove_prefix(1);
            if (c == '%') {
                if (segment.size() < 2) return {};
                unsigned char value{};
                auto end = segment.data() + 2;
                auto parsed = std::from_chars(segment.data(), end, value, 16);
                if (parsed.ec != std::errc{} || parsed.ptr != end) return {};
                c = static_cast<char>(value);
                segment.remove_prefix(2);
            }
            storage[n++] = c;
        }
        Text name{storage.data(), n};
        return valid_name(name) ? name : Text{};
    }

    auto reply(Request const& request, std::uint32_t status, Text json) noexcept -> int {
        return request.reply(request.context, status, view(json)) == 0 ? NX_READY : -1;
    }

    auto failure(Request const& request) noexcept -> int {
        return reply(request, 500, R"({"error":"user directory unavailable"})");
    }

    auto missing(Request const& request) noexcept -> int {
        return reply(request, 404, R"({"error":"user not found"})");
    }

    auto too_large(Request const& request) noexcept -> int {
        return reply(request, 500, R"({"error":"reply too large"})");
    }

    auto number(std::string& out, Text label, Count value) -> void {
        char digits[std::numeric_limits<Count>::digits10 + 1];
        auto end = std::to_chars(digits, digits + sizeof(digits), value).ptr;
        out.append(label).append(digits, static_cast<std::size_t>(end - digits));
    }

    auto traffic(std::string& out, auto const& row) -> void {
        number(out, R"(,"uplinkBytes":)", row.up_bytes);
        number(out, R"(,"downlinkBytes":)", row.down_bytes);
        number(out, R"(,"uplinkPackets":)", row.up_packets);
        number(out, R"(,"downlinkPackets":)", row.down_packets);
    }

    auto sessions(std::string& out, auto const& row) -> void {
        number(out, R"(,"tcpSessions":)", row.tcp_sessions);
        number(out, R"(,"udpSessions":)", row.udp_sessions);
    }

    auto add(Count& total, Count amount) noexcept -> void {
        constexpr auto limit = std::numeric_limits<Count>::max();
        total += std::min(amount, limit - total);
    }

    struct Totals {
        Count up_bytes{}, down_bytes{}, up_packets{}, down_packets{}, tcp_sessions{}, udp_sessions{};

        auto include(this Totals& self, nx_user_snapshot const& user) noexcept -> void {
            add(self.up_bytes, user.up_bytes);
            add(self.down_bytes, user.down_bytes);
            add(self.up_packets, user.up_packets);
            add(self.down_packets, user.down_packets);
            add(self.tcp_sessions, user.tcp_sessions);
            add(self.udp_sessions, user.udp_sessions);
        }
    };

    struct Listing {
        Text selected;
        bool stats;
        std::size_t limit;
        std::string json;
        Totals totals;
        Count count{};
        bool failed{};

        auto append(this Listing& self, nx_user_snapshot const& user) -> int {
            if (!user.name.data || user.name.size > 255 || (user.enabled != 0 && user.enabled != 1)) return -1;
            auto name = text(user.name);
            if (!valid_name(name) || (!self.selected.empty() && (self.count || name != self.selected))) return -1;
            auto& out = self.json;
            if (self.count++) out += ',';
            out += R"({"username":")";
            // Printable ASCII is already validated. Only these two
            // characters need escaping in a JSON string.
            for (char c : name) {
                if (c == '"' || c == '\\') out += '\\';
                out += c;
            }
            out += user.enabled ? R"(","enabled":true)" : R"(","enabled":false)";
            traffic(out, user);
            number(out, R"(,"byteQuota":)", user.byte_quota);
            sessions(out, user);
            out += '}';
            if (self.limit && out.size() > self.limit) return -1;
            if (self.stats) self.totals.include(user);
            return 0;
        }

        static auto visit(void* context, nx_user_snapshot const* user) noexcept -> int {
            if (!context) return -1;
            auto& self = *static_cast<Listing*>(context);
            try { self.failed = self.failed || !user || self.append(*user) != 0; }
            catch (...) { self.failed = true; }
            return self.failed ? -1 : 0;
        }
    };

    auto render(Request const& request, Text selected, bool stats = false, bool clear = false) -> int {
        Listing listing{.selected = selected, .stats = stats, .limit = request.max_reply_bytes};
        auto& out = listing.json;
        out.reserve(256 + selected.size());
        if (selected.empty()) out += R"({"users":[)";
        auto const& users = *request.users;
        int result = users.scan(users.context, view(selected), clear, &listing, Listing::visit);
        if (listing.limit && out.size() > listing.limit) return too_large(request);
        if (listing.failed) return failure(request);
        if (result == NX_USER_NOT_FOUND && !selected.empty()) return missing(request);
        if (result || (!selected.empty() && listing.count != 1)) return failure(request);
        if (selected.empty()) {
            out += ']';
            // Totals follow the array to keep one pass and one JSON buffer.
            if (stats) {
                number(out, R"(,"userCount":)", listing.count);
                traffic(out, listing.totals);
                sessions(out, listing.totals);
            }
            out += '}';
        }
        if (listing.limit && out.size() > listing.limit) return too_large(request);
        return reply(request, 200, out);
    }

    auto upsert(Request const& request, Text selected) -> int {
        std::array<std::uint8_t, 255> username;
        std::array<std::uint8_t, 44> encoded;
        std::array<std::uint8_t, 32> key;
        nexus::bytes::Wipe wipe_text{encoded}, wipe_key{key};
        nx_service_scalar fields[]{
            {.name = view("username"), .kind = NX_OPTION_STRING, .text = {username.data(), username.size()}},
            {.name = view("uPSK"), .kind = NX_OPTION_STRING, .text = {encoded.data(), encoded.size()}},
            {.name = view("enabled"), .kind = NX_OPTION_BOOL},
            {.name = view("byteQuota"), .kind = NX_OPTION_UINT}
        };
        if (!request.body.size || request.json(request.body, fields, std::size(fields)) ||
            !nx_buffer_valid(&fields[0].text) || !nx_buffer_valid(&fields[1].text))
            return reply(request, 400, R"({"error":"invalid JSON body"})");
        auto field = [](nx_buffer const& value) noexcept -> Text {
            return {reinterpret_cast<char const*>(nx_buffer_data(&value)), value.length};
        };
        auto name = fields[0].present ? field(fields[0].text) : selected;
        if (!valid_name(name) || (!selected.empty() && selected != name))
            return reply(request, 400, R"({"error":"invalid username"})");
        auto secret = field(fields[1].text);
        auto raw = std::span(key).first(secret.size() == 24 ? 16u : 32u);
        if (!fields[1].present || !nexus::bytes::decode_base64_exact(secret, raw))
            return reply(request, 400, R"({"error":"invalid user credential"})");
        bool enabled = !fields[2].present || fields[2].number != 0;
        auto quota = fields[3].present ? fields[3].unsigned_number : 0;
        auto const& users = *request.users;
        auto mode = selected.empty() ? NX_USER_CREATE : NX_USER_UPDATE;
        // A key-only rotation must preserve an existing disable or quota.
        if (!selected.empty()) {
            if (!fields[2].present) mode |= NX_USER_KEEP_ENABLED;
            if (!fields[3].present) mode |= NX_USER_KEEP_QUOTA;
        }
        auto result = users.upsert(users.context, view(name), raw.data(), raw.size(), enabled, quota, mode);
        if (result == NX_USER_EXISTS) return reply(request, 400, R"({"error":"user already exists"})");
        if (result == NX_USER_NOT_FOUND) return missing(request);
        if (result) return failure(request);
        return reply(request, selected.empty() ? 201 : 204, {});
    }

    auto route(Request const& request) -> int {
        auto method = text(request.method);
        auto path = text(request.path);
        auto query = text(request.query);
        if ((method == "GET" || method == "DELETE") && request.body.size)
            return reply(request, 400, R"({"error":"unexpected request body"})");
        if (method == "GET" && path == "/stats") {
            bool clear = query == "clear=true" || query == "clear=1";
            if (!query.empty() && !clear && query != "clear=false" && query != "clear=0")
                return reply(request, 400, R"({"error":"invalid stats query"})");
            return render(request, {}, true, clear);
        }
        if (!query.empty()) return reply(request, 400, R"({"error":"unexpected query"})");
        if (method == "GET" && path == "/")
            return reply(request, 200, R"({"server":"nexus","apiVersion":"v1"})");
        if (path == "/users") {
            if (method == "GET") return render(request, {});
            if (method == "POST") return upsert(request, {});
        }
        constexpr Text prefix = "/users/";
        if (path.starts_with(prefix) && path.size() > prefix.size()) {
            std::array<char, 255> storage;
            auto name = path_name(path.substr(prefix.size()), storage);
            if (name.empty()) return reply(request, 400, R"({"error":"invalid username"})");
            if (method == "GET") return render(request, name);
            if (method == "PUT") return upsert(request, name);
            if (method == "DELETE") {
                auto const& users = *request.users;
                auto result = users.remove(users.context, view(name));
                if (result == NX_USER_NOT_FOUND) return missing(request);
                if (result) return failure(request);
                return reply(request, 204, {});
            }
        }
        return reply(request, 404, R"({"error":"not found"})");
    }

    auto dispatch(void const*, Request const* request) noexcept -> int {
        if (!nx_control_http_request_valid(request) || !nx_listener_users_valid(request->users) ||
            !request->method.data || !request->path.data || (request->query.size && !request->query.data) ||
            (request->body.size && !request->body.data)) return -1;
        try { return route(*request); }
        catch (...) { return failure(*request); }
    }

    constexpr nx_control_http_v1 handler{
        .version = NX_CONTROL_HTTP_ABI, .size = sizeof(nx_control_http_v1),
        .flags = NX_CONTROL_HTTP_USERS, .dispatch = dispatch
    };
    constexpr nx_extension extension{NX_CONTROL_HTTP_EXTENSION, &handler};
    constexpr nx_protocol_v4 descriptor{
        .version = NX_PROTOCOL_ABI, .size = sizeof(nx_protocol_v4), .capabilities = NX_SERVICE,
        .extensions = &extension, .extension_count = 1, .name = "ssmapi"
    };
}

NX_PLUGIN_ENTRY(ssmapi) { return &ssmapi::descriptor; }
