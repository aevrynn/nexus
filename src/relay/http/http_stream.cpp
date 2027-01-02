module;
#include "../../../include/nexus/protocol_http.h"
#include "../../../include/nexus/protocol_http_datagram.h"
module relay;
import std;
import :http_buffers;
import config;
import relay.plugin;
import relay.plugin_options;
import relay.module_loader;
import crypto;
import boringssl;
import encoding.base64;
import http.connect;
import http.header;
import http2.headers;
import rulefile;
import socks5;
import :http_stream;

namespace relay::http_stream {
    namespace {
        auto bytes(std::string_view value) noexcept -> std::span<std::uint8_t const> {
            return {reinterpret_cast<std::uint8_t const*>(value.data()), value.size()};
        }

        auto wipe(std::string& value) noexcept -> void {
            crypto::cleanse({reinterpret_cast<std::uint8_t*>(value.data()), value.size()});
        }

        struct Secret {
            std::string& value;
            ~Secret() { wipe(value); }
        };

        auto credentials(std::string_view name, std::string_view password) -> std::string {
            std::string pair;
            pair.reserve(name.size() + password.size() + 1);
            pair.append(name).push_back(':');
            pair.append(password);
            return pair;
        }

        auto status_code(std::string_view field) noexcept -> std::uint16_t {
            if (field.size() != 3) return 0;
            std::uint16_t status = 0;
            auto [end, error] = std::from_chars(field.data(), field.data() + field.size(), status);
            return error == std::errc{} && end == field.data() + field.size() ? status : 0;
        }

        auto valid(nx_http_text value) noexcept -> bool { return !value.size || value.data; }

        auto valid_output(nx_http_output const& out, nx_http_plan const& plan) noexcept -> bool {
            auto const& m = out.message;
            if (!valid(out.principal) || !valid(out.destination) || !valid(m.body) ||
                !valid(out.reason) || (out.reason.size && !http::valid_header_field_value(view(out.reason))) ||
                !valid(m.method) || !valid(m.authority) || !valid(m.protocol) || !valid(m.scheme) || !valid(m.target) ||
                (m.status && (m.status < 100 || m.status > 599)) ||
                m.count > plan.fields || (m.count && !m.headers)) return false;
            for (auto const& field : std::span(m.headers, m.count)) {
                if (!field.name.size || !field.name.data || !valid(field.value) ||
                    !std::ranges::all_of(view(field.name), http::header_token) ||
                    !http::valid_header_field_value(view(field.value))) return false;
            }
            return true;
        }
    }

    Profile::Tag::~Tag() { crypto::cleanse(bytes); }

    auto Profile::tag(this Profile const& self, std::span<std::uint8_t const> input) noexcept -> std::optional<Tag> {
        std::optional<Tag> digest(std::in_place);
        unsigned size = 0;
        if (!boringssl::HMAC(boringssl::EVP_sha256(), self.key_.data(), self.key_.size(), input.data(), input.size(),
                             digest->bytes.data(), &size) || size != digest->bytes.size()) {
            boringssl::ERR_clear_error();
            return {};
        }
        return digest;
    }

    auto Profile::bucket(this Profile const& self, Tag const& tag) noexcept -> std::size_t {
        std::size_t hash;
        std::memcpy(&hash, tag.bytes.data(), sizeof(hash));
        return hash & (self.buckets_.size() - 1);
    }

    Profile::~Profile() {
        if (instance_) api_->release(instance_);
        wipe(authorization_);
        crypto::cleanse(key_);
    }

    auto Profile::verify(this Profile const& self, std::string_view value) noexcept -> std::optional<std::string_view> {
        value = http::trim_header_ows(value);
        if (self.users_.empty() || value.size() < 6 || !header_ci_equal(value.substr(0, 6), "basic ")) return {};
        auto token = http::trim_header_ows(value.substr(6));
        if (token.empty() || token.size() > 1024) return {};
        struct Decoded {
            std::array<std::uint8_t, 768> data;
            ~Decoded() { crypto::cleanse(data); }
        } raw;
        auto size = encoding::decode_base64_strict(token, std::span(raw.data));
        if (!size) return {};
        auto candidate = self.tag(std::span(raw.data).first(*size));
        if (!candidate) return {};
        auto pos = self.bucket(*candidate);
        while (auto slot = self.buckets_[pos]) {
            auto const& user = self.users_[slot - 1];
            if (crypto::constant_time_equal(user.tag.bytes, candidate->bytes)) return user.name;
            pos = (pos + 1) & (self.buckets_.size() - 1);
        }
        return {};
    }

    auto Profile::bind(this Profile& self, config::PluginSpec const& spec, std::uint32_t role,
                       std::uint32_t versions, std::size_t native_bytes) -> std::expected<void, std::string> {
        auto descriptor = plugin_descriptor(spec.library, spec.protocol, role);
        if (!descriptor) return std::unexpected(std::move(descriptor.error()));
        auto* api = nx_protocol_http_stream(*descriptor);
        if (!nx_http_stream_valid(api, role)) return std::unexpected("invalid HTTP stream plugin ABI");
        if (spec.host || (!spec.structured_options && !spec.options.empty()))
            return std::unexpected("HTTP stream plugins require structured options and an HTTP carrier");
        plugin::Options options;
        if (auto parsed = options.assign(spec); !parsed) return std::unexpected(std::move(parsed.error()));
        nx_http_basic basic{.authorization = text(self.authorization_)};
        if (self.authenticating()) {
            basic.context = &self;
            basic.verify = [](void const* context, nx_http_text value) noexcept -> nx_http_text {
                auto user = static_cast<Profile const*>(context)->verify(view(value));
                return user ? text(*user) : nx_http_text{};
            };
        }
        nx_http_config config{NX_HTTP_STREAM_ABI, sizeof(nx_http_config), role, versions, options.get(), basic, native_bytes};
        self.api_ = api;
        if (api->prepare(plugin::host_services(), &config, &self.plan, &self.instance_) != NX_READY || !self.instance_) {
            auto error = options.error();
            if (error.empty()) return std::unexpected("HTTP stream plugin rejected configuration");
            return std::unexpected("invalid HTTP stream option " + error);
        }
        auto const& p = self.plan;
        if (!p.handshake_ms || !p.io_ms || !p.close_ms || !p.reused_open_ms || !p.pool_idle_ms ||
            p.pool_idle_ms > 86400000 || p.expansion >= 1024 * 1024 ||
            bool(p.frame_overhead) != bool(p.frame_bytes) || p.frame_overhead > p.expansion ||
            p.fields > http::max_header_bytes || p.bytes > http::max_header_bytes ||
            p.h1_prefix_bytes > http::max_header_bytes || (p.h1_prefix_bytes && !(versions & NX_HTTP_H2)) ||
            (role == NX_OUTBOUND && (p.h1_prefix_bytes || p.h3_datagrams)) ||
            (p.h3_datagrams && !(versions & NX_HTTP_H3)) || (role == NX_INBOUND && p.connection_window) ||
            p.stream_window > p.connection_window || p.connection_window > 64 * 1024 * 1024 ||
            (p.connection_window && (p.stream_window < 65536 ||
                                     ((versions & NX_HTTP_H3) && p.connection_window + 65536 > native_bytes))))
            return std::unexpected("invalid HTTP stream policy");
        return {};
    }

    [[gnu::cold]] static auto load_http_datagrams(std::string const& library, std::uint32_t role)
        -> std::expected<nx_http_datagram_v1 const*, std::string> {
        auto loaded = relay::plugin_descriptor(library, {}, role | NX_DATAGRAMS);
        if (!loaded) return std::unexpected(std::move(loaded.error()));
        auto* api = nx_protocol_http_datagram(*loaded);
        if (!nx_http_datagram_valid(api)) return std::unexpected("missing HTTP datagram role");
        return api;
    }

    auto Profile::client(config::TcpProxyOutbound const& cfg) -> std::expected<std::unique_ptr<Profile>, std::string> {
        auto profile = std::make_unique<Profile>();
        if (cfg.udp && !cfg.plugin && cfg.http_version == config::HttpProxyVersion::h3) {
            if (cfg.datagram_library.empty()) return std::unexpected("missing HTTP proxy datagram-library");
            auto api = load_http_datagrams(cfg.datagram_library, NX_OUTBOUND);
            if (!api) return std::unexpected(std::move(api.error()));
            profile->datagrams = *api;
        }
        if (!cfg.username.empty()) {
            auto password = rulefile::read_password_file(cfg.password_file);
            if (!password) return std::unexpected("HTTP proxy password-file: " + password.error());
            Secret clean_password{*password};
            auto pair = credentials(cfg.username, *password);
            Secret clean_pair{pair};
            auto encoded = encoding::encode_base64(bytes(pair));
            Secret clean_token{encoded};
            profile->authorization_.reserve(6 + encoded.size());
            profile->authorization_.append("Basic ").append(encoded);
        }
        if (cfg.plugin) {
            if (cfg.udp || (cfg.http_version != config::HttpProxyVersion::h2 && cfg.http_version != config::HttpProxyVersion::h3))
                return std::unexpected("HTTP stream plugins require an H2 or H3 byte stream");
            auto version = cfg.http_version == config::HttpProxyVersion::h2 ? NX_HTTP_H2 : NX_HTTP_H3;
            auto bound = profile->bind(*cfg.plugin, NX_OUTBOUND, version, cfg.native_bytes);
            if (!bound) return std::unexpected(std::move(bound.error()));
        }
        return profile;
    }

    auto Profile::server(config::HttpInbound const& cfg, std::optional<Credentials> const& creds)
        -> std::expected<std::unique_ptr<Profile>, std::string> {
        auto profile = std::make_unique<Profile>();
        if (!cfg.datagram_library.empty()) {
            if (!cfg.http3 || cfg.plugin) return std::unexpected("HTTP inbound datagram-library requires HTTP/3 CONNECT");
            auto api = load_http_datagrams(cfg.datagram_library, NX_INBOUND);
            if (!api) return std::unexpected(std::move(api.error()));
            profile->datagrams = *api;
        }
        auto count = cfg.users.size() + creds.has_value();
        if (count) {
            if (!crypto::random_bytes(profile->key_)) return std::unexpected("cannot initialize HTTP credentials");
            profile->buckets_.resize(std::bit_ceil(count * 2));
            profile->users_.reserve(count);
            auto add = [&](std::string_view name, std::string_view login, std::string_view password) {
                auto pair = credentials(login, password);
                Secret clean{pair};
                auto hash = profile->tag(bytes(pair));
                if (!hash) return false;
                auto slot = profile->bucket(*hash);
                while (auto id = profile->buckets_[slot]) {
                    if (crypto::constant_time_equal(profile->users_[id - 1].tag.bytes, hash->bytes)) return false;
                    slot = (slot + 1) & (profile->buckets_.size() - 1);
                }
                profile->users_.emplace_back(std::string(name), *hash);
                profile->buckets_[slot] = profile->users_.size();
                return true;
            };
            if (creds) {
                std::string_view user{reinterpret_cast<char const*>(creds->username.data()), creds->username_size};
                std::string_view pass{reinterpret_cast<char const*>(creds->password.data()), creds->password_size};
                if (!add(user, user, pass)) return std::unexpected("invalid HTTP credentials");
            }
            for (auto const& user : cfg.users) {
                auto password = rulefile::read_password_file(user.password_file);
                if (!password) return std::unexpected("HTTP user password-file: " + password.error());
                Secret clean{*password};
                if (!add(user.name, user.username, *password)) return std::unexpected("invalid or duplicate HTTP credentials");
            }
        }
        if (cfg.plugin) {
            if (!cfg.has_tls) return std::unexpected("HTTP stream plugin requires an HTTPS byte stream");
            auto versions = (cfg.http2 ? NX_HTTP_H2 : 0u) | (cfg.http3 ? NX_HTTP_H3 : 0u);
            auto bound = profile->bind(*cfg.plugin, NX_INBOUND, versions, cfg.native_bytes);
            if (!bound) return std::unexpected(std::move(bound.error()));
        }
        return profile;
    }

    auto Profile::retry(this Profile const& self, Attempt const& state) noexcept -> Retry {
        if (self.api_) return static_cast<Retry>(self.api_->retry(self.instance_, &state));
        if (state.expired) return Retry::expired;
        if (state.canceled || state.retry || !state.reused || (state.usable && !state.open_timeout)) return Retry::stop;
        return !state.usable || state.leases <= 1 ? Retry::retire : Retry::skip;
    }

    auto parse_connect_authority(std::string_view authority) -> std::optional<socks5::Request> {
        if (authority.empty() || authority.size() > 300) return {};
        auto parsed = http::parse_destination_authority(authority);
        if (parsed.status != http::ConnectStatus::accepted || !parsed.port) return {};
        socks5::Request req{};
        req.status = socks5::Status::accepted;
        req.port = parsed.port;
        if (parsed.kind == http::HostKind::domain) {
            if (parsed.host.size() > 255) return {};
            req.address_type = 3;
            req.address_length = static_cast<std::uint8_t>(parsed.host.size());
            std::ranges::copy(parsed.host, req.address.begin());
        } else {
            req.address_type = parsed.kind == http::HostKind::ipv4 ? 1 : 4;
            req.address_length = parsed.kind == http::HostKind::ipv4 ? 4 : 16;
            std::copy_n(parsed.address.begin(), req.address_length, req.address.begin());
        }
        return req;
    }

    Input::Input(std::span<http2::Header const> headers, std::uint8_t version, bool remote_end, unsigned status)
        : fields(static_cast<std::size_t>(headers.end() - std::ranges::find_if(headers, [](auto const& h) {
            return !h.name.starts_with(':');
        }))) {
        message.version = version;
        message.secure = true;
        message.remote_end = remote_end;
        message.status = static_cast<std::uint16_t>(status);
        message.headers = fields.data();
        for (auto const& header : headers) {
            auto const& name = header.name;
            auto value = text(header.value);
            if (name == ":method") message.method = value;
            else if (name == ":authority") message.authority = value;
            else if (name == ":scheme") message.scheme = value;
            else if (name == ":protocol") message.protocol = value;
            else if (name == ":path") message.target = value;
            else if (name == ":status") {
                if (!status) message.status = status_code(header.value);
            } else if (!name.starts_with(':')) {
                if (header_ci_equal(name, "content-length")) {
                    auto number = http::trim_header_ows(header.value);
                    auto [end, ec] = std::from_chars(number.data(), number.data() + number.size(), message.length);
                    message.has_length = ec == std::errc{} && end == number.data() + number.size();
                }
                fields.data()[message.count++] = {text(name), value};
            }
        }
    }

    Input::Input(std::string_view request)
        : fields(std::min(http::max_header_fields, static_cast<std::size_t>(std::ranges::count(request, '\n')))) {
        message.version = 1;
        message.secure = true;
        message.headers = fields.data();
        auto header = http::inspect_header(request);
        auto first = header.first.empty() ? request : header.first;
        auto split = first.find(' ');
        message.method = text(first.substr(0, split));
        if (split != first.npos) {
            first.remove_prefix(split + 1);
            message.target = text(first.substr(0, first.find(' ')));
        }
        http::HeaderFieldCursor cursor(header.field_lines);
        for (;;) {
            auto part = cursor.next();
            if (part.status != http::HeaderFieldStatus::field) break;
            auto name = part.field.name, value = part.field.value;
            if (header_ci_equal(name, "host")) message.authority = text(value);
            fields.data()[message.count++] = {text(name), text(value)};
        }
    }

    auto Input::field(this Input const& self, std::string_view name) noexcept -> std::string_view {
        std::optional<std::string_view> result;
        for (auto const& field : std::span(self.message.headers, self.message.count)) {
            if (!header_ci_equal(view(field.name), name)) continue;
            if (result) return {};
            result = view(field.value);
        }
        return result.value_or(std::string_view{});
    }

    auto Output::response(this Output& self, std::uint16_t code, std::string_view challenge) noexcept -> void {
        self.data = {};
        auto& m = self.data.message;
        m.status = code;
        m.has_length = code != 200;
        if (!challenge.empty()) {
            self.fields.data()[0] = {text("proxy-authenticate"), text(challenge)};
            m.headers = self.fields.data();
            m.count = 1;
        }
    }

    auto Channel::start(this Channel& self, Profile const& profile, Message const& message, Output& out) -> Action {
        self.profile_ = &profile;
        return self.next(Event::start, out, false, &message);
    }

    auto Channel::next(this Channel& self, Event event, Output& out, bool ordered, Message const* message) -> Action {
        auto const& profile = *self.profile_;
        out.data = {.fields = out.fields.data(), .storage = out.storage.data()};
        auto action = static_cast<Action>(profile.api_->step(profile.instance_, &self.session_, std::to_underlying(event),
                                                            ordered, message, &out.data));
        if (!valid_output(out.data, profile.plan)) return Action::abort;
        if (out.data.filter) {
            if (!profile.api_->encode || (action != Action::reply && action != Action::relay)) return Action::abort;
            self.write_filter_ = self.read_filter_ = true;
        }
        return action;
    }

    auto Channel::request(this Channel& self, Profile const& profile, std::uint8_t version,
                          std::string_view authority, Output& out) -> bool {
        Message request{.authority = text(authority), .version = version, .secure = true};
        if (profile.api_) {
            if (self.start(profile, request, out) != Action::request) return false;
            auto const& m = out.data.message;
            return m.method.size && m.authority.size && !m.status && !m.body.size;
        }
        request.method = text("CONNECT");
        if (!profile.authorization_.empty()) {
            out.fields.data()[0] = {text("proxy-authorization"), text(profile.authorization_)};
            request.headers = out.fields.data();
            request.count = 1;
        }
        out.data.message = request;
        return true;
    }

    auto Channel::response(this Channel& self, std::span<http2::Header const> headers,
                           std::uint8_t version, bool remote_end, Output& out, unsigned status) -> bool {
        if (!self.profile_ && status) return status == 200;
        Input input(headers, version, remote_end, status);
        if (!self.profile_) return input.message.status == 200;
        return self.next(Event::response, out, false, &input.message) == Action::relay;
    }

    auto Channel::encode(this Channel& self, std::span<std::uint8_t const> input, WriteBuffer& output) -> bool {
        auto const& plan = self.profile_->plan;
        std::size_t growth = plan.expansion;
        if (plan.frame_bytes) {
            auto frames = 1 + (input.size() - 1) / plan.frame_bytes;
            if (frames <= growth / plan.frame_overhead) growth = frames * plan.frame_overhead;
        }
        if (input.size() > std::numeric_limits<std::size_t>::max() - growth) return false;
        auto capacity = input.size() + growth;
        output.reserve(capacity);
        nx_io io{input.data(), input.size(), 0, output.data(), capacity, 0};
        auto result = self.profile_->api_->encode(self.profile_->instance_, &self.session_, &io);
        if ((result != NX_READY && result != NX_HTTP_PASSTHROUGH) || io.consumed != input.size() ||
            !io.produced || io.produced > capacity) return false;
        output.commit(io.produced);
        self.write_filter_ = result != NX_HTTP_PASSTHROUGH;
        return true;
    }

    auto Channel::filtered(this Channel& self, std::span<std::uint8_t const> input,
                           std::span<std::uint8_t> output) noexcept -> std::optional<Decoded> {
        nx_io io{input.data(), input.size(), 0, output.data(), output.size(), 0};
        auto result = self.profile_->api_->decode(self.profile_->instance_, &self.session_, &io, false);
        if ((result != NX_READY && result != NX_HTTP_PASSTHROUGH) || io.consumed > input.size() ||
            !io.consumed || io.produced > io.consumed || io.produced > output.size()) return {};
        self.read_filter_ = result != NX_HTTP_PASSTHROUGH;
        return Decoded{io.consumed, io.produced};
    }

    auto Channel::finish(this Channel& self) noexcept -> bool {
        if (!self.read_filter_) return true;
        nx_io io{};
        auto result = self.profile_->api_->decode(self.profile_->instance_, &self.session_, &io, true);
        return (result == NX_READY || result == NX_HTTP_PASSTHROUGH) && !io.consumed && !io.produced;
    }
}
