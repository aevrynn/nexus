// Client handshake helpers for SOCKS5 and HTTP CONNECT outbounds.
module relay:tcp_proxy_handshake;
import std;
import capy;
import corosio;
import config;
import relay.plugin;
import http.connect;
import http.header;
import socks5;
import utility;
import proxy.v4;
import :types;
import :tunnel_facade;
import :internal_decls;
#ifdef NEXUS_PLUGIN_TLS
import httpupgrade;
import net.finalmask_config;
#endif

namespace relay::tcp_proxy_detail {
#ifdef NEXUS_PLUGIN_TLS
    struct PlainTransport {
        std::vector<net::finalmask::TcpMaskEntry> mask;
        std::unique_ptr<httpupgrade::Profile> upgrade;
    };
#endif

    template<class TlsProfile = std::monostate>
    struct BasicTcpProxyProfile : DialTarget {
        std::string username, password;
        config::TcpProxyProtocol protocol;
        bool udp;
        std::uint32_t timeout_ms;
        TcpSocketOptions options;
        std::optional<TlsProfile> tls_profile{};
        plugin::Handle plugin_profile{};
#ifdef NEXUS_PLUGIN_TLS
        std::unique_ptr<PlainTransport> plain{};
#endif

        ~BasicTcpProxyProfile() { utility::secure_zero(password.data(), password.size()); }
    };

    // Only a persistent filter adds stream storage to the tunnel allocation.
    // During setup, the connection coroutine owns the temporary stream and
    // publishes it only for cancellation. No second allocation or IO loop.
    class StreamLayer {
    protected:
        plugin::Stream* codec_ = nullptr;
        std::optional<plugin::Stream>* storage_ = nullptr;
        class Exchange {
            StreamLayer& owner_;
            std::optional<plugin::Stream> local_;
        public:
            template<class Carrier>
            Exchange(StreamLayer& owner, plugin::Profile const& profile, Carrier& raw) : owner_(owner) {
                auto& slot = owner.storage_ ? *owner.storage_ : local_;
                owner.codec_ = &slot.emplace(profile, raw);
            }
            Exchange(Exchange const&) = delete;
            ~Exchange() { if (local_) owner_.codec_ = nullptr; }
        };
    };

    template<class Tunnel>
    struct Filtered final : Tunnel {
        std::optional<plugin::Stream> storage;
        template<class... Args>
        explicit Filtered(Args&&... args) : Tunnel(std::forward<Args>(args)...) {
            this->storage_ = &storage;
        }
        ~Filtered() {
            this->codec_ = nullptr;
            this->storage_ = nullptr;
        }
    };

    template<class Tunnel, class... Args>
    auto make_stream_tunnel(plugin::Handle const& plugin, Args&&... args) -> pro::proxy<TunnelFacade> {
        if (plugin && !plugin->setup)
            return pro::make_proxy<TunnelFacade, Filtered<Tunnel>>(std::forward<Args>(args)...);
        return pro::make_proxy<TunnelFacade, Tunnel>(std::forward<Args>(args)...);
    }

    template<class Stream>
    auto read_proxy_exact(Stream& stream, std::span<std::uint8_t> bytes, Clock::time_point deadline)
        -> capy::task<bool> {
        while (!bytes.empty()) {
            auto count = co_await stream.read(bytes, deadline);
            if (!count || !*count || *count > bytes.size()) co_return false;
            bytes = bytes.subspan(*count);
        }
        co_return true;
    }

    template<class Stream, class TlsProfile>
    auto socks5_command(Stream& stream, BasicTcpProxyProfile<TlsProfile> const& profile, corosio::endpoint target, bool udp,
        Clock::time_point deadline, std::string_view domain = {}) -> capy::task<std::optional<socks5::UdpPeer>> {
        auto method = static_cast<std::uint8_t>(profile.username.empty() ? 0 : 2);
        std::array<std::uint8_t, 3> greeting{5, 1, method};
        std::array<std::uint8_t, 257> response{};
        auto reply = std::span(response);
        if (!co_await stream.send(greeting, deadline)) co_return std::nullopt;
        if (!co_await read_proxy_exact(stream, reply.first(2), deadline) || response[0] != 5 || response[1] != method)
            co_return std::nullopt;

        if (method == 2) {
            std::array<std::uint8_t, 513> authentication;
            struct Wipe {
                std::span<std::uint8_t> bytes;
                ~Wipe() { utility::secure_zero(bytes.data(), bytes.size()); }
            } wipe{authentication};
            authentication[0] = 1;
            authentication[1] = static_cast<std::uint8_t>(profile.username.size());
            auto end = std::ranges::copy(profile.username, authentication.begin() + 2).out;
            *end++ = static_cast<std::uint8_t>(profile.password.size());
            end = std::ranges::copy(profile.password, end).out;
            if (!co_await stream.send(std::span(authentication.begin(), end), deadline)) co_return std::nullopt;
            if (!co_await read_proxy_exact(stream, reply.first(2), deadline) || response[0] != 1 || response[1] != 0)
                co_return std::nullopt;
        }

        auto address = target.address();
        std::array<std::uint8_t, 262> request{5, static_cast<std::uint8_t>(udp ? 3 : 1), 0,
            static_cast<std::uint8_t>(!domain.empty() ? 3 : address.is_v6() ? 4 : 1)};
        auto end = request.begin() + 4;
        if (!domain.empty()) {
            *end++ = static_cast<std::uint8_t>(domain.size());
            end = std::ranges::copy(domain, end).out;
        } else if (address.is_v6()) end = std::ranges::copy(address.to_v6().to_bytes(), end).out;
        else end = std::ranges::copy(address.to_v4().to_bytes(), end).out;
        *end++ = static_cast<std::uint8_t>(target.port() >> 8);
        *end++ = static_cast<std::uint8_t>(target.port());
        if (!co_await stream.send(std::span(request.begin(), end), deadline)) co_return std::nullopt;
        if (!co_await read_proxy_exact(stream, reply.first(4), deadline) ||
            response[0] != 5 || response[1] != 0 || response[2] != 0)
            co_return std::nullopt;
        socks5::UdpPeer peer;
        peer.address_type = response[3];
        std::size_t address_bytes;
        switch (peer.address_type) {
            case 1: address_bytes = 4; break;
            case 4: address_bytes = 16; break;
            case 3:
                if (udp) co_return std::nullopt;
                if (!co_await read_proxy_exact(stream, reply.first(1), deadline) || !response[0]) co_return std::nullopt;
                address_bytes = response[0]; break;
            default: co_return std::nullopt;
        }
        if (!co_await read_proxy_exact(stream, reply.first(address_bytes + 2), deadline)) co_return std::nullopt;
        if (udp) {
            std::copy_n(response.begin(), address_bytes, peer.address.begin());
            peer.port = static_cast<std::uint16_t>((unsigned(response[address_bytes]) << 8) | response[address_bytes + 1]);
            if (!peer.port) co_return std::nullopt;
        }
        co_return peer;
    }

    inline auto append_basic_auth(std::string& wire, std::string_view username, std::string_view password) -> void {
        constexpr std::string_view alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        auto size = username.size() + 1 + password.size();
        auto byte = [&](std::size_t index) -> unsigned char {
            if (index < username.size()) return static_cast<unsigned char>(username[index]);
            if (index == username.size()) return ':';
            if (index >= size) return 0;
            return static_cast<unsigned char>(password[index - username.size() - 1]);
        };
        for (std::size_t index = 0; index < size; index += 3) {
            auto value = (static_cast<unsigned>(byte(index)) << 16) |
                (static_cast<unsigned>(byte(index + 1)) << 8) | byte(index + 2);
            wire.push_back(alphabet[value >> 18]);
            wire.push_back(alphabet[(value >> 12) & 63]);
            wire.push_back(index + 1 < size ? alphabet[(value >> 6) & 63] : '=');
            wire.push_back(index + 2 < size ? alphabet[value & 63] : '=');
        }
    }

    inline auto connect_response_status(http::HeaderView const& response) -> std::optional<unsigned> {
        auto line = response.first;
        if ((!line.starts_with("HTTP/1.1 ") && !line.starts_with("HTTP/1.0 ")) ||
            line.size() < 13 || line[12] != ' ' || !http::valid_header_field_value(line.substr(13))) return {};
        unsigned status = 0;
        auto first = line.data() + 9;
        auto last = first + 3;
        auto [end, error] = std::from_chars(first, last, status);
        if (error != std::errc{} || end != last || status < 100 || status > 599) return {};
        http::HeaderFieldCursor fields(response.field_lines);
        for (;;) {
            auto field = fields.next();
            if (field.status == http::HeaderFieldStatus::end) return status;
            if (field.status == http::HeaderFieldStatus::malformed) return {};
        }
    }

    template<class Stream, class TlsProfile>
    auto http_connect(Stream& stream, BasicTcpProxyProfile<TlsProfile> const& profile, corosio::endpoint target,
        std::string& buffered, Clock::time_point deadline, std::string_view domain = {}) -> capy::task<bool> {
        {
            auto authority = domain.empty() ? target.address().to_string() : std::string(domain);
            if (domain.empty() && target.is_v6()) {
                authority.insert(0, 1, '[');
                authority.push_back(']');
            }
            authority.push_back(':');
            authority += std::to_string(target.port());
            constexpr std::string_view method = "CONNECT ", host = " HTTP/1.1\r\nHost: ";
            constexpr std::string_view auth = "Proxy-Authorization: Basic ";
            auto auth_size = profile.username.empty() ? 0 :
                auth.size() + 4 * ((profile.username.size() + profile.password.size() + 3) / 3) + 2;
            std::string request;
            request.reserve(method.size() + host.size() + 2 * authority.size() + auth_size + 4);
            struct Wipe {
                std::string& bytes;
                ~Wipe() { utility::secure_zero(bytes.data(), bytes.size()); }
            } wipe{request};
            request.append(method).append(authority).append(host).append(authority).append("\r\n");
            if (!profile.username.empty()) {
                request += auth;
                append_basic_auth(request, profile.username, profile.password);
                request += "\r\n";
            }
            request += "\r\n";
            auto bytes = std::span(reinterpret_cast<std::uint8_t const*>(request.data()), request.size());
            if (!co_await stream.send(bytes, deadline)) co_return false;
        }

        std::size_t informational = 0;
        http::HeaderBoundary boundary;
        std::array<std::uint8_t, 4096> input;
        // Borrow a complete response directly from the read buffer. Only a
        // fragmented header needs assembly, and only tunnel data escapes.
        std::string partial;
        std::string_view pending;
        for (;;) {
            auto state = boundary.inspect(pending);
            if (state == http::HeaderBoundaryStatus::too_large) co_return false;
            if (state == http::HeaderBoundaryStatus::incomplete) {
                if (partial.empty() && !pending.empty()) partial.assign(pending);
                auto size = co_await stream.read(input, deadline);
                if (!size || !*size || *size > input.size()) co_return false;
                pending = {reinterpret_cast<char const*>(input.data()), *size};
                if (!partial.empty()) {
                    partial.append(pending);
                    pending = partial;
                }
                continue;
            }
            auto header = http::inspect_header(pending);
            if (header.status != http::HeaderStatus::complete) co_return false;
            auto status = connect_response_status(header);
            if (!status || *status == 101 || *status >= 300) co_return false;
            pending.remove_prefix(header.consumed);
            if (*status >= 200) {
                if (!pending.empty()) buffered.assign(pending);
                co_return true;
            }
            if (++informational > 8) co_return false;
            if (!partial.empty()) {
                partial.erase(0, header.consumed);
                pending = partial;
            }
            boundary = {};
        }
    }
}
