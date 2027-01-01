module;
#include <nexus/protocol_keyed.h>
#include <nexus/protocol_wireguard.h>
#include <beman/inplace_vector/inplace_vector.hpp>
export module plugin.tailscale.services;
import std;
export import plugin.sdk.box;
export import plugin.sdk.stun;
export import plugin.tailscale.types;

export namespace tailscale {
    namespace box = nexus::box;
    using SocketAddress = nexus::stun::Endpoint;
    using ::beman::inplace_vector::inplace_vector;
    using ::beman::inplace_vector::erase_if;
    using Clock = std::chrono::steady_clock;
    using Wall = std::chrono::system_clock;
    using Bytes = std::span<std::uint8_t const>;
    using Output = std::span<std::uint8_t>;
    using Key = std::array<std::uint8_t,32>;
    using Keys = nx_key_services_v1;
    using PortApi = nx_wireguard_port_v1;
    struct Services {
        Keys const& keys;
        PortApi const& port;
        nx_wireguard_batch_v1 const* batch = nullptr;
    };

    inline auto append_decimal(std::string& output,std::uint16_t value) -> void {
        char digits[5];
        auto end=std::to_chars(digits,digits+sizeof digits,value).ptr;
        output.append(digits,end);
    }
    inline auto http_authority(std::string_view host,std::uint16_t port,std::uint16_t default_port) -> std::string {
        bool bracket=host.contains(':');
        if (!bracket && port==default_port) return std::string(host);
        std::string result;
        result.reserve(host.size()+(bracket ? 2 : 0)+(port!=default_port ? 6 : 0));
        if (bracket) result.push_back('[');
        result.append(host);
        if (bracket) result.push_back(']');
        if (port!=default_port) {
            result.push_back(':');
            append_decimal(result,port);
        }
        return result;
    }

    struct IpAddress {
        std::array<std::uint8_t,16> bytes{};
        std::uint8_t size{};
        auto view(this IpAddress const& self) noexcept -> Bytes { return Bytes(self.bytes).first(self.size); }
    };

    // Only synchronous option parsing, decoding and snapshot construction use
    // this binding. A nested callback restores the previous caller on return.
    class ParseScope {
        static inline thread_local Keys const* current_{};
        Keys const* saved_;
    public:
        explicit ParseScope(Keys const& keys) noexcept : saved_(std::exchange(current_,&keys)) {}
        ~ParseScope() { current_=saved_; }
        ParseScope(ParseScope const&) = delete;
        auto operator=(ParseScope const&) -> ParseScope& = delete;
        [[nodiscard]] static auto parse_ip(std::string_view text) noexcept -> std::optional<IpAddress> {
            if (text.empty() || text.contains('%')) return {};
            IpAddress result;
            auto family=current_->parse_ip(text.data(),text.size(),result.bytes.data());
            if (family!=4 && family!=6) return {};
            result.size=family==4 ? 4 : 16;
            return result;
        }
    };
    inline auto from_socket(nx_socket_address const& value) noexcept -> SocketAddress {
        return {value.ip.family,std::to_array(value.ip.bytes),value.port};
    }
    inline auto to_socket(SocketAddress const& value) noexcept -> nx_socket_address {
        nx_socket_address result{.ip={.family=value.family},.port=value.port};
        std::ranges::copy(value.address,result.ip.bytes);
        return result;
    }
    struct Cidr {
        std::uint8_t family{};
        std::array<std::uint8_t,16> address{};
        std::uint8_t prefix{};
        auto operator==(Cidr const&) const -> bool = default;
    };
    inline auto covers(Cidr const& route, Cidr const& target) noexcept -> bool {
        if (route.family!=target.family || route.prefix>target.prefix) return false;
        auto full=route.prefix/8u, rem=route.prefix%8u;
        return !std::memcmp(route.address.data(),target.address.data(),full) &&
            (!rem || !((route.address[full]^target.address[full])>>(8-rem)));
    }

}

export namespace tailscale::crypto {
    enum class Error { invalid_key, backend, authentication_failed };
    inline auto cleanse(Output output) noexcept -> void {
        volatile auto* bytes=output.data();
        for (std::size_t i=0;i<output.size();++i) bytes[i]=0;
    }
    [[nodiscard]] inline auto random_bytes(Keys const& keys,Output output) noexcept -> bool {
        return keys.host->secure_random(output.data(),output.size())==0;
    }
    class Secret32 {
        Key value_{};
    public:
        Secret32()=default;
        Secret32(Secret32 const&)=delete;
        auto operator=(Secret32 const&) -> Secret32& = delete;
        Secret32(Secret32&& other) noexcept : value_(other.value_) { cleanse(other.value_); }
        auto operator=(Secret32&& other) noexcept -> Secret32& {
            if (this!=&other) { value_=other.value_; cleanse(other.value_); }
            return *this;
        }
        ~Secret32() { cleanse(value_); }
        auto view(this Secret32 const& self) noexcept -> std::span<std::uint8_t const,32> { return self.value_; }
        auto out(this Secret32& self) noexcept -> std::span<std::uint8_t,32> { return self.value_; }
    };
    class X25519Private {
        Keys const* keys_;
        Secret32 secret_;
        explicit X25519Private(Keys const& keys) noexcept : keys_(&keys) {}
    public:
        [[nodiscard]] static auto from_bytes(Keys const& keys, Bytes value) noexcept -> std::expected<X25519Private,Error> {
            if (value.size()!=32 || std::ranges::all_of(value,[](auto b){ return b==0; }))
                return std::unexpected(Error::invalid_key);
            X25519Private result(keys);
            std::ranges::copy(value,result.secret_.out().begin());
            return result;
        }
        [[nodiscard]] static auto generate(Keys const& keys) noexcept -> std::expected<X25519Private,Error> {
            X25519Private result(keys);
            if (!random_bytes(keys,result.secret_.out())) return std::unexpected(Error::backend);
            return result;
        }
        auto services(this X25519Private const& self) noexcept -> Keys const& { return *self.keys_; }
        auto view(this X25519Private const& self) noexcept -> Bytes { return self.secret_.view(); }
        [[nodiscard]] auto public_key(this X25519Private const& self) noexcept -> std::expected<Key,Error> {
            Key pub;
            if (self.keys_->x25519_public(self.view().data(),pub.data())) return std::unexpected(Error::backend);
            return pub;
        }
        [[nodiscard]] auto agree(this X25519Private const& self, Bytes peer) noexcept -> std::expected<Secret32,Error> {
            Secret32 result;
            if (peer.size()!=32 || self.keys_->x25519(self.view().data(),peer.data(),result.out().data()))
                return std::unexpected(Error::invalid_key);
            return result;
        }
    };
    class AeadContext {
        struct Release {
            nx_crypto_v1 const* api;
            auto operator()(nx_aead* key) const noexcept -> void { api->destroy(key); }
        };
        Keys const& keys_;
        std::unique_ptr<nx_aead,Release> handle_;
        static auto view(Bytes bytes) noexcept -> nx_key_view { return {bytes.data(),bytes.size()}; }
    public:
        explicit AeadContext(Keys const& keys) noexcept : keys_(keys),handle_(nullptr,Release{keys.host->crypto}) {}
        auto clear(this AeadContext& self) noexcept -> void { self.handle_.reset(); }
        auto valid(this AeadContext const& self) noexcept -> bool { return self.handle_!=nullptr; }
        [[nodiscard]] auto reset(this AeadContext& self, Key const& key) noexcept -> bool {
            self.handle_.reset(self.keys_.host->crypto->create(NX_CHACHA20_POLY1305,key.data(),key.size()));
            return self.valid();
        }
        [[nodiscard]] auto seal_to(this AeadContext const& self, Output out,Bytes nonce,Bytes data,Bytes aad={}) noexcept
            -> std::expected<std::size_t,Error> {
            if (self.keys_.seal_to(self.handle_.get(),view(nonce),view(data),view(aad),out.data(),out.size()))
                return std::unexpected(Error::backend);
            return out.size();
        }
        [[nodiscard]] auto open_to(this AeadContext const& self, Output out,Bytes nonce,Bytes data,Bytes aad={}) noexcept
            -> std::expected<std::size_t,Error> {
            auto rc=self.keys_.open_to(self.handle_.get(),view(nonce),view(data),view(aad),out.data(),out.size());
            if (!rc) return out.size();
            cleanse(out);
            return std::unexpected(rc==NX_KEY_AUTH_FAILED ? Error::authentication_failed : Error::backend);
        }
    };
}
