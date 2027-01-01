module;
#include <nexus/protocol_mesh.h>
export module plugin.netbird.auth;
import std;
import plugin.netbird.protocol;
import plugin.sdk.bytes;

export namespace netbird {
    using Signature=std::array<std::uint8_t,64>;
    enum class AuthService : std::uint8_t { relay=1,signal=2 };
    struct Proof {
        std::uint64_t time;
        std::string_view host;
        Signature signature;
    };
    class AuthKey {
        nx_signing_v1 const& api_;
        std::unique_ptr<nx_signing_key,decltype(nx_signing_v1::destroy)> key_;
        Key public_{};
    public:
        AuthKey(nx_signing_v1 const& api,Bytes seed)
            : api_(api),key_(api.from_raw(NX_KEY_ED25519,key_view(seed)),api.destroy) {
            std::uint8_t unused{};
            nx_buffer buffer{public_.data(),public_.size(),0,0},exponent{&unused,0,0,0};
            if (key_ && (api_.public_key(key_.get(),&buffer,&exponent)!=NX_KEY_ED25519 || buffer.length!=public_.size()))
                key_.reset();
        }
        auto valid() const noexcept -> bool { return bool(key_); }
        auto public_key() const noexcept -> Key const& { return public_; }
        [[nodiscard]] auto sign(AuthService service,Bytes token,std::string_view host) const -> std::optional<Proof> {
            if (!key_ || token.empty() || token.size()>65535 || host.empty() || host.size()>255) return {};
            constexpr std::string_view context="netbird-peer-auth-proof-v1";
            auto now=std::chrono::duration_cast<std::chrono::seconds>(
                std::chrono::system_clock::now().time_since_epoch()).count();
            if (now<0) return {};
            Proof proof{static_cast<std::uint64_t>(now),host,{}};
            Buffer message;
            message.reserve(context.size()+12+token.size()+host.size());
            struct Wipe {
                Buffer& message;
                ~Wipe() { nexus::bytes::cleanse(message); }
            } wipe{message};
            message.insert(message.end(),context.begin(),context.end());
            message.push_back(static_cast<std::uint8_t>(service));
            write_be(message,token.size(),2);
            message.insert(message.end(),token.begin(),token.end());
            write_be(message,proof.time,8);
            message.push_back(static_cast<std::uint8_t>(host.size()));
            message.insert(message.end(),host.begin(),host.end());
            nx_buffer output{proof.signature.data(),proof.signature.size(),0,0};
            if (api_.sign(key_.get(),0,key_view(message),&output) || output.length!=proof.signature.size()) return {};
            return proof;
        }
    };

    // Host names in peer authentication use the literal DNS identity. Require
    // ASCII (including A-labels) and normalize numeric names via the SDK.
    struct Address {
        std::string host,authority;
        std::uint16_t port;
        auto operator==(Address const&) const -> bool = default;
    };
    inline auto parse_address(nx_key_services_v1 const& keys,std::string_view input,std::uint16_t fallback)
        -> std::optional<Address> {
        if (input.empty() || input.size()>512 ||
            input.find_first_of(std::string_view(" /\\@?#\r\n\0",10))!=input.npos) return {};
        std::string_view host=input,port;
        if (input.starts_with('[')) {
            auto end=input.find(']');
            if (end==input.npos) return {};
            host=input.substr(1,end-1);
            auto remain=input.substr(end+1);
            if (!remain.empty()) {
                if (!remain.starts_with(':') || remain.size()==1) return {};
                port=remain.substr(1);
            }
        } else if (auto col=input.find(':');col!=input.npos) {
            if (input.find(':',col+1)!=input.npos || col+1==input.size()) return {};
            host=input.substr(0,col);
            port=input.substr(col+1);
        }
        Address out{.port=fallback};
        if (!port.empty()) {
            auto result=std::from_chars(port.data(),port.data()+port.size(),out.port);
            if (result.ec!=std::errc{} || result.ptr!=port.data()+port.size()) return {};
        }
        if (!out.port || host.empty()) return {};
        std::array<std::uint8_t,16> address{};
        auto family=keys.parse_ip(host.data(),host.size(),address.data());
        if (input.starts_with('[') && family!=6) return {};
        if (family==4 || family==6) {
            std::array<char,64> name{};
            auto length=keys.format_ip(family,address.data(),name.data(),name.size());
            if (length<=0 || static_cast<std::size_t>(length)>name.size()) return {};
            out.host.assign(name.data(),length);
        } else {
            auto canonical=domain(host);
            if (!canonical) return {};
            out.host=std::move(*canonical);
        }
        if (family==6) out.authority="["+out.host+"]";
        else out.authority=out.host;
        if (out.port!=443) out.authority+=":"+std::to_string(out.port);
        return out;
    }
    inline auto service_address(nx_key_services_v1 const& keys,std::string_view uri,std::string_view scheme)
        -> std::optional<Address> {
        if (!uri.starts_with(scheme)) return {};
        uri.remove_prefix(scheme.size());
        if (uri.ends_with('/')) uri.remove_suffix(1);
        return parse_address(keys,uri,443);
    }
}
