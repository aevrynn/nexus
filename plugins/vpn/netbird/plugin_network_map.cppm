module;
#include <nexus/protocol_mesh.h>
#include <nexus/protocol_wireguard.h>
export module plugin.netbird.network_map;
import std;
import plugin.netbird.protocol;
import plugin.sdk.bytes;

export namespace netbird {
    using Prefix=nx_wg_prefix;

    inline auto same_address(nx_ip_address const& left,nx_ip_address const& right) noexcept -> bool {
        return left.family==right.family && std::ranges::equal(left.bytes,right.bytes);
    }
    inline auto same_prefix(Prefix const& left,Prefix const& right) noexcept -> bool {
        return left.family==right.family && left.bits==right.bits && std::ranges::equal(left.address,right.address);
    }
    inline auto mask(Prefix& prefix) noexcept -> void {
        unsigned bits=prefix.bits;
        for (auto& byte:prefix.address) {
            unsigned width=std::min(bits,8u);
            byte=static_cast<std::uint8_t>(byte & (0xffu<<(8-width)));
            bits-=width;
        }
    }
    inline auto prefix_contains(Prefix const& prefix,nx_ip_address const& address) noexcept -> bool {
        if (prefix.family!=address.family) return false;
        auto whole=prefix.bits/8;
        auto rest=prefix.bits%8;
        return std::equal(prefix.address,prefix.address+whole,address.bytes) &&
            (!rest || ((prefix.address[whole]^address.bytes[whole])>>(8-rest))==0);
    }
    inline auto to_address(Prefix const& prefix) noexcept -> nx_ip_address {
        nx_ip_address out{.family=prefix.family};
        std::ranges::copy(prefix.address,out.bytes);
        return out;
    }
    inline auto address(nx_key_services_v1 const& keys,std::string_view input) noexcept -> std::optional<nx_ip_address> {
        if (input.empty()) return {};
        nx_ip_address out{};
        auto family=keys.parse_ip(input.data(),input.size(),out.bytes);
        if (family!=4 && family!=6) return {};
        out.family=static_cast<std::uint8_t>(family);
        return out;
    }
    inline auto parse_prefix(nx_key_services_v1 const& keys,std::string_view input) noexcept -> std::optional<Prefix> {
        auto sep=input.rfind('/');
        if (sep==input.npos || sep+1==input.size()) return {};
        auto ip=address(keys,input.substr(0,sep));
        unsigned bits;
        auto parsed=std::from_chars(input.data()+sep+1,input.data()+input.size(),bits);
        if (!ip || parsed.ec!=std::errc{} || parsed.ptr!=input.data()+input.size() ||
            bits>(ip->family==4 ? 32u : 128u)) return {};
        Prefix out{.family=ip->family,.bits=static_cast<std::uint8_t>(bits)};
        std::ranges::copy(ip->bytes,out.address);
        return out;
    }
    inline auto compact_prefix(Bytes input) noexcept -> std::optional<Prefix> {
        if ((input.size()!=5 && input.size()!=17) || input.back()>(input.size()-1)*8) return {};
        Prefix out{.family=static_cast<std::uint8_t>(input.size()==5 ? 4 : 6),.bits=input.back()};
        std::ranges::copy(input.first(input.size()-1),out.address);
        return out;
    }

    enum class HostProtocol : std::uint8_t { udp,tcp,http,https,dtls };
    struct Server {
        std::string uri;
        HostProtocol protocol{};
        auto operator==(Server const&) const -> bool = default;
    };
    struct TurnServer {
        Server host;
        std::string user,password;
        TurnServer()=default;
        TurnServer(TurnServer&&)=default;
        auto operator=(TurnServer&&) -> TurnServer& = default;
        auto operator==(TurnServer const&) const -> bool = default;
        ~TurnServer() { nexus::bytes::cleanse({reinterpret_cast<std::uint8_t*>(password.data()),password.size()}); }
    };
    struct Servers {
        std::vector<Server> stun;
        std::vector<TurnServer> turn;
        std::optional<Server> signal;
        std::vector<std::string> relays;
        std::string token_payload,token_signature;
        Buffer token;
        Servers()=default;
        Servers(Servers&&)=default;
        auto operator=(Servers&&) -> Servers& = delete;
        ~Servers() {
            nexus::bytes::cleanse(token);
            nexus::bytes::cleanse({reinterpret_cast<std::uint8_t*>(token_payload.data()),token_payload.size()});
            nexus::bytes::cleanse({reinterpret_cast<std::uint8_t*>(token_signature.data()),token_signature.size()});
        }
    };
    struct Local {
        std::vector<Prefix> addresses;
        std::string name;
        std::uint16_t mtu{};
        bool resolve_routes=false;
    };
    struct Remote {
        Key key;
        std::vector<Prefix> allowed;
        std::string name;
    };
    struct Route {
        std::string id;
        std::string name;
        Key peer{};
        std::optional<Prefix> network;
        std::vector<std::string> domains;
        std::uint32_t metric{};
        bool skip=false,keep=false;
    };
    struct DnsRecord {
        std::string name;
        std::string target;
        nx_ip_address address{};
        std::uint16_t type{};
        std::uint32_t ttl{};
    };
    struct Zone {
        std::string name;
        std::vector<DnsRecord> records;
        bool search=true,authoritative=true;
    };
    struct DnsGroup {
        std::vector<nx_socket_address> servers;
        std::vector<std::string> domains;
        bool primary=false,search=false;
    };
    struct Dns {
        std::vector<Zone> zones;
        std::vector<DnsGroup> groups;
        bool enabled=false;
    };
    struct Rule {
        std::vector<Prefix> sources;
        std::optional<Prefix> destination;
        std::uint16_t first=0,last=65535;
        std::uint8_t protocol=0;
        bool deny=false,inbound=true;
    };
    inline auto same_rule(Rule const& a,Rule const& b) noexcept -> bool {
        return a.first==b.first && a.last==b.last && a.protocol==b.protocol &&
            a.deny==b.deny && a.inbound==b.inbound && a.destination.has_value()==b.destination.has_value() &&
            (!a.destination || same_prefix(*a.destination,*b.destination)) &&
            std::ranges::equal(a.sources,b.sources,same_prefix);
    }
    struct NetworkMap {
        std::uint64_t serial{};
        Local local;
        std::vector<Remote> peers;
        std::vector<Route> routes;
        Dns dns;
        std::vector<Rule> peer_rules,route_rules;
    };
    struct Update {
        std::optional<Servers> servers;
        std::optional<Local> local;
        std::optional<NetworkMap> network;
        std::optional<std::chrono::system_clock::time_point> expiry;
        bool expire_set=false;
        bool heartbeat=false;
    };

    [[nodiscard]] auto parse_update(Bytes data,nx_key_services_v1 const& keys,bool login) -> std::optional<Update>;
}
