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

    namespace map_detail {
        using protobuf::Field;
        inline auto string(Field f,std::string& value,std::size_t limit=4096) -> bool {
            auto decoded=protobuf::text(f.data);
            if (f.wire!=2 || f.data.size()>limit || decoded.find_first_of(std::string_view("\r\n\0",3))!=decoded.npos)
                return false;
            value=decoded;
            return true;
        }
        inline auto integer(Field f,auto& out,std::uint64_t max) noexcept -> bool {
            if (f.wire!=0 || f.integer>max) return false;
            out=static_cast<std::remove_cvref_t<decltype(out)>>(f.integer);
            return true;
        }
        inline auto boolean(Field f,bool& out) noexcept -> bool { return integer(f,out,1); }
        inline auto push(auto& list,auto&& value,std::size_t limit) -> bool {
            if (list.size()>=limit) return false;
            list.push_back(std::forward<decltype(value)>(value));
            return true;
        }
        template<class T,class Parse>
        auto nested(Field f,std::vector<T>& list,std::size_t limit,Parse parse) -> bool {
            if (f.wire!=2 || list.size()>=limit) return false;
            T item{};
            if (!parse(f.data,item)) return false;
            list.push_back(std::move(item));
            return true;
        }
        inline auto domain_name(Field f,std::string& value) -> bool {
            if (f.wire!=2) return false;
            auto parsed=domain(protobuf::text(f.data));
            if (!parsed) return false;
            value=std::move(*parsed);
            return true;
        }
        inline auto host(Bytes data,Server& out) -> bool {
            return protobuf::fields(data,[&](Field f) {
                switch (f.number) {
                case 1: return string(f,out.uri,1024);
                case 2: return integer(f,out.protocol,4);
                default: return true;
                }
            }) && !out.uri.empty();
        }
        inline auto turn_host(Bytes data,TurnServer& out) -> bool {
            return protobuf::fields(data,[&](Field f) {
                switch (f.number) {
                case 1: return f.wire==2 && host(f.data,out.host);
                case 2: return string(f,out.user,512);
                case 3: return string(f,out.password,512);
                default: return true;
                }
            }) && !out.host.uri.empty() && !out.user.empty() && !out.password.empty();
        }
        inline auto servers(Bytes data,Servers& out) -> bool {
            return protobuf::fields(data,[&](Field f) {
                switch (f.number) {
                case 1: return nested(f,out.stun,16,host);
                case 2: return nested(f,out.turn,16,turn_host);
                case 3: return f.wire==2 && !out.signal && host(f.data,out.signal.emplace());
                case 4:
                    return f.wire==2 && protobuf::fields(f.data,[&](Field relay) {
                        switch (relay.number) {
                        case 1: {
                            std::string uri;
                            return string(relay,uri,1024) && !uri.empty() && push(out.relays,std::move(uri),16);
                        }
                        case 2: return string(relay,out.token_payload,4096);
                        case 3: return string(relay,out.token_signature,512);
                        default: return true;
                        }
                    });
                case 7:
                    if (f.wire!=2 || f.data.size()>4096 || !out.token.empty()) return false;
                    out.token.assign(f.data.begin(),f.data.end());
                    return true;
                default: return true;
                }
            });
        }
        inline auto timestamp(Bytes data,Update& out) -> bool {
            std::uint64_t seconds=0,nanos=0;
            if (!protobuf::fields(data,[&](Field f) {
                if (f.number==1) return integer(f,seconds,253402300799ull);
                if (f.number==2) return integer(f,nanos,999999999);
                return true;
            })) return false;
            if (seconds || nanos) {
                using Clock=std::chrono::system_clock;
                auto limit=std::chrono::duration_cast<std::chrono::seconds>(Clock::duration::max()).count();
                if (seconds>=static_cast<std::uint64_t>(limit)) return false;
                auto duration=std::chrono::seconds(static_cast<std::int64_t>(seconds))+
                    std::chrono::nanoseconds(static_cast<std::int64_t>(nanos));
                out.expiry=Clock::time_point(std::chrono::duration_cast<Clock::duration>(duration));
            }
            out.expire_set=true;
            return true;
        }
        inline auto local(Bytes data,nx_key_services_v1 const& keys,Local& out) -> bool {
            return protobuf::fields(data,[&](Field f) {
                switch (f.number) {
                case 1:
                case 9: {
                    if (f.wire!=2) return false;
                    if (f.data.empty()) return true;
                    auto parsed=f.number==1 ? parse_prefix(keys,protobuf::text(f.data)) : compact_prefix(f.data);
                    return parsed && parsed->family==(f.number==1 ? 4 : 6) &&
                        !std::ranges::any_of(out.addresses,[&](auto const& x){return x.family==parsed->family;}) &&
                        push(out.addresses,*parsed,2);
                }
                case 4: return f.data.empty() ? f.wire==2 : domain_name(f,out.name);
                case 5: return boolean(f,out.resolve_routes);
                case 7: return integer(f,out.mtu,65535);
                case 12: return f.wire==0 && f.integer<=1;
                default: return true;
                }
            });
        }
        inline auto remote(Bytes data,nx_key_services_v1 const& keys,Remote& out) -> bool {
            return protobuf::fields(data,[&](Field f) {
                switch (f.number) {
                case 1: {
                    auto parsed=parse_key(protobuf::text(f.data));
                    if (f.wire!=2 || !parsed || out.key!=Key{}) return false;
                    out.key=*parsed;
                    return true;
                }
                case 2: {
                    auto item=parse_prefix(keys,protobuf::text(f.data));
                    if (f.wire!=2 || !item) return false;
                    mask(*item);
                    if (std::ranges::any_of(out.allowed,[&](auto const& p){return same_prefix(p,*item);})) return true;
                    return push(out.allowed,*item,64);
                }
                case 4: return f.data.empty() ? f.wire==2 : domain_name(f,out.name);
                case 7: return f.wire==0 && f.integer<=1;
                default: return true;
                }
            }) && out.key!=Key{};
        }
        inline auto route(Bytes data,nx_key_services_v1 const& keys,Route& out) -> bool {
            std::string network;
            auto ok=protobuf::fields(data,[&](Field f) {
                switch (f.number) {
                case 1: return string(f,out.id,256);
                case 2: return string(f,network,128);
                case 4: {
                    if (f.wire!=2) return false;
                    if (f.data.empty()) return true;
                    auto key=parse_key(protobuf::text(f.data));
                    if (!key) return false;
                    out.peer=*key;
                    return true;
                }
                case 5: return integer(f,out.metric,std::numeric_limits<std::int32_t>::max());
                case 7: return string(f,out.name,256);
                case 8: {
                    if (f.wire!=2) return false;
                    auto raw=protobuf::text(f.data);
                    bool wildcard=raw.starts_with("*.");
                    auto name=domain(wildcard ? raw.substr(2) : raw);
                    if (!name) return false;
                    return push(out.domains,wildcard ? "*."+*name : std::move(*name),64);
                }
                case 9: return boolean(f,out.keep);
                case 10: return boolean(f,out.skip);
                default: return true;
                }
            });
            if (!ok) return false;
            if (out.domains.empty()) {
                out.network=parse_prefix(keys,network);
                if (!out.network) return false;
                mask(*out.network);
            }
            return true;
        }
        inline auto name_server(Bytes data,nx_key_services_v1 const& keys,nx_socket_address& out) -> bool {
            unsigned kind=0;
            out.port=53;
            return protobuf::fields(data,[&](Field f) {
                switch (f.number) {
                case 1: {
                    auto parsed=address(keys,protobuf::text(f.data));
                    if (f.wire!=2 || !parsed) return false;
                    out.ip=*parsed;
                    return true;
                }
                case 2: return integer(f,kind,1);
                case 3: return integer(f,out.port,65535);
                default: return true;
                }
            }) && out.ip.family && kind==1 && out.port;
        }
        inline auto dns_record(Bytes data,nx_key_services_v1 const& keys,DnsRecord& out) -> bool {
            std::string target,rrclass;
            auto ok=protobuf::fields(data,[&](Field f) {
                switch (f.number) {
                case 1: return domain_name(f,out.name);
                case 2: return integer(f,out.type,65535);
                case 3: return string(f,rrclass,32);
                case 4: return integer(f,out.ttl,std::numeric_limits<std::uint32_t>::max());
                case 5: return string(f,target);
                default: return true;
                }
            });
            if (!ok || out.name.empty() || !out.type) return false;
            if (!rrclass.empty() && rrclass!="IN") { out.type=0; return true; }
            if (out.type==1 || out.type==28) {
                auto ip=address(keys,target);
                if (!ip || ip->family!=(out.type==1 ? 4 : 6)) return false;
                out.address=*ip;
            } else if (out.type==5 || out.type==12) {
                auto name=domain(target);
                if (!name) return false;
                out.target=std::move(*name);
            }
            return true;
        }
        inline auto dns(Bytes data,nx_key_services_v1 const& keys,Dns& out) -> bool {
            return protobuf::fields(data,[&](Field f) {
                if (f.number==1) return boolean(f,out.enabled);
                if (f.number==2) return nested(f,out.groups,64,[&](Bytes data,DnsGroup& group) {
                    return protobuf::fields(data,[&](Field field) {
                        switch (field.number) {
                        case 1: return nested(field,group.servers,16,[&](Bytes data,auto& server){return name_server(data,keys,server);});
                        case 2: return boolean(field,group.primary);
                        case 3: {
                            std::string domain;
                            return domain_name(field,domain) && push(group.domains,std::move(domain),64);
                        }
                        case 4: return boolean(field,group.search);
                        default: return true;
                        }
                    });
                });
                if (f.number==3) return nested(f,out.zones,64,[&](Bytes bytes,Zone& zone) {
                    return protobuf::fields(bytes,[&](Field field) {
                        switch (field.number) {
                        case 1: return domain_name(field,zone.name);
                        case 2: return nested(field,zone.records,8192,[&](Bytes data,auto& value){return dns_record(data,keys,value);});
                        case 3: zone.search=field.integer==0; return field.wire==0 && field.integer<=1;
                        case 4: zone.authoritative=field.integer==0; return field.wire==0 && field.integer<=1;
                        default: return true;
                        }
                    }) && !zone.name.empty() && std::ranges::all_of(zone.records,[&](auto const& record) {
                        return match_domain(record.name,zone.name);
                    });
                });
                return true;
            });
        }
        inline auto ports(Bytes data,Rule& out) -> bool {
            bool set=false;
            return protobuf::fields(data,[&](Field f) {
                if (f.number==1) {
                    if (std::exchange(set,true) || !integer(f,out.first,65535) || !out.first) return false;
                    out.last=out.first;
                    return true;
                }
                if (f.number!=2) return true;
                if (f.wire!=2 || std::exchange(set,true)) return false;
                out.last=0;
                return protobuf::fields(f.data,[&](Field bound) {
                    if (bound.number==1) return integer(bound,out.first,65535);
                    if (bound.number==2) return integer(bound,out.last,65535);
                    return true;
                }) && out.first && out.first<=out.last;
            });
        }
        inline auto firewall(Bytes data,nx_key_services_v1 const& keys,Rule& out,bool routed) -> bool {
            std::string legacy_ip,legacy_port;
            std::uint8_t protocol=0,custom=0;
            bool dynamic=false,has_ports=false;
            auto ok=protobuf::fields(data,[&](Field f) {
                if (routed) {
                    switch (f.number) {
                    case 1: {
                        auto parsed=parse_prefix(keys,protobuf::text(f.data));
                        if (f.wire!=2 || !parsed) return false;
                        mask(*parsed);
                        return push(out.sources,*parsed,256);
                    }
                    case 2: return boolean(f,out.deny);
                    case 3:
                        if (f.wire!=2) return false;
                        if (f.data.empty()) return true;
                        out.destination=parse_prefix(keys,protobuf::text(f.data));
                        if (!out.destination) return false;
                        mask(*out.destination);
                        return true;
                    case 4: return integer(f,protocol,5);
                    case 5: has_ports=true; return f.wire==2 && ports(f.data,out);
                    case 6: return boolean(f,dynamic);
                    case 8: return integer(f,custom,255);
                    default: return true;
                    }
                }
                switch (f.number) {
                case 1: return string(f,legacy_ip,128);
                case 2: out.inbound=f.integer==0; return f.wire==0 && f.integer<=1;
                case 3: return boolean(f,out.deny);
                case 4: return integer(f,protocol,5);
                case 5: return string(f,legacy_port,5);
                case 6: has_ports=true; return f.wire==2 && ports(f.data,out);
                case 8: return integer(f,custom,255);
                case 9: {
                    auto parsed=compact_prefix(f.data);
                    if (f.wire!=2 || !parsed) return false;
                    mask(*parsed);
                    return push(out.sources,*parsed,256);
                }
                default: return true;
                }
            });
            if (!ok || !protocol) return false;
            if (dynamic) {
                // Inactive until the dynamic destination has a DNS binding.
                out.sources.clear();
                return true;
            }
            if (!routed && out.sources.empty()) {
                auto ip=address(keys,legacy_ip);
                if (!ip) return false;
                bool zero=std::ranges::all_of(ip->bytes,[](auto x){return x==0;});
                Prefix prefix{.family=ip->family,.bits=static_cast<std::uint8_t>(zero ? 0 : ip->family==4 ? 32 : 128)};
                std::ranges::copy(ip->bytes,prefix.address);
                out.sources.push_back(prefix);
            }
            if (!has_ports && !legacy_port.empty()) {
                auto result=std::from_chars(legacy_port.data(),legacy_port.data()+legacy_port.size(),out.first);
                if (result.ec!=std::errc{} || result.ptr!=legacy_port.data()+legacy_port.size()) return false;
                out.last=out.first;
            }
            switch (protocol) {
            case 1: out.protocol=0; break;
            case 2: out.protocol=6; break;
            case 3: out.protocol=17; break;
            case 4: out.protocol=1; break;
            default: if (!custom) return false; out.protocol=custom; break;
            }
            return true;
        }
        inline auto network(Bytes data,nx_key_services_v1 const& keys,NetworkMap& out) -> bool {
            bool no_peers=false;
            auto ok=protobuf::fields(data,[&](Field f) {
                switch (f.number) {
                case 1: return integer(f,out.serial,std::numeric_limits<std::uint64_t>::max());
                case 2: return f.wire==2 && local(f.data,keys,out.local);
                case 3: return nested(f,out.peers,256,[&](Bytes data,auto& peer){return remote(data,keys,peer);});
                case 4: return boolean(f,no_peers);
                case 5: return nested(f,out.routes,2048,[&](Bytes data,auto& entry){return route(data,keys,entry);});
                case 6: return f.wire==2 && dns(f.data,keys,out.dns);
                case 8:
                case 10: return nested(f,f.number==8 ? out.peer_rules : out.route_rules,4096,[&](Bytes data,auto& rule) {
                    return firewall(data,keys,rule,f.number==10);
                });
                default: return true;
                }
            });
            if (no_peers) out.peers.clear();
            return ok;
        }
    }

    // Only the expanded snapshot format is requested. Never install an
    // incomplete component envelope or an unhandled posture challenge.
    [[nodiscard]] inline auto parse_update(Bytes data,nx_key_services_v1 const& keys,bool login) -> std::optional<Update> {
        using namespace map_detail;
        Update out;
        bool components=false;
        auto ok=protobuf::fields(data,[&](Field f) {
            switch (f.number) {
            case 1: return f.wire==2 && !out.servers && servers(f.data,out.servers.emplace());
            case 2: return f.wire==2 && !out.local && local(f.data,keys,out.local.emplace());
            case 3: return f.wire==2 && (!login || f.data.empty());
            case 4:
                return login ? f.wire==2 && !out.expire_set && timestamp(f.data,out) : f.wire==0 && f.integer<=1;
            case 5:
                return login || (f.wire==2 && !out.network && network(f.data,keys,out.network.emplace()));
            case 6: return login || (f.wire==2 && f.data.empty());
            case 7:
                return login || (f.wire==2 && !out.expire_set && timestamp(f.data,out));
            case 8: components=true; return f.wire==2;
            case 10: out.heartbeat=true; return f.wire==2 && f.data.empty();
            default: return true;
            }
        });
        if (!ok || components || (out.heartbeat && (out.network || out.local || out.servers || out.expire_set))) return {};
        return out;
    }
}
