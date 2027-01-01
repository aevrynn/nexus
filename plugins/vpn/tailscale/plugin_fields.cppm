export module plugin.tailscale.fields;
import std;
export import plugin.tailscale.types;

export namespace tailscale::wire {
    /* The JSON cursor validates syntax and provides trimmed raw slices.
     * This file owns the v148 schema, feature gates, defaults and identity rules. */
    // Key lookup runs for every node on each full or incremental map. The
    // fixed schema builds its probe table at compile time. Compare the full
    // spelling on collision and reject duplicate and unknown fields.
    template<std::size_t N>
    class Schema {
        static constexpr auto slots=std::bit_ceil(2*N);
        std::array<std::string_view,N> names_;
        std::array<std::uint8_t,slots> indices_{};
        static constexpr auto bucket(std::string_view key) noexcept -> std::size_t {
            std::size_t hash=key.size();
            for (unsigned char c:key) hash=(hash^c)*16777619u;
            return hash&(slots-1);
        }
    public:
        consteval explicit Schema(std::string_view const (&names)[N]) : names_(std::to_array(names)) {
            static_assert(N<256);
            for (std::size_t i=0;i<N;++i) {
                auto slot=bucket(names[i]);
                while (indices_[slot]) slot=(slot+1)&(slots-1);
                indices_[slot]=static_cast<std::uint8_t>(i+1);
            }
        }
        using Values=std::array<JsonText,N>;
        [[nodiscard]] auto bind(this Schema const& self,std::span<JsonMember const> fields,Values& out) noexcept -> int {
            for (auto const& field:fields) {
                auto key=field.key.view();
                if (key.contains('\\')) return wire_invalid;
                auto slot=bucket(key);
                for (;;) {
                    auto i=self.indices_[slot];
                    if (!i) return wire_unknown;
                    if (self.names_[i-1]==key) {
                        auto& target=out[i-1];
                        if (target.size) return wire_duplicate;
                        target=field.value;
                        break;
                    }
                    slot=(slot+1)&(slots-1);
                }
            }
            return 0;
        }
    };
    inline auto present(JsonText token) noexcept -> bool {
        return token.size && token.view()!="null";
    }
    inline auto nonempty(JsonText token,char open,char close) noexcept -> bool {
        if (!present(token)) return false;
        auto text=token.view();
        if (text.size()<2 || text.front()!=open || text.back()!=close) return true;
        return text.substr(1,text.size()-2).find_first_not_of(" \r\n\t")!=text.npos;
    }
    inline auto flag(JsonText token,std::uint8_t* out) noexcept -> bool {
        *out=token.view()=="true";
        return *out || !present(token) || token.view()=="false";
    }
    inline auto positive_number(JsonText token,std::int64_t* out) noexcept -> bool {
        *out=0;
        if (!present(token)) return true;
        if (token.data[0]=='-') return false;
        auto* last=token.data+token.size;
        auto [end,error]=std::from_chars(token.data,last,*out);
        return error==std::errc{} && end==last;
    }
    inline auto simple_string(JsonText token,std::size_t limit) noexcept -> bool {
        auto text=token.view();
        return !present(token) || (text.size()>=2 && text.size()<=limit+2 && text.front()=='"' &&
            text.back()=='"' && !text.contains('\\'));
    }
    inline auto map_fields(const JsonMember *fields, std::size_t count, int filters_enabled, MapFields *out) noexcept -> int {
        if (!out) return wire_invalid;
        enum { SESSION,SEQ,TIME,NODE,PEERS,CHANGED,REMOVED,DERP,DNS,DOMAIN,FILTER,FILTERS,KEEP,TKA,PATCH,SEEN,ONLINE };
        static constexpr std::string_view keys[]={
            "MapSessionHandle","Seq","ControlTime","Node","Peers",
            "PeersChanged","PeersRemoved","DERPMap","DNSConfig","Domain",
            "PacketFilter","PacketFilters","KeepAlive","TKAInfo",
            "PeersChangedPatch","PeerSeenChange","OnlineChange"
        };
        static constexpr Schema schema(keys);
        std::array<JsonText,std::size(keys)> v{};
        if (auto err=schema.bind({fields,count},v)) return err;
        std::int64_t sequence;
        std::uint8_t keep=0;
        if (!flag(v[KEEP],&keep) || !simple_string(v[SESSION],128) || !simple_string(v[TIME],64) ||
            !simple_string(v[DOMAIN],253) || !positive_number(v[SEQ],&sequence)) return wire_invalid;
        if (((keep || !filters_enabled) && (present(v[FILTER]) || present(v[FILTERS]))) ||
            present(v[TKA]) || nonempty(v[PATCH],'[',']') || nonempty(v[SEEN],'{','}') ||
            nonempty(v[ONLINE],'{','}')) return wire_security;
        /* Keep ignored payloads available for strict schema validation. */
        int full=nonempty(v[PEERS],'[',']');
        int delta=nonempty(v[CHANGED],'[',']') || nonempty(v[REMOVED],'[',']');
        std::size_t dns=(v[DNS].size ? 1u : 0u)+(v[DOMAIN].size ? 1u : 0u);
        *out=MapFields{v[SESSION],v[SEQ],v[TIME],v[NODE],v[PEERS],v[CHANGED],v[REMOVED],
            v[DERP],v[DNS],v[DOMAIN],v[FILTER],v[FILTERS],
            static_cast<std::uint8_t>(keep ? wire_unchanged : full ? wire_full : delta ? wire_delta : wire_unchanged),
            keep,static_cast<std::uint8_t>(dns && dns==count)};
        return 0;
    }

    inline auto decode_public(JsonText t, const char *prefix, std::size_t n, std::uint8_t *key) noexcept -> int {
        if (!present(t) || t.size!=n+66 || t.data[0]!='"' || t.data[t.size-1]!='"' ||
            std::memcmp(t.data+1,prefix,n)) return -1;
        int valid=0;
        for (std::size_t i=0;i<32;i++) {
            int a=nibble(static_cast<unsigned char>(t.data[n+1+2*i])),b=nibble(static_cast<unsigned char>(t.data[n+2+2*i]));
            if (a<0 || b<0) return -1;
            key[i]=static_cast<std::uint8_t>(16*a+b);
            valid|=key[i];
        }
        return valid!=0;
    }
    inline auto node_fields(const JsonMember *fields, std::size_t count, NodeFields *out) noexcept -> int {
        if (!out) return wire_invalid;
        enum { ID,STABLE,NAME,KEY,EXPIRY,MACHINE,DISCO,ADDRESSES,ALLOWED,ENDPOINTS,HOME,CAP,TAGS,AUTHORIZED,
               EXPIRED,CERTS,SIGNATURE,CAPS,CAP_MAP,API_ONLY,MASQ4,MASQ6 };
        static constexpr std::string_view keys[]={
            "ID","StableID","Name","Key","KeyExpiry","Machine","DiscoKey",
            "Addresses","AllowedIPs","Endpoints","HomeDERP","Cap","Tags",
            "MachineAuthorized","Expired","CertDomains","KeySignature","Capabilities",
            "CapMap","UnsignedPeerAPIOnly","SelfNodeV4MasqAddrForThisPeer",
            "SelfNodeV6MasqAddrForThisPeer","Hostinfo","Created","User",
            "PrimaryRoutes","LastSeen","Online"
        };
        static constexpr Schema schema(keys);
        std::array<JsonText,std::size(keys)> v{};
        if (auto err=schema.bind({fields,count},v)) return err;
        NodeFields node={.name=v[NAME],.stable_id=v[STABLE],.expiry=v[EXPIRY],.disco=v[DISCO],
            .tags=v[TAGS],.certs=v[CERTS],.addresses=v[ADDRESSES],.allowed=v[ALLOWED],.endpoints=v[ENDPOINTS]};
        std::uint8_t machine[32],api_only;
        std::int64_t cap,home;
        if (!positive_number(v[ID],&node.id) || !node.id || decode_public(v[KEY],"nodekey:",8,node.key)!=1 ||
            (present(v[MACHINE]) && decode_public(v[MACHINE],"mkey:",5,machine)!=1)) return wire_identity;
        if (!flag(v[AUTHORIZED],&node.authorized) || !flag(v[EXPIRED],&node.expired) || !flag(v[API_ONLY],&api_only) ||
            !positive_number(v[CAP],&cap) || !positive_number(v[HOME],&home) || home>65535 ||
            !simple_string(v[NAME],253) || !simple_string(v[STABLE],128) ||
            !simple_string(v[EXPIRY],64) || !simple_string(v[DISCO],128)) return wire_invalid;
        if (api_only || cap>148 || present(v[MASQ4]) || present(v[MASQ6]) ||
            nonempty(v[CAPS],'[',']') || nonempty(v[CAP_MAP],'{','}') ||
            (present(v[SIGNATURE]) && (v[SIGNATURE].size!=2 || std::memcmp(v[SIGNATURE].data,"\"\"",2))))
            return wire_security;
        if (present(v[DISCO]) && v[DISCO].size>2) {
            int discovery=decode_public(v[DISCO],"discokey:",9,node.discovery);
            if (discovery<0) return wire_identity;
            node.has_discovery=static_cast<std::uint8_t>(discovery);
        }
        node.home=static_cast<std::uint16_t>(home);
        node.capability=static_cast<std::uint8_t>(cap);
        *out=node;
        return 0;
    }

    /* Typed integer lists in the Map schema. Consume the original borrowed JSON
     * field and enforce the protocol budget before growing any container. */
    inline auto skip_space(JsonText *s) noexcept -> void {
        while (s->size && (*s->data==' ' || *s->data=='\t' || *s->data=='\r' || *s->data=='\n')) {
            ++s->data;
            --s->size;
        }
    }
    inline auto integer_list(JsonText input, std::int64_t *ids, std::size_t capacity, std::size_t *used,
                            std::int64_t self, std::uint64_t *mask) noexcept -> int {
        if (!input.data || !used || (capacity && !ids && !mask)) return wire_invalid;
        *used=0;
        skip_space(&input);
        if (!input.size || *input.data!='[') return wire_invalid;
        ++input.data;
        --input.size;
        skip_space(&input);
        if (!input.size) return wire_invalid;
        if (*input.data!=']') for (;;) {
            if (*used==capacity) return wire_capacity;
            auto* start=input.data;
            auto* last=input.data+input.size;
            std::int64_t value;
            auto [end,error]=std::from_chars(start,last,value);
            if (error!=std::errc{}) return wire_invalid;
            auto digits=start+(*start=='-');
            if (end-digits>1 && *digits=='0') return wire_invalid;
            input={end,static_cast<std::size_t>(last-end)};
            if (mask) {
                if (value>=0 && value<256) mask[value/64]|=std::uint64_t{1}<<(value%64);
            } else {
                if (value<=0) return wire_identity;
                if (value==self || std::ranges::contains(std::span(ids,*used),value)) return wire_duplicate;
                ids[*used]=value;
            }
            ++*used;
            skip_space(&input);
            if (!input.size) return wire_invalid;
            if (*input.data==']') break;
            if (*input.data!=',') return wire_invalid;
            ++input.data;
            --input.size;
            skip_space(&input);
            if (!input.size) return wire_invalid;
        }
        ++input.data;
        --input.size;
        skip_space(&input);
        return input.size ? wire_invalid : 0;
    }
    inline auto removed_ids(JsonText input, std::int64_t self, std::int64_t *ids, std::size_t capacity, std::size_t *used) noexcept -> int {
        return integer_list(input,ids,capacity,used,self,nullptr);
    }
    inline auto protocol_mask(JsonText input, std::uint64_t *mask) noexcept -> int {
        if (!mask || (!input.data && input.size)) return wire_invalid;
        std::memset(mask,0,sizeof(*mask)*4);
        std::size_t count=0;
        if (present(input)) {
            int rc=integer_list(input,nullptr,256,&count,0,mask);
            if (rc) return rc;
        }
        if (!count) mask[0]=(std::uint64_t{1}<<1)|(std::uint64_t{1}<<6)|(std::uint64_t{1}<<17)|(std::uint64_t{1}<<58);
        return 0;
    }
}
