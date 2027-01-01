export module plugin.tailscale.map_decode;
import std;
export import plugin.tailscale.cursor;
export import plugin.tailscale.path_policy;
export import plugin.tailscale.framing;

export namespace tailscale::wire {
    inline auto map_object(JsonText text, JsonMember *fields, std::size_t *count) noexcept -> int {
        return json_collection(text,fields,nullptr,64,count) ? wire_json : 0;
    }
    inline auto read_register(JsonText text, RegisterFields *out) noexcept -> int {
        if (!out) return wire_invalid;
        JsonMember fields[64];
        std::size_t count;
        if (map_object(text,fields,&count)) return wire_json;
        enum { USER,LOGIN,EXPIRED,AUTHORIZED,URL,SIGNATURE,ERROR_TEXT };
        static constexpr std::string_view keys[]={
            "User","Login","NodeKeyExpired","MachineAuthorized","AuthURL","NodeKeySignature","Error"
        };
        static constexpr Schema schema(keys);
        std::array<JsonText,std::size(keys)> v{};
        int rc=schema.bind({fields,count},v);
        if (rc) return rc==wire_unknown ? wire_json : rc;
        std::uint8_t expired,authorized;
        if (!flag(v[EXPIRED],&expired) || !flag(v[AUTHORIZED],&authorized)) return wire_invalid;
        for (std::size_t i=URL;i<=ERROR_TEXT;i++) {
            if (present(v[i]) && (v[i].data[0]!='"' || v[i].size>(i==ERROR_TEXT ? 4098u : 8194u)))
                return wire_invalid;
        }
        int state=registration(authorized,expired,present(v[URL]) && v[URL].size>2,
            present(v[ERROR_TEXT]) && v[ERROR_TEXT].size>2,present(v[SIGNATURE]) && v[SIGNATURE].size>2);
        if (state==wire_unsupported) return wire_security;
        *out=RegisterFields{v[ERROR_TEXT],v[URL],v[USER],v[LOGIN],authorized,static_cast<std::uint8_t>(state)};
        return 0;
    }
    inline auto map_decimal(const char *p, std::size_t n) noexcept -> unsigned {
        unsigned value=0;
        for (std::size_t i=0;i<n;i++) {
            if (p[i]<'0' || p[i]>'9') return 10000;
            value=value*10+static_cast<unsigned>(p[i]-'0');
        }
        return value;
    }
    inline auto map_expiry(MapNode *node) noexcept -> int {
        JsonText v=node->fields.expiry;
        node->has_expiry=0;
        if (!present(v) || v.size==2) return 0;
        if (v.size<22 || v.size>32) return wire_invalid;
        const char *s=v.data+1;
        std::size_t n=v.size-2;
        if (n==20 && !std::memcmp(s,"0001-01-01T00:00:00Z",20)) return 0;
        if (s[4]!='-' || s[7]!='-' || s[10]!='T' || s[13]!=':' || s[16]!=':' || s[n-1]!='Z') return wire_invalid;
        if (n>20) {
            if (n<22 || s[19]!='.') return wire_invalid;
            for (std::size_t i=20;i<n-1;i++) if (s[i]<'0' || s[i]>'9') return wire_invalid;
        }
        unsigned y=map_decimal(s,4),m=map_decimal(s+5,2),day=map_decimal(s+8,2);
        unsigned h=map_decimal(s+11,2),min=map_decimal(s+14,2),sec=map_decimal(s+17,2);
        if (!y || y>9999 || !m || m>12 || day>31 || h>23 || min>59 || sec>59) return wire_invalid;
        auto date=std::chrono::year(static_cast<int>(y))/m/day;
        if (!date.ok()) return wire_invalid;
        auto days=std::chrono::sys_days(date).time_since_epoch().count();
        /* Truncate the fractional part so expiration is never extended. */
        node->expiry_seconds=days*86400+h*3600+min*60+sec;
        node->has_expiry=1;
        return 0;
    }
    inline auto map_addresses(JsonText field, ParseAddress parse, RoutePrefix *prefixes,
                             MessageEndpoint *endpoints, std::uint8_t *written) noexcept -> int {
        *written=0;
        if (!present(field)) return 0;
        JsonText items[wire_prefixes];
        std::size_t n;
        if (json_collection(field,nullptr,items,endpoints ? wire_endpoints : wire_prefixes,&n)) return wire_invalid;
        for (std::size_t i=0;i<n;i++) {
            JsonText s=items[i];
            if (s.size>(endpoints ? 82u : 66u)) return wire_limit;
            if (!simple_string(s,80)) return wire_invalid;
            if (!present(s)) return wire_bad_address;
            ++s.data;
            s.size-=2;
            if (!s.size || std::memchr(s.data,'%',s.size)) return wire_bad_address;
            MessageEndpoint ep={};
            if (endpoints) {
                if (!parse(s,1,&ep) || !ep.port || (ep.family!=4 && ep.family!=6)) return wire_bad_address;
                for (std::size_t j=0;j<i;j++)
                    if (ep.family==endpoints[j].family && ep.port==endpoints[j].port &&
                        !std::memcmp(ep.address,endpoints[j].address,16)) return wire_duplicate;
                endpoints[i]=ep;
            } else {
                const char *slash=static_cast<char const*>(std::memchr(s.data,'/',s.size));
                if (!slash || slash==s.data || slash==s.data+s.size-1) return wire_bad_address;
                const char *end=s.data+s.size;
                unsigned bits=0;
                for (const char *p=slash+1;p<end;p++) {
                    if (*p<'0' || *p>'9') return wire_bad_address;
                    bits=bits*10+static_cast<unsigned>(*p-'0');
                    if (bits>128) return wire_bad_address;
                }
                s.size=static_cast<std::size_t>(slash-s.data);
                if (std::memchr(s.data,'[',s.size) || std::memchr(s.data,']',s.size) || !parse(s,0,&ep)) return wire_bad_address;
                RoutePrefix *a=prefixes+i;
                std::memcpy(a->address,ep.address,16);
                a->family=ep.family;
                a->bits=static_cast<std::uint8_t>(bits);
                if (!canonical_prefix(a)) return wire_bad_address;
                for (std::size_t j=0;j<i;j++)
                    if (a->family==prefixes[j].family && a->bits==prefixes[j].bits &&
                        !std::memcmp(a->address,prefixes[j].address,16)) return wire_duplicate;
            }
        }
        *written=static_cast<std::uint8_t>(n);
        return 0;
    }
    inline auto map_node(JsonText input, ParseAddress parse, MapNode *node) noexcept -> int {
        JsonMember fields[64];
        std::size_t n;
        if (map_object(input,fields,&n)) return wire_json;
        NodeFields *f=&node->fields;
        int rc=node_fields(fields,n,f);
        if (rc) return rc==wire_unknown ? wire_invalid : rc;
        node->original=input;
        if ((rc=map_expiry(node))) return rc;
        if (present(f->certs)) {
            JsonText certs[16];
            if (json_collection(f->certs,nullptr,certs,16,&n)) return wire_invalid;
            for (std::size_t i=0;i<n;i++) {
                if (!present(certs[i]) || certs[i].size==2 || !simple_string(certs[i],253)) return wire_invalid;
                for (std::size_t j=0;j<i;j++) if (certs[i].size==certs[j].size &&
                    !std::memcmp(certs[i].data,certs[j].data,certs[i].size)) return wire_duplicate;
            }
        }
        if ((rc=map_addresses(f->addresses,parse,node->addresses,nullptr,&node->address_count))) return rc;
        if ((rc=map_addresses(f->allowed,parse,node->allowed,nullptr,&node->allowed_count))) return rc;
        return map_addresses(f->endpoints,parse,nullptr,node->endpoints,&node->endpoint_count);
    }
    inline auto map_peers(JsonText input, ParseAddress parse, const std::uint8_t *local,
                         MapNode *peers, std::uint8_t *written) noexcept -> int {
        *written=0;
        if (!present(input)) return 0;
        JsonText items[wire_peers];
        std::size_t n;
        if (json_collection(input,nullptr,items,wire_peers,&n)) return wire_invalid;
        for (std::size_t i=0;i<n;i++) {
            int rc=map_node(items[i],parse,peers+i);
            if (rc) return rc;
            const NodeFields *f=&peers[i].fields;
            if (!std::memcmp(f->key,local,32)) return wire_identity;
            for (std::size_t j=0;j<i;j++) if (peers[j].fields.id==f->id || !std::memcmp(peers[j].fields.key,f->key,32))
                return wire_duplicate;
        }
        *written=static_cast<std::uint8_t>(n);
        return 0;
    }
    inline auto read_map(JsonText input, const std::uint8_t *local, int filters_enabled,
                        ParseAddress parse, MapFrame *out) noexcept -> int {
        if (!out || !local || !parse) return wire_invalid;
        JsonMember fields[64];
        std::size_t count;
        if (map_object(input,fields,&count)) return wire_json;
        MapFields *f=&out->fields;
        int rc=map_fields(fields,count,filters_enabled,f);
        if (rc) return rc==wire_unknown ? wire_json : rc;
        std::int64_t self=0;
        out->has_self=static_cast<std::uint8_t>(present(f->node));
        if (out->has_self) {
            if ((rc=map_node(f->node,parse,&out->self))) return rc;
            if (std::memcmp(out->self.fields.key,local,32)) return wire_identity;
            self=out->self.fields.id;
        }
        if ((rc=map_peers(f->peers,parse,local,out->peers,&out->peer_count))) return rc;
        if ((rc=map_peers(f->changed,parse,local,out->changed,&out->changed_count))) return rc;
        if (self) {
            for (std::size_t i=0;i<out->peer_count;i++) if (out->peers[i].fields.id==self) return wire_duplicate;
            for (std::size_t i=0;i<out->changed_count;i++) if (out->changed[i].fields.id==self) return wire_duplicate;
        }
        count=0;
        if (present(f->removed)) {
            rc=removed_ids(f->removed,self,out->removed,wire_peers,&count);
            if (rc) return rc==wire_capacity ? wire_invalid : rc;
        }
        out->removed_count=static_cast<std::uint8_t>(count);
        /* KeepAlive must not smuggle an unsupported field or install a delta. */
        if (f->keep_alive) {
            out->has_self=out->peer_count=out->changed_count=out->removed_count=0;
            f->node=f->peers=f->changed=f->removed=f->derp=f->dns=f->domain=JsonText{};
        }
        return 0;
    }
}
