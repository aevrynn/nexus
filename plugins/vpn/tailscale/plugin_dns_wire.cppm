export module plugin.tailscale.dns_wire;
import std;
export import plugin.tailscale.cursor;

export namespace tailscale::wire {
    inline auto label_suffix(const char *name, std::size_t n, const char *suffix, std::size_t len) noexcept -> int {
        return name && suffix && len && len<=n && (len==n || name[n-len-1]=='.') && !std::memcmp(name+n-len,suffix,len);
    }
    inline auto dns_route(const char *name, std::size_t n, const DnsRule *rules, std::size_t count,
                                      int allow_defaults, int via_exit, int local) noexcept -> DnsMatch {
        DnsMatch miss={std::size_t(-1),wire_dns_none,0};
        if (!name || !n || !rules) return miss;
        std::size_t best=std::size_t(-1),primary=std::size_t(-1),backup=std::size_t(-1);
        for (std::size_t i=0;i<count;i++) {
            const DnsRule *r=rules+i;
            if (r->kind==wire_dns_default) primary=i;
            else if (r->kind==wire_dns_fallback) backup=i;
            else if (label_suffix(name,n,r->suffix,r->length)) {
                if (local && r->kind==wire_dns_local) return DnsMatch{i,wire_dns_local,0};
                if (r->kind==wire_dns_split && (best==std::size_t(-1) || r->length>=rules[best].length)) best=i;
            }
        }
        if (best==std::size_t(-1) && allow_defaults) {
            best=primary;
            if (primary==std::size_t(-1) || (via_exit && !rules[primary].exit_capable && backup!=std::size_t(-1)))
                best=backup;
        }
        if (best==std::size_t(-1)) return miss;
        return DnsMatch{best,rules[best].kind,static_cast<std::uint8_t>(via_exit && rules[best].exit_capable)};
    }

    inline auto via_host(const char *name, std::size_t n, const char *suffix, std::size_t len, std::uint8_t *ipv6) noexcept -> int {
        if (!name || !ipv6 || n<13) return 0;
        std::size_t end=0;
        while (end<n && name[end]!='.') ++end;
        if (end+1<n) {
            const char *domain=name+end+1;
            std::size_t size=n-end-1;
            if (!label_suffix(domain,size,"ts.net",6) && !label_suffix(domain,size,"tailscale.net",13) &&
                !label_suffix(domain,size,suffix,len)) return 0;
        }
        std::uint8_t address[16]={0xfd,0x7a,0x11,0x5c,0xa1,0xe0,0x0b,0x1a};
        std::size_t pos=0;
        for (std::size_t i=12;i<16;i++) {
            std::size_t start=pos;
            unsigned part=0;
            while (pos<end && name[pos]>='0' && name[pos]<='9') {
                part=part*10u+static_cast<unsigned>(name[pos++]-'0');
                if (part>255 || pos-start>3) return 0;
            }
            if (start==pos || (pos-start>1 && name[start]=='0') || pos>=end || name[pos++]!='-') return 0;
            address[i]=static_cast<std::uint8_t>(part);
        }
        if (end-pos<5 || std::memcmp(name+pos,"via-",4)) return 0;
        pos+=4;
        std::uint32_t base=10,site=0;
        if (end-pos>1 && name[pos]=='0') {
            char c=name[++pos];
            base=c=='x' ? 16 : c=='b' ? 2 : 8;
            if (c=='x' || c=='b' || c=='o') ++pos;
        }
        if (pos==end) return 0;
        for (;pos<end;pos++) {
            unsigned c=ascii_fold(static_cast<unsigned char>(name[pos]));
            unsigned digit=c>='0' && c<='9' ? c-'0' : c>='a' && c<='f' ? c-'a'+10 : 16;
            if (digit>=base || site>(std::numeric_limits<std::uint32_t>::max()-digit)/base) return 0;
            site=site*base+digit;
        }
        put16(address+8,static_cast<std::uint16_t>(site>>16));
        put16(address+10,static_cast<std::uint16_t>(site));
        std::memcpy(ipv6,address,16);
        return 1;
    }

    /* Keep the full encrypted DNS URL, including path, but strip brackets and
     * explicit ports from a bare DNS host. The returned slice borrows input. */
    inline auto dns_endpoint(JsonText input, JsonText *address) noexcept -> std::uint16_t {
        if (!address || !input.data) return 0;
        while (input.size && (*input.data==' ' || *input.data=='\t')) { ++input.data; --input.size; }
        while (input.size && (input.data[input.size-1]==' ' || input.data[input.size-1]=='\t')) --input.size;
        if (!input.size) return 0;
        std::size_t scheme=0;
        unsigned port=53;
        if (input.size>=8 && !std::memcmp(input.data,"https://",8)) { scheme=8; port=443; }
        else if (input.size>=7 && !std::memcmp(input.data,"http://",7)) { scheme=7; port=80; }
        else if (input.size>=6 && !std::memcmp(input.data,"tls://",6)) { scheme=6; port=853; }
        const char *host=input.data+scheme;
        std::size_t n=input.size-scheme;
        if (scheme) {
            const char *slash=static_cast<char const*>(std::memchr(host,'/',n));
            if (slash) n=static_cast<std::size_t>(slash-host);
        }
        if (!n) return 0;
        const char *end=host+n,*digits=nullptr;
        if (*host=='[') {
            const char *close=static_cast<char const*>(std::memchr(++host,']',n-1));
            if (!close) return 0;
            n=static_cast<std::size_t>(close-host);
            if (close+1<end) {
                if (close[1]!=':') return 0;
                digits=close+2;
            }
        } else {
            const char *colon=static_cast<char const*>(std::memchr(host,':',n));
            if (colon && !std::memchr(colon+1,':',static_cast<std::size_t>(end-colon-1))) {
                digits=colon+1;
                n=static_cast<std::size_t>(colon-host);
            }
        }
        if (!n && !scheme) return 0;
        if (digits) {
            port=0;
            for (;digits<end;digits++) {
                if (*digits<'0' || *digits>'9') return 0;
                port=port*10+static_cast<unsigned>(*digits-'0');
                if (port>65535) return 0;
            }
            if (!port) return 0;
        }
        *address=scheme ? input : JsonText{host,n};
        return static_cast<std::uint16_t>(port);
    }
    struct DnsBatch {
        DnsEmit emit;
        void *user;
        DnsItem items[32];
        std::size_t used;
    };
    inline auto dns_flush(DnsBatch *b) noexcept -> int {
        int rc=b->used ? b->emit(b->user,b->items,b->used) : 0;
        b->used=0;
        return rc;
    }
    inline auto dns_push(DnsBatch *b, DnsItem item) noexcept -> int {
        b->items[b->used++]=item;
        return b->used==32 ? dns_flush(b) : 0;
    }
    inline auto dns_string(JsonText t, JsonText *out) noexcept -> int {
        if (t.size<2 || t.data[0]!='"' || t.data[t.size-1]!='"') return 0;
        *out=JsonText{t.data+1,t.size-2};
        return 1;
    }
    inline auto dns_key(JsonText key, const char *name) noexcept -> int {
        return key.size==std::strlen(name) && !std::memcmp(key.data,name,key.size);
    }
    inline auto dns_strings(JsonText v, std::uint8_t kind, DnsBatch *batch) noexcept -> int {
        JsonCursor cursor={v,0};
        while (cursor.input.size) {
            JsonText entries[32];
            std::size_t n;
            if (json_next(&cursor,nullptr,entries,32,&n)) return wire_invalid;
            for (std::size_t i=0;i<n;i++) {
                DnsItem item={.kind=kind};
                if (!dns_string(entries[i],&item.name)) return wire_invalid;
                if (batch) {
                    int rc=dns_push(batch,item);
                    if (rc) return rc;
                }
            }
        }
        return 0;
    }
    inline auto dns_record(JsonText v, std::uint8_t kind, DnsBatch *batch) noexcept -> int {
        DnsItem item={.kind=kind};
        JsonCursor cursor={v,0};
        while (cursor.input.size) {
            JsonMember fields[8];
            std::size_t n;
            if (json_next(&cursor,fields,nullptr,8,&n)) return wire_invalid;
            for (std::size_t i=0;i<n;i++) {
                JsonText key=fields[i].key,value=fields[i].value;
                if (kind==wire_dns_record) {
                    if (dns_key(key,"Name") && !dns_string(value,&item.name)) return wire_invalid;
                    if (dns_key(key,"Type") && !dns_string(value,&item.type)) return wire_invalid;
                    if (dns_key(key,"Value") && !dns_string(value,&item.value)) return wire_invalid;
                } else if (dns_key(key,"Addr")) {
                    if (!dns_string(value,&item.name)) return wire_invalid;
                } else if (dns_key(key,"UseWithExitNode")) {
                    if (!present(value) || !flag(value,&item.flag)) return wire_invalid;
                } else if (dns_key(key,"BootstrapResolution") && dns_strings(value,0,nullptr)) return wire_invalid;
            }
        }
        return dns_push(batch,item);
    }
    inline auto dns_records(JsonText v, std::uint8_t kind, DnsBatch *batch) noexcept -> int {
        JsonCursor cursor={v,0};
        while (cursor.input.size) {
            JsonText entries[16];
            std::size_t n;
            if (json_next(&cursor,nullptr,entries,16,&n)) return wire_invalid;
            for (std::size_t i=0;i<n;i++) {
                int rc=dns_record(entries[i],kind,batch);
                if (rc) return rc;
            }
        }
        return 0;
    }
    inline auto dns_routes(JsonText v, DnsBatch *batch) noexcept -> int {
        JsonCursor cursor={v,0};
        while (cursor.input.size) {
            JsonMember entries[16];
            std::size_t n;
            if (json_next(&cursor,entries,nullptr,16,&n)) return wire_invalid;
            for (std::size_t i=0;i<n;i++) {
                int rc=dns_push(batch,DnsItem{.name=entries[i].key,.kind=wire_dns_route});
                if (rc) return rc;
                rc=dns_records(entries[i].value,wire_dns_route_server,batch);
                if (rc) return rc;
            }
        }
        return 0;
    }
    inline auto read_dns(JsonText input, DnsEmit emit_batch, void *user) noexcept -> int {
        if (!input.data || !input.size || !emit_batch) return wire_invalid;
        DnsBatch batch={.emit=emit_batch,.user=user};
        JsonCursor cursor={input,0};
        JsonText legacy={};
        while (cursor.input.size) {
            JsonMember fields[16];
            std::size_t n;
            if (json_next(&cursor,fields,nullptr,16,&n)) return wire_invalid;
            for (std::size_t i=0;i<n;i++) {
                JsonText key=fields[i].key,v=fields[i].value;
                int rc=0;
                if (dns_key(key,"Resolvers")) rc=dns_records(v,wire_dns_resolver,&batch);
                else if (dns_key(key,"FallbackResolvers")) rc=dns_records(v,wire_dns_backup,&batch);
                else if (dns_key(key,"Nameservers")) {
                    if (legacy.size && dns_strings(legacy,0,nullptr)) return wire_invalid;
                    legacy=v;
                }
                else if (dns_key(key,"Routes")) rc=dns_routes(v,&batch);
                else if (dns_key(key,"Domains")) rc=dns_strings(v,wire_dns_domain,&batch);
                else if (dns_key(key,"CertDomains")) rc=dns_strings(v,wire_dns_cert,&batch);
                else if (dns_key(key,"ExtraRecords")) rc=dns_records(v,wire_dns_record,&batch);
                else if (dns_key(key,"Proxied")) {
                    DnsItem item={.kind=wire_dns_proxy};
                    if (!present(v) || !flag(v,&item.flag)) return wire_invalid;
                    rc=dns_push(&batch,item);
                }
                if (rc) return rc;
            }
        }
        /* Legacy servers follow explicit resolvers regardless of JSON order. */
        if (legacy.size) {
            int rc=dns_strings(legacy,wire_dns_legacy,&batch);
            if (rc) return rc;
        }
        return dns_flush(&batch);
    }
}
