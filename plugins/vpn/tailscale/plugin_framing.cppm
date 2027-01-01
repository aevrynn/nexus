export module plugin.tailscale.framing;
import std;
export import plugin.tailscale.types;

export namespace tailscale::wire {
    inline auto derp_known(std::uint8_t type) noexcept -> int {
        return (type>=1 && type<=10) || (type>=16 && type<=21);
    }
    inline auto derp_limit(std::uint8_t type) noexcept -> std::size_t {
        switch (type) {
        case 2: return 256*1024; /* ClientInfo */
        case 4: case 5: return 32+65536; /* SendPacket, RecvPacket */
        case 10: return 64+65536; /* ForwardPacket */
        default: return 1024*1024;
        }
    }
    inline auto derp_read(const std::uint8_t *p, std::size_t n, std::uint8_t *type, std::uint32_t *payload) noexcept -> std::size_t {
        if (!p || !type || !payload || n<5) return 0;
        *type=p[0];
        *payload=static_cast<std::uint32_t>(be16(p+1))<<16 | be16(p+3);
        return 5;
    }
    inline auto derp_write(std::uint8_t *p, std::size_t n, std::uint8_t type, std::size_t payload) noexcept -> std::size_t {
        if (!p || n<5 || payload>1024*1024) return 0;
        p[0]=type;
        put16(p+1,static_cast<std::uint16_t>(payload>>16));
        put16(p+3,static_cast<std::uint16_t>(payload));
        return 5;
    }
    inline auto derp_valid(std::uint8_t type, const std::uint8_t *p, std::size_t n) noexcept -> int {
        static constexpr std::uint8_t magic[]={0x44,0x45,0x52,0x50,0xf0,0x9f,0x94,0x91};
        if ((!p && n) || n>derp_limit(type)) return 0;
        switch (type) {
        case 1: return n>=40 && !std::memcmp(p,magic,sizeof magic);
        case 2: return n>=32+24+16;
        case 3: return n>=24+16;
        case 4: case 5: case 8: case 9: return n>=32;
        case 7: return n==1;
        case 10: return n>=64;
        case 17: return n==32;
        case 18: case 19: case 21: return n>=8;
        default: return 1;
        }
    }
    inline auto handshake_read(const std::uint8_t *p, std::size_t n, std::uint16_t *version) noexcept -> int {
        if (!p || n<3) return 0;
        if (version) {
            if (n!=101 || p[2]!=1 || be16(p+3)!=96) return 0;
            *version=be16(p);
            return 1;
        }
        if (n-3!=be16(p+1)) return 0;
        if (p[0]==3 && n<=259) return 3;
        return p[0]==2 && n==51 ? 2 : 0;
    }
    inline auto handshake_write(std::uint8_t *p, std::size_t n, std::uint8_t type, std::uint16_t version) noexcept -> int {
        if (!p) return 0;
        if (type==1 && n==101) {
            put16(p,version); p[2]=1; put16(p+3,96);
        } else if (type==2 && n==51) {
            p[0]=2; put16(p+1,48);
        } else return 0;
        return 1;
    }
    inline auto record_read(const std::uint8_t *p, std::size_t n) noexcept -> std::size_t {
        if (!p || n<3 || p[0]!=4) return 0;
        std::size_t ciphertext=be16(p+1);
        return ciphertext>=16 && ciphertext<=4093 ? ciphertext+3 : 0;
    }
    inline auto record_write(std::uint8_t *p, std::size_t n, std::size_t plain) noexcept -> std::size_t {
        if (!p || n<3 || plain>4077) return 0;
        p[0]=4; put16(p+1,static_cast<std::uint16_t>(plain+16));
        return plain+19;
    }
    inline auto upgrade_request(std::uint8_t *dst, std::size_t capacity, const char *authority, std::size_t n) noexcept -> std::size_t {
        static constexpr char head[]="GET /derp HTTP/1.1\r\nHost: ";
        static constexpr char tail[]="\r\nConnection: Upgrade\r\nUpgrade: DERP\r\n\r\n";
        const std::size_t fixed=sizeof(head)+sizeof(tail)-2;
        if (!dst || !authority || !n || n>259 || capacity<fixed+n) return 0;
        for (std::size_t i=0;i<n;i++) {
            unsigned char c=static_cast<unsigned char>(authority[i]);
            if ((c<32 && c!='\t') || c==127) return 0;
        }
        std::memcpy(dst,head,sizeof(head)-1);
        std::memcpy(dst+sizeof(head)-1,authority,n);
        std::memcpy(dst+sizeof(head)-1+n,tail,sizeof(tail)-1);
        return fixed+n;
    }
    inline auto same_name(const char *s, std::size_t n, const char *lower) noexcept -> int {
        if (std::strlen(lower)!=n) return 0;
        for (std::size_t i=0;i<n;i++) if (ascii_fold(static_cast<unsigned char>(s[i]))!=static_cast<unsigned char>(lower[i])) return 0;
        return 1;
    }
    inline auto has_upgrade(const char *s, std::size_t n) noexcept -> int {
        for (std::size_t i=0;i<n;) {
            while (i<n && (s[i]==' ' || s[i]=='\t')) i++;
            std::size_t start=i;
            while (i<n && s[i]!=',') i++;
            std::size_t end=i;
            while (end>start && (s[end-1]==' ' || s[end-1]=='\t')) end--;
            if (same_name(s+start,end-start,"upgrade")) return 1;
            if (i<n) i++;
        }
        return 0;
    }
    inline auto upgrade_field(std::uint8_t *state, const char *name, std::size_t n, const char *value, std::size_t len) noexcept -> int {
        if (!state || (!value && len)) return 0;
        if (!name) return !n && !value && !len && *state==3;
        if (same_name(name,n,"connection")) {
            if ((*state&1) || !has_upgrade(value,len)) return 0;
            *state|=1;
        } else if (same_name(name,n,"upgrade")) {
            if ((*state&2) || !same_name(value,len,"derp")) return 0;
            *state|=2;
        } else if (same_name(name,n,"transfer-encoding") ||
                   (same_name(name,n,"content-length") && (len!=1 || *value!='0'))) return 0;
        return 1;
    }

    inline constexpr std::uint8_t mapped_v4[12]={0,0,0,0,0,0,0,0,0,0,255,255};
    inline auto disco_address(const std::uint8_t *p, std::size_t n, std::uint8_t *family, std::uint8_t *address, std::uint16_t *port) noexcept -> int {
        static constexpr std::array<std::uint8_t,16> zero{};
        if (!p || n<18 || !family || !address || !port || !be16(p+16)) return 0;
        int mapped=!std::memcmp(p,mapped_v4,12);
        if (!std::memcmp(mapped ? p+12 : p,zero.data(),mapped ? 4 : 16)) return 0;
        *family=mapped ? 4 : 6; *port=be16(p+16);
        if (mapped) {
            std::memcpy(address,p+12,4);
            std::memset(address+4,0,12);
        } else std::memcpy(address,p,16);
        return 1;
    }
    inline auto disco_write_address(std::uint8_t *p, std::size_t n, std::uint8_t family, const std::uint8_t *address, std::uint16_t port) noexcept -> std::size_t {
        if (!p || n<18 || !address || !port) return 0;
        if (family==4) {
            std::memcpy(p,mapped_v4,12);
            std::memcpy(p+12,address,4);
        } else if (family==6) std::memcpy(p,address,16);
        else return 0;
        put16(p+16,port);
        return 18;
    }
    inline auto disco_ping(std::uint8_t *p, std::size_t n, const std::uint8_t *tx, const std::uint8_t *node) noexcept -> std::size_t {
        if (!p || n<46 || !tx || !node) return 0;
        p[0]=1; p[1]=0;
        std::memcpy(p+2,tx,12); std::memcpy(p+14,node,32);
        return 46;
    }
    inline auto disco_pong(std::uint8_t *p, std::size_t n, const std::uint8_t *tx, std::uint8_t family,
                              const std::uint8_t *address, std::uint16_t port) noexcept -> std::size_t {
        if (!p || n<32 || !tx || !disco_write_address(p+14,n-14,family,address,port)) return 0;
        p[0]=2; p[1]=0;
        std::memcpy(p+2,tx,12);
        return 32;
    }
    inline auto disco_read(const std::uint8_t *p, std::size_t n, const std::uint8_t *peer) noexcept -> int {
        if (!p || n<2 || n>1024 || p[1]!=0) return 0;
        switch (p[0]) {
        case 1: return n>=14 && (n<46 || (peer && !std::memcmp(p+14,peer,32))) ? 1 : 0;
        case 2: return n>=32 ? 2 : 0;
        case 3: return !((n-2)%18) && (n-2)/18<=32 ? 3 : 0;
        default: return 0;
        }
    }

    inline auto overlaps(const void *buf, std::size_t n, const void *other, std::size_t len) noexcept -> int {
        std::uintptr_t a=reinterpret_cast<std::uintptr_t>(buf), b=reinterpret_cast<std::uintptr_t>(other);
        return a<=b ? b-a<n : a-b<len;
    }
    inline auto control_request(std::span<std::uint8_t> output,std::string_view host,
                                std::string_view base,std::span<std::uint8_t const,101> initiation) noexcept -> int {
        constexpr std::string_view method="POST ";
        constexpr std::string_view first="/ts2021 HTTP/1.1\r\nHost: ";
        constexpr std::string_view middle="\r\nConnection: upgrade\r\nUpgrade: tailscale-control-protocol\r\nX-Tailscale-Handshake: ";
        constexpr std::string_view last="\r\nContent-Length: 0\r\n\r\n";
        constexpr std::string_view alphabet="ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        if (host.empty() || host.size()>512 || base.size()>2048 || (!base.empty() && base.front()!='/')) return -1;
        for (unsigned char c:host)
            if (c<33 || c>126 || std::strchr("/?#@,\\\"<>{}",c)) return -1;
        for (unsigned char c:base) if (c<33 || c>126) return -1;
        std::uint16_t version;
        if (handshake_read(initiation.data(),initiation.size(),&version)!=1) return -2;
        constexpr auto encoded_size=4*((101+2)/3);
        auto size=method.size()+base.size()+first.size()+host.size()+middle.size()+last.size()+encoded_size;
        if (output.size()<size) return -3;
        if (overlaps(output.data(),size,host.data(),host.size()) ||
            (!base.empty() && overlaps(output.data(),size,base.data(),base.size())) ||
            overlaps(output.data(),size,initiation.data(),initiation.size())) return -4;
        auto* p=output.data();
        auto append=[&](std::string_view s) {
            if (!s.empty()) std::memcpy(p,s.data(),s.size());
            p+=s.size();
        };
        append(method);
        append(base);
        append(first);
        append(host);
        append(middle);
        for (std::size_t i=0;i<initiation.size();i+=3) {
            auto a=initiation[i],b=initiation[i+1];
            auto c=i+2<initiation.size() ? initiation[i+2] : 0;
            *p++=alphabet[a>>2];
            *p++=alphabet[(a&3)<<4 | b>>4];
            *p++=alphabet[(b&15)<<2 | c>>6];
            *p++=i+2<initiation.size() ? alphabet[c&63] : '=';
        }
        append(last);
        return static_cast<int>(size);
    }
    inline auto control_connection(const char *value, std::size_t len) noexcept -> int {
        int upgrade=0;
        std::size_t start=0;
        for (;;) {
            while (start<len && (value[start]==' ' || value[start]=='\t')) ++start;
            std::size_t end=start;
            while (end<len && value[end]!=',') ++end;
            std::size_t last=end;
            while (last>start && (value[last-1]==' ' || value[last-1]=='\t')) --last;
            if (start==last || same_name(value+start,last-start,"close")) return 0;
            for (std::size_t i=start;i<last;i++) {
                unsigned char c=static_cast<unsigned char>(value[i]);
                if (c && (std::strchr("!#$%&'*+-.^_`|~",c) || (c>='0' && c<='9') ||
                          (ascii_fold(c)>='a' && ascii_fold(c)<='z'))) continue;
                return 0;
            }
            if (same_name(value+start,last-start,"upgrade")) upgrade=1;
            if (end==len) return upgrade;
            start=end+1;
        }
    }
    inline auto control_field(std::uint8_t *state, const char *name, std::size_t n, const char *value, std::size_t len) noexcept -> int {
        static constexpr char protocol[]="tailscale-control-protocol";
        if (!state || (!value && len)) return 0;
        if (!name) return !n && !value && !len && (*state&3)==3;
        if (same_name(name,n,"connection")) {
            if ((*state&1) || !control_connection(value,len)) return 0;
            *state|=1;
        } else if (same_name(name,n,"upgrade")) {
            if ((*state&2) || len!=sizeof protocol-1 || std::memcmp(value,protocol,len)) return 0;
            *state|=2;
        } else if (same_name(name,n,"content-length")) {
            if ((*state&4) || len!=1 || *value!='0') return -1;
            *state|=4;
        } else if (same_name(name,n,"transfer-encoding") || same_name(name,n,"expect") || same_name(name,n,"trailer")) return -1;
        return 1;
    }
    inline auto early_size(const std::uint8_t *p, std::size_t n) noexcept -> int {
        static const std::uint8_t magic[5]={255,255,255,'T','S'};
        if (!p || n<9) return -2;
        if (std::memcmp(p,magic,5)) return -1;
        std::uint32_t size=static_cast<std::uint32_t>(be16(p+5))<<16 | be16(p+7);
        return size<=65536 ? static_cast<int>(size) : -2;
    }
    inline auto map_size(const std::uint8_t *p, std::size_t n) noexcept -> std::size_t {
        if (!p || n<4) return 0;
        std::uint32_t size=p[0] | static_cast<std::uint32_t>(p[1])<<8 | static_cast<std::uint32_t>(p[2])<<16 | static_cast<std::uint32_t>(p[3])<<24;
        return size<=(4u<<20) ? size : 0;
    }

    inline auto registration(int authorized, int expired, int url, int error, int signature) noexcept -> int {
        if (error) return wire_denied;
        if (signature) return wire_unsupported;
        if (expired) return wire_expired;
        return url || !authorized ? wire_pending : wire_authorized;
    }
    inline auto control_failure(ControlRecovery *state, int registering, unsigned status) noexcept -> int {
        if (!status || status==408 || status==425 || status==429 || (status>=500 && status<600))
            return wire_reconnect;
        if (registering) return wire_stop;
        if (status==401 || status==403) {
            if (!state || state->reauth_pending) return wire_stop;
            state->reauth_pending=1;
            return wire_register_again;
        }
        return wire_reconnect;
    }
    inline auto retry(ControlRecovery *state, int installed) noexcept -> std::uint32_t {
        if (!state) return 0;
        if (installed) {
            *state=ControlRecovery{};
            return 0;
        }
        std::uint32_t delay=state->delay_ms;
        if (!delay) delay=250;
        if (delay>3000) delay=3000;
        state->delay_ms=delay>=1500 ? 3000 : delay*2;
        return delay;
    }

    inline auto exchange(Exchange *s, int event, std::int64_t now, const std::uint8_t *in, std::size_t n,
                        std::uint8_t *out, std::size_t capacity) noexcept -> int {
        if (!s) return wire_invalid;
        if (s->state==wire_closed) return wire_shutdown;
        if (event==wire_verified && s->state==wire_verify) { s->state=wire_ready; return 0; }
        if (event==wire_take && s->state==wire_ready) { s->state=wire_taken; return 0; }
        if (s->server ? (event!=wire_server_hello || s->state!=wire_initial) :
            !((event==wire_client_hello && s->state==wire_initial) ||
              (event==wire_client_finish && s->state==wire_wait))) return wire_invalid;
        s->state=wire_failed;
        if (now<s->last || now>=s->deadline) return wire_timeout;
        s->last=now;
        if (event==wire_client_hello) {
            if (!handshake_write(out,capacity,1,s->version)) return wire_frame;
            s->state=wire_wait;
            return 0;
        }
        if (event==wire_server_hello) {
            if (handshake_read(in,n,&s->version)!=1 || !handshake_write(out,capacity,2,0)) return wire_frame;
        } else {
            int type=handshake_read(in,n,nullptr);
            if (type==3) return wire_hint;
            if (type!=2) return wire_frame;
        }
        s->state=wire_verify;
        return 0;
    }

    inline auto authorize(ControlAuthority *s, std::uint64_t connection, const std::uint8_t *node, int event,
                         unsigned status, int registration_state, std::size_t bytes) noexcept -> int {
        static constexpr std::array<std::uint8_t,32> zero{};
        if (!s || !connection || !node || !std::memcmp(node,zero.data(),32)) return wire_stop;
        if (event==wire_open) {
            if (connection<=s->connection) return wire_stale;
            if (std::memcmp(node,s->node,32)) {
                s->recovery=ControlRecovery{};
                s->registered=0;
                std::memcpy(s->node,node,32);
            }
            s->connection=connection;
            return s->registered ? wire_proceed : wire_register_again;
        }
        if (connection!=s->connection || std::memcmp(node,s->node,32)) return wire_stale;
        if (event==wire_registration_reply) {
            if (s->registered) return wire_stale;
            if (status!=200) return control_failure(&s->recovery,1,status);
            if (registration_state==wire_pending || registration_state==wire_expired) return wire_login;
            if (registration_state!=wire_authorized) return wire_stop;
            s->registered=1;
            return wire_proceed;
        }
        if (!s->registered) return wire_stale;
        if (event==wire_map_installed) {
            retry(&s->recovery,1);
            return wire_proceed;
        }
        if (event==wire_update_reply && status==200) return bytes ? wire_reconnect : wire_proceed;
        if (event!=wire_update_reply && event!=wire_map_failure) return wire_stop;
        int action=control_failure(&s->recovery,0,status);
        if (action==wire_register_again || action==wire_stop) s->registered=0;
        return action;
    }
}
