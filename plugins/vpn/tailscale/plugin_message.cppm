export module plugin.tailscale.message;
import std;
export import plugin.tailscale.cursor;
export import plugin.tailscale.path_policy;

export namespace tailscale::wire {
    // Bounded writer over the caller's final HTTP body. No staging string
    // contains the enrollment key. A failed writer never resumes writing.
    class Writer {
        std::span<char> out_;
        std::size_t used_{};
        int error_{};

    public:
        explicit Writer(std::span<std::uint8_t> out) noexcept
            : out_(reinterpret_cast<char*>(out.data()),out.size()) {}

        auto result(this Writer const& self) noexcept -> int {
            return self.error_ ? self.error_ : static_cast<int>(self.used_);
        }
        auto append(this Writer& self,std::string_view text) noexcept -> void {
            if (self.error_) return;
            if (text.size()>self.out_.size()-self.used_) { self.error_=wire_capacity; return; }
            if (!text.empty()) std::memcpy(self.out_.data()+self.used_,text.data(),text.size());
            self.used_+=text.size();
        }
        auto number(this Writer& self,unsigned value,int base=10) noexcept -> void {
            if (self.error_) return;
            auto* start=self.out_.data();
            auto [end,error]=std::to_chars(start+self.used_,start+self.out_.size(),value,base);
            if (error!=std::errc{}) self.error_=wire_capacity;
            else self.used_=static_cast<std::size_t>(end-start);
        }
        auto quoted(this Writer& self,std::string_view value,std::size_t bound) noexcept -> void {
            if (self.error_) return;
            if (value.empty() || value.size()>bound) { self.error_=wire_invalid; return; }
            self.append("\"");
            JsonText tail{value.data(),value.size()};
            auto* begin=value.data();
            while (tail.size) {
                unsigned char c=*tail.data;
                if (c<32 || c==127) { self.error_=wire_invalid; return; }
                if (c>=128) {
                    if (!json_utf8(&tail)) { self.error_=wire_invalid; return; }
                    continue;
                }
                if (c=='"' || c=='\\') {
                    self.append({begin,tail.data});
                    self.append("\\");
                    begin=tail.data;
                }
                ++tail.data;
                --tail.size;
            }
            self.append({begin,tail.data});
            self.append("\"");
        }
        auto public_key(this Writer& self,std::span<std::uint8_t const,32> key) noexcept -> void {
            if (self.error_) return;
            if (self.out_.size()-self.used_<65) { self.error_=wire_capacity; return; }
            constexpr std::string_view digits="0123456789abcdef";
            for (auto byte:key) {
                self.out_[self.used_++]=digits[byte>>4];
                self.out_[self.used_++]=digits[byte&15];
            }
            self.out_[self.used_++]='"';
        }
        auto address(this Writer& self,std::span<std::uint8_t const,16> ip,std::uint8_t family) noexcept -> void {
            if (family==4) {
                for (std::size_t i=0;i<4;++i) {
                    if (i) self.append(".");
                    self.number(ip[i]);
                }
                return;
            }
            auto word=[&](std::size_t i) { return be16(ip.data()+2*i); };
            std::size_t start=8,longest=1;
            for (std::size_t i=0;i<8;) {
                if (word(i)) { ++i; continue; }
                auto j=i;
                while (i<8 && !word(i)) ++i;
                if (i-j>longest) { start=j; longest=i-j; }
            }
            for (std::size_t i=0;i<8;) {
                if (i==start) { self.append("::"); i+=longest; continue; }
                if (i && i!=start+longest) self.append(":");
                self.number(word(i++),16);
            }
        }
    };

    inline auto nonzero(std::span<std::uint8_t const> bytes) noexcept -> bool {
        return std::ranges::any_of(bytes,[](auto b){return b!=0;});
    }
    inline auto message(std::span<std::uint8_t> dst,ControlMessage const& request) noexcept -> int {
        if (!nonzero(request.node) || request.kind>wire_map_endpoints ||
            (!request.endpoints.empty() && request.kind!=wire_map_endpoints) ||
            request.endpoints.size()>16 || request.routes.size()>32) return wire_invalid;
        Writer out(dst);
        out.append(R"({"Version":148,"NodeKey":"nodekey:)");
        out.public_key(request.node);
        if (request.kind==wire_register) {
            // Unenrolled devices without an auth key request interactive login.
            if (!request.auth.empty()) {
                out.append(R"(,"Auth":{"AuthKey":)");
                out.quoted(request.auth,4096);
                out.append("}");
            }
            out.append(R"(,"Hostinfo":{"Hostname":)");
            out.quoted(request.hostname,253);
            out.append(R"(,"OS":)");
            out.quoted(request.os,64);
            out.append(R"(,"IPNVersion":)");
            out.quoted(request.client,128);
        } else {
            if (request.disco) {
                if (!nonzero(*request.disco)) return wire_bad_disco;
                out.append(R"(,"DiscoKey":"discokey:)");
                out.public_key(*request.disco);
            }
            out.append(request.kind==wire_map_stream ? R"(,"Stream":true,"KeepAlive":true)" : R"(,"OmitPeers":true)");
            if (!request.routes.empty()) out.append(R"(,"Hostinfo":{)");
        }
        if (!request.routes.empty()) {
            if (request.kind==wire_register) out.append(",");
            out.append(R"("RoutableIPs":[)");
            bool first=true;
            for (auto const& prefix:request.routes) {
                if (!canonical_prefix(&prefix)) return wire_bad_address;
                out.append(std::exchange(first,false) ? "\"" : ",\"");
                out.address(prefix.address,prefix.family);
                out.append("/");
                out.number(prefix.bits);
                out.append("\"");
            }
            out.append("]");
        }
        if (request.kind==wire_register || !request.routes.empty()) out.append("}");
        if (request.kind==wire_register) {
            out.append(request.ephemeral ? R"(,"Ephemeral":true)" : R"(,"Ephemeral":false)");
        } else if (request.kind==wire_map_endpoints) {
            out.append(R"(,"Endpoints":[)");
            bool first=true;
            for (auto const& ep:request.endpoints) {
                if (!ep.port || (ep.family!=4 && ep.family!=6) ||
                    !nonzero(std::span(ep.address).first(ep.family==4 ? 4 : 16))) return wire_bad_address;
                out.append(std::exchange(first,false) ? "\"" : ",\"");
                if (ep.family==6) out.append("[");
                out.address(ep.address,ep.family);
                out.append(ep.family==6 ? "]:" : ":");
                out.number(ep.port);
                out.append("\"");
            }
            out.append(R"(],"EndpointTypes":[)");
            for (std::size_t i=0;i<request.endpoints.size();++i) out.append(i ? ",1" : "1");
            out.append("]");
        }
        out.append("}");
        return out.result();
    }

    inline auto cert_request(std::span<std::uint8_t> dst,std::span<std::uint8_t const,32> node,
                             std::uint16_t version,std::string_view name,std::string_view type,
                             std::string_view value) noexcept -> int {
        if (!nonzero(node) || !version || name.empty()!=type.empty()) return wire_invalid;
        Writer out(dst);
        out.append(name.empty() ? R"({"CapVersion":)" : R"({"Version":)");
        out.number(version);
        out.append(R"(,"NodeKey":"nodekey:)");
        out.public_key(node);
        if (name.empty()) out.append(R"(,"Audience":)");
        else {
            out.append(R"(,"Name":)");
            out.quoted(name,253);
            out.append(R"(,"Type":)");
            out.quoted(type,16);
            out.append(R"(,"Value":)");
        }
        out.quoted(value,512);
        out.append("}");
        return out.result();
    }
}
