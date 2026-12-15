export module sniff.tls;
import std;

export namespace sniff {
    enum class TlsStatus { need_more, matched, not_tls, malformed, too_large, truncated };
    struct TlsStep {
        TlsStatus status;
        std::size_t consumed=0;
        // Points into the scratch buffer supplied to feed().
        std::optional<std::string_view> server_name;
        // An ECH extension may be real or GREASE. Callers suppress the outer
        // name when it matches a recorded ECH public name, preserving GREASE SNI.
        bool ech_offered=false;
        std::optional<std::string_view> client{};
    };
    // Direct ClientHello handshake body inspection (without TLS record framing).
    // Returned server_name borrows the caller-supplied body span.
    struct ClientHelloInfo {
        TlsStatus status=TlsStatus::malformed;
        std::optional<std::string_view> server_name;
        bool ech_offered=false;
        std::optional<std::string_view> client{};
        bool quic_go_hint=false;
        bool safari_quic_hint=false;
    };
    [[nodiscard]] auto inspect_client_hello_body(std::span<std::uint8_t const> body) noexcept -> ClientHelloInfo;

    // Reads one plaintext ClientHello, including handshakes split across TLS
    // records. The caller retains the original wire for replay and supplies a
    // stable, bounded scratch buffer, disjoint from input, for the reassembled
    // handshake body. Any returned name borrows that buffer.
    class TlsSniffer {
        std::array<std::uint8_t,5> record_{};
        std::array<std::uint8_t,4> handshake_{};
        std::size_t record_header_=0, record_remaining_=0, handshake_header_=0;
        std::size_t body_size_=0, body_written_=0;
        std::uint8_t* scratch_data_=nullptr;
        std::size_t scratch_size_=0;
        bool scratch_bound_=false, body_known_=false, saw_record_=false, ech_offered_=false;
        TlsStatus state_=TlsStatus::need_more;
        std::optional<std::string_view> server_name_;
        std::optional<std::string_view> client_;

        auto parse() noexcept -> TlsStatus;
        auto feed_impl(std::span<std::uint8_t const> input, std::span<std::uint8_t> inline_scratch,
            std::vector<std::uint8_t>* dyn_scratch, std::size_t max_bytes) noexcept -> TlsStep;
    public:
        [[nodiscard]] auto feed(std::span<std::uint8_t const> input,std::span<std::uint8_t> scratch) noexcept -> TlsStep;
        // SBO + dynamic growth mode: uses inline_scratch when ClientHello body fits,
        // otherwise resizes dyn_scratch once to exact body_size (max_bytes == 0 = unbounded).
        [[nodiscard]] auto feed_growable(std::span<std::uint8_t const> input,std::span<std::uint8_t> inline_scratch,
            std::vector<std::uint8_t>& dyn_scratch,std::size_t max_bytes) noexcept -> TlsStep;
        [[nodiscard]] auto finish() noexcept -> TlsStatus;
    };
}

module :private;

namespace sniff {
    namespace {
        auto valid_sni_name(std::string_view name) noexcept -> bool {
            if (name.empty() || name.size()>253) return false;
            std::size_t start=0;
            bool non_numeric=false;
            for (std::size_t i=0;i<=name.size();++i) {
                if (i==name.size() || name[i]=='.') {
                    if (i==start || i-start>63 || name[start]=='-' || name[i-1]=='-') return false;
                    start=i+1;
                } else {
                    char c=name[i];
                    if (!((c>='a' && c<='z') || (c>='A' && c<='Z') || (c>='0' && c<='9') || c=='-')) return false;
                    non_numeric|=!(c>='0' && c<='9');
                }
            }
            return non_numeric;
        }
        auto is_grease_u16(std::size_t v) noexcept -> bool {
            return (v&0x0f0fu)==0x0a0au && ((v>>8)==(v&0xffu));
        }
    }
    auto inspect_client_hello_body(std::span<std::uint8_t const> body) noexcept -> ClientHelloInfo {
        ClientHelloInfo out{};
        std::size_t pos=0;
        auto take=[&](std::size_t n) -> std::span<std::uint8_t const> {
            if (n>body.size()-pos) return {};
            auto s=body.subspan(pos,n); pos+=n; return s;
        };
        auto u8=[&](std::size_t& value) -> bool { auto b=take(1); if (b.empty()) return false; value=b[0]; return true; };
        auto u16=[&](std::size_t& value) -> bool { auto b=take(2); if (b.empty()) return false; value=(std::size_t(b[0])<<8)|b[1]; return true; };
        auto version=take(2);
        if (version.size()!=2 || version[0]!=3 || version[1]>3 || take(32).size()!=32) return out;
        std::size_t n=0;
        if (!u8(n) || n>32 || take(n).size()!=n) return out;
        if (!u16(n) || n<2 || n%2) return out;
        auto ciphers=take(n);
        if (ciphers.size()!=n) return out;
        bool has_grease=false, has_alps_or_cert_compress=false, has_firefox_hint=false;
        bool single_aes256_gcm=(ciphers.size()==2 && ciphers[0]==0x13u && ciphers[1]==0x02u);
        for (std::size_t i=0;i<ciphers.size();i+=2) {
            auto cs=(std::size_t(ciphers[i])<<8)|ciphers[i+1];
            if (is_grease_u16(cs)) has_grease=true;
        }
        if (!u8(n) || !n || take(n).size()!=n) return out;
        // Older ClientHello messages may omit extensions altogether.
        if (pos==body.size()) { out.status=TlsStatus::matched; return out; }
        if (!u16(n) || n!=body.size()-pos) return out;
        std::bitset<65536> seen;
        bool safari_versions=false, safari_curves=false, single_x25519=false, single_ecdsa_p256=false;
        while (pos<body.size()) {
            std::size_t type=0,len=0;
            if (!u16(type) || !u16(len) || len>body.size()-pos || seen.test(type)) return {};
            seen.set(type);
            if (is_grease_u16(type)) has_grease=true;
            if (type==0x4469u || type==0x44cdu || type==0x001bu) has_alps_or_cert_compress=true;
            if (type==0x0022u || type==0x001cu) has_firefox_hint=true;
            if (type==0xff01u) out.quic_go_hint=true;
            auto extension=take(len);
            if (type==0xfe0du) out.ech_offered=true;
            else if (type==0x000au && extension.size()>=2) {
                auto list_len=(std::size_t(extension[0])<<8)|extension[1];
                if (list_len==extension.size()-2 && (list_len%2)==0 && list_len>=2) {
                    auto first=(std::size_t(extension[2])<<8)|extension[3];
                    if (list_len==10 && (first&0x0f0fu)==0x0a0au) safari_curves=true;
                    if (list_len==2 && first==0x001du) single_x25519=true;
                    for (std::size_t off=2;off<extension.size();off+=2) {
                        auto g=(std::size_t(extension[off])<<8)|extension[off+1];
                        if (g==0x11ecu) out.quic_go_hint=true;
                    }
                }
            } else if (type==0x002bu && extension.size()>=3) {
                auto list_len=std::size_t(extension[0]);
                if (list_len==extension.size()-1 && list_len==4) {
                    auto first=(std::size_t(extension[1])<<8)|extension[2];
                    if ((first&0x0f0fu)==0x0a0au) safari_versions=true;
                }
            } else if (type==0x000du && extension.size()==4) {
                auto list_len=(std::size_t(extension[0])<<8)|extension[1];
                auto sig=(std::size_t(extension[2])<<8)|extension[3];
                if (list_len==2 && sig==0x0403u) single_ecdsa_p256=true;
            }
            if (type!=0) continue;
            if (extension.size()<2) return {};
            auto list_size=(std::size_t(extension[0])<<8)|extension[1];
            if (list_size!=extension.size()-2 || !list_size) return {};
            std::size_t off=2;
            bool host_seen=false;
            while (off<extension.size()) {
                if (extension.size()-off<3) return {};
                auto name_type=extension[off++];
                auto size=(std::size_t(extension[off])<<8)|extension[off+1]; off+=2;
                if (!size || size>extension.size()-off) return {};
                if (name_type==0) {
                    if (host_seen) return {};
                    host_seen=true;
                    std::string_view name(reinterpret_cast<char const*>(extension.data()+off),size);
                    if (!valid_sni_name(name)) return {};
                    out.server_name=name;
                }
                off+=size;
            }
        }
        out.safari_quic_hint=(safari_versions && safari_curves) || (single_aes256_gcm && single_x25519 && single_ecdsa_p256);
        if (has_grease) out.client=has_alps_or_cert_compress ? std::string_view("chromium") : std::string_view("safari");
        else if (has_firefox_hint) out.client="firefox";
        out.status=TlsStatus::matched;
        return out;
    }
    auto TlsSniffer::parse() noexcept -> TlsStatus {
        auto info=inspect_client_hello_body(std::span(scratch_data_,body_size_));
        if (info.status!=TlsStatus::matched) return info.status;
        server_name_=info.server_name;
        ech_offered_=info.ech_offered;
        client_=info.client;
        return TlsStatus::matched;
    }
    auto TlsSniffer::feed_impl(std::span<std::uint8_t const> input, std::span<std::uint8_t> inline_scratch,
        std::vector<std::uint8_t>* dyn_scratch, std::size_t max_bytes) noexcept -> TlsStep {
        std::size_t pos=0;
        while (pos<input.size()) {
            if (!record_remaining_) {
                while (record_header_<record_.size() && pos<input.size()) record_[record_header_++]=input[pos++];
                if (record_header_<record_.size()) break;
                auto length=(std::size_t(record_[3])<<8)|record_[4];
                if (record_[0]!=22) { state_=saw_record_ ? TlsStatus::malformed : TlsStatus::not_tls; break; }
                if (record_[1]!=3 || record_[2]>3 || !length || length>16384) { state_=TlsStatus::malformed; break; }
                saw_record_=true; record_remaining_=length; record_header_=0;
            }
            while (handshake_header_<handshake_.size() && record_remaining_ && pos<input.size()) {
                handshake_[handshake_header_++]=input[pos++]; --record_remaining_;
            }
            if (handshake_header_<handshake_.size()) continue;
            if (!body_known_) {
                if (handshake_[0]!=1) { state_=TlsStatus::not_tls; break; }
                body_size_=(std::size_t(handshake_[1])<<16)|(std::size_t(handshake_[2])<<8)|handshake_[3];
                if (dyn_scratch) {
                    if (!body_size_) { state_=TlsStatus::malformed; break; }
                    if (max_bytes!=0 && body_size_>max_bytes) { state_=TlsStatus::too_large; break; }
                    if (body_size_<=inline_scratch.size()) {
                        scratch_data_=inline_scratch.data(); scratch_size_=inline_scratch.size();
                    } else {
                        dyn_scratch->clear();
                        scratch_data_=nullptr; scratch_size_=0;
                    }
                    scratch_bound_=true;
                } else {
                    if (body_size_>scratch_size_) { state_=TlsStatus::too_large; break; }
                    if (!body_size_) { state_=TlsStatus::malformed; break; }
                }
                body_known_=true;
            }
            auto count=std::min({record_remaining_,input.size()-pos,body_size_-body_written_});
            if (count==0) continue;
            if (dyn_scratch && body_size_>inline_scratch.size()) {
                try {
                    auto const need=body_written_+count;
                    if (dyn_scratch->capacity()<need) {
                        auto next=std::max<std::size_t>(4096,dyn_scratch->capacity()*2);
                        while (next<need && next<body_size_) next=std::min(body_size_,next*2);
                        dyn_scratch->reserve(std::min(body_size_,std::max(need,next)));
                    }
                    dyn_scratch->resize(need);
                } catch (std::bad_alloc const&) { state_=TlsStatus::too_large; break; }
                scratch_data_=dyn_scratch->data(); scratch_size_=dyn_scratch->size();
            }
            std::copy_n(input.begin()+pos,count,scratch_data_+body_written_);
            pos+=count; body_written_+=count; record_remaining_-=count;
            if (body_written_==body_size_) {
                state_=parse();
                if (state_!=TlsStatus::matched) {server_name_.reset();ech_offered_=false;client_.reset();}
                break;
            }
        }
        return {state_,pos,server_name_,ech_offered_,client_};
    }
    auto TlsSniffer::feed(std::span<std::uint8_t const> input,std::span<std::uint8_t> scratch) noexcept -> TlsStep {
        if (state_!=TlsStatus::need_more) return {state_,0,server_name_,ech_offered_,client_};
        if (!scratch_bound_) { scratch_data_=scratch.data(); scratch_size_=scratch.size(); scratch_bound_=true; }
        else if (scratch.data()!=scratch_data_ || scratch.size()!=scratch_size_) {
            state_=TlsStatus::malformed; return {state_,0,{}};
        }
        return feed_impl(input,scratch,nullptr,0);
    }
    auto TlsSniffer::feed_growable(std::span<std::uint8_t const> input,std::span<std::uint8_t> inline_scratch,
        std::vector<std::uint8_t>& dyn_scratch,std::size_t max_bytes) noexcept -> TlsStep {
        if (state_!=TlsStatus::need_more) return {state_,0,server_name_,ech_offered_,client_};
        return feed_impl(input,inline_scratch,&dyn_scratch,max_bytes);
    }
    auto TlsSniffer::finish() noexcept -> TlsStatus {
        if (state_==TlsStatus::need_more) state_=TlsStatus::truncated;
        return state_;
    }
}
