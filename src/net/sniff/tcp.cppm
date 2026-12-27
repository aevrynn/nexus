export module sniff.tcp;
import std;
import http.sniff;
import sniff.tls;
export import sniff.extra;

export namespace sniff {
    enum class TcpProtocol { unknown,http,tls,ssh,bittorrent,rdp,dns };
    enum class TcpStatus { need_more,matched,not_recognized,malformed,too_large,truncated };
    enum class TcpNameKind { unknown,domain,numeric,ambiguous,unsupported,tls_no_sni,tls_outer_ech };
    struct TcpStep { TcpStatus status;std::size_t consumed=0;TcpProtocol protocol=TcpProtocol::unknown;
        std::optional<std::string_view> domain;TcpNameKind name_kind=TcpNameKind::unknown;
        std::optional<std::string_view> client{}; };
    // Owning SBO TCP sniffer: keeps a 2 KiB uninitialized inline fast-path for
    // wire + scratch and spills dynamically up to max_bytes (0 = unbounded;
    // default 65535 aligns with sing-box). Every accepted input byte is retained
    // for wire() replay even when a parser finishes mid-chunk.
    class TcpSniffer {
        static constexpr std::size_t kInlineCapacity = NEXUS_SNIFF_INLINE_BYTES;
        std::size_t max_bytes_=65535;
        std::array<std::uint8_t,kInlineCapacity> wire_inline_;
        std::array<std::uint8_t,kInlineCapacity> scratch_inline_;
        std::vector<std::uint8_t> wire_dyn_,scratch_dyn_;
        std::size_t used_=0;
        static constexpr std::uint32_t all_protocols=~std::uint32_t{0};
        std::uint32_t allowed_protocols_=all_protocols;
        TcpProtocol protocol_=TcpProtocol::unknown;
        TcpStatus status_=TcpStatus::need_more;
        bool selected_=false,candidate_tls_=false;
        std::optional<std::string_view> domain_;
        TcpNameKind name_kind_=TcpNameKind::unknown;
        std::optional<std::string_view> client_;
        http::HttpSniffer http_;
        TlsSniffer tls_;
        auto result(std::size_t consumed) const noexcept -> TcpStep {return {status_,consumed,protocol_,domain_,name_kind_,client_};}
        auto allows(TcpProtocol p) const noexcept -> bool {return (allowed_protocols_&protocol_bit(p))!=0;}
        [[nodiscard]] auto wire_data() const noexcept -> std::uint8_t const* {
            return !wire_dyn_.empty() ? wire_dyn_.data() : wire_inline_.data();
        }
        [[nodiscard]] auto append_wire(std::span<std::uint8_t const> input,std::size_t& size_out) noexcept -> std::span<std::uint8_t const>;
        static auto classify_ssh_client(std::string_view id) noexcept -> std::optional<std::string_view>;
        static auto classify_http_client(std::string_view ua) noexcept -> std::optional<std::string_view>;
        // RFC 4253 identification line, including its CRLF and 255-byte limit.
        static auto inspect_ssh(std::string_view wire, std::optional<std::string_view>& client) noexcept -> TcpStatus;
    public:
        static constexpr std::size_t kDefaultMaxBytes = 65535;
        static constexpr auto protocol_bit(TcpProtocol p) noexcept -> std::uint32_t {
            return p==TcpProtocol::unknown ? 0u : (std::uint32_t{1}<<static_cast<unsigned>(p));
        }
        explicit TcpSniffer(std::size_t max_bytes = kDefaultMaxBytes) noexcept : max_bytes_(max_bytes) {}
        TcpSniffer(TcpSniffer const&)=delete;
        auto operator=(TcpSniffer const&) -> TcpSniffer& = delete;
        auto set_allowed_protocols(std::uint32_t mask=all_protocols) noexcept -> void;
        [[nodiscard]] auto wire() const noexcept -> std::span<std::uint8_t const> {return {wire_data(),used_};}
        [[nodiscard]] auto remaining() const noexcept -> std::size_t {
            return max_bytes_==0 ? std::numeric_limits<std::size_t>::max() : (used_<max_bytes_ ? max_bytes_-used_ : 0);
        }
        [[nodiscard]] auto current() const noexcept -> TcpStep {return result(0);}
        [[nodiscard]] auto limit() noexcept -> TcpStep {
            if(status_==TcpStatus::need_more && !remaining())status_=TcpStatus::too_large;
            return result(0);
        }
        auto classify_non_tls(std::span<std::uint8_t const> bytes) noexcept -> void;
        [[nodiscard]] auto feed(std::span<std::uint8_t const> input) noexcept -> TcpStep;
        [[nodiscard]] auto finish() noexcept -> TcpStep {
            if(status_==TcpStatus::need_more)status_=TcpStatus::truncated;
            return result(0);
        }
    private:
        auto inspect_http(std::string_view text) noexcept -> void;
    };
}

module :private;

namespace sniff {
    auto TcpSniffer::append_wire(std::span<std::uint8_t const> input,std::size_t& size_out) noexcept -> std::span<std::uint8_t const> {
        size_out=max_bytes_==0 ? input.size() : std::min(input.size(),used_<max_bytes_ ? max_bytes_-used_ : 0);
        if (!size_out) return {};
        auto const next_used=used_+size_out;
        if (wire_dyn_.empty() && next_used<=kInlineCapacity) {
            auto* dst=wire_inline_.data()+used_;
            std::copy_n(input.data(),size_out,dst);
            used_=next_used;
            return {dst,size_out};
        }
        try {
            if (wire_dyn_.empty()) {
                wire_dyn_.reserve(std::max(next_used,kInlineCapacity*2));
                wire_dyn_.assign(wire_inline_.data(),wire_inline_.data()+used_);
            }
            wire_dyn_.insert(wire_dyn_.end(),input.begin(),input.begin()+size_out);
        } catch (std::bad_alloc const&) {
            size_out=0; status_=TcpStatus::too_large; return {};
        }
        auto const start=used_;
        used_=next_used;
        return {wire_dyn_.data()+start,size_out};
    }

    auto TcpSniffer::classify_ssh_client(std::string_view id) noexcept -> std::optional<std::string_view> {
        if (id.contains("OpenSSH")) return "openssh";
        if (id.contains("PuTTY")) return "putty";
        if (id=="Go" || id.starts_with("Go_") || id.starts_with("Go-") || id.contains("golang") || id.contains("Golang"))
            return "golang-ssh";
        if (id.contains("libssh")) return "libssh";
        return {};
    }

    auto TcpSniffer::classify_http_client(std::string_view ua) noexcept -> std::optional<std::string_view> {
        if (ua.contains("Chromium/") || ua.contains("Chrome/")) return "chromium";
        if (ua.contains("Firefox/")) return "firefox";
        if (ua.contains("Safari/")) return "safari";
        if (ua.contains("curl/")) return "curl";
        if (ua.contains("Go-http-client")) return "go-http";
        return {};
    }

    auto TcpSniffer::inspect_ssh(std::string_view wire, std::optional<std::string_view>& client) noexcept -> TcpStatus {
        constexpr std::array prefixes{std::string_view("SSH-2.0-"),std::string_view("SSH-1.99-")};
        auto prefix=std::ranges::find_if(prefixes,[&](auto candidate) {
            return wire.starts_with(candidate) || candidate.starts_with(wire);
        });
        if (prefix==prefixes.end()) return TcpStatus::not_recognized;
        if (wire.size()<=prefix->size()) return TcpStatus::need_more;
        auto limit=wire.substr(0,255);
        auto end=limit.find('\n');
        if (end==limit.npos) return limit.size()==255 ? TcpStatus::too_large : TcpStatus::need_more;
        if (end<=prefix->size()+1 || limit[end-1]!='\r') return TcpStatus::malformed;
        auto identification=limit.substr(prefix->size(),end-prefix->size()-1);
        if (identification.front()==' ' || std::ranges::any_of(identification,[](unsigned char c) {
            return c<' ' || c>126;
        })) return TcpStatus::malformed;
        client=classify_ssh_client(identification);
        return TcpStatus::matched;
    }

    auto TcpSniffer::set_allowed_protocols(std::uint32_t mask) noexcept -> void {
        if (mask==allowed_protocols_) return;
        auto const prev = allowed_protocols_;
        allowed_protocols_=mask;
        if (status_==TcpStatus::matched && !allows(protocol_)) {
            status_=TcpStatus::not_recognized;
            protocol_=TcpProtocol::unknown;
            domain_.reset();
            name_kind_=TcpNameKind::unknown;
            client_.reset();
        } else if (status_==TcpStatus::need_more && selected_ && candidate_tls_ && !allows(TcpProtocol::tls)) {
            status_=TcpStatus::not_recognized;
        } else if (status_==TcpStatus::need_more && selected_ && !candidate_tls_) {
            classify_non_tls(wire());
        }
        if (status_==TcpStatus::not_recognized && used_>0 && ((mask==0 && prev!=0) || (mask & ~prev)!=0)) {
            status_=TcpStatus::need_more;
            protocol_=TcpProtocol::unknown;
            domain_.reset();
            name_kind_=TcpNameKind::unknown;
            client_.reset();
            http_=http::HttpSniffer{};
            auto const existing=wire();
            if (selected_ && candidate_tls_) {
                if (!allows(TcpProtocol::tls)) {
                    status_=TcpStatus::not_recognized;
                } else {
                    tls_=TlsSniffer{};
                    scratch_dyn_.clear();
                    auto step=tls_.feed_growable(existing,scratch_inline_,scratch_dyn_,max_bytes_);
                    switch(step.status) {
                    case TlsStatus::need_more:break;
                    case TlsStatus::matched:
                        status_=TcpStatus::matched;protocol_=TcpProtocol::tls;domain_=step.server_name;client_=step.client;
                        name_kind_=step.ech_offered ? TcpNameKind::tls_outer_ech : domain_ ? TcpNameKind::domain : TcpNameKind::tls_no_sni;break;
                    case TlsStatus::not_tls:status_=TcpStatus::not_recognized;break;
                    case TlsStatus::malformed:status_=TcpStatus::malformed;break;
                    case TlsStatus::too_large:status_=TcpStatus::too_large;break;
                    case TlsStatus::truncated:status_=TcpStatus::truncated;break;
                    }
                }
            } else if (selected_) {
                classify_non_tls(existing);
            }
        }
    }

    auto TcpSniffer::classify_non_tls(std::span<std::uint8_t const> bytes) noexcept -> void {
        bool any_need_more=false;
        auto bt=allows(TcpProtocol::bittorrent) ? inspect_bittorrent_tcp(bytes) : ExtraSniffStatus::not_recognized;
        if (bt==ExtraSniffStatus::matched) {
            status_=TcpStatus::matched;protocol_=TcpProtocol::bittorrent;client_="bittorrent";
            return;
        }
        any_need_more |= (bt==ExtraSniffStatus::need_more);
        std::string_view text{reinterpret_cast<char const*>(bytes.data()),bytes.size()};
        std::optional<std::string_view> ssh_client;
        auto ssh=allows(TcpProtocol::ssh) ? inspect_ssh(text,ssh_client) : TcpStatus::not_recognized;
        if (ssh==TcpStatus::matched) {
            status_=TcpStatus::matched;protocol_=TcpProtocol::ssh;client_=ssh_client;
            return;
        }
        if (ssh==TcpStatus::malformed || ssh==TcpStatus::too_large) {
            status_=ssh;
            return;
        }
        any_need_more |= (ssh==TcpStatus::need_more);
        auto rdp=allows(TcpProtocol::rdp) ? inspect_rdp_tcp(bytes) : ExtraSniffStatus::not_recognized;
        if (rdp==ExtraSniffStatus::matched) {
            status_=TcpStatus::matched;protocol_=TcpProtocol::rdp;
            return;
        }
        any_need_more |= (rdp==ExtraSniffStatus::need_more);
        auto dns=allows(TcpProtocol::dns) ? inspect_dns_tcp(bytes,scratch_inline_) : TcpDnsResult{};
        if (dns.status==ExtraSniffStatus::matched) {
            status_=TcpStatus::matched;protocol_=TcpProtocol::dns;
            domain_=dns.domain;
            name_kind_=domain_ ? TcpNameKind::domain : TcpNameKind::unknown;
            return;
        }
        any_need_more |= (dns.status==ExtraSniffStatus::need_more);
        if (allows(TcpProtocol::http)) {
            inspect_http(text);
            if (status_==TcpStatus::not_recognized && any_need_more) status_=TcpStatus::need_more;
        } else if (!any_need_more) {
            status_=TcpStatus::not_recognized;
        }
    }

    auto TcpSniffer::feed(std::span<std::uint8_t const> input) noexcept -> TcpStep {
        if(status_!=TcpStatus::need_more || input.empty())return result(0);
        std::size_t size=0;
        auto appended=append_wire(input,size);
        if(status_!=TcpStatus::need_more)return result(size);
        if(!selected_ && used_){selected_=true;candidate_tls_=wire_data()[0]==22;}
        if(selected_ && candidate_tls_) {
            if (!allows(TcpProtocol::tls)) {
                status_=TcpStatus::not_recognized;
            } else {
                auto step=tls_.feed_growable(appended,scratch_inline_,scratch_dyn_,max_bytes_);
                switch(step.status) {
                case TlsStatus::need_more:break;
                case TlsStatus::matched:
                    status_=TcpStatus::matched;protocol_=TcpProtocol::tls;domain_=step.server_name;client_=step.client;
                    name_kind_=step.ech_offered ? TcpNameKind::tls_outer_ech : domain_ ? TcpNameKind::domain : TcpNameKind::tls_no_sni;break;
                case TlsStatus::not_tls:status_=TcpStatus::not_recognized;break;
                case TlsStatus::malformed:status_=TcpStatus::malformed;break;
                case TlsStatus::too_large:status_=TcpStatus::too_large;break;
                case TlsStatus::truncated:status_=TcpStatus::truncated;break;
                }
            }
        } else if(selected_) {
            classify_non_tls(wire());
        }
        if(status_==TcpStatus::need_more && (size<input.size() || (max_bytes_!=0 && used_==max_bytes_)))status_=TcpStatus::too_large;
        return result(size);
    }

    auto TcpSniffer::inspect_http(std::string_view text) noexcept -> void {
        auto step=http_.inspect(text,max_bytes_);
        switch(step.status) {
        case http::SniffStatus::need_more:break;
        case http::SniffStatus::matched:
            status_=TcpStatus::matched;protocol_=TcpProtocol::http;domain_=step.domain;
            if (step.user_agent) client_=classify_http_client(*step.user_agent);
            switch(step.name_kind) {
            case http::SniffNameKind::domain:name_kind_=TcpNameKind::domain;break;
            case http::SniffNameKind::numeric:name_kind_=TcpNameKind::numeric;break;
            case http::SniffNameKind::ambiguous:name_kind_=TcpNameKind::ambiguous;break;
            case http::SniffNameKind::unsupported:name_kind_=TcpNameKind::unsupported;break;
            case http::SniffNameKind::unknown:break;
            }
            break;
        case http::SniffStatus::not_http:status_=TcpStatus::not_recognized;break;
        case http::SniffStatus::malformed:status_=TcpStatus::malformed;break;
        case http::SniffStatus::too_large:status_=TcpStatus::too_large;break;
        }
    }
}
