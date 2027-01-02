module;
#include "../../../../include/nexus/protocol_http_upgrade.h"
export module httpupgrade;
import std;
import encoding.hex;
import http.header;

export namespace httpupgrade {
    inline constexpr std::size_t max_path_bytes=4096,max_host_bytes=512,max_extra_fields=64;
    inline constexpr std::uint32_t max_ws_early_data_bytes=8192;
    inline constexpr std::size_t max_ws_early_header_line_bytes=12288;
    inline constexpr std::string_view default_ws_early_data_header="Sec-WebSocket-Protocol";
    enum class Status { incomplete,accepted,malformed,too_large,method,path,host,upgrade,body,status,truncated,closed };
    struct Field { std::string name,value; };
    struct Parsed { Status status=Status::incomplete; std::size_t consumed=0; };
    namespace detail {
        auto equal_ci(std::string_view a,std::string_view b) noexcept -> bool;
        auto next_ws_header(std::string_view& remaining,std::size_t& count,
            std::string_view early_header) noexcept -> http::HeaderFieldStep;
    }
    // Client target is an origin-form request target, including optional query
    // and percent encoding. Server path is the decoded path; query is ignored.
    // The configured host is matched exactly.
    class Profile {
        bool client_=false,websocket_=false;
        std::string host_,path_,wire_,early_data_header_name_;
        std::uint32_t max_early_data_=0;
        std::shared_ptr<void> plugin_;
        nx_http_upgrade_v1 const* table_ = nullptr;
        std::string_view prepared_header_;
    public:
        static auto bind(nx_http_upgrade_v1 const*, nx_http_upgrade_options const&) -> std::expected<Profile, Status>;
        auto inspect(std::string_view header) const noexcept -> Status;
        static auto client(std::string_view host,std::string_view target="/",std::span<Field const> headers={},bool websocket=false,
            std::uint32_t max_early_data=0,std::string_view early_data_header_name={}) -> std::expected<Profile,Status>;
        static auto server(std::string_view host={},std::string_view path="/",std::span<Field const> headers={},bool websocket=false,
            std::uint32_t max_early_data=0,std::string_view early_data_header_name={}) -> std::expected<Profile,Status>;
        auto is_client() const noexcept -> bool { return client_; }
        auto websocket() const noexcept -> bool {return websocket_;}
        auto host() const noexcept -> std::string_view { return host_; }
        auto path() const noexcept -> std::string_view { return path_; }
        auto wire() const noexcept -> std::string_view { return table_ ? prepared_header_ : std::string_view(wire_); }
        auto max_early_data() const noexcept -> std::uint32_t { return max_early_data_; }
        auto early_data_header_name() const noexcept -> std::string_view { return early_data_header_name_; }
        auto effective_early_data_header() const noexcept -> std::string_view {
            return early_data_header_name_.empty() ? default_ws_early_data_header : std::string_view(early_data_header_name_);
        }
    };
    auto parse_request(std::string_view input,Profile const& profile,bool websocket=false) noexcept -> Parsed;
    auto parse_response(std::string_view input,bool websocket=false) noexcept -> Parsed;
    struct FeedResult { Status status=Status::incomplete; std::size_t consumed=0; };
    // Retain only the header, stop exactly after CRLFCRLF and leave all tunnel
    // bytes with the caller. Work and storage are bounded by the shared H1
    // limits; arbitrarily fragmented input does not trigger repeated parsing.
    class HeaderDecoder {
        Profile const& profile_;
        std::array<char,http::max_header_bytes> input_{};
        std::size_t size_=0;
        Status status_=Status::incomplete;
    public:
        explicit HeaderDecoder(Profile const& profile) noexcept : profile_(profile) {}
        HeaderDecoder(HeaderDecoder const&)=delete;
        auto operator=(HeaderDecoder const&) -> HeaderDecoder& = delete;
        auto feed(std::span<std::uint8_t const> input) noexcept -> FeedResult;
        auto status() const noexcept -> Status { return status_; }
        auto finish() noexcept -> Status { if (status_==Status::incomplete) status_=Status::truncated; return status_; }
        auto close() noexcept -> void { status_=Status::closed; }
    };
}

module :private;

namespace httpupgrade {
    namespace detail {
        auto equal_ci(std::string_view a,std::string_view b) noexcept -> bool {
            return a.size()==b.size() && std::ranges::equal(a,b,[](char x,char y) {
                auto lower=[](char c) { return c>='A' && c<='Z' ? char(c+('a'-'A')) : c; };
                return lower(x)==lower(y);
            });
        }
        auto valid_early_data_header(std::string_view name) noexcept -> bool {
            if (name.empty() || name.size()>128 || !std::ranges::all_of(name,http::header_token)) return false;
            return !equal_ci(name,"host") && !equal_ci(name,"connection") && !equal_ci(name,"upgrade") &&
                !equal_ci(name,"content-length") && !equal_ci(name,"transfer-encoding") && !equal_ci(name,"expect") &&
                !equal_ci(name,"trailer") && !equal_ci(name,"proxy-connection") &&
                !equal_ci(name,"sec-websocket-key") && !equal_ci(name,"sec-websocket-version") &&
                !equal_ci(name,"sec-websocket-accept") && !equal_ci(name,"sec-websocket-extensions");
        }
        auto extract_ed_query(std::string_view input,std::string& cleaned,std::optional<std::uint32_t>& out_ed) -> bool {
            cleaned.assign(input);
            auto q=input.find('?');
            if (q==std::string_view::npos) return true;
            auto query=input.substr(q+1);
            std::string rebuilt;
            bool found=false;
            std::size_t pos=0;
            while (pos<=query.size()) {
                auto amp=query.find('&',pos);
                auto part=amp==std::string_view::npos ? query.substr(pos) : query.substr(pos,amp-pos);
                if (part.starts_with("ed=")) {
                    if (found) return false;
                    auto val=part.substr(3);
                    std::uint32_t parsed=0;
                    auto [end,ec]=std::from_chars(val.data(),val.data()+val.size(),parsed);
                    if (val.empty() || ec!=std::errc{} || end!=val.data()+val.size() || parsed>max_ws_early_data_bytes)
                        return false;
                    out_ed=parsed;
                    found=true;
                } else if (!part.empty()) {
                    if (!rebuilt.empty()) rebuilt.push_back('&');
                    rebuilt.append(part);
                }
                if (amp==std::string_view::npos) break;
                pos=amp+1;
            }
            if (found) {
                cleaned.resize(q);
                if (!rebuilt.empty()) { cleaned.push_back('?'); cleaned.append(rebuilt); }
            }
            return true;
        }
        auto next_ws_header(std::string_view& remaining,std::size_t& count,
            std::string_view early_header) noexcept -> http::HeaderFieldStep {
            if (remaining.empty()) return {http::HeaderFieldStatus::end,{}};
            auto end=remaining.find("\r\n");
            if (end==remaining.npos || count>=http::max_header_fields) return {http::HeaderFieldStatus::malformed,{}};
            auto field=http::split_header_field(remaining.substr(0,end));
            if (!field) return {http::HeaderFieldStatus::malformed,{}};
            auto const line_cap=(!early_header.empty() && equal_ci(field->name,early_header))
                ? max_ws_early_header_line_bytes : http::max_header_line_bytes;
            if (end>line_cap) return {http::HeaderFieldStatus::malformed,{}};
            field->value=http::trim_header_ows(field->value);
            if (!http::valid_header_field_value(field->value)) return {http::HeaderFieldStatus::malformed,{}};
            remaining.remove_prefix(end+2);
            ++count;
            return {http::HeaderFieldStatus::field,*field};
        }
        auto valid_host(std::string_view host) noexcept -> bool {
            if (host.empty() || host.size()>max_host_bytes) return false;
            for (unsigned char c:host)
                if (c<33 || c>126 || std::string_view("/?#@,\\\"<>{}").contains(char(c))) return false;
            auto port=std::string_view{};
            if (host.front()=='[') {
                auto bracket=host.find(']');
                if (bracket==host.npos || bracket<3 || host.substr(1,bracket-1).find(':')==host.npos) return false;
                for (char c:host.substr(1,bracket-1)) if (encoding::hex_value(c)<0 && c!=':' && c!='.') return false;
                auto rest=host.substr(bracket+1);
                if (!rest.empty()) { if (rest.front()!=':') return false; port=rest.substr(1); if (port.empty()) return false; }
            } else {
                if (host.contains('[') || host.contains(']')) return false;
                auto colon=host.find(':');
                auto name=host.substr(0,colon);
                if (name.empty()) return false;
                for (char c:name) if (!((c>='a' && c<='z') || (c>='A' && c<='Z') || (c>='0' && c<='9') || c=='.' || c=='-' || c=='_')) return false;
                if (colon!=host.npos) { port=host.substr(colon+1); if (port.empty()) return false; }
            }
            if (!port.empty()) {
                unsigned value=0;
                auto [end,error]=std::from_chars(port.data(),port.data()+port.size(),value);
                if (error!=std::errc{} || end!=port.data()+port.size() || !value || value>65535) return false;
            }
            return true;
        }
        auto valid_path(std::string_view path) noexcept -> bool {
            return !path.empty() && path.size()<=max_path_bytes && path.front()=='/' &&
                std::ranges::none_of(path,[](unsigned char c) { return c<32 || c==127; });
        }
        auto valid_target(std::string_view target) noexcept -> bool {
            if (target.empty() || target.size()>max_path_bytes || target.front()!='/') return false;
            for (std::size_t i=0;i<target.size();++i) {
                auto c=static_cast<unsigned char>(target[i]);
                if (c<33 || c>126 || c=='#') return false;
                if (c=='%') {
                    if (i+2>=target.size() || encoding::hex_value(target[i+1])<0 || encoding::hex_value(target[i+2])<0) return false;
                    auto decoded=encoding::hex_value(target[i+1])*16+encoding::hex_value(target[i+2]);
                    if (decoded<32 || decoded==127) return false;
                    i+=2;
                }
            }
            return true;
        }
        auto path_matches(std::string_view target,std::string_view expected) noexcept -> bool {
            target=target.substr(0,target.find('?'));
            std::size_t offset=0;
            for (std::size_t i=0;i<target.size();++i) {
                auto c=static_cast<unsigned char>(target[i]);
                if (c=='%') { c=static_cast<unsigned char>(encoding::hex_value(target[i+1])*16+encoding::hex_value(target[i+2])); i+=2; }
                if (offset>=expected.size() || c!=static_cast<unsigned char>(expected[offset++])) return false;
            }
            return offset==expected.size();
        }
        auto reserved(std::string_view name) noexcept -> bool {
            return equal_ci(name,"host") || equal_ci(name,"connection") || equal_ci(name,"upgrade") ||
                equal_ci(name,"content-length") || equal_ci(name,"transfer-encoding") || equal_ci(name,"expect") ||
                equal_ci(name,"trailer") || equal_ci(name,"proxy-connection") ||
                (name.size()>=14 && equal_ci(name.substr(0,14),"sec-websocket-"));
        }
        auto valid_extra_fields(std::span<Field const> fields) noexcept -> bool {
            if (fields.size()>max_extra_fields) return false;
            for (auto const& field:fields) {
                if (field.name.empty() || !std::ranges::all_of(field.name,http::header_token) || reserved(field.name) ||
                    !http::valid_header_field_value(field.value) || field.name.size()+field.value.size()+2>http::max_header_line_bytes) return false;
            }
            return true;
        }
        auto append_fields(std::string& wire,std::span<Field const> fields) -> bool {
            for (auto const& field:fields) {
                if (wire.size()+field.name.size()+field.value.size()+4>http::max_header_bytes-2) return false;
                wire.append(field.name); wire.append(": "); wire.append(field.value); wire.append("\r\n");
            }
            wire.append("\r\n"); return wire.size()<=http::max_header_bytes;
        }
        auto fields(http::HeaderView const& header,bool request,std::string_view host,bool websocket,
            std::string_view early_header={}) noexcept -> Status {
            bool host_seen=false,connection=false,upgrade=false,length=false;
            std::string_view remaining=header.field_lines;
            std::size_t count=0;
            for (;;) {
                auto next=websocket && request
                    ? next_ws_header(remaining,count,early_header.empty() ? default_ws_early_data_header : early_header)
                    : next_ws_header(remaining,count,{});
                if (next.status==http::HeaderFieldStatus::end) break;
                if (next.status!=http::HeaderFieldStatus::field) return Status::malformed;
                auto [name,value]=next.field;
                if (equal_ci(name,"host")) {
                    if (host_seen || !valid_host(value)) return Status::host;
                    if (request && !host.empty() && value!=host) return Status::host;
                    host_seen=true;
                } else if (equal_ci(name,"connection")) {
                    bool has_upgrade = false;
                    std::string_view rem = value;
                    while (!rem.empty()) {
                        auto comma = rem.find(',');
                        auto tok = comma == rem.npos ? rem : rem.substr(0, comma);
                        while (!tok.empty() && (tok.front() == ' ' || tok.front() == '\t')) tok.remove_prefix(1);
                        while (!tok.empty() && (tok.back() == ' ' || tok.back() == '\t')) tok.remove_suffix(1);
                        if (equal_ci(tok, "upgrade")) { has_upgrade = true; break; }
                        if (comma == rem.npos) break;
                        rem.remove_prefix(comma + 1);
                    }
                    if (connection || !has_upgrade) return Status::upgrade;
                    connection=true;
                } else if (equal_ci(name,"upgrade")) {
                    if (upgrade || !equal_ci(value,"websocket")) return Status::upgrade;
                    upgrade=true;
                } else if (equal_ci(name,"content-length")) {
                    if (length || value!="0") return Status::body;
                    length=true;
                } else if (equal_ci(name,"transfer-encoding") || equal_ci(name,"expect") || equal_ci(name,"trailer")) return Status::body;
                else if (!websocket && !request && name.size()>=14 && equal_ci(name.substr(0,14),"sec-websocket-")) return Status::upgrade;
            }
            if (request && !host_seen) return Status::host;
            return connection && upgrade ? Status::accepted : Status::upgrade;
        }
    }

    auto Profile::bind(nx_http_upgrade_v1 const* table, nx_http_upgrade_options const& options)
        -> std::expected<Profile, Status> {
        if (!nx_http_upgrade_valid(table)) return std::unexpected(Status::upgrade);
        auto* state = table->prepare(&options);
        if (!state) return std::unexpected(Status::malformed);
        Profile profile;
        profile.plugin_ = std::shared_ptr<void>(state, table->release);
        profile.table_ = table;
        profile.client_ = options.client != 0;
        auto wire = table->outgoing(state);
        if (!wire.data || !wire.size || wire.size > http::max_header_bytes)
            return std::unexpected(Status::malformed);
        profile.prepared_header_ = std::string_view(wire.data, wire.size);
        return profile;
    }

    auto Profile::inspect(std::string_view header) const noexcept -> Status {
        if (table_) return table_->accept(plugin_.get(), {header.data(), header.size()}) == 0
            ? Status::accepted : Status::upgrade;
        return is_client() ? parse_response(header).status : parse_request(header, *this).status;
    }

    auto Profile::client(std::string_view host,std::string_view target,std::span<Field const> headers,bool websocket,
        std::uint32_t max_early_data,std::string_view early_data_header_name) -> std::expected<Profile,Status> {
        if (!detail::valid_host(host)) return std::unexpected(Status::host);
        if (!detail::valid_target(target)) return std::unexpected(Status::path);
        if (!detail::valid_extra_fields(headers)) return std::unexpected(Status::malformed);
        if (!websocket && (max_early_data>0 || !early_data_header_name.empty())) return std::unexpected(Status::malformed);
        if (max_early_data>max_ws_early_data_bytes) return std::unexpected(Status::malformed);
        if (!early_data_header_name.empty() && !detail::valid_early_data_header(early_data_header_name))
            return std::unexpected(Status::malformed);
        std::string clean_target(target);
        if (websocket) {
            if (detail::equal_ci(early_data_header_name,"X-Stream-Fin") ||
                std::ranges::any_of(headers, [](auto const& f) {return detail::equal_ci(f.name,"X-Stream-Fin");}))
                return std::unexpected(Status::malformed);
            std::optional<std::uint32_t> query_ed;
            if (!detail::extract_ed_query(target,clean_target,query_ed)) return std::unexpected(Status::path);
            if (query_ed && max_early_data==0) max_early_data=*query_ed;
            auto const eff_hdr=early_data_header_name.empty() ? default_ws_early_data_header : early_data_header_name;
            if (max_early_data>0) {
                for (auto const& f:headers) if (detail::equal_ci(f.name,eff_hdr)) return std::unexpected(Status::malformed);
            }
        }
        Profile result; result.client_=true; result.websocket_=websocket; result.host_=host; result.path_=clean_target;
        result.max_early_data_=max_early_data; result.early_data_header_name_=early_data_header_name;
        result.wire_="GET "; result.wire_.append(clean_target); result.wire_.append(" HTTP/1.1\r\nHost: "); result.wire_.append(host);
        result.wire_.append("\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n");
        if (!detail::append_fields(result.wire_,headers)) return std::unexpected(Status::too_large);
        return result;
    }

    auto Profile::server(std::string_view host,std::string_view path,std::span<Field const> headers,bool websocket,
        std::uint32_t max_early_data,std::string_view early_data_header_name) -> std::expected<Profile,Status> {
        if (!host.empty() && !detail::valid_host(host)) return std::unexpected(Status::host);
        if (!detail::valid_path(path)) return std::unexpected(Status::path);
        if (!detail::valid_extra_fields(headers)) return std::unexpected(Status::malformed);
        if (!websocket && (max_early_data>0 || !early_data_header_name.empty())) return std::unexpected(Status::malformed);
        if (max_early_data>max_ws_early_data_bytes) return std::unexpected(Status::malformed);
        if (!early_data_header_name.empty() && !detail::valid_early_data_header(early_data_header_name))
            return std::unexpected(Status::malformed);
        std::string clean_path(path);
        if (websocket) {
            if (detail::equal_ci(early_data_header_name,"X-Stream-Fin") ||
                std::ranges::any_of(headers, [](auto const& f) {return detail::equal_ci(f.name,"X-Stream-Fin");}))
                return std::unexpected(Status::malformed);
            std::optional<std::uint32_t> query_ed;
            if (!detail::extract_ed_query(path,clean_path,query_ed)) return std::unexpected(Status::path);
            if (query_ed && max_early_data==0) max_early_data=*query_ed;
        }
        Profile result; result.websocket_=websocket; result.host_=host; result.path_=clean_path;
        result.max_early_data_=max_early_data; result.early_data_header_name_=early_data_header_name;
        result.wire_="HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n";
        if (!detail::append_fields(result.wire_,headers)) return std::unexpected(Status::too_large);
        return result;
    }

    auto parse_request(std::string_view input,Profile const& profile,bool websocket) noexcept -> Parsed {
        if (profile.is_client()) return {Status::malformed};
        auto header=http::inspect_header(input);
        if (header.status==http::HeaderStatus::incomplete) return {};
        if (header.status==http::HeaderStatus::too_large) return {Status::too_large};
        if (header.status!=http::HeaderStatus::complete) return {Status::malformed};
        auto first=header.first.find(' '),second=first==header.first.npos ? header.first.npos : header.first.find(' ',first+1);
        if (first==header.first.npos || second==header.first.npos || !first || second==first+1 ||
            header.first.find(' ',second+1)!=header.first.npos || header.first.substr(second+1)!="HTTP/1.1") return {Status::malformed};
        if (header.first.substr(0,first)!="GET") return {Status::method};
        auto target=header.first.substr(first+1,second-first-1);
        if (!detail::valid_target(target)) return {Status::malformed};
        if (!detail::path_matches(target,profile.path())) return {Status::path};
        auto status=detail::fields(header,true,profile.host(),websocket,profile.effective_early_data_header());
        return {status,status==Status::accepted ? header.consumed : 0};
    }

    auto parse_response(std::string_view input,bool websocket) noexcept -> Parsed {
        auto header=http::inspect_header(input);
        if (header.status==http::HeaderStatus::incomplete) return {};
        if (header.status==http::HeaderStatus::too_large) return {Status::too_large};
        if (header.status!=http::HeaderStatus::complete) return {Status::malformed};
        auto line=header.first;
        if (!line.starts_with("HTTP/1.1 ") || line.size()<12 || !std::ranges::all_of(line.substr(9,3),[](char c) { return c>='0' && c<='9'; }) ||
            (line.size()>12 && line[12]!=' ') || !http::valid_header_field_value(line)) return {Status::malformed};
        if (line.substr(9,3)!="101") return {Status::status};
        auto status=detail::fields(header,false,{},websocket);
        return {status,status==Status::accepted ? header.consumed : 0};
    }

    auto HeaderDecoder::feed(std::span<std::uint8_t const> input) noexcept -> FeedResult {
        if (status_!=Status::incomplete) return {status_,0};
        std::size_t consumed=0;
        while (consumed<input.size()) {
            input_[size_++]=static_cast<char>(input[consumed++]);
            if (size_>=4 && std::string_view(input_.data()+size_-4,4)=="\r\n\r\n") {
                auto header=std::string_view(input_.data(),size_);
                status_=profile_.inspect(header);
                return {status_,consumed};
            }
            if (size_==input_.size()) { status_=Status::too_large; return {status_,consumed}; }
        }
        return {status_,consumed};
    }
}
