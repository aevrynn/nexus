module;
#include <nexus/protocol_http_upgrade.h>
export module plugin.httpupgrade;
import std;
import plugin.sdk.http_fields;

namespace {
    constexpr std::size_t max_path_bytes = 4096, max_host_bytes = 512, max_extra_fields = 64;
    enum class Status { accepted, malformed, too_large, method, path, host, upgrade, body, status };
    struct Profile {
        bool client = false;
        std::string host, path, wire;
    };

    auto view(nx_http_text value) noexcept -> std::string_view {
        return value.data ? std::string_view(value.data, value.size) : std::string_view{};
    }

    auto hex_value(char byte) noexcept -> int {
        if (byte >= '0' && byte <= '9') return byte - '0';
        if (byte >= 'A' && byte <= 'F') return byte - 'A' + 10;
        if (byte >= 'a' && byte <= 'f') return byte - 'a' + 10;
        return -1;
    }

    auto equal_ci(std::string_view a,std::string_view b) noexcept -> bool {
        return a.size()==b.size() && std::ranges::equal(a,b,[](char x,char y) {
            auto lower=[](char c) { return c>='A' && c<='Z' ? char(c+('a'-'A')) : c; };
            return lower(x)==lower(y);
        });
    }
    auto valid_host(std::string_view host) noexcept -> bool {
        if (host.empty() || host.size()>max_host_bytes) return false;
        for (unsigned char c:host)
            if (c<33 || c>126 || std::string_view("/?#@,\\\"<>{}").contains(char(c))) return false;
        auto port=std::string_view{};
        if (host.front()=='[') {
            auto bracket=host.find(']');
            if (bracket==host.npos || bracket<3 || host.substr(1,bracket-1).find(':')==host.npos) return false;
            for (char c:host.substr(1,bracket-1)) if (hex_value(c)<0 && c!=':' && c!='.') return false;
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
                if (i+2>=target.size() || hex_value(target[i+1])<0 || hex_value(target[i+2])<0) return false;
                auto decoded=hex_value(target[i+1])*16+hex_value(target[i+2]);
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
            if (c=='%') { c=static_cast<unsigned char>(hex_value(target[i+1])*16+hex_value(target[i+2])); i+=2; }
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
    auto valid_extra_fields(std::span<http::HeaderField const> fields) noexcept -> bool {
        if (fields.size()>max_extra_fields) return false;
        for (auto const& field:fields) {
            auto [name, value] = field;
            if (name.empty() ||
                !std::ranges::all_of(name, http::header_token) || reserved(name) ||
                !http::valid_header_field_value(value) ||
                name.size() > http::max_header_line_bytes - 2 ||
                value.size() > http::max_header_line_bytes - 2 - name.size()) return false;
        }
        return true;
    }
    auto append_fields(std::string& wire,std::span<http::HeaderField const> fields) -> bool {
        for (auto const& field:fields) {
            auto [name, value] = field;
            if (wire.size()+name.size()+value.size()+4>http::max_header_bytes-2) return false;
            wire.append(name); wire.append(": "); wire.append(value); wire.append("\r\n");
        }
        wire.append("\r\n"); return wire.size()<=http::max_header_bytes;
    }
    auto fields(http::HeaderView const& header,bool request,std::string_view host) noexcept -> Status {
        bool host_seen=false,connection=false,upgrade=false,length=false;
        http::HeaderFieldCursor cursor(header.field_lines);
        for (;;) {
            auto next = cursor.next();
            if (next.status==http::HeaderFieldStatus::end) break;
            if (next.status!=http::HeaderFieldStatus::field) return Status::malformed;
            auto [name,value]=next.field;
            if (equal_ci(name,"host")) {
                if (host_seen || !valid_host(value)) return Status::host;
                if (request && !host.empty() && value!=host) return Status::host;
                host_seen=true;
            } else if (equal_ci(name,"connection")) {
                auto tokens = value | std::views::split(',');
                if (connection || !std::ranges::any_of(tokens, [](auto token) {
                    return equal_ci(http::trim_header_ows(std::string_view(token.begin(), token.end())), "upgrade");
                })) return Status::upgrade;
                connection=true;
            } else if (equal_ci(name,"upgrade")) {
                if (upgrade || !equal_ci(value,"websocket")) return Status::upgrade;
                upgrade=true;
            } else if (equal_ci(name,"content-length")) {
                if (length || value!="0") return Status::body;
                length=true;
            } else if (equal_ci(name,"transfer-encoding") || equal_ci(name,"expect") || equal_ci(name,"trailer")) return Status::body;
            else if (!request && name.size()>=14 && equal_ci(name.substr(0,14),"sec-websocket-")) return Status::upgrade;
        }
        if (request && !host_seen) return Status::host;
        return connection && upgrade ? Status::accepted : Status::upgrade;
    }

    auto parse_request(std::string_view input, Profile const& profile) noexcept -> Status {
        auto header=http::inspect_header(input);
        if (header.status==http::HeaderStatus::too_large) return Status::too_large;
        if (header.status!=http::HeaderStatus::complete || header.consumed != input.size()) return Status::malformed;
        auto first=header.first.find(' '),second=first==header.first.npos ? header.first.npos : header.first.find(' ',first+1);
        if (first==header.first.npos || second==header.first.npos || !first || second==first+1 ||
            header.first.find(' ',second+1)!=header.first.npos || header.first.substr(second+1)!="HTTP/1.1") return Status::malformed;
        if (header.first.substr(0,first)!="GET") return Status::method;
        auto target=header.first.substr(first+1,second-first-1);
        if (!valid_target(target)) return Status::malformed;
        if (!path_matches(target,profile.path)) return Status::path;
        return fields(header, true, profile.host);
    }

    auto parse_response(std::string_view input) noexcept -> Status {
        auto header=http::inspect_header(input);
        if (header.status==http::HeaderStatus::too_large) return Status::too_large;
        if (header.status!=http::HeaderStatus::complete || header.consumed != input.size()) return Status::malformed;
        auto line=header.first;
        if (!line.starts_with("HTTP/1.1 ") || line.size()<12 || !std::ranges::all_of(line.substr(9,3),[](char c) { return c>='0' && c<='9'; }) ||
            (line.size()>12 && line[12]!=' ') || !http::valid_header_field_value(line)) return Status::malformed;
        if (line.substr(9,3)!="101") return Status::status;
        return fields(header, false, {});
    }

    auto prepare(nx_http_upgrade_options const* options) noexcept -> void* {
        if (!options) return nullptr;
        try {
            auto fields = http::upgrade_fields(*options, [](auto, auto) { return false; });
            if (!fields) return nullptr;
            auto const& [host, path, headers] = *fields;
            if ((!host.empty() || options->client) && !valid_host(host)) {
                nx_options_error(options->options, "host");
                return nullptr;
            }
            if (!(options->client ? valid_target(path) : valid_path(path))) {
                nx_options_error(options->options, "path");
                return nullptr;
            }
            if (!valid_extra_fields(headers)) {
                nx_options_error(options->options, "header");
                return nullptr;
            }
            auto profile = std::make_unique<Profile>();
            profile->client = options->client != 0;
            profile->host = host;
            profile->path = path;
            if (profile->client) {
                profile->wire = "GET ";
                profile->wire.append(path).append(" HTTP/1.1\r\nHost: ").append(host).append("\r\n");
            } else {
                profile->wire = "HTTP/1.1 101 Switching Protocols\r\n";
            }
            profile->wire.append("Connection: Upgrade\r\nUpgrade: websocket\r\n");
            if (!append_fields(profile->wire, headers)) {
                nx_options_error(options->options, "header");
                return nullptr;
            }
            return profile.release();
        } catch (...) { return nullptr; }
    }

    auto release(void* profile) noexcept -> void { delete static_cast<Profile*>(profile); }

    auto outgoing(void const* data) noexcept -> nx_http_text {
        if (!data) return {};
        auto const& wire = static_cast<Profile const*>(data)->wire;
        return {wire.data(), wire.size()};
    }

    auto accept(void const* data, nx_http_text header) noexcept -> int {
        if (!data || !header.data || !header.size) return int(Status::malformed);
        auto const& profile = *static_cast<Profile const*>(data);
        return int(profile.client ? parse_response(view(header)) : parse_request(view(header), profile));
    }

    constexpr nx_http_upgrade_v2 upgrade{NX_HTTP_UPGRADE_ABI, sizeof(nx_http_upgrade_v2), prepare, release, outgoing, accept};
    constexpr nx_extension extensions[]{{NX_HTTP_UPGRADE_EXTENSION, &upgrade}};
    constexpr nx_protocol_v4 descriptor{
        .version = NX_PROTOCOL_ABI,
        .size = sizeof(nx_protocol_v4),
        .capabilities = NX_TRANSPORT,
        .extensions = extensions,
        .extension_count = std::size(extensions),
        .name = "httpupgrade",
    };
}

NX_PLUGIN_ENTRY(httpupgrade) { return &descriptor; }
