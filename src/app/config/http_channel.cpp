module config;
import std;
import glaze;
import config.kdl_common;
import http.channel.wire;

namespace config {
    namespace {
        using namespace kdl;

        auto version(std::string_view value) noexcept -> std::optional<http::channel::HttpVersion> {
            if (value=="h1") return http::channel::HttpVersion::http1;
            if (value=="h2") return http::channel::HttpVersion::http2;
            if (value=="h3") return http::channel::HttpVersion::http3;
            return {};
        }

        auto authority(std::string_view value) noexcept -> bool {
            return !value.empty() && value.size()<=512 && std::ranges::all_of(value,[](unsigned char c) {
                return c>32 && c<127 && !std::string_view("/?#@\\").contains(static_cast<char>(c));
            });
        }

        auto block(Node const& node) noexcept -> bool {
            return !node.tag && node.arguments.empty() && node.properties.empty();
        }

        auto endpoint_field(Node const& field,http::channel::Endpoint& endpoint) -> bool {
            auto text=scalar(field);
            if (!text) return false;
            if (field.name=="host" && authority(*text)) {endpoint.authority=*text;return true;}
            if (field.name=="protocol") {
                auto parsed=version(*text);
                if (parsed) {endpoint.version=*parsed;return true;}
            }
            return false;
        }

        auto download_block(Node const& node, glaze::KdlDocument& options) -> std::optional<http::channel::Download> {
            if (!block(node)) return {};
            http::channel::Download out;
            std::set<std::string_view> seen;
            for (auto const& field:node.children) {
                if (!seen.insert(field.name).second) return {};
                if (field.name=="server") {
                    auto host=text_property(field,"host");
                    auto port=property(field,"port");
                    auto number=port ? integer(*port) : std::nullopt;
                    if (field.tag || !field.arguments.empty() || !field.children.empty() ||
                        field.properties.size()!=2 || !host || !endpoint_name(*host) ||
                        !number || !*number || *number>65535) return {};
                    out.host=*host;
                    out.port=static_cast<std::uint16_t>(*number);
                } else if (field.name=="tls") {
                    if (!block(field)) return {};
                    std::set<std::string_view> tls_fields;
                    bool verify=false;
                    for (auto const& option:field.children) {
                        if (!tls_fields.insert(option.name).second) return {};
                        auto text=scalar(option);
                        if (option.name=="server-name" && text && endpoint_name(*text)) out.server_name=*text;
                        else if (option.name=="ca-file" && text && absolute_path(*text)) out.ca_file=*text;
                        else if (option.name=="verify" && boolean(option).value_or(false)) verify=true;
                        else return {};
                    }
                    if (!verify || out.server_name.empty() || out.ca_file.empty()) return {};
                } else if (field.name == "path") {
                    auto path = field;
                    path.name = "download-path";
                    options.push_back(std::move(path));
                } else if (!endpoint_field(field,out.endpoint)) return {};
            }
            if (out.host.empty()) return {};
            if (out.endpoint.authority.empty()) out.endpoint.authority=out.server_name.empty() ? out.host : out.server_name;
            if (out.endpoint.version==http::channel::HttpVersion::http3 && out.ca_file.empty()) return {};
            return out;
        }

    }

    auto parse_http_channel(Node const& node, std::string_view library, bool outbound)
        -> std::expected<HttpChannelProfile,std::string> {
        HttpChannelProfile out;
        out.library = library;
        std::set<std::string_view> seen;
        std::size_t header_bytes=0;
        glaze::KdlDocument options;
        for (auto const& field:node.children) {
            if (field.name=="header") {
                if (field.tag || !field.properties.empty() || !field.children.empty() || field.arguments.size()!=2)
                    return error("HTTP channel header requires a lowercase name and value");
                auto name=string(field.arguments[0]),data=string(field.arguments[1]);
                if (!name || !data || !http::channel::valid_header(*name,*data) || out.headers.size()==32 ||
                    std::ranges::contains(out.headers,*name,&http::channel::Field::first))
                    return error("invalid or duplicate HTTP channel header");
                header_bytes+=name->size()+data->size()+32;
                if (header_bytes>8192) return error("HTTP channel custom headers exceed 8192 bytes");
                out.headers.emplace_back(*name,*data);
                continue;
            }
            if (!seen.insert(field.name).second) return error("duplicate HTTP channel field: ", field.name);
            if (field.name == "host" || field.name == "protocol") {
                if (!endpoint_field(field, out.endpoint)) return error("invalid HTTP channel endpoint field: ", field.name);
            } else if (outbound && field.name == "download-settings") {
                auto download = download_block(field, options);
                if (!download) return error("invalid HTTP channel download settings");
                out.download = std::move(download);
            } else options.push_back(field);
        }
        if (!options.empty()) out.options = std::move(options);
        return out;
    }
}
