module config;
import std;
import crypto.spki;
import encoding.base64;
import config.kdl_common;
import glaze;
namespace config {
    auto dns_ipv4(std::string_view) -> std::optional<std::array<std::uint8_t,4>>;
    auto dns_ipv6(std::string_view) -> std::optional<std::array<std::uint8_t,16>>;
    namespace {
        auto parse_ip_tun(kdl::Node const& node) -> std::expected<MasqueIpInbound,std::string> {
            if(node.tag || !node.arguments.empty() || !node.properties.empty())return kdl::error("invalid MASQUE connect-ip block");
            MasqueIpInbound options;
            for(auto const& field:node.children) {
                auto value=kdl::scalar(field);
                if(!value || value->empty() || value->size()>64)return kdl::error("invalid MASQUE connect-ip field");
                if(field.name=="interface-name" && options.interface.empty())options.interface=*value;
                else if(field.name=="local-address")options.local_addresses.push_back(*value);
                else if(field.name=="client-address")options.client_addresses.push_back(*value);
                else if(field.name=="allow-ip")options.allowed_routes.push_back(*value);
                else return kdl::error("invalid or duplicate MASQUE connect-ip field: "+field.name);
            }
            if(options.interface.empty() || options.local_addresses.empty() ||
               options.local_addresses.size()!=options.client_addresses.size() || options.allowed_routes.empty())
                return kdl::error("MASQUE connect-ip requires interface-name, paired local-address/client-address and allow-ip");
            return options;
        }
    }
    auto extract_delegated_inbound_tls(glaze::KdlNode&, std::string&, std::string&, std::vector<std::string>&, bool&)
        -> std::expected<void, std::string>;
    auto parse_masque_inbound(kdl::Node& node, InboundConfig& result) -> std::expected<std::uint16_t, std::string> {
        using namespace config::kdl;
        auto& config = result.masque.emplace();
        if (auto ok = extract_delegated_inbound_tls(node, config.certificate_provider, config.ech_key_file,
            config.alpn, config.cert_hot_reload); !ok) return std::unexpected(std::move(ok.error()));
        auto tag=argument(node),type=text_property(node,"type");
        if(!tag || !valid_name(*tag) || node.properties.size()!=1 || !type || *type!="masque")return error("invalid MASQUE inbound");
        result.type = Inbound::masque;
        bool listen=false,auth=false,tls=false,policy=false,authority=false,dns_timeout=false,native=false;
        for(auto const& child:node.children) {
            if(child.name=="listen") {
                auto host=text_property(child,"host");auto value=property(child,"port");auto port=value ? integer(*value) : std::nullopt;
                if(listen || child.tag || !child.arguments.empty() || !child.children.empty() || child.properties.size()!=2 || !host || !port || !*port || *port>65535)return error("invalid MASQUE listen");
                if(auto ip=dns_ipv4(*host))std::ranges::copy(*ip,config.listen_address.begin());
                else if(auto ip=dns_ipv6(*host)){config.listen_address=*ip;result.listen_ipv6=true;}
                else return error("MASQUE listen requires numeric IP without zone");
                config.listen_host=*host;result.port=*port;listen=true;
            } else if(child.name=="authority") {
                auto value=scalar(child);if(authority || !value || !endpoint_name(*value) || std::ranges::any_of(*value,[](unsigned char c){return c=='/' || c=='?' || c=='#' || c=='@' || c=='\\';}))return error("invalid MASQUE authority");
                config.authority=*value;authority=true;
            } else if(child.name=="authentication") {
                if(auth || child.tag || !child.arguments.empty() || !child.properties.empty() || child.children.size()!=1 || child.children[0].name!="bearer-file")return error("MASQUE requires one bearer-file");
                auto file=scalar(child.children[0]);if(!file || !absolute_path(*file))return error("MASQUE bearer-file must be absolute");config.bearer_file=*file;auth=true;
            } else if(child.name=="tls") {
                if(tls || child.tag || !child.arguments.empty() || !child.properties.empty())return error("invalid MASQUE TLS");
                for(auto const& field:child.children) {
                    auto file=scalar(field);if(!file || !absolute_path(*file))return error("MASQUE TLS file must be absolute");
                    if(field.name=="certificate-file" && config.certificate_file.empty())config.certificate_file=*file;
                    else if(field.name=="private-key-file" && config.private_key_file.empty())config.private_key_file=*file;
                    else return error("unsupported or duplicate MASQUE TLS field");
                }
                if(config.certificate_provider.empty() && (config.certificate_file.empty() || config.private_key_file.empty()))return error("MASQUE TLS requires certificate and key");tls=true;
            } else if(child.name=="connect-ip") {
                if(config.ip)return error("duplicate MASQUE connect-ip block");
                auto options=parse_ip_tun(child);if(!options)return std::unexpected(options.error());
                config.ip=std::move(*options);
            } else if(child.name=="allow") {
                if(child.tag || !child.arguments.empty() || !child.children.empty() || child.properties.size()!=3)return error("invalid MASQUE destination allow rule");
                auto cidr=text_property(child,"cidr");auto first=property(child,"first-port"),last=property(child,"last-port");
                auto low=first ? integer(*first) : std::nullopt,high=last ? integer(*last) : std::nullopt;
                if(!cidr || !low || !high || !*low || *low>*high || *high>65535)return error("invalid MASQUE destination ports");
                auto slash=cidr->find('/');if(slash==std::string::npos)return error("MASQUE allow requires CIDR");
                auto text=std::string_view(*cidr).substr(0,slash),bits=std::string_view(*cidr).substr(slash+1);unsigned prefix=0;
                auto [end,ec]=std::from_chars(bits.data(),bits.data()+bits.size(),prefix);
                if(bits.empty() || ec!=std::errc{} || end!=bits.data()+bits.size())return error("invalid MASQUE CIDR prefix");
                MasqueDestination rule;
                if(auto ip=dns_ipv4(text)){rule.family=4;std::ranges::copy(*ip,rule.network.begin());}
                else if(auto ip=dns_ipv6(text)){rule.family=6;rule.network=*ip;}
                else return error("invalid MASQUE CIDR address");
                if(prefix>(rule.family==4 ? 32u : 128u))return error("invalid MASQUE CIDR prefix");
                for(unsigned bit=prefix;bit<(rule.family==4 ? 32u : 128u);++bit)if(rule.network[bit/8]&(0x80u>>(bit%8)))return error("MASQUE CIDR has host bits");
                rule.prefix=prefix;rule.first_port=*low;rule.last_port=*high;config.destinations.push_back(rule);policy=true;
            } else if(child.name=="dns-timeout-ms") {
                auto value=integer(child);if(dns_timeout || !value || !*value || *value>60000)return error("invalid MASQUE DNS timeout");config.dns_timeout_ms=*value;dns_timeout=true;
            } else if(child.name=="native-bytes") {
                auto value=integer(child);if(native || !value || *value<65536 || *value>1024ull*1024*1024)return error("invalid MASQUE native budget");config.native_bytes=*value;native=true;
            } else return error("unsupported MASQUE inbound field: "+child.name);
        }
        if(!listen || !auth || !tls || !authority || (!policy && !config.ip))
            return error("MASQUE requires listen, authority, authentication, TLS and an allow rule or connect-ip");
        return result.port;
    }

    auto parse_masque_spki_der(std::string_view input) -> std::expected<std::vector<std::uint8_t>, std::string> {
        using namespace config::kdl;
        constexpr std::size_t max_spki_bytes = 16384;
        constexpr std::string_view begin = "-----BEGIN PUBLIC KEY-----";
        constexpr std::string_view end = "-----END PUBLIC KEY-----";
        if (input.empty() || input.size() > max_spki_bytes || input.find('\0') != std::string_view::npos)
            return error("invalid remote-public-key size or encoding");
        auto is_ws = [](char c) noexcept { return c == ' ' || c == '\t' || c == '\r' || c == '\n'; };
        while (!input.empty() && is_ws(input.front())) input.remove_prefix(1);
        while (!input.empty() && is_ws(input.back())) input.remove_suffix(1);
        if (input.empty()) return error("empty remote-public-key");
        std::vector<std::uint8_t> der;
        if (input.find("-----") != std::string_view::npos) {
            if (!input.starts_with(begin)) return error("remote-public-key PEM must be PUBLIC KEY");
            auto end_pos = input.find(end, begin.size());
            if (end_pos == std::string_view::npos || end_pos + end.size() != input.size())
                return error("invalid remote-public-key PEM framing");
            auto body = input.substr(begin.size(), end_pos - begin.size());
            while (!body.empty() && (body.front() == ' ' || body.front() == '\t')) body.remove_prefix(1);
            if (body.empty() || (body.front() != '\n' && body.front() != '\r') ||
                (body.back() != '\n' && body.back() != '\r'))
                return error("invalid remote-public-key PEM line breaks");
            std::string compact;
            compact.reserve(body.size());
            for (char c : body) if (!is_ws(c)) compact.push_back(c);
            if (!encoding::decode_base64_strict(compact, der)) return error("invalid remote-public-key PEM base64");
        } else if (!encoding::decode_base64_strict(input, der)) {
            return error("invalid remote-public-key base64");
        }
        if (auto ok = crypto::validate_spki_der_scheme(der); !ok)
            return error("invalid, unsupported, weak, or non-canonical remote-public-key SPKI DER");
        return der;
    }
}
