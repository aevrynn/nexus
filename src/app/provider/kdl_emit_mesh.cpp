module provider.kdl_emit_common;
import std;
import platform.ip_address;
import provider.kdl_escape;
import provider.types;
import provider.secret_file;

namespace provider::kdl_emit {
    // Omission selects the module default. An invalid custom URL must never
    // redirect the supplied authentication key to that default.
    auto emit_mesh_control_url(Writer& os, std::string_view url, std::string_view tag)
        -> std::expected<std::string_view, std::string> {
        if (url.empty()) return std::string_view{};
        bool http = url.starts_with("http://");
        if (!http && detail::lower_ascii(url.substr(0, 8)) != "https://")
            return provider_error("invalid control-url on ", tag);
        auto authority = url.substr(http ? 7 : 8);
        authority = authority.substr(0, authority.find('/'));
        if (authority.empty() || authority.contains('@') || url.find_first_of("?#") != url.npos)
            return provider_error("invalid control-url on ", tag);
        os.quoted_line("    control-url ", url);
        if (auto hp = platform::split_host_port(authority)) return hp->host;
        return authority;
    }

    auto emit_netbird_options(Writer& out,std::string_view tag,std::string_view control,
                                     std::string_view state,std::string_view hostname,std::string_view exit,
                                     std::string_view relay,std::uint16_t port)
        -> std::expected<std::string_view,std::string> {
        if (!control.empty() && (!control.starts_with("https://") ||
            (control.substr(8).ends_with('/') ? control.substr(8,control.size()-9) : control.substr(8)).contains('/')))
            return provider_error("invalid NetBird management URL on ",tag);
        if (!state.empty() && !is_host_absolute_path(state))
            return provider_error("NetBird state-dir must be absolute on ",tag);
        auto host=emit_mesh_control_url(out,control,tag);
        if (!host) return std::unexpected(host.error());
        if (!state.empty()) out.quoted_line("    state-dir ",state);
        if (!hostname.empty()) out.quoted_line("    hostname ",hostname);
        if (!exit.empty()) out.quoted_line("    exit-node ",exit);
        if (!relay.empty()) out << "    channel-detour \"relay\" outbound=" << Quoted(relay) << '\n';
        if (port) out << "    listen-port " << port << '\n';
        return host;
    }
}
