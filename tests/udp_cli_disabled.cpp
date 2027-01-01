import std;
import config;
import cli.udp;

auto main() -> int {
#ifndef MCPP_FEATURE_SS2022
    cli::UdpRuntime udp;
    config::Config config;
    if (!udp.configure(config,{},{})) return 1;
    config.inbounds.push_back({.name="local",.port=1080,.type=config::Inbound::socks5});
    if (!udp.configure(config,{},{})) return 2;
    config.inbounds.push_back({.name="ss",.port=8388,.type=config::Inbound::plugin,
        .keyed=config::KeyedInbound{},.plugin=config::PluginSpec{.library="builtin:shadowsocks",.native_datagrams=true}});
    if (udp.configure(config,{},{})) return 3;
    config.inbounds.back().type=config::Inbound::socks5;
    if (udp.configure(config,{},{})) return 4;
    config.inbounds.back().type=config::Inbound::plugin;
    config.inbounds.back().plugin->native_datagrams=false;
    if (!udp.configure(config,{},{})) return 5;
    config.inbounds.back().keyed.reset();
    if (!udp.configure(config,{},{})) return 6;
#endif
    return 0;
}
