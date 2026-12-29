import cli.proxy_run;
import cli.tun_enabled;
import cli.udp;
#if defined(NEXUS_PROTOCOL_MODULES) && !defined(NEXUS_CLIENT_ONLY)
import cli.udp_dispatch;
#elif defined(MCPP_FEATURE_SS2022) && !defined(NEXUS_CLIENT_ONLY)
import cli.udp_enabled;
#endif
#if defined(NEXUS_PROTOCOL_MODULES) && !defined(NEXUS_CLIENT_ONLY)
import cli.quic_dispatch;
#else
import cli.hy2_enabled;
import cli.masque_enabled;
import cli.tuic_enabled;
#endif

namespace {
#if defined(NEXUS_PROTOCOL_MODULES) && !defined(NEXUS_CLIENT_ONLY)
    using Udp = cli::udp_dispatch::Dispatch;
#elif defined(MCPP_FEATURE_SS2022) && !defined(NEXUS_CLIENT_ONLY)
    using Udp = cli::ShadowsocksUdpRuntime;
#else
    using Udp = cli::UdpRuntime;
#endif
#if defined(NEXUS_PROTOCOL_MODULES) && !defined(NEXUS_CLIENT_ONLY)
    using Hy2 = cli::quic_dispatch::Dispatch<cli::quic_dispatch::Protocol::hysteria2>;
    using Tuic = cli::quic_dispatch::Dispatch<cli::quic_dispatch::Protocol::tuic>;
    using Masque = cli::quic_dispatch::Masque;
#else
    using Hy2 = cli::hy2_enabled::Runtime;
    using Tuic = cli::tuic_enabled::Runtime;
    using Masque = cli::masque_enabled::Runtime;
#endif
}

auto nexus_run(int argc, char** argv) -> int {
    return nexus_run_proxy<Udp, Hy2, Masque, Tuic, cli::tun_enabled::Runtime>(argc, argv, true);
}
auto nexus_run_embedded(int argc, char** argv, void (*ready)(void*), void* ctx) -> int {
    return nexus_run_proxy<Udp, Hy2, Masque, Tuic, cli::tun_enabled::Runtime>(argc, argv, false, ready, ctx);
}
