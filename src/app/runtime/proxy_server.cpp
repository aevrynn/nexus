import cli.proxy_run;
import cli.tun_enabled;
import cli.udp;
#if defined(MCPP_FEATURE_SS2022)
import cli.udp_enabled;
#endif
import cli.quic_application;
import cli.masque_enabled;

namespace {
#if defined(MCPP_FEATURE_SS2022)
    using Udp = cli::NativeUdpRuntime;
#else
    using Udp = cli::UdpRuntime;
#endif
    using QuicRuntime = cli::quic_application::Runtime;
    using Masque = cli::masque_enabled::Runtime;
}

auto nexus_run(int argc, char** argv) -> int {
    return nexus_run_proxy<Udp, QuicRuntime, Masque, cli::tun_enabled::Runtime>(argc, argv, true);
}
auto nexus_run_embedded(int argc, char** argv, void (*ready)(void*), void* ctx) -> int {
    return nexus_run_proxy<Udp, QuicRuntime, Masque, cli::tun_enabled::Runtime>(argc, argv, false, ready, ctx);
}
