import cli.proxy_run;
import cli.udp;
import cli.udp_enabled;
import cli.hy2_enabled;
import cli.masque_enabled;
import cli.tuic_enabled;
import cli.tun_enabled;

namespace cli {
#ifdef NEXUS_CLIENT_ONLY
using SelectedUdpRuntime = cli::UdpRuntime;
#else
using SelectedUdpRuntime = cli::ShadowsocksUdpRuntime;
#endif
}

auto nexus_run(int argc, char** argv) -> int {
    return nexus_run_proxy<cli::SelectedUdpRuntime, cli::hy2_enabled::Runtime, cli::masque_enabled::Runtime,
                           cli::tuic_enabled::Runtime, cli::tun_enabled::Runtime>(argc, argv, true);
}
auto nexus_run_embedded(int argc, char** argv, void (*ready)(void*), void* ctx) -> int {
    return nexus_run_proxy<cli::SelectedUdpRuntime, cli::hy2_enabled::Runtime, cli::masque_enabled::Runtime,
                           cli::tuic_enabled::Runtime, cli::tun_enabled::Runtime>(argc, argv, false, ready, ctx);
}
