import cli.proxy_run;
import cli.udp;
import cli.udp_enabled;
import cli.hy2_enabled;
import cli.hy2_disabled;
import cli.masque_enabled;
import cli.masque_disabled;
import cli.tuic_enabled;
import cli.tuic_disabled;
import cli.tun_enabled;
namespace cli {
#ifdef NEXUS_CLIENT_ONLY
using SelectedUdpRuntime = cli::UdpRuntime;
#else
using SelectedUdpRuntime = cli::ShadowsocksUdpRuntime;
#endif
#if defined(NEXUS_ENABLE_MASQUE) && !defined(NEXUS_CLIENT_ONLY)
using SelectedMasqueRuntime = masque_enabled::Runtime;
#else
using SelectedMasqueRuntime = masque_disabled::Runtime;
#endif
#if defined(NEXUS_ENABLE_HY2) && !defined(NEXUS_CLIENT_ONLY)
using SelectedHy2Runtime = hy2_enabled::Runtime;
#else
using SelectedHy2Runtime = hy2_disabled::Runtime;
#endif
#if defined(NEXUS_ENABLE_TUIC) && !defined(NEXUS_CLIENT_ONLY)
using SelectedTuicRuntime = tuic_enabled::Runtime;
#else
using SelectedTuicRuntime = tuic_disabled::Runtime;
#endif
using SelectedTunRuntime = tun_enabled::Runtime;
}

auto nexus_run(int argc, char** argv) -> int {
    return nexus_run_proxy<cli::SelectedUdpRuntime, cli::SelectedHy2Runtime, cli::SelectedMasqueRuntime, cli::SelectedTuicRuntime, cli::SelectedTunRuntime>(argc, argv, true);
}
auto nexus_run_embedded(int argc, char** argv) -> int {
    return nexus_run_proxy<cli::SelectedUdpRuntime, cli::SelectedHy2Runtime, cli::SelectedMasqueRuntime, cli::SelectedTuicRuntime, cli::SelectedTunRuntime>(argc, argv, false);
}
