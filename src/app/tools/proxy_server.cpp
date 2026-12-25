import cli.proxy_run;
import cli.hy2_enabled;
import cli.masque_enabled;
import cli.tuic_enabled;
import cli.tun_enabled;
import cli.udp;

auto nexus_run(int argc, char** argv) -> int {
    return nexus_run_proxy<cli::UdpRuntime, cli::hy2_enabled::Runtime, cli::masque_enabled::Runtime,
                           cli::tuic_enabled::Runtime, cli::tun_enabled::Runtime>(argc, argv, true);
}
auto nexus_run_embedded(int argc, char** argv, void (*ready)(void*), void* ctx) -> int {
    return nexus_run_proxy<cli::UdpRuntime, cli::hy2_enabled::Runtime, cli::masque_enabled::Runtime,
                           cli::tuic_enabled::Runtime, cli::tun_enabled::Runtime>(argc, argv, false, ready, ctx);
}
