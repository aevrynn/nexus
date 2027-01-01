package org.nexus.android.bridge.vpn

import android.net.IpPrefix
import android.net.VpnService
import android.os.Build
import org.nexus.android.bridge.ignoreFailure
import org.nexus.android.bridge.net.CidrPrefix
import org.nexus.android.bridge.net.CidrRouteCalculator
import org.nexus.android.bridge.workspace.AndroidHostSection
import java.net.InetAddress

internal const val TUN_DNS_V4 = "172.19.0.2"
internal const val TUN_DNS_V6 = "fdfe:dcba:9876::2"

internal fun VpnService.Builder.configureRoutes(host: AndroidHostSection, fakeIpv6Pool: String, tailscale: Boolean) {
    val extra = host.routeExcludeCidrs.mapNotNull { runCatching { CidrPrefix.parse(it) }.getOrNull() }
    if (!host.bypassLan && extra.isEmpty()) {
        addRoute("0.0.0.0", 0)
        if (host.enableIpv6) addRoute("::", 0)
        return
    }

    val dns4 = InetAddress.getByName(TUN_DNS_V4)
    val dns6 = InetAddress.getByName(TUN_DNS_V6)
    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
        addRoute("0.0.0.0", 0)
        if (host.enableIpv6) addRoute("::", 0)
        if (host.bypassLan) {
            for (cidr in CidrRouteCalculator.PRIVATE_IPV4_CIDRS) {
                if (tailscale && cidr == CidrRouteCalculator.tailscaleIpv4) continue
                ignoreFailure { excludeRoute(IpPrefix(cidr.address, cidr.prefixLength)) }
            }
            if (host.enableIpv6) {
                for (cidr in CidrRouteCalculator.PRIVATE_IPV6_CIDRS) {
                    ignoreFailure { excludeRoute(IpPrefix(cidr.address, cidr.prefixLength)) }
                }
            }
        }
        for (cidr in extra) {
            if (cidr.isIpv6 && !host.enableIpv6) continue
            ignoreFailure { excludeRoute(IpPrefix(cidr.address, cidr.prefixLength)) }
        }
        addRoute(dns4, 32)
        if (host.enableIpv6) addRoute(dns6, 128)
    } else {
        CidrRouteCalculator.computeAllowedRoutes(false, host.bypassLan, extra, listOf(dns4))
            .forEach { addRoute(it.address, it.prefixLength) }
        if (host.enableIpv6) {
            CidrRouteCalculator.computeAllowedRoutes(true, host.bypassLan, extra, listOf(dns6))
                .forEach { addRoute(it.address, it.prefixLength) }
        }
        if (tailscale) {
            CidrRouteCalculator.subtract(CidrRouteCalculator.tailscaleIpv4, extra)
                .forEach { addRoute(it.address, it.prefixLength) }
        }
    }
    if (!host.enableIpv6) return
    if (fakeIpv6Pool.isNotBlank()) {
        val pool = runCatching { CidrPrefix.parse(fakeIpv6Pool) }.getOrNull()
        if (pool != null && pool.isIpv6 && pool.prefixLength > 0) {
            CidrRouteCalculator.subtract(pool, extra).forEach { cidr ->
                ignoreFailure { addRoute(cidr.address, cidr.prefixLength) }
            }
        }
    }
    if (tailscale) {
        // Restore only the part of the ULA block removed by the LAN preset.
        // Explicit user exclusions still take precedence over the endpoint.
        CidrRouteCalculator.subtract(CidrRouteCalculator.tailscaleIpv6, extra)
            .forEach { addRoute(it.address, it.prefixLength) }
    }
}
