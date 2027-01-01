package org.nexus.android.bridge.workspace

data class NodeTlsConfig(
    val enabled: Boolean = true,
    val sni: String = "",
    val fingerprint: String = "",
    val keyExchange: String = "",
    val caPem: String = "",
    val alpn: List<String> = emptyList(),
    val clientCertPem: String = "",
    val clientKeyPem: String = "",
    val certSha256: List<String> = emptyList(),
    val realityPublicKey: String = "",
    val realityShortId: String = "",
    val realityMldsa65Verify: String = "",
    val echMode: String = "",
    val echConfig: String = "",
    val echQueryServerName: String = "",
    val fragment: Boolean = false,
    val recordFragment: Boolean = false,
)

data class NodeTransportConfig(
    val type: String = "",
    val host: String = "",
    val path: String = "",
    val serviceName: String = "",
    val authority: String = "",
    val xhttpMode: String = "",
    val xhttpProtocol: String = "",
    val headers: Map<String, String> = emptyMap(),
    val maxEarlyData: Int = 0,
    val earlyDataHeaderName: String = "",
    val grpcIdleTimeoutMs: Int = 0,
    val grpcPingTimeoutMs: Int = 0,
    val grpcPermitWithoutStream: Boolean = false,
) {
    companion object {
        fun normalizeType(raw: String?): String {
            val lower = raw?.trim()?.lowercase().orEmpty()
            return when (lower) {
                "tcp", "raw" -> ""
                "ws" -> "websocket"
                else -> lower
            }
        }
    }
}

data class NodeMultiplexConfig(
    val enabled: Boolean = false,
    val protocol: String = "",
    val maxConnections: Int = 0,
    val padding: Boolean = false,
) {
    companion object {
        val SUPPORTED_PROTOCOLS: List<String> = listOf("h2mux", "smux-v2")
    }
}

data class WorkspaceWireGuardPeer(
    val server: String = "",
    val port: Int = 0,
    val publicKey: String = "",
    val presharedKey: String = "",
    val allowedIps: List<String> = emptyList(),
    val reserved: String = "",
    val keepaliveS: Int = 0,
)

data class WorkspaceOvpnPullFilter(
    val action: String = "",
    val prefix: String = "",
)

data class NodeExtraConfig(
    val hy2Ports: String = "",
    val hy2HopIntervalMs: Int = 0,
    val hy2UpMbps: Int = 0,
    val hy2DownMbps: Int = 0,
    val hy2SalamanderPassword: String = "",
    val tuicCongestionControl: String = "",
    val tuicUdpOverStream: Boolean = false,
    val wgPeerPublicKey: String = "",
    val wgPresharedKey: String = "",
    val wgLocalAddresses: List<String> = emptyList(),
    val wgReserved: String = "",
    val wgMtu: Int = 0,
    val wgKeepaliveS: Int = 0,
    val wgListenPort: Int = 0,
    val wgPeers: List<WorkspaceWireGuardPeer> = emptyList(),
    val masqueMode: String = "",
    val masquePath: String = "",
    val masqueLocalAddresses: List<String> = emptyList(),
    val masqueAuthority: String = "",
    val masqueVersion: Int = 3,
    val masqueDisableVersionFallback: Boolean = false,
    val masqueRemotePublicKey: String = "",
    val masqueAdvertiseRoutes: List<String> = emptyList(),
    val masqueMtu: Int = 0,
    val naiveProtocol: String = "",
    val naivePadding: Boolean = true,
    val httpVersion: String = "",
    val httpUdp: Boolean = false,
    val snellVersion: Int = 0,
    val snellMode: String = "",
    val snellObfs: String = "",
    val snellObfsHost: String = "",
    val snellObfsUri: String = "",
    val snellUserkey: String = "",
    val snellReuse: Boolean = false,
    val snellUdp: Boolean = true,
    val shadowtlsStrictTls13: Boolean = true,
    val sshHostKeySha256: List<String> = emptyList(),
    val sshPrivateKeyPassphrase: String = "",
    val sshClientVersion: String = "",
    val endpointSystem: Boolean = false,
    val endpointInterfaceName: String = "",
    val endpointOnDemand: Boolean = false,
    val l3IdleTimeoutS: Int = 0,
    val tsControlUrl: String = "",
    val tsAuthKey: String = "",
    val tsStateDir: String = "",
    val nbControlUrl: String = "",
    val nbSetupKey: String = "",
    val nbStateDir: String = "",
    val nbHostname: String = "",
    val nbExitNode: String = "",
    val nbRelayDetour: String = "",
    val tsHostname: String = "",
    val tsEphemeral: Boolean = false,
    val tsAcceptRoutes: Boolean = false,
    val tsExitNode: String = "",
    val tsExitNodeAllowLan: Boolean = false,
    val tsAdvertiseRoutes: List<String> = emptyList(),
    val ovpnTransport: String = "udp",
    val ovpnCipher: String = "",
    val ovpnDataCiphers: List<String> = emptyList(),
    val ovpnTlsAuthMode: String = "",
    val ovpnStaticKeyPem: String = "",
    val ovpnKeyDirection: Int? = null,
    val ovpnTlsAuthSha1: Boolean = false,
    val ovpnRemoteRandom: Boolean = false,
    val ovpnMtu: Int = 0,
    val ovpnMssFix: Int = 0,
    val ovpnRouteNoPull: Boolean = false,
    val ovpnRenegSec: Int = 0,
    val ovpnRenegBytes: ULong = 0uL,
    val ovpnRenegPkts: ULong = 0uL,
    val ovpnKeepaliveS: Int = 0,
    val ovpnKeepaliveTimeoutS: Int = 0,
    val ovpnExplicitExitNotify: Int = 0,
    val ovpnRemotes: List<String> = emptyList(),
    val ovpnPullFilters: List<WorkspaceOvpnPullFilter> = emptyList(),
    val ocGroup: String = "",
    val ocCookie: String = "",
    val ocTokenMode: String = "",
    val ocTokenSecret: String = "",
    val ocDtls: Boolean = true,
    val ocUserAgent: String = "",
    val ocMtu: Int = 0,
    val finalmaskType: String = "",
    val finalmaskParam: String = "",
)

data class NodeConfig(
    val protocol: String = "vless",
    val server: String = "",
    val port: Int = 443,
    val username: String = "",
    val password: String = "",
    val method: String = "",
    val flow: String = "",
    val encryption: String = "",
    val packetEncoding: String = "",
    val tls: NodeTlsConfig = NodeTlsConfig(),
    val transport: NodeTransportConfig = NodeTransportConfig(),
    val multiplex: NodeMultiplexConfig = NodeMultiplexConfig(),
    val extra: NodeExtraConfig = NodeExtraConfig(),
) {
    val isL3Endpoint: Boolean
        get() = isL3EndpointProtocol(protocol) ||
            (protocol.equals("masque", ignoreCase = true) && extra.masqueMode.equals("connect-ip", ignoreCase = true))

    companion object {
        val L3_ENDPOINT_PROTOCOLS: Set<String> = setOf(
            "wireguard",
            "wg",
            "tailscale",
            "openvpn-client",
            "openvpn",
            "openconnect",
            "masque-client",
        )

        fun isL3EndpointProtocol(protocol: String): Boolean =
            protocol.trim().lowercase() in L3_ENDPOINT_PROTOCOLS
    }
}
