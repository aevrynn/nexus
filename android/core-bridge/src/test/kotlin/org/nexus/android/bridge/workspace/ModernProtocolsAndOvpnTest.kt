package org.nexus.android.bridge.workspace

import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class ModernProtocolsAndOvpnTest {
    @Test
    fun snellVersionEditsPreserveUserKeyReuseAndTcpOnlyMode() {
        val legacy = WorkspaceJsonCodec.decodeNodeConfig(
            """{"protocol":"snell","extra":{"snell_version":4,"snell_userkey":" key with spaces "}}"""
        )
        assertEquals(" key with spaces ", legacy.extra.snellUserkey)
        assertFalse(legacy.extra.snellReuse)
        assertTrue(legacy.extra.snellUdp)
        var node = legacy.copy(extra = legacy.extra.copy(snellReuse = true, snellUdp = false))
        for (version in listOf(4, 6, 4)) {
            val edit = node.copy(extra = node.extra.copy(snellVersion = version))
            val encoded = WorkspaceJsonCodec.encodeNodeConfig(edit)
            val extra = JSONObject(encoded).getJSONObject("extra")
            assertEquals(true, extra.get("snell_reuse"))
            assertEquals(false, extra.get("snell_udp"))
            node = WorkspaceJsonCodec.decodeNodeConfig(encoded)
            assertEquals(version, node.extra.snellVersion)
            assertEquals(" key with spaces ", node.extra.snellUserkey)
            assertTrue(node.extra.snellReuse)
            assertFalse(node.extra.snellUdp)
        }
    }

    @Test
    fun modernNodeExtrasTlsAlpnMtlsAndRuleSetHttpClientRoundTrip() {
        val doc = WorkspaceDocument(
            outbounds = listOf(
                WorkspaceOutbound(
                    id = "ob-snell6",
                    name = "Tokyo Snell v6",
                    node = NodeConfig(
                        protocol = "snell",
                        server = "sn6.example.net",
                        port = 6160,
                        password = "psk6",
                        extra = NodeExtraConfig(
                            snellVersion = 6,
                            snellMode = "unshaped",
                            snellUserkey = "ukey-1",
                        ),
                    ),
                ),
                WorkspaceOutbound(
                    id = "ob-stls",
                    name = "US ShadowTLS",
                    node = NodeConfig(
                        protocol = "shadowtls",
                        server = "st.example.net",
                        port = 443,
                        password = "pw",
                        tls = NodeTlsConfig(
                            enabled = true,
                            sni = "www.bing.com",
                            alpn = listOf("h2", "http/1.1"),
                            clientCertPem = "CERT-PEM",
                            clientKeyPem = "KEY-PEM",
                        ),
                        extra = NodeExtraConfig(shadowtlsStrictTls13 = false),
                    ),
                ),
                WorkspaceOutbound(
                    id = "ob-ts",
                    name = "Corp Tailscale",
                    node = NodeConfig(
                        protocol = "tailscale",
                        extra = NodeExtraConfig(
                            endpointSystem = true,
                            endpointInterfaceName = "ts0",
                            endpointOnDemand = true,
                            tsControlUrl = "https://hs.example.net",
                            tsAuthKey = "tskey-auth-1",
                            tsHostname = "android-phone",
                            tsEphemeral = true,
                            tsAcceptRoutes = true,
                            tsExitNode = "100.64.0.1",
                            tsExitNodeAllowLan = true,
                            tsAdvertiseRoutes = listOf("10.0.0.0/24"),
                        ),
                    ),
                ),
                WorkspaceOutbound(
                    id = "ob-ovpn",
                    name = "EU OpenVPN",
                    node = NodeConfig(
                        protocol = "openvpn-client",
                        server = "vpn.example.net",
                        port = 1194,
                        extra = NodeExtraConfig(
                            ovpnTransport = "tcp",
                            ovpnCipher = "AES-256-GCM",
                            ovpnDataCiphers = listOf("AES-256-GCM", "CHACHA20-POLY1305"),
                            ovpnTlsAuthMode = "tls-crypt-v2",
                            ovpnStaticKeyPem = "STATIC-PEM",
                            ovpnKeyDirection = 1,
                            ovpnMtu = 1480,
                            ovpnMssFix = 1360,
                            ovpnRouteNoPull = true,
                        ),
                    ),
                ),
                WorkspaceOutbound(
                    id = "ob-oc",
                    name = "Office OpenConnect",
                    node = NodeConfig(
                        protocol = "openconnect",
                        server = "oc.example.net",
                        port = 443,
                        username = "alice",
                        password = "secret",
                        extra = NodeExtraConfig(
                            ocGroup = "corp",
                            ocTokenMode = "totp",
                            ocTokenSecret = "JBSWY3DPEHPK3PXP",
                            ocDtls = true,
                            ocMtu = 1406,
                        ),
                    ),
                ),
                WorkspaceOutbound(
                    id = "ob-masque",
                    name = "CF MASQUE IP",
                    node = NodeConfig(
                        protocol = "masque-client",
                        server = "engage.cloudflareclient.com",
                        port = 443,
                        extra = NodeExtraConfig(
                            masqueAuthority = "cloudflare",
                            masqueVersion = 3,
                            masqueRemotePublicKey = "remote-pk",
                            masqueLocalAddresses = listOf("172.16.0.2/32"),
                            masqueAdvertiseRoutes = listOf("0.0.0.0/0"),
                            masqueMtu = 1280,
                        ),
                    ),
                ),
            ),
            ruleSets = listOf(
                RuleSetAsset(
                    tag = "geoip-cn",
                    sourceType = "remote",
                    format = "nxmm",
                    url = "https://example.net/geoip-cn.nxmm",
                    httpClient = "direct-http",
                ),
            ),
        )

        val encoded = WorkspaceJsonCodec.encode(doc)
        assertFalse(encoded.contains("download_detour"))
        assertTrue(encoded.contains("\"http_client\""))
        assertTrue(encoded.contains("\"snell_mode\""))
        assertTrue(encoded.contains("\"ovpn_tls_auth_mode\""))
        assertTrue(encoded.contains("\"ts_control_url\""))
        assertTrue(encoded.contains("\"oc_token_mode\""))
        assertTrue(encoded.contains("\"masque_remote_public_key\""))

        val decoded = WorkspaceJsonCodec.decode(encoded)
        assertEquals(6, decoded.outbounds.size)
        assertEquals("unshaped", decoded.outbounds[0].node.extra.snellMode)
        assertEquals("ukey-1", decoded.outbounds[0].node.extra.snellUserkey)
        assertEquals(listOf("h2", "http/1.1"), decoded.outbounds[1].node.tls.alpn)
        assertEquals("CERT-PEM", decoded.outbounds[1].node.tls.clientCertPem)
        assertFalse(decoded.outbounds[1].node.extra.shadowtlsStrictTls13)
        assertTrue(decoded.outbounds[2].node.isL3Endpoint)
        assertEquals("ts0", decoded.outbounds[2].node.extra.endpointInterfaceName)
        assertEquals(1, decoded.outbounds[3].node.extra.ovpnKeyDirection)
        assertEquals("totp", decoded.outbounds[4].node.extra.ocTokenMode)
        assertEquals(1280, decoded.outbounds[5].node.extra.masqueMtu)
        assertEquals("direct-http", decoded.ruleSets.single().httpClient)
    }

    @Test
    fun ovpnImportBridgeDetectsAndConvertsNodes() {
        val sampleOvpn = """
            client
            dev tun
            proto udp
            remote vpn.example.net 1194
            cipher AES-256-GCM
        """.trimIndent()
        assertTrue(OvpnImportBridge.looksLikeOvpnConfig(sampleOvpn))
        assertFalse(OvpnImportBridge.looksLikeOvpnConfig("vless://uuid@edge.example.net:443#JP"))

        val json = """
            {"nodes":[{"tag":"corp-ovpn","protocol":"openvpn-client","host":"vpn.example.net","port":1194,"secret_files":["/tmp/sec/ca.pem"],"kdl":"endpoint \"corp-ovpn\" type=\"openvpn-client\" {}"}]}
        """.trimIndent()
        val parsed = OvpnImportBridge.parseConvertOvpnNodesJson(json)
        assertTrue(parsed.ok)
        assertEquals(1, parsed.nodes.size)
        assertEquals("openvpn-client", parsed.nodes[0].protocol)

        val ids = hashSetOf<String>()
        val obs = OvpnImportBridge.toWorkspaceOutbounds(parsed, "corp", ids, 0)
        assertEquals(1, obs.size)
        assertEquals(OutboundKind.CUSTOM_KDL, obs[0].kind)
        assertEquals("openvpn-client", obs[0].node.protocol)
        assertEquals("vpn.example.net", obs[0].node.server)
        assertEquals(1194, obs[0].node.port)
    }
}
