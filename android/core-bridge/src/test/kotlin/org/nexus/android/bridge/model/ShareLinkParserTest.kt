package org.nexus.android.bridge.model

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class ShareLinkParserTest {
    @Test
    fun parsesVlessRealityXhttp() {
        val uri = "vless://11111111-2222-3333-4444-555555555555@edge.example.com:443" +
            "?security=reality&sni=www.example.com&fp=chrome-133&pbk=0123abcd&sid=cafe&type=xhttp&path=%2Fapi&mode=stream-one#HK%20Edge"
        val parsed = ShareLinkParser.parse(uri).getOrThrow()
        assertEquals(OutboundScheme.VLESS, parsed.scheme)
        assertEquals("HK-Edge", parsed.tag)
        assertEquals("edge.example.com", parsed.host)
        assertEquals(443, parsed.port)
        assertEquals("xhttp", parsed.transport)
        assertEquals("/api", parsed.path)
        assertEquals("0123abcd", parsed.realityPublicKey)
        assertEquals("cafe", parsed.realityShortId)
        assertEquals("stream-one", parsed.xhttpMode)
    }

    @Test
    fun parsesShadowsocksSip002Ipv6() {
        val parsed = ShareLinkParser.parse(
            "ss://MjAyMi1ibGFrZTMtYWVzLTEyOC1nY206c2VjcmV0a2V5@[2001:db8::1]:8443#JP_SS"
        ).getOrThrow()
        assertEquals(OutboundScheme.SHADOWSOCKS, parsed.scheme)
        assertEquals("2022-blake3-aes-128-gcm", parsed.method)
        assertEquals("secretkey", parsed.secret)
        assertEquals("2001:db8::1", parsed.host)
        assertEquals(8443, parsed.port)
    }

    @Test
    fun parsesTrojanWsPinAnytlsGrpcTuicAndSnell5() {
        val trojan = ShareLinkParser.parse(
            "trojan://pass123@tr.example.com:443?sni=tr.example.com&type=ws&path=%2Fws&host=cdn.example.com&certificate-sha256=deadbeef#TR-WS"
        ).getOrThrow()
        assertEquals(OutboundScheme.TROJAN, trojan.scheme)
        assertEquals("TR-WS", trojan.tag)
        assertEquals("deadbeef", trojan.certificateSha256)
        assertEquals("websocket", trojan.transport)

        val anytls = ShareLinkParser.parse(
            "anytls://anypass@any.example.com:443?sni=any.example.com&type=grpc&serviceName=tun&authority=any.example.com#AnyNode"
        ).getOrThrow()
        assertEquals(OutboundScheme.ANYTLS, anytls.scheme)
        assertEquals("AnyNode", anytls.tag)
        assertEquals("grpc", anytls.transport)
        assertEquals("tun", anytls.path)

        val tuic = ShareLinkParser.parse(
            "tuic://11111111-2222-3333-4444-555555555555:tuicpass@t.example.com:8443?sni=t.example.com&congestion_control=bbr#TUIC"
        ).getOrThrow()
        assertEquals(OutboundScheme.TUIC, tuic.scheme)
        assertEquals("TUIC", tuic.tag)
        assertEquals("11111111-2222-3333-4444-555555555555", tuic.username)
        assertEquals("bbr", tuic.congestionControl)

        val snell = ShareLinkParser.parse(
            "snell://pskvalue@sn.example.com:6160?version=5&obfs=http&obfs-host=bing.com#Snell5"
        ).getOrThrow()
        assertEquals(OutboundScheme.SNELL, snell.scheme)
        assertEquals("Snell5", snell.tag)
        assertEquals(5, snell.snellVersion)
        assertEquals("http", snell.obfs)
        assertEquals("bing.com", snell.obfsHost)

        val snell6 = ShareLinkParser.parse(
            "snell://psk6@sn6.example.com:6160?version=6&mode=unshaped&userkey=ukey123#Snell6"
        ).getOrThrow()
        assertEquals(OutboundScheme.SNELL, snell6.scheme)
        assertEquals(6, snell6.snellVersion)
        assertEquals("unshaped", snell6.snellMode)
        assertEquals("ukey123", snell6.snellUserkey)

        val shadowtls = ShareLinkParser.parse(
            "shadowtls://stpass@st.example.com:443?sni=www.bing.com&strict-tls13=0#ShadowTLS"
        ).getOrThrow()
        assertEquals(OutboundScheme.SHADOWTLS, shadowtls.scheme)
        assertEquals("stpass", shadowtls.secret)
        assertFalse(shadowtls.strictTls13)

        val tor = ShareLinkParser.parse("tor://127.0.0.1:9050#TorExit").getOrThrow()
        assertEquals(OutboundScheme.TOR, tor.scheme)
        assertEquals("127.0.0.1", tor.host)
        assertEquals(9050, tor.port)

        val ssh = ShareLinkParser.parse(
            "ssh://alice:s3cr3t@bastion.example.com:2222?host-key-sha256=SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU&cipher=aes256-gcm@openssh.com#Bastion"
        ).getOrThrow()
        assertEquals(OutboundScheme.SSH, ssh.scheme)
        assertEquals("Bastion", ssh.tag)
        assertEquals("alice", ssh.username)
        assertEquals("s3cr3t", ssh.secret)
        assertEquals("SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU", ssh.certificateSha256)
        assertEquals("aes256-gcm@openssh.com", ssh.method)

        val nh2 = ShareLinkParser.parse(
            "naive+https://alice:pw@naive.example.com:443?sni=naive.example.com&fp=chrome#NaiveH2"
        ).getOrThrow()
        assertEquals(OutboundScheme.NAIVE, nh2.scheme)
        assertEquals("h2", nh2.protocolName)
        assertTrue(nh2.padding)

        val nh3 = ShareLinkParser.parse(
            "naive+quic://bob:pw@nq.example.com:8443?padding=0#NaiveH3"
        ).getOrThrow()
        assertEquals("h3", nh3.protocolName)
        assertFalse(nh3.padding)

        val h3Proxy = ShareLinkParser.parse(
            "https://u:p@h3p.example.com:443?h3=1&udp=1&fp=chrome#H3Proxy"
        ).getOrThrow()
        assertEquals(OutboundScheme.HTTP_CONNECT, h3Proxy.scheme)
        assertEquals("h3", h3Proxy.httpVersion)
        assertTrue(h3Proxy.udp)
    }

    @Test
    fun rejectsUnsupportedSchemeAndHandlesSlashOrSnellVersion() {
        val slashPort = ShareLinkParser.parse(
            "vless://11111111-2222-3333-4444-555555555555@edge.example.com:443/?security=tls&sni=edge.example.com#SlashPort"
        ).getOrThrow()
        assertEquals("edge.example.com", slashPort.host)
        assertEquals(443, slashPort.port)

        val slashV6 = ShareLinkParser.parse(
            "vless://11111111-2222-3333-4444-555555555555@[2001:db8::1]:443/?security=tls&sni=edge.example.com#SlashV6"
        ).getOrThrow()
        assertEquals("2001:db8::1", slashV6.host)
        assertEquals(443, slashV6.port)

        val ssSlash = ShareLinkParser.parse(
            "ss://MjAyMi1ibGFrZTMtYWVzLTEyOC1nY206YT8/@1.2.3.4:8388/?plugin=none#SlashB64"
        ).getOrThrow()
        assertEquals("2022-blake3-aes-128-gcm", ssSlash.method)
        assertEquals("a??", ssSlash.secret)
        assertEquals("1.2.3.4", ssSlash.host)
        assertEquals(8388, ssSlash.port)

        assertTrue(ShareLinkParser.parse("snell://pskvalue@sn.example.com:6160?version=3#Snell3").isFailure)
        assertTrue(ShareLinkParser.parse("http://example.com").isFailure)

        // Security: untrusted ssh:// URIs must never inject local filesystem private-key-file paths.
        val sshInjected = ShareLinkParser.parse(
            "ssh://alice@bastion.example.com:22?private-key-file=%2Fetc%2Fpasswd#SafeSSH"
        ).getOrThrow()
        assertEquals("", sshInjected.privateKeyFile)

        // P1 #7: Enforce SS-2022 only & require :password on tuic://
        assertTrue(
            "Legacy Shadowsocks cipher must be rejected",
            ShareLinkParser.parse("ss://aes-256-gcm:secret@1.2.3.4:8388#LegacySS").isFailure,
        )
        assertTrue(
            "tuic:// without :password must be rejected",
            ShareLinkParser.parse("tuic://11111111-2222-3333-4444-555555555555@t.example.com:8443#NoPassTuic").isFailure,
        )
    }

    @Test
    fun preservesHy2VlessPqNaivePaddingAndHttpsFieldsIntoWorkspaceOutbound() {
        val hy2 = ShareLinkParser.parse(
            "hy2://pass@hy.example.com:443?sni=hy.example.com&obfs=salamander&obfs-password=sal123&mport=20000-40000&hop-interval=30&upmbps=100&downmbps=200&cc=bbr#Hy2Full"
        ).getOrThrow()
        val hy2Ob = org.nexus.android.bridge.workspace.WorkspaceDefaults.fromParsedOutbound("ob_hy2", hy2)
        assertEquals("20000-40000", hy2Ob.node.extra.hy2Ports)
        assertEquals(30_000, hy2Ob.node.extra.hy2HopIntervalMs)
        assertEquals(100, hy2Ob.node.extra.hy2UpMbps)
        assertEquals(200, hy2Ob.node.extra.hy2DownMbps)
        assertEquals("sal123", hy2Ob.node.extra.hy2SalamanderPassword)
        assertEquals("bbr", hy2Ob.node.extra.tuicCongestionControl)

        val hy2AuthRange = ShareLinkParser.parse("hy2://pass@hy.example.com:20000-40000#Hy2Range").getOrThrow()
        assertEquals(20000, hy2AuthRange.port)
        assertEquals("20000-40000", hy2AuthRange.hy2Ports)

        val vlessPq = ShareLinkParser.parse(
            "vless://11111111-2222-3333-4444-555555555555@edge.example.com:443?security=reality&pbk=pub1&pqv=mldsa65pub&encryption=mlkem768x25519plus.native.0rtt#VlessPQ"
        ).getOrThrow()
        val vlessOb = org.nexus.android.bridge.workspace.WorkspaceDefaults.fromParsedOutbound("ob_vl", vlessPq)
        assertEquals("mldsa65pub", vlessOb.node.tls.realityMldsa65Verify)
        assertEquals("mlkem768x25519plus.native.0rtt", vlessOb.node.encryption)

        val naiveNoPad = ShareLinkParser.parse("naive+quic://u:p@nq.example.com:443?padding=0#NaiveNoPad").getOrThrow()
        val naiveOb = org.nexus.android.bridge.workspace.WorkspaceDefaults.fromParsedOutbound("ob_nv", naiveNoPad)
        assertFalse(naiveOb.node.extra.naivePadding)
        val naiveRoundTrip = org.nexus.android.bridge.workspace.WorkspaceJsonCodec.decodeNodeConfig(
            org.nexus.android.bridge.workspace.WorkspaceJsonCodec.encodeNodeConfig(naiveOb.node),
        )
        assertFalse(naiveRoundTrip.extra.naivePadding)

        val h3Proxy = ShareLinkParser.parse("https://u:p@h3.example.com:443?h3=1&udp=1#H3Proxy").getOrThrow()
        val h3Ob = org.nexus.android.bridge.workspace.WorkspaceDefaults.fromParsedOutbound("ob_h3", h3Proxy)
        assertEquals("h3", h3Ob.node.extra.httpVersion)
        assertTrue(h3Ob.node.extra.httpUdp)
        val h3RoundTrip = org.nexus.android.bridge.workspace.WorkspaceJsonCodec.decodeNodeConfig(
            org.nexus.android.bridge.workspace.WorkspaceJsonCodec.encodeNodeConfig(h3Ob.node),
        )
        assertEquals("h3", h3RoundTrip.extra.httpVersion)
        assertTrue(h3RoundTrip.extra.httpUdp)

        // P2 #14: Default SimpleDnsConfig.useSystemHosts aligns with Core (false)
        assertFalse(org.nexus.android.bridge.workspace.SimpleDnsConfig().useSystemHosts)

        // Wave 8-9: zero-TLS VLESS Encryption + HTTPUpgrade, SSH client-version/passphrase, group probe expected_status
        val zeroTlsVless = ShareLinkParser.parse(
            "vless://11111111-2222-3333-4444-555555555555@pq.example.com:80?security=none&type=httpupgrade&path=%2Fpq&encryption=mlkem768x25519plus.native.0rtt#ZeroTlsPQ"
        ).getOrThrow()
        assertFalse(zeroTlsVless.tlsEnabled)
        assertEquals("", zeroTlsVless.sni)
        val zeroTlsOb = org.nexus.android.bridge.workspace.WorkspaceDefaults.fromParsedOutbound("ob_pq0", zeroTlsVless)
        assertFalse(zeroTlsOb.node.tls.enabled)
        assertEquals("httpupgrade", zeroTlsOb.node.transport.type)

        val sshParsed = ShareLinkParser.parse(
            "ssh://ops:pw@ssh.example.com:22?client-version=SSH-2.0-OpenSSH_9.6#SshNode"
        ).getOrThrow()
        assertEquals("SSH-2.0-OpenSSH_9.6", sshParsed.sshClientVersion)
        val sshOb = org.nexus.android.bridge.workspace.WorkspaceDefaults.fromParsedOutbound("ob_ssh1", sshParsed)
        val sshWithPass = sshOb.copy(node = sshOb.node.copy(extra = sshOb.node.extra.copy(sshPrivateKeyPassphrase = "vault-pw")))
        val doc = org.nexus.android.bridge.workspace.WorkspaceDocument(
            outbounds = listOf(sshWithPass),
            groups = listOf(
                org.nexus.android.bridge.workspace.WorkspaceGroup(
                    id = "grp_proxy", name = "Proxy", mode = "url-test",
                    staticMembers = listOf("ob_ssh1"),
                    probe = org.nexus.android.bridge.workspace.GroupProbeConfig(expectedStatus = "200-399"),
                ),
            ),
        )
        val encoded = org.nexus.android.bridge.workspace.WorkspaceJsonCodec.encode(doc)
        val decoded = org.nexus.android.bridge.workspace.WorkspaceJsonCodec.decode(encoded)
        assertEquals("vault-pw", decoded.outbounds.first().node.extra.sshPrivateKeyPassphrase)
        assertEquals("SSH-2.0-OpenSSH_9.6", decoded.outbounds.first().node.extra.sshClientVersion)
        assertEquals("200-399", decoded.groups.first().probe.expectedStatus)
    }
}
