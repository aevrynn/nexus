package org.nexus.android.bridge.workspace

import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import org.nexus.android.bridge.profile.SecretFileIO
import java.io.File
import java.io.IOException
import java.nio.file.Files
import java.util.concurrent.atomic.AtomicReference

class WorkspaceCodecParityR2Test {

    @Test
    fun roundTripsWireGuardPeersOvpnPullFiltersAndExtraFieldsWithCoreWireNames() {
        val coreJson = """
            {
              "schema_version": 2,
              "revision": 4,
              "updated_at_ms": 1760000000000,
              "active_config_mode": "workspace",
              "active_routing_scheme_id": "rs_default",
              "outbounds": [
                {
                  "id": "ob_wg_mesh",
                  "tag": "ob_ob_wg_mesh_11223344",
                  "name": "Mesh WG",
                  "subscription_id": "sub_1",
                  "kind": "protocol",
                  "node": {
                    "protocol": "wireguard",
                    "server": "",
                    "port": 0,
                    "password": "priv-key-base64",
                    "extra": {
                      "wg_peer_public_key": "primary-pub",
                      "wg_preshared_key": "primary-psk",
                      "wg_local_addresses": ["10.7.0.2/32", "fd00:7::2/128"],
                      "wg_reserved": "1,2,3",
                      "wg_mtu": 1380,
                      "wg_keepalive_s": 25,
                      "wg_listen_port": 51821,
                      "wg_peers": [
                        {
                          "server": "wg1.example.net",
                          "port": 51820,
                          "public_key": "peer1-pub",
                          "preshared_key": "peer1-psk",
                          "allowed_ips": ["10.7.0.0/24", "192.168.50.0/24"],
                          "reserved": "4,5,6",
                          "keepalive_s": 15
                        },
                        {
                          "server": "2001:db8::2",
                          "port": 51822,
                          "public_key": "peer2-pub",
                          "preshared_key": "",
                          "allowed_ips": ["fd00:7::/64"],
                          "reserved": "",
                          "keepalive_s": 30
                        }
                      ],
                      "l3_idle_timeout_s": 180
                    }
                  },
                  "custom_kdl": "",
                  "detour_target": "",
                  "detour_broken": false,
                  "pinned": false,
                  "sort_order": 0
                },
                {
                  "id": "ob_ovpn_adv",
                  "tag": "ob_ob_ovpn_adv_aabbccdd",
                  "name": "Corp OpenVPN",
                  "subscription_id": "sub_1",
                  "kind": "protocol",
                  "node": {
                    "protocol": "openvpn-client",
                    "server": "vpn1.example.net",
                    "port": 1194,
                    "username": "alice",
                    "password": "secret",
                    "extra": {
                      "ovpn_transport": "udp",
                      "ovpn_cipher": "AES-256-GCM",
                      "ovpn_data_ciphers": ["AES-256-GCM", "CHACHA20-POLY1305"],
                      "ovpn_remote_random": true,
                      "ovpn_reneg_sec": 3600,
                      "ovpn_keepalive_timeout_s": 86400,
                      "ovpn_reneg_bytes": 10737418240,
                      "ovpn_reneg_pkts": 5000000000,
                      "ovpn_remotes": ["vpn1.example.net:1194/udp", "vpn2.example.net:443/tcp"],
                      "ovpn_pull_filters": [
                        {"action": "ignore", "prefix": "redirect-gateway"},
                        {"action": "reject", "prefix": "dhcp-option DNS"},
                        {"action": "accept", "prefix": "route 10.0.0.0"}
                      ]
                    }
                  },
                  "custom_kdl": "",
                  "detour_target": "",
                  "detour_broken": false,
                  "pinned": true,
                  "sort_order": 1
                },
                {
                  "id": "ob_snell_masque",
                  "tag": "ob_ob_snell_masque_99887766",
                  "name": "Snell+MASQUE extras",
                  "subscription_id": "",
                  "kind": "protocol",
                  "node": {
                    "protocol": "masque-client",
                    "server": "masque.example.net",
                    "port": 443,
                    "extra": {
                      "snell_obfs_uri": "/stream",
                      "masque_version": 3,
                      "masque_disable_version_fallback": true
                    }
                  }
                }
              ],
              "http_clients": [
                {
                  "tag": "corp-http",
                  "detour_target": "grp_proxy",
                  "domain_resolver": "dns-direct",
                  "ca_file": "/etc/ssl/certs/ca-bundle.crt",
                  "source_subscription_id": "sub_1"
                },
                {
                  "tag": "direct-fallback"
                }
              ],
              "default_http_client": "corp-http",
              "rule_sets": [
                {
                  "tag": "corp-domains",
                  "source_type": "remote",
                  "format": "nxmm",
                  "url": "https://rules.example.net/corp.nxmm",
                  "http_client": "corp-http",
                  "source_subscription_id": "sub_1"
                }
              ]
            }
        """.trimIndent()

        val decoded = WorkspaceJsonCodec.decode(coreJson)
        val wg = decoded.outbounds[0].node.extra
        assertEquals(25, wg.wgKeepaliveS)
        assertEquals(51821, wg.wgListenPort)
        assertEquals(2, wg.wgPeers.size)
        assertEquals(
            WorkspaceWireGuardPeer(
                server = "wg1.example.net",
                port = 51820,
                publicKey = "peer1-pub",
                presharedKey = "peer1-psk",
                allowedIps = listOf("10.7.0.0/24", "192.168.50.0/24"),
                reserved = "4,5,6",
                keepaliveS = 15,
            ),
            wg.wgPeers[0],
        )
        assertEquals("2001:db8::2", wg.wgPeers[1].server)
        assertEquals(51822, wg.wgPeers[1].port)
        assertEquals(30, wg.wgPeers[1].keepaliveS)
        assertEquals(180, wg.l3IdleTimeoutS)

        val ovpn = decoded.outbounds[1].node.extra
        assertTrue(ovpn.ovpnRemoteRandom)
        assertEquals(86400, ovpn.ovpnKeepaliveTimeoutS)
        assertEquals(10_737_418_240uL, ovpn.ovpnRenegBytes)
        assertEquals(5_000_000_000uL, ovpn.ovpnRenegPkts)
        assertEquals(
            listOf(
                WorkspaceOvpnPullFilter("ignore", "redirect-gateway"),
                WorkspaceOvpnPullFilter("reject", "dhcp-option DNS"),
                WorkspaceOvpnPullFilter("accept", "route 10.0.0.0"),
            ),
            ovpn.ovpnPullFilters,
        )

        val misc = decoded.outbounds[2].node.extra
        assertEquals("/stream", misc.snellObfsUri)
        assertTrue(misc.masqueDisableVersionFallback)

        assertEquals("corp-http", decoded.defaultHttpClient)
        assertEquals(2, decoded.httpClients.size)
        assertEquals(
            WorkspaceHttpClient(
                tag = "corp-http",
                detourTarget = "grp_proxy",
                domainResolver = "dns-direct",
                caFile = "/etc/ssl/certs/ca-bundle.crt",
                sourceSubscriptionId = "sub_1",
            ),
            decoded.httpClients[0],
        )
        assertEquals("direct", decoded.httpClients[1].detourTarget)

        val reencoded = WorkspaceJsonCodec.encode(decoded)
        val rootObj = JSONObject(reencoded)
        assertEquals("corp-http", rootObj.getString("default_http_client"))
        assertEquals(2, rootObj.getJSONArray("http_clients").length())
        val wgExtraJson = rootObj.getJSONArray("outbounds").getJSONObject(0).getJSONObject("node").getJSONObject("extra")
        assertEquals(51821, wgExtraJson.getInt("wg_listen_port"))
        assertEquals(25, wgExtraJson.getInt("wg_keepalive_s"))
        assertEquals(2, wgExtraJson.getJSONArray("wg_peers").length())
        assertEquals("peer1-pub", wgExtraJson.getJSONArray("wg_peers").getJSONObject(0).getString("public_key"))
        assertEquals("peer1-psk", wgExtraJson.getJSONArray("wg_peers").getJSONObject(0).getString("preshared_key"))
        assertEquals(15, wgExtraJson.getJSONArray("wg_peers").getJSONObject(0).getInt("keepalive_s"))
        val ovpnExtraJson = rootObj.getJSONArray("outbounds").getJSONObject(1).getJSONObject("node").getJSONObject("extra")
        assertTrue(ovpnExtraJson.getBoolean("ovpn_remote_random"))
        assertEquals(10_737_418_240L, ovpnExtraJson.getLong("ovpn_reneg_bytes"))
        assertEquals(5_000_000_000L, ovpnExtraJson.getLong("ovpn_reneg_pkts"))
        assertEquals(3, ovpnExtraJson.getJSONArray("ovpn_pull_filters").length())

        val reparsed = WorkspaceJsonCodec.decode(reencoded)
        assertEquals(decoded, reparsed)
    }

    @Test
    fun sqlitePersistenceRoundTripsHttpClientsDefaultHttpClientAndAdvancedNodeExtras() {
        val dir = Files.createTempDirectory("nexus-db-r2-parity").toFile()
        try {
            val db = NexusClientDatabase.inMemory(File(dir, NexusClientSchema.DEFAULT_DB_NAME))
            val store = WorkspaceStore(dir, db)
            val doc = WorkspaceDocument(
                revision = 5L,
                outbounds = listOf(
                    WorkspaceOutbound(
                        id = "ob_wg_multi",
                        name = "WG Multi-Peer",
                        node = NodeConfig(
                            protocol = "wireguard",
                            server = "",
                            port = 0,
                            password = "priv",
                            extra = NodeExtraConfig(
                                wgListenPort = 51825,
                                wgKeepaliveS = 20,
                                wgPeers = listOf(
                                    WorkspaceWireGuardPeer(
                                        server = "wg.example.net",
                                        port = 51820,
                                        publicKey = "pk-1",
                                        presharedKey = "psk-1",
                                        allowedIps = listOf("0.0.0.0/0"),
                                        reserved = "7,8,9",
                                        keepaliveS = 25,
                                    ),
                                ),
                            ),
                        ),
                        sortOrder = 0,
                    ),
                    WorkspaceOutbound(
                        id = "ob_ovpn_filters",
                        name = "OVPN Pull Filters",
                        node = NodeConfig(
                            protocol = "openvpn-client",
                            server = "vpn.example.net",
                            port = 1194,
                            extra = NodeExtraConfig(
                                ovpnRemoteRandom = true,
                                ovpnRenegBytes = 4_294_967_296uL,
                                ovpnRenegPkts = 100_000_000uL,
                                ovpnPullFilters = listOf(
                                    WorkspaceOvpnPullFilter("reject", "redirect-gateway"),
                                    WorkspaceOvpnPullFilter("ignore", "route-ipv6"),
                                ),
                            ),
                        ),
                        sortOrder = 1,
                    ),
                ),
                ruleSets = listOf(
                    RuleSetAsset(
                        tag = "corp-rs",
                        sourceType = "remote",
                        url = "https://example.net/corp.nxmm",
                        httpClient = "proxy-hc",
                        sourceSubscriptionId = "sub_corp",
                    ),
                ),
                httpClients = listOf(
                    WorkspaceHttpClient(
                        tag = "proxy-hc",
                        detourTarget = "grp_proxy",
                        domainResolver = "dns-direct",
                        caFile = "/etc/ssl/cert.pem",
                        sourceSubscriptionId = "sub_corp",
                    ),
                ),
                defaultHttpClient = "proxy-hc",
            )

            val saved = store.save(doc, bumpRevision = false)
            val loaded = db.loadWorkspace()
            assertEquals(saved, loaded)
            assertEquals("proxy-hc", loaded?.defaultHttpClient)
            assertEquals(1, loaded?.httpClients?.size)
            assertEquals("grp_proxy", loaded?.httpClients?.single()?.detourTarget)
            assertEquals(51825, loaded?.outbounds?.get(0)?.node?.extra?.wgListenPort)
            assertEquals("pk-1", loaded?.outbounds?.get(0)?.node?.extra?.wgPeers?.single()?.publicKey)
            assertTrue(loaded?.outbounds?.get(1)?.node?.extra?.ovpnRemoteRandom == true)
            assertEquals(4_294_967_296uL, loaded?.outbounds?.get(1)?.node?.extra?.ovpnRenegBytes)
            assertEquals(100_000_000uL, loaded?.outbounds?.get(1)?.node?.extra?.ovpnRenegPkts)
            assertEquals(2, loaded?.outbounds?.get(1)?.node?.extra?.ovpnPullFilters?.size)

            val exportedJson = store.exportPortableJson(loaded!!)
            val reimported = WorkspaceJsonCodec.decode(exportedJson)
            assertEquals(loaded, reimported)
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun secretFileIoRecordsSubdirViaCallbackAndFailsFastOnInvalidParent() {
        val root = Files.createTempDirectory("nexus-secio-r2").toFile()
        try {
            val recorded = AtomicReference<File?>(null)
            val created = SecretFileIO.createUniquePrivateSubdir(File(root, "secrets"), "ovpn") { dir ->
                recorded.set(dir)
            }
            assertEquals(created, recorded.get())
            assertTrue(created.isDirectory)

            val secretFile = File(created, "cred.secret")
            SecretFileIO.atomicWriteSecret0600(secretFile, "TOP-SECRET")
            SecretFileIO.wipeAndDeleteFile(secretFile)
            assertFalse(secretFile.exists())

            val regularFileAsParent = File(root, "not-a-dir")
            regularFileAsParent.writeText("blocking-file")
            assertThrows(IOException::class.java) {
                SecretFileIO.createUniquePrivateSubdir(regularFileAsParent, "ovpn")
            }
        } finally {
            root.deleteRecursively()
        }
    }
}
