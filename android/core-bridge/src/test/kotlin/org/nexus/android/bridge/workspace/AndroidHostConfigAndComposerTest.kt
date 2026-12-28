package org.nexus.android.bridge.workspace

import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import org.nexus.android.bridge.ipc.NexusControlClient
import org.nexus.android.bridge.model.AndroidStoragePaths
import org.nexus.android.bridge.model.EndpointParser
import org.nexus.android.bridge.vpn.ScreenStateMonitor
import java.io.File
import java.nio.file.Files

class AndroidHostConfigAndComposerTest {
    @Test
    fun hostConfigV2JsonRoundTripStaysIsolatedFromWorkspace() {
        val dir = Files.createTempDirectory("nexus-host-test").toFile()
        try {
            val db = NexusClientDatabase.inMemory(File(dir, NexusClientSchema.DEFAULT_DB_NAME))
            val store = AndroidHostConfigStore(File(dir, "host.json"), db, secretKey = testHostKey())
            val cfg = AndroidHostConfig(
                common = HostCommonConfig(
                    workers = 20,
                    workersSpec = "max-2",
                    workersMax = 12,
                    logLevel = "debug",
                    autoDetectInterface = false,
                    findProcess = true,
                    maxEmittedOutbounds = 4096,
                    dnsListen = "127.0.0.1:1053",
                ),
                android = AndroidHostSection(
                    runMode = AndroidRunMode.PROXY_ONLY,
                    localListen = "127.0.0.1:10809",
                    tunMtu = 1500,
                    perAppMode = AndroidPerAppMode.INCLUDE,
                    perAppPackages = listOf("com.android.chrome"),
                    excludeSelfFromVpn = false,
                    allowBypass = true,
                    bypassLan = true,
                    appendHttpProxy = true,
                    enableIpv6 = true,
                    autoStartOnBoot = true,
                    dozePauseEnabled = true,
                    oomSoftLimitMb = 64,
                ),
            )
            store.save(cfg)
            val loaded = store.load()
            assertEquals(cfg, loaded)
            assertEquals(2, HostCommonConfig.SCHEMA_VERSION)
            assertTrue(loaded.toJson().contains("\"schema_version\": 2"))
            assertEquals(20, loaded.common.workers)
            assertEquals("max-2", loaded.common.workersSpec)
            assertEquals(12, loaded.common.workersMax)
            assertFalse(loaded.common.autoDetectInterface)
            assertTrue(loaded.common.findProcess)
            assertEquals(4096, loaded.common.maxEmittedOutbounds)
            val raw = db.getHostKv(NexusClientDatabase.KV_ANDROID_HOST_CONFIG) ?: ""
            assertTrue(raw.contains("\"workers\":20") || raw.contains("\"workers\": 20"))
            assertTrue(raw.contains("\"auto_detect_interface\":false") || raw.contains("\"auto_detect_interface\": false"))
            assertTrue(raw.contains("\"find_process\":true") || raw.contains("\"find_process\": true"))
            assertTrue(raw.contains("\"max_emitted_outbounds\":4096") || raw.contains("\"max_emitted_outbounds\": 4096"))
            assertFalse(raw.contains("\"outbounds\""))

            val defaultCfg = AndroidHostConfig()
            assertEquals(1, defaultCfg.common.workers)
            assertEquals(2048, defaultCfg.common.maxEmittedOutbounds)
            assertEquals(1, AndroidHostConfig.fromJson("{}").common.workers)
            val defaultJson = defaultCfg.toJson()
            assertFalse(defaultJson.contains("workers_spec"))
            assertFalse(defaultJson.contains("workers_max"))

            listOf("", "auto", "max", "max-0", "max-2", "auto-4").forEach { spec ->
                assertTrue("Expected valid spec: '$spec'", HostCommonConfig.isValidWorkersSpec(spec))
            }
            listOf("max-", "auto-", "max-abc", "max--1", "foo", "2", "AUTO", "max-99999999999999999999").forEach { spec ->
                assertFalse("Expected invalid spec: '$spec'", HostCommonConfig.isValidWorkersSpec(spec))
            }
            assertEquals("", AndroidHostConfig.fromJson("""{"workers_spec":"max-bad","workers_max":-5}""").common.workersSpec)
            assertEquals(0, AndroidHostConfig.fromJson("""{"workers_spec":"max-bad","workers_max":-5}""").common.workersMax)

            assertThrows(IllegalArgumentException::class.java) {
                AndroidHostConfig.fromJson("""{"schema_version": 1}""")
            }
            assertThrows(IllegalArgumentException::class.java) {
                AndroidHostConfig.fromJson("""{"schema_version": 3}""")
            }

            // Core host JSON emits canonical inbounds[] for both VPN and Proxy-Only without leaking sync secrets
            val vpnCfg = AndroidHostConfig(
                android = AndroidHostSection(
                    runMode = AndroidRunMode.VPN,
                    tunMtu = 1480,
                    enableLocalProxy = true,
                    localListen = "127.0.0.1:10808",
                    enableHttp = true,
                    httpListen = "127.0.0.1:10809",
                    enableSocks = true,
                    socksListen = "127.0.0.1:10806",
                    allowLan = true,
                    webdavPassword = "dav-secret",
                    syncPassphrase = "sync-secret",
                    protectSocketPath = "/tmp/p.sock",
                ),
            )
            val coreJson = vpnCfg.toCoreJson()
            assertFalse(coreJson.contains("dav-secret"))
            assertFalse(coreJson.contains("sync-secret"))
            val coreRoot = JSONObject(coreJson)
            assertEquals(2, coreRoot.getInt("schema_version"))
            val inbounds = coreRoot.getJSONArray("inbounds")
            assertEquals(4, inbounds.length())
            assertEquals("tun-in", inbounds.getJSONObject(0).getString("tag"))
            assertEquals("tun", inbounds.getJSONObject(0).getString("type"))
            assertEquals(1480, inbounds.getJSONObject(0).getInt("mtu"))
            assertEquals("address-port-dependent", inbounds.getJSONObject(0).getString("udp_mapping"))
            assertFalse(inbounds.getJSONObject(0).has("endpoint_independent_nat"))
            assertEquals("local-mixed", inbounds.getJSONObject(1).getString("tag"))
            assertEquals("mixed", inbounds.getJSONObject(1).getString("type"))
            assertFalse("Generated inbounds must not attach username", inbounds.getJSONObject(1).has("username"))
            assertFalse("Generated inbounds must not attach password", inbounds.getJSONObject(1).has("password"))
            assertEquals("local-http", inbounds.getJSONObject(2).getString("tag"))
            assertEquals("http", inbounds.getJSONObject(2).getString("type"))
            assertFalse(inbounds.getJSONObject(2).has("username"))
            assertFalse(inbounds.getJSONObject(2).has("password"))
            assertEquals("local-socks", inbounds.getJSONObject(3).getString("tag"))
            assertEquals("socks5", inbounds.getJSONObject(3).getString("type"))
            assertFalse(inbounds.getJSONObject(3).has("username"))
            assertFalse(inbounds.getJSONObject(3).has("password"))
            assertEquals("/tmp/p.sock", coreRoot.getJSONObject("android").getString("protect_socket_path"))
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun perAppPlanEnforcesSelfInsideVpnDefaultAcrossAllThreeModes() {
        val self = "org.nexus.android"
        val userPkgs = listOf("com.android.chrome", "org.mozilla.firefox")

        val offDefault = AndroidHostConfig.computePerAppPlan(
            self,
            AndroidHostSection(perAppMode = AndroidPerAppMode.OFF, excludeSelfFromVpn = false),
        )
        assertTrue(offDefault.allowedPackages.isEmpty())
        assertFalse(self in offDefault.disallowedPackages)
        assertTrue("com.android.captiveportallogin" in offDefault.disallowedPackages)

        val excludeDefault = AndroidHostConfig.computePerAppPlan(
            self,
            AndroidHostSection(perAppMode = AndroidPerAppMode.EXCLUDE, perAppPackages = userPkgs + self, excludeSelfFromVpn = false),
        )
        assertTrue(excludeDefault.allowedPackages.isEmpty())
        assertFalse(self in excludeDefault.disallowedPackages)
        assertTrue("com.android.chrome" in excludeDefault.disallowedPackages)
        assertTrue("com.android.captiveportallogin" in excludeDefault.disallowedPackages)

        val excludeSelf = AndroidHostConfig.computePerAppPlan(
            self,
            AndroidHostSection(perAppMode = AndroidPerAppMode.EXCLUDE, perAppPackages = userPkgs, excludeSelfFromVpn = true),
        )
        assertTrue(self in excludeSelf.disallowedPackages)

        val includeDefault = AndroidHostConfig.computePerAppPlan(
            self,
            AndroidHostSection(perAppMode = AndroidPerAppMode.INCLUDE, perAppPackages = userPkgs, excludeSelfFromVpn = false),
        )
        assertTrue(includeDefault.disallowedPackages.isEmpty())
        assertTrue(self in includeDefault.allowedPackages)
        assertTrue("com.android.chrome" in includeDefault.allowedPackages)

        val includeNoSelf = AndroidHostConfig.computePerAppPlan(
            self,
            AndroidHostSection(perAppMode = AndroidPerAppMode.INCLUDE, perAppPackages = userPkgs + self, excludeSelfFromVpn = true),
        )
        assertFalse(self in includeNoSelf.allowedPackages)
        assertTrue("com.android.chrome" in includeNoSelf.allowedPackages)

        val includeEmptyNoSelf = AndroidHostConfig.computePerAppPlan(
            self,
            AndroidHostSection(perAppMode = AndroidPerAppMode.INCLUDE, perAppPackages = emptyList(), excludeSelfFromVpn = true),
        )
        assertTrue(includeEmptyNoSelf.allowedPackages.isEmpty())
        assertTrue(self in includeEmptyNoSelf.disallowedPackages)
        assertTrue("com.android.captiveportallogin" in includeEmptyNoSelf.disallowedPackages)
    }

    @Test
    fun fakeIpv6RouteAndPowerSavePolicyWorkCorrectly() {
        val fakeWs = WorkspaceDocument(
            dns = DnsConfig(mode = "simple", simple = SimpleDnsConfig(fakeIpEnabled = true, fakeIpV6Pool = "fc00::/18")),
        )
        assertTrue(AndroidHostConfig.needsFakeIpv6Route(fakeWs, AndroidHostSection(enableIpv6 = true)))
        assertFalse(AndroidHostConfig.needsFakeIpv6Route(fakeWs, AndroidHostSection(enableIpv6 = false)))

        val discardWs = WorkspaceDocument(
            dns = DnsConfig(mode = "simple", simple = SimpleDnsConfig(fakeIpEnabled = true, fakeIpV6Pool = "100::/64")),
        )
        assertTrue(AndroidHostConfig.needsFakeIpv6Route(discardWs, AndroidHostSection(enableIpv6 = true)))

        listOf("fc00::/18", "fc00::/7", "fd00::/16", "fd12:3456::/96", "100::/64", "0100::/80", "100::/96").forEach { cidr ->
            assertTrue("Expected valid FakeIP IPv6 pool: $cidr", EndpointParser.isValidFakeIpv6Pool(cidr))
        }
        listOf("100::/63", "100::/97", "100::1/64", "100:1::/64", "fc00::/6", "fc00::/97", "fc00::1/18", "2001:db8::/32", "::1/128", "fe80::/64", "ff00::/8").forEach { cidr ->
            assertFalse("Expected invalid FakeIP IPv6 pool: $cidr", EndpointParser.isValidFakeIpv6Pool(cidr))
        }

        assertTrue(ScreenStateMonitor.shouldPausePolling(true, false, true, true, batterySaver = true))
        assertFalse(ScreenStateMonitor.shouldPausePolling(true, false, true, false, batterySaver = true))
        assertFalse(ScreenStateMonitor.shouldPausePolling(interactive = true, deviceIdle = false, screenOffPauseStats = true, dozePauseEnabled = true))
        assertTrue(ScreenStateMonitor.shouldPausePolling(interactive = false, deviceIdle = false, screenOffPauseStats = true, dozePauseEnabled = true))
        assertTrue(ScreenStateMonitor.shouldPausePolling(interactive = true, deviceIdle = true, screenOffPauseStats = true, dozePauseEnabled = true))
        assertFalse(ScreenStateMonitor.shouldPausePolling(interactive = true, deviceIdle = true, screenOffPauseStats = true, dozePauseEnabled = false))
    }

    @Test
    fun workspaceComposerV2ParsersAndImmutableTagResolutionWork() {
        val sampleJson = """
            {
              "ok": true,
              "active_tag": "ob_hk-01_a1b2c3d4",
              "selector_tag": "proxy",
              "selector_members": ["ob_hk-01_a1b2c3d4", "ob_sg-02_e5f60708"],
              "warnings": ["fake-ip coerced"],
              "errors": [],
              "secret_files": ["/data/secrets/hk-01.secret"],
              "kdl": "workers 1\n"
            }
        """.trimIndent()
        val parsed = WorkspaceComposer.parseComposeResultJson(sampleJson)
        assertTrue(parsed.ok)
        assertEquals("ob_hk-01_a1b2c3d4", parsed.activeTag)
        assertEquals("proxy", parsed.selectorTag)
        assertEquals(listOf("ob_hk-01_a1b2c3d4", "ob_sg-02_e5f60708"), parsed.selectorMembers)
        assertEquals(listOf("fake-ip coerced"), parsed.warnings)
        assertEquals(listOf("/data/secrets/hk-01.secret"), parsed.secretFiles)

        assertTrue(WorkspaceComposer.canHotSwitchViaSelector(running = true, targetTag = "ob_sg-02_e5f60708", selectorTag = parsed.selectorTag, selectorMembers = parsed.selectorMembers))
        assertFalse(WorkspaceComposer.canHotSwitchViaSelector(running = true, targetTag = "ob_us-99_00000000", selectorTag = parsed.selectorTag, selectorMembers = parsed.selectorMembers))
        assertFalse(WorkspaceComposer.canHotSwitchViaSelector(running = false, targetTag = "ob_sg-02_e5f60708", selectorTag = parsed.selectorTag, selectorMembers = parsed.selectorMembers))

        val refreshRes = WorkspaceComposer.parseRefreshSubscriptionJson(
            """{"ok":true,"matched_nodes":4,"added_nodes":2,"removed_nodes":1,"workspace_json":"{\"schema_version\":2}","warnings":[],"errors":[]}""",
        )
        assertTrue(refreshRes.ok)
        assertEquals(4, refreshRes.matchedNodes)
        assertEquals(2, refreshRes.addedNodes)
        assertEquals(1, refreshRes.removedNodes)

        // Immutable tag <-> ID bidirectional resolution
        val ob1 = WorkspaceOutbound(id = "id1", name = "HK-01 香港")
        val ob2 = WorkspaceOutbound(id = "id2", name = "HK-01 香港")
        val doc = WorkspaceDocument(outbounds = listOf(ob1, ob2))
        assertFalse("Duplicate display names still have distinct immutable tags", ob1.tag == ob2.tag)
        assertEquals(ob1.tag, WorkspaceComposer.resolveImmutableTag("id1", doc))
        assertEquals("id1", WorkspaceComposer.resolveIdFromTag(ob1.tag, doc))
        assertEquals("proxy", WorkspaceComposer.resolveImmutableTag(WorkspaceDefaults.CANONICAL_PROXY_GROUP_ID, doc))
        assertEquals(WorkspaceDefaults.CANONICAL_PROXY_GROUP_ID, WorkspaceComposer.resolveIdFromTag("proxy", doc))
        assertEquals("direct", WorkspaceComposer.resolveImmutableTag("direct", doc))

        val modeJson = NexusControlClient.buildSetModeHttpJson("global", "proxy")
        assertTrue(modeJson.contains("\"outbound\":\"proxy\""))
        assertFalse(modeJson.contains("proxy_group"))
        assertEquals(listOf("mode", "global", "proxy"), NexusControlClient.buildSetModeUnixTokens("global", "proxy"))
        assertEquals(listOf("mode", "rule"), NexusControlClient.buildSetModeUnixTokens("rule", ""))
    }

    @Test
    fun inboundProxySelectionNormalizationAndRuntimeActionClassificationWork() {
        val httpAndSocksLan = AndroidHostSection(
            runMode = AndroidRunMode.PROXY_ONLY,
            enableLocalProxy = false,
            localListen = "127.0.0.1:10808",
            enableHttp = true,
            httpListen = "127.0.0.1:10809",
            enableSocks = true,
            socksListen = "127.0.0.1:10806",
            allowLan = true,
        )
        assertEquals("127.0.0.1" to 10809, AndroidHostConfig.selectHttpProxyEndpoint(httpAndSocksLan))
        assertEquals("HTTP :10809 · SOCKS5 :10806", AndroidHostConfig.formatActiveInboundsSummary(httpAndSocksLan))
        assertEquals("local-http", AndroidHostConfig.selectActiveInboundTag(httpAndSocksLan))

        val allThreeVpn = AndroidHostSection(
            runMode = AndroidRunMode.VPN,
            enableLocalProxy = true,
            localListen = "127.0.0.1:10808",
            enableHttp = true,
            httpListen = "127.0.0.1:10809",
            enableSocks = true,
            socksListen = "127.0.0.1:10806",
            allowLan = false,
            tunMtu = 1500,
        )
        assertEquals("127.0.0.1" to 10809, AndroidHostConfig.selectHttpProxyEndpoint(allThreeVpn))
        assertEquals("127.0.0.1" to 10808, AndroidHostConfig.selectHttpProxyEndpoint(allThreeVpn.copy(enableHttp = false)))

        val pureVpn = allThreeVpn.copy(enableLocalProxy = false, enableHttp = false, enableSocks = false)
        assertEquals(null, AndroidHostConfig.selectHttpProxyEndpoint(pureVpn))
        assertEquals("本地代理关闭", AndroidHostConfig.formatActiveInboundsSummary(pureVpn))
        assertEquals("tun-in", AndroidHostConfig.selectActiveInboundTag(pureVpn))

        val (normEmptyProxy, warn) = AndroidHostConfig.normalizeForSave(
            AndroidHostConfig(android = httpAndSocksLan.copy(enableHttp = false, enableSocks = false)),
        )
        assertTrue(normEmptyProxy.android.enableLocalProxy)
        assertTrue(!warn.isNullOrBlank())

        val base = AndroidHostConfig(android = allThreeVpn)
        assertEquals(HostRuntimeAction.NONE, AndroidHostConfig.classifyRuntimeAction(base, base.copy(android = base.android.copy(surfaceAlpha = 0.72f))))
        assertEquals(HostRuntimeAction.RELOAD_CORE, AndroidHostConfig.classifyRuntimeAction(base, base.copy(android = base.android.copy(enableSocks = false, allowLan = true))))
        assertEquals(HostRuntimeAction.RELOAD_CORE, AndroidHostConfig.classifyRuntimeAction(base, base.copy(common = base.common.copy(findProcess = true))))
        assertEquals(HostRuntimeAction.RESTART_VPN, AndroidHostConfig.classifyRuntimeAction(base, base.copy(android = base.android.copy(tunMtu = 1420))))
        assertEquals(
            HostRuntimeAction.RESTART_VPN,
            AndroidHostConfig.classifyRuntimeAction(
                base.copy(android = base.android.copy(appendHttpProxy = true)),
                base.copy(android = base.android.copy(appendHttpProxy = true, enableHttp = false)),
            ),
        )
    }

    @Test
    fun explicitInboundPasswordsSurviveSaveToCoreHostFileAndGeneratedInboundsStayUnauthenticated() {
        val dir = Files.createTempDirectory("nexus-lan-auth-test").toFile()
        try {
            val storage = AndroidStoragePaths(
                filesDir = File(dir, "files"),
                cacheRootDir = File(dir, "cache"),
                noBackupDir = File(dir, "nobackup"),
            )
            storage.ensureDirectories()
            val socketPaths = storage.runtimeSockets()
            val db = NexusClientDatabase.inMemory(storage.dbFile)
            val store = AndroidHostConfigStore(storage.hostConfigFile, db, storage.syncSecretsFile, testHostKey())

            // Explicit inbound credentials survive save() -> writeCoreHostFile() via 0600 secret store
            val explicitLanCfg = AndroidHostConfig(
                android = AndroidHostSection(
                    runMode = AndroidRunMode.PROXY_ONLY,
                    allowLan = true,
                ),
                inbounds = listOf(
                    HostInboundConfig(
                        tag = "lan-mixed",
                        type = "mixed",
                        enabled = true,
                        listen = "0.0.0.0:10808",
                        allowLan = true,
                        username = "inb-user-1",
                        password = "inb-secret-password-1",
                    ),
                    HostInboundConfig(
                        tag = "local-http",
                        type = "http",
                        enabled = true,
                        listen = "127.0.0.1:10809",
                        allowLan = false,
                    ),
                ),
            )
            store.save(explicitLanCfg)
            val storedKv = db.getHostKv(NexusClientDatabase.KV_ANDROID_HOST_CONFIG).orEmpty()
            assertFalse("Inbound password must NEVER enter SQLite host_kv", storedKv.contains("inb-secret-password-1"))
            assertTrue("0600 secret store must hold inbound passwords", store.secretFile.isFile)
            assertEquals("inb-secret-password-1", store.load(socketPaths).inbounds[0].password)

            val coreFile = File(dir, "core-host.json")
            store.writeCoreHostFile(coreFile, socketPaths)
            val coreRoot = JSONObject(coreFile.readText(Charsets.UTF_8))
            val explicitInbs = coreRoot.getJSONArray("inbounds")
            assertEquals(2, explicitInbs.length())
            assertTrue(explicitInbs.getJSONObject(0).getBoolean("allow_lan"))
            assertEquals("inb-user-1", explicitInbs.getJSONObject(0).getString("username"))
            assertEquals("inb-secret-password-1", explicitInbs.getJSONObject(0).getString("password"))
            assertFalse(explicitInbs.getJSONObject(1).has("username"))
            assertFalse(explicitInbs.getJSONObject(1).has("password"))

            // Generated inbounds have no global legacy credentials
            val generatedLanCfg = AndroidHostConfig(
                android = AndroidHostSection(
                    runMode = AndroidRunMode.PROXY_ONLY,
                    enableLocalProxy = true,
                    localListen = "0.0.0.0:10808",
                    enableHttp = true,
                    httpListen = "127.0.0.1:10809",
                    enableSocks = true,
                    socksListen = "[::1]:10806",
                    allowLan = true,
                ),
            )
            store.save(generatedLanCfg)
            store.writeCoreHostFile(coreFile, socketPaths)
            val generatedCoreText = coreFile.readText(Charsets.UTF_8)
            val genInbs = JSONObject(generatedCoreText).getJSONArray("inbounds")
            assertEquals(3, genInbs.length())
            for (i in 0 until genInbs.length()) {
                val inb = genInbs.getJSONObject(i)
                assertTrue(inb.getBoolean("allow_lan"))
                assertFalse("Generated inbound must not attach username", inb.has("username"))
                assertFalse("Generated inbound must not attach password", inb.has("password"))
            }
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun explicitCoreValidInboundsRoundTripFaithfullyAndRejectInvalidMtu() {
        val raw = """
            {
              "schema_version": 2,
              "platform": "android",
              "inbounds": [
                {"tag": "corp-mixed", "type": "mixed", "listen": "127.0.0.1:8888"},
                {"tag": "lan-in", "type": "socks5", "listen": "0.0.0.0:1080", "username": "u1", "password": "p1"},
                {"tag": "tun-custom", "type": "tun", "interface_name": "tun9", "device_mode": "bridge", "mtu": 1420, "udp_mapping": "address-port-dependent", "udp_filtering": "address-dependent"}
              ]
            }
        """.trimIndent()
        val parsed = AndroidHostConfig.fromJson(raw)
        assertEquals(3, parsed.inbounds.size)
        assertEquals("corp-mixed", parsed.inbounds[0].tag)
        assertTrue(parsed.inbounds[0].enabled)
        assertEquals("p1", parsed.inbounds[1].password)
        assertEquals("bridge", parsed.inbounds[2].deviceMode)
        assertEquals("address-port-dependent", parsed.inbounds[2].udpMapping)
        assertEquals("address-dependent", parsed.inbounds[2].udpFiltering)

        val roundTrip = AndroidHostConfig.fromJson(parsed.toJson(includeSecrets = true))
        assertEquals(parsed.inbounds, roundTrip.inbounds)

        val coreRoot = JSONObject(parsed.toCoreJson())
        val coreInbs = coreRoot.getJSONArray("inbounds")
        assertEquals(3, coreInbs.length())
        assertEquals("corp-mixed", coreInbs.getJSONObject(0).getString("tag"))
        assertEquals("p1", coreInbs.getJSONObject(1).getString("password"))
        assertEquals("bridge", coreInbs.getJSONObject(2).getString("device_mode"))
        assertEquals("address-port-dependent", coreInbs.getJSONObject(2).getString("udp_mapping"))
        assertEquals("address-dependent", coreInbs.getJSONObject(2).getString("udp_filtering"))
        assertFalse(coreInbs.getJSONObject(2).has("endpoint_independent_nat"))

        assertThrows(IllegalArgumentException::class.java) {
            AndroidHostConfig.fromJson("""{"schema_version":2,"inbounds":[{"tag":"t","type":"tun","udp_mapping":"bad-mode"}]}""")
        }

        assertThrows(IllegalArgumentException::class.java) {
            AndroidHostConfig.fromJson("""{"schema_version":2,"inbounds":[{"tag":"t","type":"tun","mtu":-1}]}""")
        }
        assertThrows(IllegalArgumentException::class.java) {
            AndroidHostConfig.fromJson("""{"schema_version":2,"inbounds":[{"tag":"t","type":"tun","mtu":70000}]}""")
        }
    }
}
