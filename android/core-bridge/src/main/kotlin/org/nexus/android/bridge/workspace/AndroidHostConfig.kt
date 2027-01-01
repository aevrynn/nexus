package org.nexus.android.bridge.workspace

import org.json.JSONObject
import org.nexus.android.bridge.model.RuntimeSocketPaths

enum class AndroidRunMode(val wire: String) {
    VPN("vpn"),
    PROXY_ONLY("proxy_only");

    companion object {
        fun fromWire(raw: String?): AndroidRunMode =
            entries.firstOrNull { it.wire == raw?.trim()?.lowercase() } ?: VPN
    }
}

enum class AndroidPerAppMode(val wire: String) {
    OFF("off"),
    EXCLUDE("exclude"),
    INCLUDE("include");

    companion object {
        fun fromWire(raw: String?): AndroidPerAppMode =
            entries.firstOrNull { it.wire == raw?.trim()?.lowercase() } ?: EXCLUDE
    }
}

enum class AndroidThemePreset(val wire: String) {
    SYSTEM("system"),
    OBSIDIAN("obsidian"),
    PAPER("paper"),
    STUDIO_AMBER("studio_amber");

    companion object {
        fun fromWire(raw: String?): AndroidThemePreset =
            when (raw?.trim()?.lowercase()) {
                "obsidian" -> OBSIDIAN
                "paper" -> PAPER
                "studio_amber" -> STUDIO_AMBER
                else -> SYSTEM
            }
    }
}

enum class AndroidAppLanguage(val wire: String) {
    SYSTEM("system"), ZH("zh"), EN("en");
    companion object {
        fun fromWire(raw: String?): AndroidAppLanguage =
            entries.firstOrNull { it.wire == raw?.trim()?.lowercase() } ?: SYSTEM
    }
}

enum class HostRuntimeAction { NONE, RELOAD_CORE, RESTART_VPN }

data class HostCommonConfig(
    val schemaVersion: Int = SCHEMA_VERSION,
    val platform: String = "android",
    val logLevel: String = "info",
    val logFile: String = "",
    val workers: Int = 1,
    val workersSpec: String = "",
    val workersMax: Int = 0,
    val stateDir: String = "",
    val cacheDir: String = "",
    val controlSocket: String = "",
    val controlHttpListen: String = "127.0.0.1:9090",
    val controlBearerFile: String = "",
    val caFile: String = "",
    val dnsListen: String = "",
    val autoDetectInterface: Boolean = false,
    val findProcess: Boolean = false,
    val maxEmittedOutbounds: Int = 2048,
) {
    companion object {
        const val SCHEMA_VERSION = 2

        fun isValidWorkersSpec(spec: String): Boolean {
            if (spec.isEmpty() || spec == "auto" || spec == "max") return true
            val suffix = when {
                spec.startsWith("max-") -> spec.removePrefix("max-")
                spec.startsWith("auto-") -> spec.removePrefix("auto-")
                else -> return false
            }
            if (suffix.isEmpty() || !suffix.all { it in '0'..'9' }) return false
            val parsed = suffix.toLongOrNull() ?: return false
            return parsed in 0L..Int.MAX_VALUE.toLong()
        }
    }
}

data class AndroidHostSection(
    val runMode: AndroidRunMode = AndroidRunMode.VPN,
    val enableLocalProxy: Boolean = true,
    val localListen: String = "127.0.0.1:10808",
    val enableHttp: Boolean = false,
    val httpListen: String = "127.0.0.1:10809",
    val enableSocks: Boolean = false,
    val socksListen: String = "127.0.0.1:10806",
    val allowLan: Boolean = false,
    val dynamicLocalPort: Boolean = false,
    val tunMtu: Int = 1400,
    val tunFdFromEnv: Boolean = true,
    val protectSocketPath: String = "",
    val dnsBridgeSocketPath: String = "",
    val dnsListen: String = "",
    // Android OS keys ignored by Core composer
    val perAppMode: AndroidPerAppMode = AndroidPerAppMode.EXCLUDE,
    val perAppPackages: List<String> = emptyList(),
    val excludeSelfFromVpn: Boolean = false,
    val allowBypass: Boolean = false,
    val bypassLan: Boolean = true,
    val routeExcludeCidrs: List<String> = emptyList(),
    val udpMapping: String = "address-port-dependent",
    val udpFiltering: String = "",
    val appendHttpProxy: Boolean = false,
    val enableIpv6: Boolean = true,
    val autoStartOnBoot: Boolean = false,
    val dozePauseEnabled: Boolean = true,
    val oomSoftLimitMb: Int = 50,
    val screenOffPauseStats: Boolean = true,
    val themePreset: AndroidThemePreset = AndroidThemePreset.SYSTEM,
    val appLanguage: AndroidAppLanguage = AndroidAppLanguage.SYSTEM,
    val dynamicColor: Boolean = false,
    val surfaceAlpha: Float = 1.0f,
    // E2EE WebDAV Sync settings (strictly local Layer 3 0600 host secrets; NEVER in workspace.json)
    val webdavUrl: String = "",
    val webdavUsername: String = "",
    val webdavPassword: String = "",
    val syncPassphrase: String = "",
    val syncDeviceLabel: String = "Android",
    val lastSyncedEtag: String = "",
    val lastSyncedRevision: Long = 0L,
)

data class AndroidHostConfig(
    val common: HostCommonConfig = HostCommonConfig(),
    val android: AndroidHostSection = AndroidHostSection(),
    val inbounds: List<HostInboundConfig> = emptyList(),
) {
    fun boundToPaths(paths: RuntimeSocketPaths): AndroidHostConfig = copy(
        common = common.copy(
            schemaVersion = HostCommonConfig.SCHEMA_VERSION,
            platform = "android",
            logFile = paths.coreLogFile.absolutePath,
            stateDir = paths.stateDir.absolutePath,
            cacheDir = paths.cacheDir.absolutePath,
            controlSocket = paths.controlSocket.absolutePath,
            controlBearerFile = paths.controlTokenFile.absolutePath,
        ),
        android = android.copy(
            tunFdFromEnv = true,
            protectSocketPath = if (android.runMode == AndroidRunMode.VPN) paths.protectSocket.absolutePath else "",
            dnsBridgeSocketPath = paths.dnsBridgeSocket.absolutePath,
        ),
    )

    fun toJson(indentSpaces: Int = 2, includeSecrets: Boolean = false): String =
        encodeJson(
            indentSpaces = indentSpaces,
            includeSyncSecrets = includeSecrets,
            includeInboundAuth = includeSecrets,
            includeCanonicalInbounds = false,
        )

    fun toCoreJson(indentSpaces: Int = 2): String =
        encodeJson(
            indentSpaces = indentSpaces,
            includeSyncSecrets = false,
            includeInboundAuth = true,
            includeCanonicalInbounds = true,
        )

    private fun encodeJson(
        indentSpaces: Int,
        includeSyncSecrets: Boolean,
        includeInboundAuth: Boolean,
        includeCanonicalInbounds: Boolean,
    ): String {
        val root = JSONObject().apply {
            put("schema_version", HostCommonConfig.SCHEMA_VERSION)
            put("platform", common.platform.ifBlank { "android" })
            put("log_level", common.logLevel)
            put("log_file", common.logFile)
            put("workers", common.workers.coerceAtLeast(1))
            val cleanSpec = common.workersSpec.trim()
            if (cleanSpec.isNotEmpty() && HostCommonConfig.isValidWorkersSpec(cleanSpec)) put("workers_spec", cleanSpec)
            if (common.workersMax > 0) put("workers_max", common.workersMax)
            put("state_dir", common.stateDir)
            put("cache_dir", common.cacheDir)
            put("control_socket", common.controlSocket)
            put("control_http_listen", common.controlHttpListen)
            put("control_bearer_file", common.controlBearerFile)
            put("ca_file", common.caFile)
            if (common.dnsListen.isNotBlank()) put("dns_listen", common.dnsListen)
            put("auto_detect_interface", common.autoDetectInterface)
            put("find_process", common.findProcess)
            put("max_emitted_outbounds", common.maxEmittedOutbounds.coerceAtLeast(0))
            if (includeCanonicalInbounds || inbounds.isNotEmpty()) {
                put(
                    "inbounds",
                    AndroidHostInbounds.toJsonArray(
                        android = android,
                        explicitInbounds = inbounds,
                        includeAuthPassword = includeInboundAuth,
                    ),
                )
            }
            put("android", JSONObject().apply {
                put("run_mode", android.runMode.wire)
                put("enable_local_proxy", android.enableLocalProxy)
                put("local_listen", android.localListen)
                put("enable_http", android.enableHttp)
                put("http_listen", android.httpListen)
                put("enable_socks", android.enableSocks)
                put("socks_listen", android.socksListen)
                put("allow_lan", android.allowLan)
                put("dynamic_local_port", android.dynamicLocalPort)
                put("tun_mtu", android.tunMtu.coerceIn(1280, 9000))
                put("tun_fd_from_env", android.tunFdFromEnv)
                put("protect_socket_path", android.protectSocketPath)
                put("dns_bridge_socket_path", android.dnsBridgeSocketPath)
                put("dns_listen", android.dnsListen)
                put("per_app_mode", android.perAppMode.wire)
                put("per_app_packages", WorkspaceJsonCodec.toJsonStringArray(android.perAppPackages.distinct().sorted()))
                put("exclude_self_from_vpn", android.excludeSelfFromVpn)
                put("allow_bypass", android.allowBypass)
                put("bypass_lan", android.bypassLan)
                if (android.routeExcludeCidrs.isNotEmpty()) put("route_exclude_cidrs", WorkspaceJsonCodec.toJsonStringArray(android.routeExcludeCidrs))
                if (android.udpMapping.isNotBlank()) put("udp_mapping", android.udpMapping)
                if (android.udpFiltering.isNotBlank()) put("udp_filtering", android.udpFiltering)
                put("append_http_proxy", android.appendHttpProxy)
                put("enable_ipv6", android.enableIpv6)
                put("auto_start_on_boot", android.autoStartOnBoot)
                put("doze_pause_enabled", android.dozePauseEnabled)
                put("oom_soft_limit_mb", android.oomSoftLimitMb)
                put("screen_off_pause_stats", android.screenOffPauseStats)
                put("theme_preset", android.themePreset.wire)
                put("app_language", android.appLanguage.wire)
                put("dynamic_color", android.dynamicColor)
                put("surface_alpha", android.surfaceAlpha.coerceIn(0.50f, 1.0f).toDouble())
                put("webdav_url", android.webdavUrl)
                put("webdav_username", android.webdavUsername)
                if (includeSyncSecrets) {
                    put("webdav_password", android.webdavPassword)
                    put("sync_passphrase", android.syncPassphrase)
                }
                put("sync_device_label", android.syncDeviceLabel)
                put("last_synced_etag", android.lastSyncedEtag)
                put("last_synced_revision", android.lastSyncedRevision)
            })
        }
        return if (indentSpaces > 0) root.toString(indentSpaces) + "\n" else root.toString()
    }

    companion object {
        val DEFAULT_CAPTIVE_PORTAL_PACKAGES: List<String> = listOf(
            "com.android.captiveportallogin",
            "com.google.android.captiveportallogin",
        )

        fun fromJson(rawJson: String): AndroidHostConfig {
            val root = JSONObject(rawJson)
            if (root.has("schema_version")) {
                val rawVer = if (root.isNull("schema_version")) null else root.opt("schema_version")
                val strictInt2 = (rawVer is Int && rawVer == HostCommonConfig.SCHEMA_VERSION) ||
                    (rawVer is Long && rawVer == HostCommonConfig.SCHEMA_VERSION.toLong())
                require(strictInt2) {
                    "Unsupported AndroidHostConfig schema_version: $rawVer (expected ${HostCommonConfig.SCHEMA_VERSION})"
                }
            }
            val parsedInbounds = if (root.has("inbounds") && !root.isNull("inbounds")) {
                val arr = root.optJSONArray("inbounds")
                    ?: throw IllegalArgumentException("AndroidHostConfig inbounds must be a JSON array")
                AndroidHostInbounds.decodeInbounds(arr)
            } else {
                emptyList()
            }
            val a = root.optJSONObject("android") ?: JSONObject()
            return AndroidHostConfig(
                common = HostCommonConfig(
                    schemaVersion = HostCommonConfig.SCHEMA_VERSION,
                    platform = root.optString("platform", "android").ifBlank { "android" },
                    logLevel = root.optString("log_level", "info"),
                    logFile = root.optString("log_file", ""),
                    workers = root.optInt("workers", 1).coerceAtLeast(1),
                    workersSpec = root.optString("workers_spec", "").trim().takeIf { HostCommonConfig.isValidWorkersSpec(it) }.orEmpty(),
                    workersMax = root.optInt("workers_max", 0).coerceAtLeast(0),
                    stateDir = root.optString("state_dir", ""),
                    cacheDir = root.optString("cache_dir", ""),
                    controlSocket = root.optString("control_socket", ""),
                    controlHttpListen = root.optString("control_http_listen", "127.0.0.1:9090"),
                    controlBearerFile = root.optString("control_bearer_file", ""),
                    caFile = root.optString("ca_file", ""),
                    dnsListen = root.optString("dns_listen", ""),
                    autoDetectInterface = root.optBoolean("auto_detect_interface", false),
                    findProcess = root.optBoolean("find_process", false),
                    maxEmittedOutbounds = root.optInt("max_emitted_outbounds", 2048).coerceAtLeast(0),
                ),
                android = AndroidHostSection(
                    runMode = AndroidRunMode.fromWire(a.optString("run_mode", AndroidRunMode.VPN.wire)),
                    enableLocalProxy = a.optBoolean("enable_local_proxy", true),
                    localListen = a.optString("local_listen", "127.0.0.1:10808"),
                    enableHttp = a.optBoolean("enable_http", false),
                    httpListen = a.optString("http_listen", "127.0.0.1:10809"),
                    enableSocks = a.optBoolean("enable_socks", false),
                    socksListen = a.optString("socks_listen", "127.0.0.1:10806"),
                    allowLan = a.optBoolean("allow_lan", false),
                    dynamicLocalPort = a.optBoolean("dynamic_local_port", false),
                    tunMtu = a.optInt("tun_mtu", 1400).coerceIn(1280, 9000),
                    tunFdFromEnv = a.optBoolean("tun_fd_from_env", true),
                    protectSocketPath = a.optString("protect_socket_path", ""),
                    dnsBridgeSocketPath = a.optString("dns_bridge_socket_path", ""),
                    dnsListen = a.optString("dns_listen", ""),
                    perAppMode = AndroidPerAppMode.fromWire(a.optString("per_app_mode", AndroidPerAppMode.EXCLUDE.wire)),
                    perAppPackages = WorkspaceJsonCodec.readStringList(a.optJSONArray("per_app_packages")),
                    excludeSelfFromVpn = a.optBoolean("exclude_self_from_vpn", false),
                    allowBypass = a.optBoolean("allow_bypass", false),
                    bypassLan = a.optBoolean("bypass_lan", true),
                    routeExcludeCidrs = WorkspaceJsonCodec.readStringList(a.optJSONArray("route_exclude_cidrs")),
                    udpMapping = a.optString("udp_mapping", "address-port-dependent").ifBlank { "address-port-dependent" },
                    udpFiltering = a.optString("udp_filtering", ""),
                    appendHttpProxy = a.optBoolean("append_http_proxy", false),
                    enableIpv6 = a.optBoolean("enable_ipv6", true),
                    autoStartOnBoot = a.optBoolean("auto_start_on_boot", false),
                    dozePauseEnabled = a.optBoolean("doze_pause_enabled", true),
                    oomSoftLimitMb = a.optInt("oom_soft_limit_mb", 50).coerceIn(16, 512),
                    screenOffPauseStats = a.optBoolean("screen_off_pause_stats", true),
                    themePreset = AndroidThemePreset.fromWire(a.optString("theme_preset", AndroidThemePreset.SYSTEM.wire)),
                    appLanguage = AndroidAppLanguage.fromWire(a.optString("app_language", AndroidAppLanguage.SYSTEM.wire)),
                    dynamicColor = a.optBoolean("dynamic_color", false),
                    surfaceAlpha = a.optDouble("surface_alpha", 1.0).let { if (it.isFinite()) it.toFloat().coerceIn(0.50f, 1.0f) else 1.0f },
                    webdavUrl = a.optString("webdav_url", ""),
                    webdavUsername = a.optString("webdav_username", ""),
                    webdavPassword = a.optString("webdav_password", ""),
                    syncPassphrase = a.optString("sync_passphrase", ""),
                    syncDeviceLabel = a.optString("sync_device_label", "Android").ifBlank { "Android" },
                    lastSyncedEtag = a.optString("last_synced_etag", ""),
                    lastSyncedRevision = a.optLong("last_synced_revision", 0L).coerceAtLeast(0L),
                ),
                inbounds = parsedInbounds,
            )
        }

        fun computePerAppPlan(
            selfPackage: String,
            host: AndroidHostSection,
            captivePortalPackages: List<String> = DEFAULT_CAPTIVE_PORTAL_PACKAGES,
        ): VpnPerAppPlan {
            val userPkgs = host.perAppPackages.map { it.trim() }.filter { it.isNotEmpty() }
            return when (host.perAppMode) {
                AndroidPerAppMode.OFF -> {
                    val disallowed = linkedSetOf<String>()
                    disallowed.addAll(captivePortalPackages)
                    if (host.excludeSelfFromVpn) disallowed.add(selfPackage) else disallowed.remove(selfPackage)
                    VpnPerAppPlan(allowedPackages = emptyList(), disallowedPackages = disallowed.toList())
                }
                AndroidPerAppMode.EXCLUDE -> {
                    val disallowed = linkedSetOf<String>()
                    disallowed.addAll(captivePortalPackages)
                    disallowed.addAll(userPkgs)
                    if (host.excludeSelfFromVpn) disallowed.add(selfPackage) else disallowed.remove(selfPackage)
                    VpnPerAppPlan(allowedPackages = emptyList(), disallowedPackages = disallowed.toList())
                }
                AndroidPerAppMode.INCLUDE -> {
                    val allowed = linkedSetOf<String>()
                    allowed.addAll(userPkgs)
                    if (!host.excludeSelfFromVpn) allowed.add(selfPackage) else allowed.remove(selfPackage)
                    if (allowed.isEmpty()) {
                        val fallbackDisallowed = linkedSetOf<String>()
                        fallbackDisallowed.addAll(captivePortalPackages)
                        if (host.excludeSelfFromVpn) fallbackDisallowed.add(selfPackage)
                        VpnPerAppPlan(allowedPackages = emptyList(), disallowedPackages = fallbackDisallowed.toList())
                    } else {
                        VpnPerAppPlan(allowedPackages = allowed.toList(), disallowedPackages = emptyList())
                    }
                }
            }
        }

        fun needsFakeIpv6Route(workspace: WorkspaceDocument, host: AndroidHostSection): Boolean =
            host.enableIpv6 &&
                workspace.dns.mode == "simple" &&
                workspace.dns.simple.fakeIpEnabled &&
                workspace.dns.simple.fakeIpV6Pool.isNotBlank()

        fun parseHostPort(listen: String): Pair<String, Int>? {
            val trimmed = listen.trim()
            if (trimmed.isEmpty()) return null
            val colon = trimmed.lastIndexOf(':')
            if (colon <= 0 || colon >= trimmed.length - 1) return null
            val host = trimmed.substring(0, colon).removePrefix("[").removeSuffix("]")
            val port = trimmed.substring(colon + 1).toIntOrNull() ?: return null
            return if (host.isNotEmpty() && port in 1..65535) host to port else null
        }

        /**
         * Selects the active HTTP-capable local proxy endpoint for Android 10+ `VpnService.Builder.setHttpProxy`,
         * preferring dedicated `HTTP` inbound over `Mixed` inbound and mapping wildcard binds (`0.0.0.0`/`::`)
         * to loopback for local apps.
         */
        fun selectHttpProxyEndpoint(host: AndroidHostSection): Pair<String, Int>? {
            val candidate = when {
                host.enableHttp && host.httpListen.isNotBlank() -> parseHostPort(host.httpListen)
                host.enableLocalProxy && host.localListen.isNotBlank() -> parseHostPort(host.localListen)
                else -> null
            } ?: return null
            val clientHost = when (candidate.first) {
                "0.0.0.0" -> "127.0.0.1"
                "::" -> "::1"
                else -> candidate.first
            }
            return clientHost to candidate.second
        }

        fun formatActiveInboundsSummary(host: AndroidHostSection): String {
            val parts = buildList {
                if (host.enableLocalProxy) add("Mixed :" + (parseHostPort(host.localListen)?.second ?: 10808))
                if (host.enableHttp) add("HTTP :" + (parseHostPort(host.httpListen)?.second ?: 10809))
                if (host.enableSocks) add("SOCKS5 :" + (parseHostPort(host.socksListen)?.second ?: 10806))
            }
            return if (parts.isEmpty()) "本地代理关闭" else parts.joinToString(" · ")
        }

        fun isLoopbackHost(host: String): Boolean = AndroidHostInbounds.isLoopbackHost(host)

        fun clearStaleInboundsOnEdit(prev: AndroidHostConfig, next: AndroidHostConfig): AndroidHostConfig =
            AndroidHostInbounds.clearStaleInboundsOnEdit(prev, next)

        fun selectActiveInboundTag(config: AndroidHostConfig): String =
            AndroidHostInbounds.selectActiveInboundTag(config.android, config.inbounds)

        fun selectActiveInboundTag(host: AndroidHostSection): String = when {
            host.runMode == AndroidRunMode.VPN -> "tun-in"
            host.enableLocalProxy -> "local-mixed"
            host.enableHttp -> "local-http"
            host.enableSocks -> "local-socks"
            else -> "local-mixed"
        }

        fun normalizeForSave(cfg: AndroidHostConfig): Pair<AndroidHostConfig, String?> {
            val a = cfg.android
            val cleanMixed = a.localListen.trim().ifBlank { "127.0.0.1:10808" }
            val cleanHttp = a.httpListen.trim().ifBlank { "127.0.0.1:10809" }
            val cleanSocks = a.socksListen.trim().ifBlank { "127.0.0.1:10806" }
            if (a.runMode == AndroidRunMode.PROXY_ONLY && !a.enableLocalProxy && !a.enableHttp && !a.enableSocks) {
                return cfg.copy(
                    android = a.copy(
                        enableLocalProxy = true,
                        localListen = cleanMixed,
                        httpListen = cleanHttp,
                        socksListen = cleanSocks,
                    ),
                ) to "已保留 Mixed 监听"
            }
            return cfg.copy(android = a.copy(localListen = cleanMixed, httpListen = cleanHttp, socksListen = cleanSocks)) to null
        }

        fun classifyRuntimeAction(prev: AndroidHostConfig, next: AndroidHostConfig): HostRuntimeAction {
            val pa = prev.android
            val na = next.android
            val pc = prev.common
            val nc = next.common
            val httpProxyChangedUnderVpn = na.runMode == AndroidRunMode.VPN && na.appendHttpProxy &&
                selectHttpProxyEndpoint(pa) != selectHttpProxyEndpoint(na)
            if (pa.runMode != na.runMode || pa.tunMtu != na.tunMtu || pa.perAppMode != na.perAppMode ||
                pa.perAppPackages.toSet() != na.perAppPackages.toSet() || pa.excludeSelfFromVpn != na.excludeSelfFromVpn ||
                pa.allowBypass != na.allowBypass || pa.bypassLan != na.bypassLan ||
                pa.routeExcludeCidrs.toSet() != na.routeExcludeCidrs.toSet() ||
                pa.enableIpv6 != na.enableIpv6 || pa.appendHttpProxy != na.appendHttpProxy ||
                httpProxyChangedUnderVpn || pc.workers != nc.workers || pc.workersSpec != nc.workersSpec ||
                pc.workersMax != nc.workersMax
            ) return HostRuntimeAction.RESTART_VPN
            if (pa.enableLocalProxy != na.enableLocalProxy || pa.localListen != na.localListen ||
                pa.enableHttp != na.enableHttp || pa.httpListen != na.httpListen ||
                pa.enableSocks != na.enableSocks || pa.socksListen != na.socksListen ||
                pa.allowLan != na.allowLan ||
                pa.udpMapping != na.udpMapping || pa.udpFiltering != na.udpFiltering ||
                prev.inbounds != next.inbounds || pc.logLevel != nc.logLevel ||
                pc.autoDetectInterface != nc.autoDetectInterface || pc.findProcess != nc.findProcess ||
                pc.maxEmittedOutbounds != nc.maxEmittedOutbounds
            ) return HostRuntimeAction.RELOAD_CORE
            return HostRuntimeAction.NONE
        }
    }
}

data class VpnPerAppPlan(val allowedPackages: List<String>, val disallowedPackages: List<String>)
