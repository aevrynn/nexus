package org.nexus.android.bridge.workspace

import org.json.JSONArray
import org.json.JSONObject

/**
 * Layer 1 portable Workspace v2 `workspace.json` encoder (1:1 with Core `workspace_types.cppm`).
 * Emits ONLY portable Layer 1 keys (zero host ports, zero per-app OS keys, zero sync secrets).
 */
internal object WorkspaceJsonEncoder {
    fun encode(doc: WorkspaceDocument, indentSpaces: Int = 2): String {
        val root = JSONObject()
        root.put("schema_version", WorkspaceDocument.SCHEMA_VERSION)
        root.put("revision", doc.revision)
        root.put("updated_at_ms", doc.updatedAtMs)
        root.put("active_config_mode", doc.activeConfigMode.ifBlank { WorkspaceDocument.CONFIG_MODE_WORKSPACE })
        root.put("active_routing_scheme_id", doc.activeRoutingSchemeId.ifBlank { doc.activeRoutingScheme().id })
        root.put("outbounds", JSONArray().apply { doc.outbounds.forEach { put(encodeOutbound(it)) } })
        root.put("groups", JSONArray().apply { doc.groups.forEach { put(encodeGroup(it)) } })
        root.put("subscriptions", JSONArray().apply { doc.subscriptions.forEach { put(encodeSubscription(it)) } })
        root.put("routing_schemes", JSONArray().apply { doc.routingSchemes.forEach { put(encodeRoutingScheme(it)) } })
        root.put("dns", encodeDns(doc.dns))
        root.put("rule_sets", JSONArray().apply { doc.ruleSets.forEach { put(encodeRuleSetAsset(it)) } })
        root.put("http_clients", JSONArray().apply { doc.httpClients.forEach { put(encodeHttpClient(it)) } })
        root.put("default_http_client", doc.defaultHttpClient)
        root.put("raw_configs", JSONArray().apply { doc.rawConfigs.forEach { put(encodeRawConfig(it)) } })
        return if (indentSpaces > 0) root.toString(indentSpaces) + "\n" else root.toString()
    }

    fun encodeOutbound(ob: WorkspaceOutbound): JSONObject = JSONObject().apply {
        put("id", ob.id)
        put("tag", ob.tag.ifBlank { WorkspaceTags.makeCollisionFreeTag("ob_", ob.id) })
        put("name", ob.name)
        put("subscription_id", ob.subscriptionId)
        put("kind", ob.kind.wire)
        put("node", encodeNode(ob.node))
        put("custom_kdl", ob.customKdl)
        put("detour_target", ob.detourTarget)
        put("detour_broken", ob.detourBroken)
        put("pinned", ob.pinned)
        put("sort_order", ob.sortOrder)
    }

    fun encodeGroup(g: WorkspaceGroup): JSONObject = JSONObject().apply {
        put("id", g.id)
        put(
            "tag",
            if (g.id == WorkspaceDefaults.CANONICAL_PROXY_GROUP_ID) {
                WorkspaceDefaults.CANONICAL_PROXY_GROUP_TAG
            } else {
                g.tag.ifBlank { WorkspaceTags.makeCollisionFreeTag("grp_", g.id) }
            },
        )
        put("name", g.name)
        put("source_name", g.sourceName)
        put("mode", g.mode)
        put("subscription_id", g.subscriptionId)
        put("static_members", toJsonStringArray(g.staticMembers))
        put(
            "filters",
            JSONArray().apply {
                g.filters.forEach { f ->
                    put(
                        JSONObject().apply {
                            put("subscription_id", f.subscriptionId)
                            put("include_regex", f.includeRegex)
                            put("exclude_regex", f.excludeRegex)
                        },
                    )
                }
            },
        )
        put(
            "probe",
            JSONObject().apply {
                put("url", g.probe.url)
                put("interval_ms", g.probe.intervalMs)
                put("timeout_ms", g.probe.timeoutMs)
                put("tolerance_ms", g.probe.toleranceMs)
                put("concurrency", g.probe.concurrency)
                put("idle_timeout_ms", g.probe.idleTimeoutMs)
                if (g.probe.expectedStatus.isNotEmpty()) put("expected_status", g.probe.expectedStatus)
            },
        )
        put("interrupt_exist_connections", g.interruptExistConnections)
        put("selected_target", g.selectedTarget)
    }

    fun encodeNode(n: NodeConfig): JSONObject = JSONObject().apply {
        put("protocol", n.protocol)
        put("server", n.server)
        put("port", n.port)
        put("username", n.username)
        put("password", n.password)
        put("method", n.method)
        put("flow", n.flow)
        if (n.encryption.isNotEmpty()) put("encryption", n.encryption)
        put("packet_encoding", n.packetEncoding)
        put("tls", JSONObject().apply {
            put("enabled", n.tls.enabled)
            put("sni", n.tls.sni)
            put("fingerprint", n.tls.fingerprint)
            put("key_exchange", n.tls.keyExchange)
            put("ca_pem", n.tls.caPem)
            if (n.tls.alpn.isNotEmpty()) put("alpn", toJsonStringArray(n.tls.alpn))
            if (n.tls.clientCertPem.isNotEmpty()) put("client_cert_pem", n.tls.clientCertPem)
            if (n.tls.clientKeyPem.isNotEmpty()) put("client_key_pem", n.tls.clientKeyPem)
            put("cert_sha256", toJsonStringArray(n.tls.certSha256))
            put("reality_public_key", n.tls.realityPublicKey)
            put("reality_short_id", n.tls.realityShortId)
            if (n.tls.realityMldsa65Verify.isNotEmpty()) put("reality_mldsa65_verify", n.tls.realityMldsa65Verify)
            put("ech_mode", n.tls.echMode)
            put("ech_config", n.tls.echConfig)
            if (n.tls.echQueryServerName.isNotEmpty()) put("ech_query_server_name", n.tls.echQueryServerName)
            if (n.tls.fragment) put("fragment", true)
            if (n.tls.recordFragment) put("record_fragment", true)
        })
        put("transport", JSONObject().apply {
            put("type", NodeTransportConfig.normalizeType(n.transport.type))
            put("host", n.transport.host)
            put("path", n.transport.path)
            put("service_name", n.transport.serviceName)
            put("authority", n.transport.authority)
            put("xhttp_mode", n.transport.xhttpMode)
            put("xhttp_protocol", n.transport.xhttpProtocol)
            put("headers", toJsonStringMap(n.transport.headers))
            if (n.transport.maxEarlyData > 0) put("max_early_data", n.transport.maxEarlyData)
            if (n.transport.earlyDataHeaderName.isNotEmpty()) put("early_data_header_name", n.transport.earlyDataHeaderName)
            if (n.transport.grpcIdleTimeoutMs > 0) put("grpc_idle_timeout_ms", n.transport.grpcIdleTimeoutMs)
            if (n.transport.grpcPingTimeoutMs > 0) put("grpc_ping_timeout_ms", n.transport.grpcPingTimeoutMs)
            if (n.transport.grpcPermitWithoutStream) put("grpc_permit_without_stream", true)
        })
        put("multiplex", JSONObject().apply {
            put("enabled", n.multiplex.enabled)
            put("protocol", n.multiplex.protocol)
            put("max_connections", n.multiplex.maxConnections)
            put("padding", n.multiplex.padding)
        })
        put("extra", encodeNodeExtra(n.extra))
    }

    private fun encodeNodeExtra(e: NodeExtraConfig): JSONObject = JSONObject().apply {
        put("hy2_ports", e.hy2Ports)
        put("hy2_hop_interval_ms", e.hy2HopIntervalMs)
        put("hy2_up_mbps", e.hy2UpMbps)
        put("hy2_down_mbps", e.hy2DownMbps)
        put("hy2_salamander_password", e.hy2SalamanderPassword)
        put("tuic_congestion_control", e.tuicCongestionControl)
        put("tuic_udp_over_stream", e.tuicUdpOverStream)
        put("wg_peer_public_key", e.wgPeerPublicKey)
        put("wg_preshared_key", e.wgPresharedKey)
        put("wg_local_addresses", toJsonStringArray(e.wgLocalAddresses))
        put("wg_reserved", e.wgReserved)
        put("wg_mtu", e.wgMtu)
        put("wg_keepalive_s", e.wgKeepaliveS.coerceIn(0, 65535))
        put("wg_listen_port", e.wgListenPort.coerceIn(0, 65535))
        put("wg_peers", JSONArray().apply { e.wgPeers.forEach { put(encodeWireGuardPeer(it)) } })
        put("masque_mode", e.masqueMode)
        put("masque_path", e.masquePath)
        put("masque_local_addresses", toJsonStringArray(e.masqueLocalAddresses))
        put("masque_authority", e.masqueAuthority)
        put("masque_version", e.masqueVersion)
        put("masque_disable_version_fallback", e.masqueDisableVersionFallback)
        put("masque_remote_public_key", e.masqueRemotePublicKey)
        put("masque_advertise_routes", toJsonStringArray(e.masqueAdvertiseRoutes))
        put("masque_mtu", e.masqueMtu)
        put("naive_protocol", e.naiveProtocol)
        if (!e.naivePadding) put("naive_padding", false)
        if (e.httpVersion.isNotEmpty()) put("http_version", e.httpVersion)
        if (e.httpUdp) put("http_udp", true)
        put("snell_version", e.snellVersion)
        put("snell_mode", e.snellMode)
        put("snell_obfs", e.snellObfs)
        put("snell_obfs_host", e.snellObfsHost)
        put("snell_obfs_uri", e.snellObfsUri)
        put("snell_userkey", e.snellUserkey)
        put("snell_reuse", e.snellReuse)
        put("snell_udp", e.snellUdp)
        put("shadowtls_strict_tls13", e.shadowtlsStrictTls13)
        put("ssh_host_key_sha256", toJsonStringArray(e.sshHostKeySha256))
        if (e.sshPrivateKeyPassphrase.isNotEmpty()) put("ssh_private_key_passphrase", e.sshPrivateKeyPassphrase)
        if (e.sshClientVersion.isNotEmpty()) put("ssh_client_version", e.sshClientVersion)
        put("endpoint_system", e.endpointSystem)
        put("endpoint_interface_name", e.endpointInterfaceName)
        put("endpoint_on_demand", e.endpointOnDemand)
        put("l3_idle_timeout_s", e.l3IdleTimeoutS.coerceAtLeast(0))
        put("ts_control_url", e.tsControlUrl)
        put("ts_auth_key", e.tsAuthKey)
        put("ts_state_dir", e.tsStateDir)
        put("nb_control_url", e.nbControlUrl)
        put("nb_setup_key", e.nbSetupKey)
        put("nb_state_dir", e.nbStateDir)
        put("nb_hostname", e.nbHostname)
        put("nb_exit_node", e.nbExitNode)
        put("nb_relay_detour", e.nbRelayDetour)
        put("ts_hostname", e.tsHostname)
        put("ts_ephemeral", e.tsEphemeral)
        put("ts_accept_routes", e.tsAcceptRoutes)
        put("ts_exit_node", e.tsExitNode)
        put("ts_exit_node_allow_lan", e.tsExitNodeAllowLan)
        put("ts_advertise_routes", toJsonStringArray(e.tsAdvertiseRoutes))
        put("ovpn_transport", e.ovpnTransport)
        put("ovpn_cipher", e.ovpnCipher)
        put("ovpn_data_ciphers", toJsonStringArray(e.ovpnDataCiphers))
        put("ovpn_tls_auth_mode", e.ovpnTlsAuthMode)
        put("ovpn_static_key_pem", e.ovpnStaticKeyPem)
        e.ovpnKeyDirection?.let { put("ovpn_key_direction", it) }
        put("ovpn_tls_auth_sha1", e.ovpnTlsAuthSha1)
        put("ovpn_remote_random", e.ovpnRemoteRandom)
        put("ovpn_mtu", e.ovpnMtu)
        put("ovpn_mss_fix", e.ovpnMssFix)
        put("ovpn_route_no_pull", e.ovpnRouteNoPull)
        put("ovpn_reneg_sec", e.ovpnRenegSec)
        put("ovpn_reneg_bytes", ExactJsonParser.toJsonNumber(e.ovpnRenegBytes))
        put("ovpn_reneg_pkts", ExactJsonParser.toJsonNumber(e.ovpnRenegPkts))
        put("ovpn_keepalive_s", e.ovpnKeepaliveS)
        put("ovpn_keepalive_timeout_s", e.ovpnKeepaliveTimeoutS)
        put("ovpn_explicit_exit_notify", e.ovpnExplicitExitNotify)
        put("ovpn_remotes", toJsonStringArray(e.ovpnRemotes))
        put("ovpn_pull_filters", JSONArray().apply { e.ovpnPullFilters.forEach { put(encodeOvpnPullFilter(it)) } })
        put("oc_group", e.ocGroup)
        put("oc_cookie", e.ocCookie)
        put("oc_token_mode", e.ocTokenMode)
        put("oc_token_secret", e.ocTokenSecret)
        put("oc_dtls", e.ocDtls)
        put("oc_user_agent", e.ocUserAgent)
        put("oc_mtu", e.ocMtu)
        if (e.finalmaskType.isNotEmpty()) put("finalmask_type", e.finalmaskType)
        if (e.finalmaskParam.isNotEmpty()) put("finalmask_param", e.finalmaskParam)
    }

    private fun encodeWireGuardPeer(p: WorkspaceWireGuardPeer): JSONObject = JSONObject().apply {
        put("server", p.server)
        put("port", p.port.coerceIn(0, 65535))
        put("public_key", p.publicKey)
        put("preshared_key", p.presharedKey)
        put("allowed_ips", toJsonStringArray(p.allowedIps))
        put("reserved", p.reserved)
        put("keepalive_s", p.keepaliveS.coerceIn(0, 65535))
    }

    private fun encodeOvpnPullFilter(f: WorkspaceOvpnPullFilter): JSONObject = JSONObject().apply {
        put("action", f.action)
        put("prefix", f.prefix)
    }

    fun encodeSubscription(s: SubscriptionItem): JSONObject = JSONObject().apply {
        put("id", s.id)
        put("name", s.name)
        put("kind", s.kind.wire)
        put("full_config_mode", s.fullConfigMode.wire)
        put("default_detour_target", s.defaultDetourTarget)
        put("default_detour_broken", s.defaultDetourBroken)
        put("include_regex", s.includeRegex)
        put("exclude_regex", s.excludeRegex)
        put("url", s.url)
        put("more_urls", toJsonStringArray(s.moreUrls))
        put("enabled", s.enabled)
        put("user_agent", s.userAgent)
        put("request_headers", toJsonStringMap(s.requestHeaders))
        put("usage", JSONObject().apply {
            put("upload_bytes", s.usage.uploadBytes)
            put("download_bytes", s.usage.downloadBytes)
            put("total_bytes", s.usage.totalBytes)
            put("expire_unix_sec", s.usage.expireUnixSec)
            put("profile_title", s.usage.profileTitle)
        })
        put("updated_at_ms", s.updatedAtMs)
    }

    fun encodeRoutingScheme(sc: RoutingSchemeItem): JSONObject = JSONObject().apply {
        put("id", sc.id)
        put("name", sc.name)
        put("source_subscription_id", sc.sourceSubscriptionId)
        put("domain_strategy", sc.domainStrategy)
        put("default_target", sc.defaultTarget)
        put("rules", JSONArray().apply { sc.rules.forEach { put(encodeRoutingRule(it)) } })
    }

    private fun encodeRoutingRule(r: RoutingRuleItem): JSONObject = JSONObject().apply {
        put("id", r.id)
        put("enabled", r.enabled)
        put("locked", r.locked)
        put("scope", r.scope)
        put("target", r.target)
        put("target_missing", r.targetMissing)
        put("invert", r.invert)
        put("domains", toJsonStringArray(r.domains))
        put("ips", toJsonStringArray(r.ips))
        put("rule_sets", toJsonStringArray(r.ruleSets))
        put("ports", toJsonStringArray(r.ports))
        put("source_ips", toJsonStringArray(r.sourceIps))
        put("source_ports", toJsonStringArray(r.sourcePorts))
        put("networks", toJsonStringArray(r.networks))
        put("protocols", toJsonStringArray(r.protocols))
        put("desktop_process", toJsonStringArray(r.desktopProcess))
        put("android_packages", toJsonStringArray(r.androidPackages))
        put("tls_fragment", r.tlsFragment)
        if (r.predicateGroupsJson.isNotBlank()) {
            runCatching { JSONArray(r.predicateGroupsJson) }.getOrNull()?.let { put("predicate_groups", it) }
        }
        if (r.orBranchesJson.isNotBlank()) {
            runCatching { JSONArray(r.orBranchesJson) }.getOrNull()?.let { put("or_branches", it) }
        }
    }

    fun encodeDns(d: DnsConfig): JSONObject = JSONObject().apply {
        put("mode", d.mode)
        put("simple", JSONObject().apply {
            val s = d.simple
            put("bootstrap_dns", s.bootstrapDns)
            put("direct_dns", toJsonStringArray(s.directDns))
            put("remote_dns", toJsonStringArray(s.remoteDns))
            put("remote_detour_target", s.remoteDetourTarget)
            put(
                "custom_servers",
                JSONArray().apply {
                    s.customServers.forEach { cs ->
                        put(
                            JSONObject().apply {
                                put("tag", cs.tag)
                                put("address", cs.address)
                                put("detour_target", cs.detourTarget)
                                put("domains", toJsonStringArray(cs.domains))
                                put("rule_sets", toJsonStringArray(cs.ruleSets))
                            },
                        )
                    }
                },
            )
            put("fake_ip_enabled", s.fakeIpEnabled)
            put("fake_ip_v4_pool", s.fakeIpV4Pool)
            put("fake_ip_v6_pool", s.fakeIpV6Pool)
            put("block_aaaa", s.blockAaaa)
            put("block_svcb_https", s.blockSvcbHttps)
            put("serve_stale_seconds", s.serveStaleSeconds)
            put("use_system_hosts", s.useSystemHosts)
            put("hosts", toJsonStringMap(s.hosts))
            put("strategy", s.strategy)
        })
        put("raw_kdl", d.rawKdl)
    }

    fun encodeRuleSetAsset(a: RuleSetAsset): JSONObject = JSONObject().apply {
        put("tag", a.tag)
        put("source_type", a.sourceType)
        put("format", a.format)
        put("path", a.path)
        put("url", a.url)
        put("sha256", a.sha256)
        put("http_client", a.httpClient)
        put("source_subscription_id", a.sourceSubscriptionId)
        put("update_interval_ms", a.updateIntervalMs)
    }

    fun encodeHttpClient(hc: WorkspaceHttpClient): JSONObject = JSONObject().apply {
        put("tag", hc.tag)
        put("detour_target", hc.detourTarget.ifBlank { "direct" })
        put("domain_resolver", hc.domainResolver)
        put("ca_file", hc.caFile)
        put("source_subscription_id", hc.sourceSubscriptionId)
    }

    fun encodeRawConfig(rc: RawConfigItem): JSONObject = JSONObject().apply {
        put("id", rc.id)
        put("name", rc.name)
        put("subscription_id", rc.subscriptionId)
        put("untrusted", rc.untrusted)
        put("override_dns", rc.overrideDns)
        put("kdl", rc.kdl)
    }

    fun toJsonStringArray(items: List<String>): JSONArray = JSONArray().apply { items.forEach { put(it) } }
    fun toJsonStringMap(map: Map<String, String>): JSONObject = JSONObject().apply { map.forEach { (k, v) -> put(k, v) } }
}
