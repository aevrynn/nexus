package org.nexus.android.ui

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.nexus.android.bridge.vpn.LaunchProblem
import org.nexus.android.bridge.vpn.NexusVpnService
import org.nexus.android.bridge.workspace.AndroidRunMode

class TunnelSessionTest {
    @Test
    fun launchKeepsTheRequestedOperationAcrossConsent() {
        val state = WorkspaceUiState()
        val restart = TunnelLaunch.from(state, restart = true)
        assertTrue(restart.needsVpn)
        assertEquals(NexusVpnService.ACTION_RESTART, restart.action)

        val proxy = state.copy(host = state.host.copy(android = state.host.android.copy(runMode = AndroidRunMode.PROXY_ONLY)))
        val start = TunnelLaunch.from(proxy, restart = false)
        assertFalse(start.needsVpn)
        assertEquals(NexusVpnService.ACTION_START, start.action)
    }

    @Test
    fun connectionFeedbackUsesTheActiveLanguageAndPreservesCoreDiagnostics() {
        assertEquals("Direct", modeLabel("direct", true))
        assertEquals("直连", modeLabel("direct", false))
        assertTrue(LaunchProblem.coreMissing.text(true).contains("APK"))
        assertTrue(LaunchProblem.coreMissing.text(false).contains("安装包"))
        assertTrue(LaunchProblem.configNotReady.text(true).contains("Configuration"))
        assertTrue(LaunchProblem.configNotReady.text(false).contains("配置"))
        assertTrue(LaunchProblem.coreExit(9).text(true).contains("code=9"))
        assertTrue(LaunchProblem.consentDenied.text(true).contains("VPN access"))
        assertTrue(LaunchProblem.consentDenied.text(false).contains("授权"))
        assertTrue(LaunchProblem.config("").text(true).contains("configuration"))
        assertEquals("line 4: invalid key", LaunchProblem.config("line 4: invalid key").text(true))
    }

    @Test
    fun websocketBackoffIsLocalToTheCurrentNetworkAndResetsOnLiveData() {
        val retry = TelemetryReconnect()
        assertTrue(retry.ready(0))
        retry.disconnected(0, null)
        assertFalse(retry.ready(1999))
        assertTrue(retry.ready(2000))
        retry.disconnected(2000, 503)
        assertFalse(retry.ready(5999))
        assertTrue(retry.ready(6000))
        retry.receivedMetrics()
        retry.disconnected(6000, null)
        assertTrue(retry.ready(8000))
        retry.disconnected(8000, 404)
        assertFalse(retry.ready(80_000))
        assertTrue(TelemetryReconnect().ready(8000))
    }
}
