package org.nexus.android.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberUpdatedState
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalUriHandler
import androidx.compose.ui.unit.dp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.lifecycle.repeatOnLifecycle
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import org.nexus.android.bridge.ipc.EndpointStatusSnapshot
import org.nexus.android.bridge.workspace.WorkspaceDocument
import java.net.URI

// Only the foreground overview needs a login link. Keep it out of saved
// state, logs and persistent workspace data, including after a core restart.
@Composable
internal fun rememberPendingLogins(
    running: Boolean,
    powerSave: Boolean,
    workspace: WorkspaceDocument,
    telemetry: NexusTelemetryState,
    fetch: (suspend () -> List<EndpointStatusSnapshot>)?,
): List<EndpointStatusSnapshot> {
    if (!running || fetch == null) return emptyList()
    val mayUseMesh = remember(workspace) {
        workspace.activeRawConfig() != null || workspace.outbounds.any {
            it.node.protocol.equals("tailscale", true) || it.customKdl.isNotBlank()
        }
    }
    if (!mayUseMesh) return emptyList()
    val owner = LocalLifecycleOwner.current
    val currentFetch by rememberUpdatedState(fetch)
    val generation = telemetry.liveStatus?.controlGeneration
    var pending by remember(telemetry, generation, workspace) { mutableStateOf(emptyList<EndpointStatusSnapshot>()) }
    LaunchedEffect(telemetry, generation, powerSave, owner, workspace) {
        owner.repeatOnLifecycle(Lifecycle.State.RESUMED) {
            try {
                var emptyReplies = 0
                while (isActive) {
                    val endpoints = currentFetch().filter { it.kind == "tailscale" }
                    if (!isActive) break
                    // Exit views share a parent identity and its authorization URL.
                    pending = endpoints.filter { it.needsLogin }.distinctBy { it.authUrl.ifEmpty { it.name } }
                    if (endpoints.isEmpty()) {
                        // The local control socket may still be starting. Bound retries
                        // for raw KDL profiles that have no Tailscale endpoints at all.
                        if (++emptyReplies >= 3) break
                    } else {
                        emptyReplies = 0
                        if (endpoints.all { it.state == "running" && !it.needsLogin }) break
                    }
                    delay(if (powerSave) 10_000L else 4_000L)
                }
            } finally {
                if (!isActive) pending = emptyList()
            }
        }
    }
    return pending
}

@Composable
internal fun EndpointLoginCard(endpoint: EndpointStatusSnapshot) {
    val uriHandler = LocalUriHandler.current
    val url = endpoint.authUrl
    val destination = remember(url) {
        runCatching {
            URI(url).takeIf {
                it.scheme.equals("https", ignoreCase = true) && !it.host.isNullOrBlank() &&
                    it.rawUserInfo == null && '%' !in it.rawAuthority && (it.port == -1 || it.port in 1..65535)
            }?.rawAuthority
        }.getOrNull()
    }
    var unavailable by remember(url) { mutableStateOf(false) }
    Surface(
        shape = RoundedCornerShape(16.dp),
        color = MaterialTheme.colorScheme.secondaryContainer,
        contentColor = MaterialTheme.colorScheme.onSecondaryContainer,
        modifier = Modifier.fillMaxWidth(),
    ) {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Text(
                nxT("授权 Tailscale 设备", "Authorize Tailscale device"),
                style = MaterialTheme.typography.titleMedium,
            )
            Text(endpoint.label, style = MaterialTheme.typography.bodyMedium)
            if (destination != null) {
                Text(nxT("将在浏览器中打开 $destination", "Opens $destination in your browser"))
                FilledTonalButton(
                    onClick = {
                        unavailable = try {
                            uriHandler.openUri(url)
                            false
                        } catch (_: IllegalArgumentException) {
                            true
                        } catch (_: SecurityException) {
                            true
                        }
                    },
                    modifier = Modifier.heightIn(min = 48.dp),
                ) {
                    Text(nxT("登录并授权", "Sign in and authorize"))
                }
                if (unavailable) Text(nxT("无法打开浏览器，请检查设备设置。", "Cannot open a browser. Check your device settings."))
            } else {
                Text(nxT("等待控制服务器提供安全登录链接。", "Waiting for a secure sign-in link from the control server."))
            }
        }
    }
}
