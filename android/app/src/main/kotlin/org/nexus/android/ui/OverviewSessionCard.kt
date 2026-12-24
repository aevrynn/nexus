package org.nexus.android.ui

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import org.nexus.android.R
import org.nexus.android.bridge.workspace.AndroidHostSection
import org.nexus.android.bridge.workspace.AndroidRunMode
import org.nexus.android.ui.theme.NexusNumericStyles
import org.nexus.android.ui.theme.NexusTheme

@Composable
internal fun OverviewSessionCard(
    activeSessions: Long,
    uploadTotalBytes: Long,
    downloadTotalBytes: Long,
    running: Boolean,
    androidHost: AndroidHostSection,
    onOpenTraffic: () -> Unit,
    onOpenSettings: () -> Unit,
    onOpenTunSettings: () -> Unit = onOpenSettings,
    onOpenInboundSettings: () -> Unit = onOpenSettings,
    modifier: Modifier = Modifier,
) {
    val ext = NexusTheme.colors
    val scheme = MaterialTheme.colorScheme
    val tunActive = androidHost.runMode == AndroidRunMode.VPN
    val tunSummary = if (tunActive) nxT("已开启", "On") else nxT("未开启", "Off")

    val protoCount = (if (androidHost.enableLocalProxy) 1 else 0) +
        (if (androidHost.enableHttp) 1 else 0) +
        (if (androidHost.enableSocks) 1 else 0)
    val inboundSummary = when {
        protoCount == 0 -> nxT("未开启", "Off")
        protoCount > 1 -> nxT("$protoCount 协议", "$protoCount active")
        androidHost.enableLocalProxy -> ":${androidHost.localListen.substringAfterLast(':', "10808")}"
        androidHost.enableHttp -> ":${androidHost.httpListen.substringAfterLast(':', "10809")}"
        else -> ":${androidHost.socksListen.substringAfterLast(':', "10806")}"
    }

    Surface(
        shape = RoundedCornerShape(16.dp),
        color = ext.cardSurface,
        border = BorderStroke(0.75.dp, ext.hairline),
        modifier = modifier.fillMaxWidth(),
    ) {
        Column(
            modifier = Modifier.fillMaxWidth().padding(18.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            if (running) {
                SessionKvRow(
                    label = nxT("活跃连接", "Connections"),
                    value = "$activeSessions",
                    onClick = onOpenTraffic,
                )

                SessionKvRow(
                    label = nxT("本次流量", "Traffic"),
                    value = "↑ ${formatTrafficBytes(uploadTotalBytes)}  ↓ ${formatTrafficBytes(downloadTotalBytes)}",
                    onClick = null,
                )

                HorizontalDivider(thickness = 0.75.dp, color = ext.hairline)
            }

            ActionIngressButton(
                title = nxT("TUN 模式", "TUN Mode"),
                summary = tunSummary,
                active = tunActive,
                dotColor = ext.success,
                onClick = onOpenTunSettings,
            )

            ActionIngressButton(
                title = nxT("本地入站", "Local inbound"),
                summary = inboundSummary,
                active = protoCount > 0,
                dotColor = scheme.primary,
                onClick = onOpenInboundSettings,
            )
        }
    }
}

@Composable
private fun SessionKvRow(
    label: String,
    value: String,
    onClick: (() -> Unit)?,
) {
    val ext = NexusTheme.colors
    val scheme = MaterialTheme.colorScheme
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .then(if (onClick != null) Modifier.heightIn(min = 48.dp) else Modifier)
            .clip(RoundedCornerShape(8.dp))
            .then(if (onClick != null) Modifier.clickable(onClick = onClick) else Modifier)
            .padding(horizontal = 4.dp, vertical = 6.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(8.dp),
    ) {
        Text(
            text = label,
            style = MaterialTheme.typography.bodySmall,
            color = scheme.onSurfaceVariant,
            maxLines = 1,
        )
        Spacer(modifier = Modifier.weight(1f))
        Text(
            text = value,
            style = NexusNumericStyles.monoBadge,
            fontWeight = FontWeight.Bold,
            color = scheme.onSurface,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis,
        )
        if (onClick != null) {
            Icon(
                painter = painterResource(R.drawable.ic_chevron_right),
                contentDescription = null,
                tint = ext.muted,
                modifier = Modifier.size(14.dp),
            )
        }
    }
}

@Composable
private fun ActionIngressButton(
    title: String,
    summary: String,
    active: Boolean,
    dotColor: Color,
    onClick: () -> Unit,
) {
    val ext = NexusTheme.colors
    val scheme = MaterialTheme.colorScheme
    Surface(
        onClick = onClick,
        shape = RoundedCornerShape(10.dp),
        color = ext.wellSurface,
        border = BorderStroke(0.75.dp, ext.hairline),
        modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp),
    ) {
        Row(
            modifier = Modifier.fillMaxWidth().padding(horizontal = 12.dp, vertical = 10.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            Box(
                modifier = Modifier
                    .size(7.dp)
                    .background(if (active) dotColor else ext.muted.copy(alpha = 0.5f), CircleShape),
            )
            Text(
                text = title,
                style = MaterialTheme.typography.labelLarge,
                fontWeight = FontWeight.SemiBold,
                color = scheme.onSurface,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
                modifier = Modifier.weight(1f),
            )
            Text(
                text = summary,
                style = NexusNumericStyles.monoBadge,
                fontWeight = FontWeight.SemiBold,
                color = scheme.onSurfaceVariant,
                maxLines = 1,
            )
            Icon(
                painter = painterResource(R.drawable.ic_chevron_right),
                contentDescription = null,
                tint = ext.muted,
                modifier = Modifier.size(16.dp),
            )
        }
    }
}
