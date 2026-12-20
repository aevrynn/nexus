package org.nexus.android.ui

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import org.nexus.android.bridge.model.StorageUsageBreakdown
import androidx.compose.runtime.getValue
import androidx.compose.runtime.setValue
import androidx.compose.runtime.remember
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.launch
import org.nexus.android.ui.theme.NexusNumericStyles
import org.nexus.android.ui.theme.NexusTheme

/**
 * Settings -> Storage card:
 * - Storage size stats (`数据`, `缓存`, `日志`)
 * - Clear Cache + SAF Export / Import Backup
 */
@OptIn(ExperimentalLayoutApi::class)
@Composable
internal fun StorageSettingsCard(
    actions: WorkspaceUiActions,
    onFeedback: (String) -> Unit,
    modifier: Modifier = Modifier,
) {
    val scope = rememberCoroutineScope()
    val ext = NexusTheme.colors
    var clearing by remember { mutableStateOf(false) }
    var usage by remember { mutableStateOf<StorageUsageBreakdown?>(null) }
    LaunchedEffect(clearing) {
        if (!clearing) usage = actions.onStorageUsage()
    }
    fun size(bytes: Long?) = bytes?.let { formatTrafficBytes(it) } ?: "—"

    OpticalCard(cornerRadius = 16.dp, modifier = modifier.fillMaxWidth()) {
        Column(modifier = Modifier.padding(18.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
            Row(modifier = Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Text(nxT("存储与备份", "Storage & Backup"), style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.Bold, modifier = Modifier.weight(1f))
                StatusPill(
                    text = size(usage?.totalBytes),
                    containerColor = ext.wellSurface,
                    contentColor = MaterialTheme.colorScheme.onSurfaceVariant,
                    mono = true,
                )
            }

            Surface(
                shape = RoundedCornerShape(12.dp),
                color = ext.wellSurface,
                border = BorderStroke(0.75.dp, ext.hairline),
                modifier = Modifier.fillMaxWidth(),
            ) {
                Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    StorageUsageRow(nxT("数据", "Data"), size(usage?.dataBytes))
                    HorizontalDivider(color = ext.hairline)
                    StorageUsageRow(nxT("缓存", "Cache"), size(usage?.cacheBytes))
                    HorizontalDivider(color = ext.hairline)
                    StorageUsageRow(nxT("日志", "Logs"), size(usage?.logsBytes))
                }
            }

            FlowRow(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                verticalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                OutlinedButton(
                    enabled = !clearing,
                    onClick = {
                        clearing = true
                        scope.launch {
                            try { onFeedback(actions.onClearCache()) } finally { clearing = false }
                        }
                    },
                    shape = RoundedCornerShape(10.dp),
                    contentPadding = PaddingValues(horizontal = 14.dp, vertical = 9.dp),
                    modifier = Modifier.heightIn(min = 48.dp),
                ) { Text(if (clearing) nxT("清理中…", "Clearing…") else nxT("清理缓存", "Clear Cache")) }
                FilledTonalButton(
                    onClick = actions.onRequestExportBackup,
                    shape = RoundedCornerShape(10.dp),
                    contentPadding = PaddingValues(horizontal = 14.dp, vertical = 9.dp),
                    modifier = Modifier.heightIn(min = 48.dp),
                ) { Text(nxT("导出备份", "Export"), maxLines = 1) }
                OutlinedButton(
                    onClick = actions.onRequestImportBackup,
                    shape = RoundedCornerShape(10.dp),
                    contentPadding = PaddingValues(horizontal = 14.dp, vertical = 9.dp),
                    modifier = Modifier.heightIn(min = 48.dp),
                ) { Text(nxT("导入备份", "Import"), maxLines = 1) }
            }
        }
    }
}

@Composable
private fun StorageUsageRow(
    label: String,
    sizeText: String,
) {
    Row(
        modifier = Modifier.fillMaxWidth(),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.SpaceBetween,
    ) {
        Text(label, style = MaterialTheme.typography.bodySmall, fontWeight = FontWeight.SemiBold)
        Text(sizeText, style = NexusNumericStyles.monoBadge, color = MaterialTheme.colorScheme.onSurfaceVariant)
    }
}
