package org.nexus.android.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.selection.selectable
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.RadioButton
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.launch
import org.nexus.android.bridge.ipc.OutboundGroupSnapshot

@OptIn(ExperimentalMaterial3Api::class)
@Composable
internal fun QuickOutboundSheet(
    group: OutboundGroupSnapshot,
    onSelect: suspend (String, String) -> Boolean,
    onManage: () -> Unit,
    onDismiss: () -> Unit,
) {
    val scope = rememberCoroutineScope()
    var busy by remember { mutableStateOf(false) }
    var failed by remember { mutableStateOf(false) }
    ModalBottomSheet(onDismissRequest = onDismiss) {
        Row(
            Modifier.fillMaxWidth().padding(horizontal = 20.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Text(nxT("选择出站", "Select outbound"), Modifier.weight(1f), style = MaterialTheme.typography.titleLarge)
            TextButton(onClick = onManage, enabled = !busy) { Text(nxT("管理出站", "Manage")) }
        }
        if (failed) Text(nxT("切换失败，请重试", "Switch failed. Try again."), Modifier.padding(20.dp), color = MaterialTheme.colorScheme.error)
        val selected = group.members.firstOrNull { it.selected }?.name ?: group.active
        LazyColumn(Modifier.fillMaxWidth().heightIn(max = 480.dp)) {
            items(group.members, key = { it.name }) { member ->
                val current = member.name == selected
                Row(
                    Modifier.fillMaxWidth().selectable(current, enabled = !busy, role = Role.RadioButton) {
                        if (current) onDismiss()
                        else if (!busy) {
                            busy = true
                            scope.launch {
                                try {
                                    failed = !onSelect(group.tag, member.name)
                                    if (!failed) onDismiss()
                                } finally { busy = false }
                            }
                        }
                    }.heightIn(min = 56.dp).padding(horizontal = 20.dp, vertical = 8.dp),
                    horizontalArrangement = Arrangement.spacedBy(12.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    RadioButton(current, onClick = null, enabled = !busy)
                    Text(member.label, Modifier.weight(1f), maxLines = 2, overflow = TextOverflow.Ellipsis)
                    if (member.breakerOpen) Text(nxT("暂不可用", "Unavailable"), color = MaterialTheme.colorScheme.error)
                    else LatencyReadoutText(member.latencyMs, member.state)
                }
            }
        }
    }
}
