package org.nexus.android.ui

import android.net.Uri
import android.provider.OpenableColumns
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.SheetValue
import androidx.compose.material3.rememberBottomSheetState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.retain.retain
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.nexus.android.R
import org.nexus.android.bridge.profile.SecretFileIO
import org.nexus.android.ui.theme.NexusTheme
import java.io.InputStream

/**
 * OpenVPN `.ovpn` profile importer sheet (delegates to Core `convert-config --from ovpn`).
 * Supports picking a `.ovpn` file via SAF or pasting raw `.ovpn` text.
 */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
internal fun OvpnImportSheet(
    onImportOvpn: suspend (content: String, nameHint: String) -> WorkspaceSaveResult,
    onFeedback: (String) -> Unit,
    onDismiss: () -> Unit,
) {
    val context = LocalContext.current
    val english = LocalNexusLang.current
    val scope = rememberCoroutineScope()
    val ext = NexusTheme.colors
    val sheetState = rememberBottomSheetState(initialValue = SheetValue.Hidden, enabledValues = setOf(SheetValue.Hidden, SheetValue.Expanded))

    var nameHint by retain { mutableStateOf("") }
    var rawText by retain { mutableStateOf("") }
    var errorMsg by remember { mutableStateOf("") }
    var loadingFile by remember { mutableStateOf(false) }
    var importing by remember { mutableStateOf(false) }

    val filePicker = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri: Uri? ->
        if (uri == null || loadingFile || importing) return@rememberLauncherForActivityResult
        loadingFile = true
        errorMsg = ""
        scope.launch {
            val result = withContext(Dispatchers.IO) {
                runCatching {
                    val (displayName, reportedSize) = queryFileMeta(context, uri)
                    if (reportedSize > MAX_OVPN_IMPORT_BYTES.toLong()) {
                        throw IllegalArgumentException(if (english) "File exceeds 1 MiB" else "文件超过 1 MiB")
                    }
                    val stream = context.contentResolver.openInputStream(uri)
                        ?: throw IllegalStateException(if (english) "Could not open the file" else "无法打开文件")
                    val content = stream.use { readBoundedOvpnText(it, MAX_OVPN_IMPORT_BYTES) }
                    content to displayName.substringBeforeLast('.')
                }
            }
            loadingFile = false
            result.onSuccess { (content, displayName) ->
                if (content.isBlank()) {
                    errorMsg = if (english) "The file is empty" else "文件内容为空"
                } else {
                    rawText = content
                    if (nameHint.isBlank() && displayName.isNotBlank()) nameHint = displayName
                    errorMsg = ""
                }
            }.onFailure { err ->
                val reason = err.message ?: err.javaClass.simpleName
                errorMsg = if (english) "Could not read the file: $reason" else "读取失败: $reason"
            }
        }
    }

    ModalBottomSheet(
        onDismissRequest = { if (!importing && !loadingFile) onDismiss() },
        sheetState = sheetState,
        shape = RoundedCornerShape(topStart = 20.dp, topEnd = 20.dp),
        containerColor = MaterialTheme.colorScheme.surfaceContainerLow,
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .imePadding()
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 18.dp)
                .padding(bottom = 24.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            Row(modifier = Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                Text(
                    text = nxT("导入 OpenVPN (.ovpn)", "Import OpenVPN (.ovpn)"),
                    style = MaterialTheme.typography.titleMedium,
                    fontWeight = FontWeight.Bold,
                    modifier = Modifier.weight(1f),
                )
                IconButton(enabled = !importing && !loadingFile, onClick = onDismiss) {
                    Icon(painterResource(R.drawable.ic_close), nxT("关闭", "Close"), Modifier.size(20.dp))
                }
            }

            OutlinedButton(
                enabled = !importing && !loadingFile,
                shape = RoundedCornerShape(8.dp),
                modifier = Modifier.fillMaxWidth(),
                onClick = { filePicker.launch(arrayOf("*/*")) },
            ) {
                Text(if (loadingFile) nxT("读取中…", "Reading…") else nxT("选择 .ovpn 文件", "Choose an .ovpn file"), fontWeight = FontWeight.SemiBold)
            }

            OutlinedTextField(
                enabled = !importing && !loadingFile,
                value = nameHint,
                onValueChange = { nameHint = it },
                label = { Text(nxT("出站名称 (可选)", "Outbound name (optional)")) },
                placeholder = { Text(nxT("例如 Office", "e.g. Office")) },
                shape = RoundedCornerShape(8.dp),
                singleLine = true,
                modifier = Modifier.fillMaxWidth(),
            )

            OutlinedTextField(
                enabled = !importing && !loadingFile,
                value = rawText,
                onValueChange = { rawText = it; errorMsg = "" },
                label = { Text(nxT(".ovpn 配置内容", ".ovpn configuration")) },
                placeholder = { Text("client\ndev tun\nproto udp\nremote example.com 1194") },
                shape = RoundedCornerShape(8.dp),
                minLines = 6,
                maxLines = 12,
                modifier = Modifier.fillMaxWidth(),
            )

            if (errorMsg.isNotEmpty()) {
                Surface(shape = RoundedCornerShape(8.dp), color = ext.dangerContainer, modifier = Modifier.fillMaxWidth()) {
                    Text(errorMsg, style = MaterialTheme.typography.bodySmall, color = ext.danger, modifier = Modifier.padding(10.dp))
                }
            }

            Button(
                enabled = !importing && !loadingFile && rawText.isNotBlank(),
                shape = RoundedCornerShape(10.dp),
                modifier = Modifier.fillMaxWidth().heightIn(min = 50.dp),
                onClick = {
                    if (importing || loadingFile) return@Button
                    importing = true
                    errorMsg = ""
                    scope.launch {
                        try {
                            val result = onImportOvpn(rawText, nameHint.trim())
                            if (result.saved) {
                                onFeedback(result.message)
                                onDismiss()
                            } else {
                                errorMsg = result.message
                            }
                        } finally {
                            importing = false
                        }
                    }
                },
            ) {
                Text(if (importing) nxT("正在转换…", "Converting…") else nxT("转换并导入", "Convert and import"), fontWeight = FontWeight.Bold)
            }
        }
    }
}

internal fun readBoundedOvpnText(input: InputStream, maxBytes: Int = MAX_OVPN_IMPORT_BYTES): String =
    SecretFileIO.readBoundedBytes(input, maxBytes).toString(Charsets.UTF_8)

private fun queryFileMeta(context: android.content.Context, uri: Uri): Pair<String, Long> =
    runCatching {
        context.contentResolver.query(
            uri,
            arrayOf(OpenableColumns.DISPLAY_NAME, OpenableColumns.SIZE),
            null,
            null,
            null,
        )?.use { c ->
            if (c.moveToFirst()) {
                val name = if (!c.isNull(0)) c.getString(0).orEmpty() else ""
                val size = if (!c.isNull(1)) c.getLong(1) else -1L
                name to size
            } else "" to -1L
        } ?: ("" to -1L)
    }.getOrDefault("" to -1L)
