package org.nexus.android.bridge.workspace

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

/** UTF-8 byte arrays preserve supplementary characters across JNI, including in passwords. */
internal object WorkspaceNative {
    init {
        System.loadLibrary("nexus_workspace")
    }

    external fun hasTailscaleEndpoint(kdl: ByteArray): Boolean
    external fun compose(
        workspace: ByteArray, host: ByteArray, secrets: ByteArray, active: ByteArray, previous: Array<ByteArray>?,
    ): ByteArray
    external fun composeRaw(
        kdl: ByteArray, host: ByteArray, secrets: ByteArray, workspace: ByteArray?, untrusted: Boolean, overrideDns: Boolean,
    ): ByteArray
    external fun refresh(workspace: ByteArray, subscription: ByteArray, payload: ByteArray, nowMs: Long): ByteArray
    external fun importOvpn(document: ByteArray, secrets: ByteArray): ByteArray
    external fun exportShare(workspace: ByteArray, targets: Array<ByteArray>): ByteArray
    external fun importShare(workspace: ByteArray, uri: ByteArray, subscription: ByteArray): ByteArray
    external fun seal(workspace: ByteArray, passphrase: ByteArray, label: ByteArray, secrets: ByteArray): ByteArray
    external fun open(envelope: ByteArray, passphrase: ByteArray, secrets: ByteArray): ByteArray
    external fun explain(path: ByteArray, inbound: ByteArray, target: ByteArray, mode: ByteArray): ByteArray
    external fun probe(kind: ByteArray, target: ByteArray, proxy: ByteArray, timeoutMs: Int, attempts: Int): ByteArray
}

internal suspend fun <T> workspaceCall(onFailure: (String) -> T, operation: WorkspaceNative.() -> T): T =
    withContext(Dispatchers.IO) {
        try {
            WorkspaceNative.operation()
        } catch (_: LinkageError) {
            onFailure("配置组件不可用，请重新安装完整客户端")
        } catch (cancelled: kotlinx.coroutines.CancellationException) {
            throw cancelled
        } catch (err: Exception) {
            onFailure(err.message ?: "配置处理失败")
        }
    }

internal inline fun <T> String.withPassphraseBytes(block: (ByteArray) -> T): T {
    val value = encodeToByteArray()
    return try {
        block(value)
    } finally {
        value.fill(0)
    }
}
