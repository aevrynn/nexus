package org.nexus.android.ui

import android.database.sqlite.SQLiteException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import org.nexus.android.bridge.workspace.ClientDatabaseSchemaException
import org.nexus.android.bridge.workspace.CorruptDatabaseSchemaException
import org.nexus.android.bridge.workspace.UnsupportedDatabaseVersionException

internal fun formatClientDbSchemaError(err: ClientDatabaseSchemaException): String = when (err) {
    is UnsupportedDatabaseVersionException ->
        "数据库版本不兼容 (v${err.actualVersion}，需 v${err.expectedVersion})"
    is CorruptDatabaseSchemaException ->
        "数据库结构损坏"
    else ->
        err.message?.take(64)?.ifBlank { "数据库异常" } ?: "数据库异常"
}

internal fun formatStorageException(err: Throwable): String = when (err) {
    is ClientDatabaseSchemaException -> formatClientDbSchemaError(err)
    is SQLiteException -> {
        val msg = err.message.orEmpty()
        if (msg.contains("no such column", ignoreCase = true) ||
            msg.contains("no such table", ignoreCase = true) ||
            msg.contains("malformed", ignoreCase = true) ||
            msg.contains("not a database", ignoreCase = true)
        ) {
            "数据库结构损坏"
        } else {
            "数据库读写异常"
        }
    }
    else -> err.message?.take(64)?.ifBlank { "数据库异常" } ?: "数据库异常"
}

internal fun WorkspaceCoordinator.recordStorageError(err: Throwable): String {
    val reason = formatStorageException(err)
    storageBlockReason = reason
    return reason
}

internal fun WorkspaceCoordinator.blockedState(): WorkspaceUiState = WorkspaceUiState(
    storageError = storageBlockReason,
)

internal suspend fun <T> WorkspaceCoordinator.withWorkspaceLock(
    block: () -> T,
): T = withContext(Dispatchers.IO) {
    workspaceMutex.withLock { block() }
}

internal suspend fun WorkspaceCoordinator.guardWorkspaceMutation(
    block: suspend () -> Pair<WorkspaceUiState, String>,
): Pair<WorkspaceUiState, String> {
    if (isStorageBlocked) return blockedState() to "存储已锁定 · $storageBlockReason"
    return try {
        block()
    } catch (err: ClientDatabaseSchemaException) {
        val reason = recordStorageError(err)
        blockedState() to "存储已锁定 · $reason"
    } catch (err: SQLiteException) {
        val reason = recordStorageError(err)
        blockedState() to "存储已锁定 · $reason"
    }
}

internal suspend fun WorkspaceCoordinator.guardWorkspaceState(
    block: suspend () -> WorkspaceUiState,
): WorkspaceUiState {
    if (isStorageBlocked) return blockedState()
    return try {
        block()
    } catch (err: ClientDatabaseSchemaException) {
        recordStorageError(err)
        blockedState()
    } catch (err: SQLiteException) {
        recordStorageError(err)
        blockedState()
    }
}

internal inline fun <T> WorkspaceCoordinator.runStorageGuarded(
    onBlocked: (String) -> T,
    block: () -> T,
): T = try {
    block()
} catch (err: ClientDatabaseSchemaException) {
    onBlocked(recordStorageError(err))
} catch (err: SQLiteException) {
    onBlocked(recordStorageError(err))
}
