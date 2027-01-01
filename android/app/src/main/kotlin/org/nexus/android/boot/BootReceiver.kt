package org.nexus.android.boot

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.net.VpnService
import android.os.UserManager
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withTimeoutOrNull
import org.nexus.android.bridge.core.CoreProcessSupervisor
import org.nexus.android.bridge.ipc.NexusControlClient
import org.nexus.android.bridge.model.AndroidStoragePaths
import org.nexus.android.bridge.vpn.NexusVpnService
import org.nexus.android.bridge.workspace.AndroidHostConfig
import org.nexus.android.bridge.workspace.AndroidHostConfigStore
import org.nexus.android.bridge.workspace.AndroidRunMode
import org.nexus.android.bridge.workspace.NexusClientDatabase
import org.nexus.android.bridge.workspace.TelemetryStore
import org.nexus.android.ui.WorkspaceCoordinator
import java.io.File

enum class BootLaunchDecision {
    LAUNCH,
    SKIP_USER_LOCKED,
    SKIP_DISABLED,
    ABORT_CRASH_LOOP,
    SKIP_VPN_NOT_PREPARED,
    SKIP_NO_CONFIG,
}

object BootLaunchPolicy {
    fun evaluate(
        userUnlocked: Boolean,
        hostStore: AndroidHostConfigStore,
        telemetryStore: TelemetryStore,
        vpnPrepared: Boolean,
        configReady: Boolean,
    ): BootLaunchDecision = evaluate(
        userUnlocked = userUnlocked,
        hostStore = hostStore,
        telemetryStore = telemetryStore,
        vpnPrepared = vpnPrepared,
        resolveConfigReady = { configReady },
    )

    inline fun evaluate(
        userUnlocked: Boolean,
        hostStore: AndroidHostConfigStore,
        telemetryStore: TelemetryStore,
        vpnPrepared: Boolean,
        resolveConfigReady: () -> Boolean,
    ): BootLaunchDecision {
        if (!userUnlocked) return BootLaunchDecision.SKIP_USER_LOCKED
        val host = hostStore.load()
        if (!host.android.autoStartOnBoot) return BootLaunchDecision.SKIP_DISABLED
        if (telemetryStore.hasUnreadUnexpectedCrash()) {
            hostStore.save(host.copy(android = host.android.copy(autoStartOnBoot = false)))
            telemetryStore.clearUnexpectedCrash()
            return BootLaunchDecision.ABORT_CRASH_LOOP
        }
        if (host.android.runMode == AndroidRunMode.VPN && !vpnPrepared) {
            return BootLaunchDecision.SKIP_VPN_NOT_PREPARED
        }
        if (!resolveConfigReady()) return BootLaunchDecision.SKIP_NO_CONFIG
        return BootLaunchDecision.LAUNCH
    }

    inline fun resolveBootConfigTarget(
        composedConfigFile: File,
        composeOnDemand: () -> Boolean,
    ): File? {
        if (composeOnDemand() && composedConfigFile.isFile) return composedConfigFile
        return null
    }
}

class BootReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        if (intent.action != Intent.ACTION_BOOT_COMPLETED) return
        val appContext = context.applicationContext
        val pendingResult = goAsync()
        backgroundStarts.launch {
            try {
                withTimeoutOrNull(8_000L) { startFromWorkspace(appContext, boot = true) }
            } catch (cancelled: CancellationException) {
                throw cancelled
            } catch (failure: Exception) {
                android.util.Log.w("NexusBoot", "Start skipped: ${failure.javaClass.simpleName}")
            } finally {
                pendingResult.finish()
            }
        }
    }
}

internal val backgroundStarts = CoroutineScope(SupervisorJob() + Dispatchers.IO)

private val startMutex = Mutex()

internal suspend fun startFromWorkspace(context: Context, boot: Boolean): Boolean = startMutex.withLock {
    if (NexusVpnService.runningState.value) return true
    if (context.getSystemService(UserManager::class.java)?.isUserUnlocked != true) return false
    val storage = AndroidStoragePaths.fromContext(context)
    val db = NexusClientDatabase.open(context)
    val paths = storage.runtimeSockets()
    val coordinator = WorkspaceCoordinator(storage.dataDir, paths, db, CoreProcessSupervisor(context),
        NexusControlClient(paths.controlSocket.absolutePath), storage)
    val host = coordinator.hostStore.load(paths)
    val prepared = host.android.runMode != AndroidRunMode.VPN || VpnService.prepare(context) == null
    // Host options, imported secrets and workspace selection can change independently.
    val target = paths.composedConfigFile
    suspend fun ready() = BootLaunchPolicy.resolveBootConfigTarget(target) {
        coordinator.composeForLaunch().ok
    } != null
    if (boot) {
        val decision = BootLaunchPolicy.evaluate(true, coordinator.hostStore, coordinator.telemetryStore, prepared) { ready() }
        if (decision != BootLaunchDecision.LAUNCH) return false
    } else if (!prepared || !ready()) return false
    val doc = coordinator.workspaceStore.loadOrInit()
    val pool = if (AndroidHostConfig.needsFakeIpv6Route(doc, host.android)) doc.dns.simple.fakeIpV6Pool else ""
    if (!boot) coordinator.telemetryStore.clearUnexpectedCrash()
    context.startForegroundService(
        Intent(context, NexusVpnService::class.java).setAction(NexusVpnService.ACTION_START)
            .putExtra(NexusVpnService.EXTRA_CONFIG_PATH, target.absolutePath)
            .putExtra(NexusVpnService.EXTRA_TAILSCALE_ROUTES, coordinator.lastCompose.needsTailscaleRoutes)
            .putExtra(NexusVpnService.EXTRA_FAKE_IPV6_POOL, pool),
    )
    return true
}
