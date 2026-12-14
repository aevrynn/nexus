package org.nexus.android.boot

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.net.VpnService
import android.os.UserManager
import kotlinx.coroutines.runBlocking
import org.nexus.android.bridge.core.CoreProcessSupervisor
import org.nexus.android.bridge.model.AndroidStoragePaths
import org.nexus.android.bridge.model.RuntimeSocketPaths
import org.nexus.android.bridge.profile.SecretFileIO
import org.nexus.android.bridge.vpn.NexusVpnService
import org.nexus.android.bridge.workspace.AndroidHostConfig
import org.nexus.android.bridge.workspace.AndroidHostConfigStore
import org.nexus.android.bridge.workspace.AndroidRunMode
import org.nexus.android.bridge.workspace.ClientDatabaseSchemaException
import org.nexus.android.bridge.workspace.NexusClientDatabase
import org.nexus.android.bridge.workspace.TelemetryStore
import org.nexus.android.bridge.workspace.WorkspaceComposer
import org.nexus.android.bridge.workspace.WorkspaceStore
import java.io.File
import java.util.UUID
import java.util.concurrent.Executors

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

    fun evaluate(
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

    fun resolveBootConfigTarget(
        composedConfigFile: File,
        composeOnDemand: () -> Boolean = { false },
    ): File? {
        if (composedConfigFile.isFile) return composedConfigFile
        if (composeOnDemand() && composedConfigFile.isFile) return composedConfigFile
        return null
    }
}

class BootReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        if (intent.action != Intent.ACTION_BOOT_COMPLETED) return
        val appContext = context.applicationContext
        val pendingResult = goAsync()
        bootExecutor.execute {
            try {
                val userManager = appContext.getSystemService(UserManager::class.java)
                val unlocked = userManager?.isUserUnlocked ?: true
                if (!unlocked) return@execute
                val storage = AndroidStoragePaths.fromContext(appContext)
                val db = NexusClientDatabase.open(appContext)
                val paths = storage.runtimeSockets()
                val hostStore = AndroidHostConfigStore(storage.hostConfigFile, db, storage.syncSecretsFile)
                val telemetryStore = TelemetryStore(db)
                var workspaceStoreRef: WorkspaceStore? = null
                var resolvedTarget: File? = null

                val decision = BootLaunchPolicy.evaluate(
                    userUnlocked = unlocked,
                    hostStore = hostStore,
                    telemetryStore = telemetryStore,
                    vpnPrepared = VpnService.prepare(appContext) == null,
                    resolveConfigReady = {
                        val wsStore = WorkspaceStore(storage.dataDir, db).also { workspaceStoreRef = it }
                        resolvedTarget = BootLaunchPolicy.resolveBootConfigTarget(
                            composedConfigFile = paths.composedConfigFile,
                            composeOnDemand = { composeWorkspaceOnBoot(appContext, paths, wsStore, hostStore) },
                        )
                        resolvedTarget?.isFile == true
                    },
                )
                val targetFile = resolvedTarget
                if (decision == BootLaunchDecision.LAUNCH && targetFile != null) {
                    val host = hostStore.load(paths)
                    val wsStore = workspaceStoreRef ?: WorkspaceStore(storage.dataDir, db)
                    val fakeIpv6 = runCatching {
                        val doc = wsStore.loadOrInit()
                        if (AndroidHostConfig.needsFakeIpv6Route(doc, host.android)) doc.dns.simple.fakeIpV6Pool else ""
                    }.getOrDefault("")
                    appContext.startForegroundService(
                        Intent(appContext, NexusVpnService::class.java)
                            .setAction(NexusVpnService.ACTION_START)
                            .putExtra(NexusVpnService.EXTRA_CONFIG_PATH, targetFile.absolutePath)
                            .putExtra(NexusVpnService.EXTRA_FAKE_IPV6_POOL, fakeIpv6),
                    )
                }
            } catch (_: ClientDatabaseSchemaException) {
                return@execute
            } finally {
                pendingResult.finish()
            }
        }
    }

    private fun composeWorkspaceOnBoot(
        context: Context,
        paths: RuntimeSocketPaths,
        workspaceStore: WorkspaceStore,
        hostStore: AndroidHostConfigStore,
    ): Boolean = runCatching {
        val doc = workspaceStore.loadOrInit()
        val composer = WorkspaceComposer(CoreProcessSupervisor(context))
        val runId = UUID.randomUUID().toString()
        paths.runtimeDir.mkdirs()
        val bootWsFile = File(paths.runtimeDir, ".boot-ws-$runId.json")
        val bootHostFile = File(paths.runtimeDir, ".boot-host-$runId.json")
        val bootOutFile = File(paths.runtimeDir, ".boot-cfg-$runId.kdl")
        try {
            hostStore.writeCoreHostFile(bootHostFile, paths)
            val activeRaw = doc.activeRawConfig()
            val res = if (activeRaw != null) {
                if (activeRaw.overrideDns) workspaceStore.writeCoreInputFile(bootWsFile, doc)
                runBlocking {
                    composer.composeRawKdlOverride(
                        rawKdlContent = activeRaw.kdl,
                        hostFile = bootHostFile,
                        secretsDir = paths.secretsDir,
                        workspaceDnsFile = if (activeRaw.overrideDns) bootWsFile else null,
                        untrusted = activeRaw.untrusted,
                        overrideDns = activeRaw.overrideDns,
                        emitKdlFile = bootOutFile,
                    )
                }
            } else {
                workspaceStore.writeCoreInputFile(bootWsFile, doc)
                runBlocking {
                    composer.composeWorkspace(
                        workspaceFile = bootWsFile,
                        hostFile = bootHostFile,
                        secretsDir = paths.secretsDir,
                        emitKdlFile = bootOutFile,
                    )
                }
            }
            if (!res.ok || !bootOutFile.isFile) return@runCatching false
            SecretFileIO.atomicWriteSecret0600(paths.composedConfigFile, bootOutFile.readText(Charsets.UTF_8))
            paths.composedConfigFile.isFile
        } finally {
            SecretFileIO.wipeAndDeleteFile(bootWsFile)
            SecretFileIO.wipeAndDeleteFile(bootHostFile)
            SecretFileIO.wipeAndDeleteFile(bootOutFile)
        }
    }.getOrDefault(false)

    companion object {
        private val bootExecutor = Executors.newSingleThreadExecutor { r ->
            Thread(r, "nexus-boot-receiver").apply { isDaemon = true }
        }
    }
}
