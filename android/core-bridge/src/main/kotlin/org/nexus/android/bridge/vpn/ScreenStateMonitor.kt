package org.nexus.android.bridge.vpn

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.os.Build
import android.os.PowerManager
import java.io.Closeable
import java.util.concurrent.atomic.AtomicBoolean
import org.nexus.android.bridge.ignoreFailure

/** Read a fresh snapshot on each broadcast, including broadcasts delayed by Doze. */
class ScreenStateMonitor(
    private val context: Context,
    private val onPowerStateChanged: (interactive: Boolean, deviceIdle: Boolean, batterySaver: Boolean) -> Unit,
) : Closeable {
    private val powerManager = context.getSystemService(PowerManager::class.java)
    private val registered = AtomicBoolean(false)

    private fun publish() {
        if (registered.get()) {
            onPowerStateChanged(
                powerManager?.isInteractive ?: true,
                powerManager?.isDeviceIdleMode ?: false,
                powerManager?.isPowerSaveMode ?: false,
            )
        }
    }

    private val receiver = object : BroadcastReceiver() {
        override fun onReceive(ctx: Context?, intent: Intent?) = publish()
    }

    fun start() {
        if (!registered.compareAndSet(false, true)) return
        val filter = IntentFilter().apply {
            addAction(Intent.ACTION_SCREEN_OFF)
            addAction(Intent.ACTION_SCREEN_ON)
            addAction(PowerManager.ACTION_DEVICE_IDLE_MODE_CHANGED)
            addAction(PowerManager.ACTION_POWER_SAVE_MODE_CHANGED)
        }
        try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                context.registerReceiver(receiver, filter, Context.RECEIVER_NOT_EXPORTED)
            } else {
                @Suppress("UnspecifiedRegisterReceiverFlag")
                context.registerReceiver(receiver, filter)
            }
        } catch (t: Throwable) {
            registered.set(false)
            throw t
        }
        publish()
    }

    override fun close() {
        if (!registered.compareAndSet(true, false)) return
        ignoreFailure { context.unregisterReceiver(receiver) }
    }

    companion object {
        fun shouldPausePolling(
            interactive: Boolean,
            deviceIdle: Boolean,
            screenOffPauseStats: Boolean,
            dozePauseEnabled: Boolean,
            batterySaver: Boolean = false,
        ): Boolean = (!interactive && screenOffPauseStats) || ((deviceIdle || batterySaver) && dozePauseEnabled)
    }
}
