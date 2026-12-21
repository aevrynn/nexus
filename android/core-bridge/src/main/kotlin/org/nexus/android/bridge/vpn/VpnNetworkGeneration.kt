package org.nexus.android.bridge.vpn

import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.updateAndGet

object VpnNetworkGeneration {
    private val generation = MutableStateFlow(0L)
    val current: StateFlow<Long> = generation

    internal fun advance(): Long = generation.updateAndGet { it + 1 }
}
