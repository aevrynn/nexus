package org.nexus.android.bridge.net

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.nexus.android.bridge.model.NetworkSnapshot
import org.nexus.android.bridge.model.PrivateDnsWarning

class PendingNetworkChangesTest {
    private val wifi = NetworkSnapshot(
        "wlan0", 1500, listOf("192.0.2.1"), emptyList(), false, PrivateDnsWarning(false, null),
    )

    @Test
    fun mtuChangeAndRollbackCancelStaleNotification() {
        val changes = PendingNetworkChanges<Int>()
        assertTrue(changes.update(1, wifi))
        changes.publish()
        assertTrue(changes.update(1, wifi.copy(mtu = 1280)))
        assertTrue(changes.pending)
        assertFalse(changes.update(1, wifi.copy(mtu = 1280)))
        assertTrue(changes.update(1, wifi))
        assertFalse(changes.pending)
    }

    @Test
    fun lossAndReplacementRespectNetworkIdentity() {
        val changes = PendingNetworkChanges<Int>()
        changes.update(1, wifi)
        changes.publish()
        assertTrue(changes.update(null, null))
        assertTrue(changes.pending)
        assertTrue(changes.update(2, wifi))
        assertTrue(changes.pending)
        changes.publish()
        assertFalse(changes.update(2, wifi))
        changes.reset()
        assertTrue(changes.update(2, wifi))
        assertTrue(changes.pending)
    }
}
