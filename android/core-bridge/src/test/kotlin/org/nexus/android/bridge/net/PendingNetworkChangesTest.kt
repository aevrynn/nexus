package org.nexus.android.bridge.net

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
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
    fun losingWifiSelectsCellularWithoutWaitingForAnotherCallback() {
        val networks = PhysicalNetworks<Int>(bestOnly = false)
        val mobile = wifi.copy(interfaceName = "cell0", metered = true)
        networks.available(1)
        networks.links(1, mobile)
        assertNull(networks.best(null))
        networks.capabilities(1, true, true, true)
        networks.available(2)
        networks.capabilities(2, true, false, false)
        networks.links(2, wifi)
        assertEquals(1 to mobile, networks.best(1))
        networks.capabilities(2, true, true, false)
        assertEquals(2 to wifi, networks.best(1))
        networks.lost(2)
        networks.links(2, wifi)
        assertEquals(1 to mobile, networks.best(2))
        networks.capabilities(1, false, true, true)
        assertNull(networks.best(1))
    }

    @Test
    fun systemSelectedReplacementDropsObsoleteCandidates() {
        val networks = PhysicalNetworks<Int>(bestOnly = true)
        for (id in 1..2) {
            networks.available(id)
            networks.capabilities(id, true, true, false)
            networks.links(id, wifi)
        }
        networks.lost(2)
        networks.links(1, wifi)
        assertNull(networks.best(2))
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
