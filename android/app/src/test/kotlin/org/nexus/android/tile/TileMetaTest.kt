package org.nexus.android.tile

import kotlinx.coroutines.CancellationException
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test
import org.nexus.android.bridge.workspace.NexusClientDatabase

class TileMetaTest {
    @Test fun lockedUserNeverTouchesStorage() {
        var opened = false
        val meta = readTileMeta(false) { opened = true; error("must not open") }
        assertEquals(false, opened)
        assertEquals(TileDiskMeta(), meta)
    }

    @Test fun listeningDoesNotPopulateEmptyStorage() {
        NexusClientDatabase.inMemory().use { db ->
            assertEquals(TileDiskMeta(), readTileMeta(true) { db })
            assertNull(db.loadWorkspace())
        }
    }

    @Test fun unavailableStorageFallsBackToDashboard() {
        assertEquals(TileDiskMeta(), readTileMeta(true) { error("not ready") })
    }

    @Test(expected = CancellationException::class)
    fun listenerCancellationPropagates() {
        readTileMeta(true) { throw CancellationException() }
    }
}
