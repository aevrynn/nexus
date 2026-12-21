package org.nexus.android.bridge.ipc

import kotlinx.coroutines.runBlocking
import org.junit.Assert.*
import org.junit.Test

class ReloadOperationTest {
    private fun parse(body: String, code: Int = 200) =
        ControlToolsJsonParser.parseReloadReply(ControlReply(code in 200..299, code, body))

    @Test fun acceptedIsNotAppliedAndFailedOperationIsNotSuccess() = runBlocking {
        val accepted = parse("""{"state":"pending","operation_id":17}""", 202)
        assertFalse(accepted.ok)
        val result = awaitReload(accepted) { id ->
            assertEquals(17L, id)
            parse("""{"id":17,"action":"reload","state":"failed","reason":"reload-failed"}""")
        }
        assertFalse(result.ok)
        assertEquals("failed", result.state)
        assertEquals("reload-failed", result.detail)
    }

    @Test fun onlyMatchingOperationCanConfirmReload() = runBlocking {
        val pending = parse("id=7 state=pending restart-required=0")
        assertEquals(pending, awaitReload(pending) { parse("id=8 state=succeeded") })
        assertEquals(pending, awaitReload(pending) { parse("unknown-operation", 404) })
        val success = awaitReload(pending) { parse("id=7 action=reload state=succeeded") }
        assertTrue(success.ok)
        assertEquals(success, awaitReload(success) { error("must not poll completed operation") })
    }

    @Test fun probeWaitsForItsRoundAndHonorsCancellation() = runBlocking {
        val initial = parse("""{"operation_id":"1099511627777","state":"pending"}""", 202)
        var reads = 0
        val outcome = awaitReload(initial) { id ->
            if (++reads == 1) initial else parse("id=$id action=probe state=succeeded")
        }
        assertTrue(outcome.ok)
        assertEquals(2, reads)
        assertEquals(initial, awaitReload(initial, 10L) { kotlinx.coroutines.awaitCancellation() })
        try {
            awaitReload(initial) { throw kotlinx.coroutines.CancellationException() }
            fail("cancellation swallowed")
        } catch (_: kotlinx.coroutines.CancellationException) {
            // Cancellation belongs to the caller.
        }
    }

    @Test fun unixRestartFieldsSurviveMultilineReply() = runBlocking {
        val outcome = parse("id=7 state=failed\nreason=reload-failed\nrestart-required=1\nrestart-reasons=tun,listeners\n")
        assertTrue(outcome.restartRequired)
        assertEquals(listOf("tun", "listeners"), outcome.restartReasons)
        assertFalse(outcome.ok)
        assertEquals(outcome, awaitReload(outcome) { error("restart already known") })
    }

    @Test fun malformedSnapshotsAreDifferentFromEmptySnapshots() {
        assertNull(OutboundJsonParser.parseGroups("{}"))
        assertNull(OutboundJsonParser.parseLogs("{"))
        assertTrue(requireNotNull(OutboundJsonParser.parseGroups("""{"groups":[]}""")).isEmpty())
        assertTrue(requireNotNull(OutboundJsonParser.parseLogs("""{"entries":[]}""")).entries.isEmpty())
    }
}
