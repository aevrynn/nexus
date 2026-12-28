package org.nexus.android.bridge.dns

import java.util.concurrent.atomic.AtomicInteger
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.async
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class AndroidDnsBridgeTest {
    private val request = DnsBridgeRequest(42, 15_000, ByteArray(12))

    @Test fun synchronousAnswerWinsAndRetainsTheRequestId() = runBlocking {
        val answer = ByteArray(DnsBridgeCodec.MAX_WIRE_BYTES) { it.toByte() }
        val cancelled = AtomicInteger()
        val response = awaitDnsReply(request, { cancelled.incrementAndGet() }) { complete ->
            complete(answer, 0)
            complete(null, 7)
        }
        assertEquals(request.requestId, response.requestId)
        assertEquals(DnsBridgeCodec.STATUS_OK, response.status)
        assertArrayEquals(answer, response.wireAnswer)
        assertEquals(0, cancelled.get())
    }

    @Test fun resolverErrorsAndOversizedRepliesKeepTheWireContract() = runBlocking {
        val failed = awaitDnsReply(request, {}) { it(null, 11) }
        assertEquals(request.requestId, failed.requestId)
        assertEquals(DnsBridgeCodec.STATUS_DNS_ERROR, failed.status)
        assertEquals(11, failed.errorCode)
        assertTrue(failed.wireAnswer.isEmpty())
        val large = awaitDnsReply(request, {}) { it(ByteArray(DnsBridgeCodec.MAX_WIRE_BYTES + 1), 0) }
        assertEquals(DnsBridgeCodec.STATUS_DNS_ERROR, large.status)
        assertTrue(large.wireAnswer.isEmpty())
        val rejected = awaitDnsReply(request, {}) { throw IllegalArgumentException("query rejected") }
        assertEquals(DnsBridgeCodec.STATUS_DNS_ERROR, rejected.status)
    }

    @Test fun pendingQuerySuspendsAndShutdownCancelsItOnce() = runBlocking {
        val cancelled = AtomicInteger()
        lateinit var pending: (ByteArray?, Int) -> Unit
        val job = async(start = CoroutineStart.UNDISPATCHED) {
            awaitDnsReply(request, { cancelled.incrementAndGet() }) { pending = it }
        }
        assertFalse(job.isCompleted)
        val another = awaitDnsReply(request.copy(requestId = 43), {}) { it(byteArrayOf(1), 0) }
        assertEquals(43, another.requestId)
        job.cancelAndJoin()
        pending(byteArrayOf(2), 0)
        pending(null, 9)
        assertTrue(job.isCancelled)
        assertEquals(1, cancelled.get())
    }

    @Test fun timeoutIgnoresAnAnswerFromTheCancellationHandler() = runBlocking {
        val cancelled = AtomicInteger()
        lateinit var pending: (ByteArray?, Int) -> Unit
        val response = awaitDnsReply(request.copy(timeoutMs = 20), {
            cancelled.incrementAndGet()
            pending(byteArrayOf(1), 0)
        }) { pending = it }
        pending(null, 7)
        assertEquals(1, cancelled.get())
        assertEquals(request.requestId, response.requestId)
        assertEquals(DnsBridgeCodec.STATUS_TIMEOUT, response.status)
        assertTrue(response.wireAnswer.isEmpty())
    }
}
