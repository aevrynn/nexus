package org.nexus.android.bridge.dns

import android.content.Context
import android.net.DnsResolver
import android.net.LocalSocket
import android.net.Network
import android.os.Build
import android.os.CancellationSignal
import android.os.Looper
import android.os.Process
import java.io.Closeable
import java.io.DataInputStream
import java.io.DataOutputStream
import java.io.EOFException
import java.io.File
import java.io.IOException
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.Executor
import java.util.concurrent.atomic.AtomicBoolean
import kotlin.coroutines.resume
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlinx.coroutines.withTimeoutOrNull
import org.nexus.android.bridge.ignoreFailure
import org.nexus.android.bridge.uds.UdsServerSocket

data class DnsBridgeRequest(
    val requestId: Int,
    val timeoutMs: Int,
    val wireQuery: ByteArray,
)

data class DnsBridgeResponse(
    val requestId: Int,
    val status: Byte,
    val errorCode: Int,
    val wireAnswer: ByteArray,
)

object DnsBridgeCodec {
    const val STATUS_OK: Byte = 0
    const val STATUS_NO_NETWORK: Byte = 1
    const val STATUS_TIMEOUT: Byte = 2
    const val STATUS_DNS_ERROR: Byte = 3
    const val MAX_WIRE_BYTES = 4096

    fun readRequest(input: DataInputStream): DnsBridgeRequest? {
        val header = ByteArray(10)
        try {
            input.readFully(header)
        } catch (_: EOFException) {
            return null
        }
        val buf = ByteBuffer.wrap(header).order(ByteOrder.BIG_ENDIAN)
        val reqId = buf.int
        val timeoutMs = buf.int.coerceIn(200, 15_000)
        val len = buf.short.toInt() and 0xFFFF
        require(len in 12..MAX_WIRE_BYTES) { "Invalid DNS wire query length: $len" }
        val wire = ByteArray(len)
        input.readFully(wire)
        return DnsBridgeRequest(reqId, timeoutMs, wire)
    }

    fun writeResponse(output: DataOutputStream, response: DnsBridgeResponse) {
        val header = ByteBuffer.allocate(11).order(ByteOrder.BIG_ENDIAN)
            .putInt(response.requestId)
            .put(response.status)
            .putInt(response.errorCode)
            .putShort(response.wireAnswer.size.toShort())
            .array()
        output.write(header)
        if (response.wireAnswer.isNotEmpty()) {
            output.write(response.wireAnswer)
        }
        output.flush()
    }
}

// A resolver can complete synchronously or race a timeout or service shutdown.
internal suspend fun awaitDnsReply(
    request: DnsBridgeRequest,
    cancel: () -> Unit,
    query: (complete: (ByteArray?, Int) -> Unit) -> Unit,
): DnsBridgeResponse = withTimeoutOrNull(request.timeoutMs.toLong()) {
    suspendCancellableCoroutine<DnsBridgeResponse> { continuation ->
        val finished = AtomicBoolean(false)
        continuation.invokeOnCancellation {
            if (finished.compareAndSet(false, true)) ignoreFailure(cancel)
        }
        if (!continuation.isActive) return@suspendCancellableCoroutine
        fun complete(answer: ByteArray?, error: Int) {
            if (!finished.compareAndSet(false, true)) return
            val response = if (answer != null && answer.size <= DnsBridgeCodec.MAX_WIRE_BYTES) {
                DnsBridgeResponse(request.requestId, DnsBridgeCodec.STATUS_OK, 0, answer)
            } else {
                DnsBridgeResponse(request.requestId, DnsBridgeCodec.STATUS_DNS_ERROR, error, ByteArray(0))
            }
            continuation.resume(response)
        }
        try {
            query(::complete)
        } catch (cancelled: CancellationException) {
            continuation.cancel(cancelled)
        } catch (_: Exception) {
            complete(null, 0)
        }
    }
} ?: DnsBridgeResponse(request.requestId, DnsBridgeCodec.STATUS_TIMEOUT, 0, ByteArray(0))

/**
 * Bridges Nexus `local` DNS queries to Android's native DnsResolver.rawQuery(underlyingNetwork, ...).
 * Preserves Captive Portal resolution, enterprise search domains, DNS64/NAT64, and full RR types
 * (A/AAAA/HTTPS/SVCB/TXT/SRV) while staying strictly pinned to the non-VPN physical network.
 */
class AndroidDnsBridge(
    private val socketFile: File,
    private val context: Context? = null,
    private val physicalNetworkProvider: () -> Network?,
) : Closeable {
    private class Session(val server: UdsServerSocket) {
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
        val active = ConcurrentHashMap.newKeySet<LocalSocket>()
        val queue = Channel<LocalSocket>(MAX_QUEUED_CLIENTS, onUndeliveredElement = { sock ->
            ignoreFailure { sock.close() }
        })
    }

    private var session: Session? = null
    private val directExecutor = Executor { it.run() }
    private val dnsResolver: DnsResolver by lazy {
        if (Build.VERSION.SDK_INT >= 37 && context != null) {
            DnsResolver(context.applicationContext, Looper.getMainLooper())
        } else {
            @Suppress("DEPRECATION")
            DnsResolver.getInstance()
        }
    }

    @Synchronized
    fun start() {
        if (session != null) return
        val expectedUid = Process.myUid()
        val current = Session(UdsServerSocket.bind(socketFile))
        session = current
        repeat(MAX_WORKERS) {
            current.scope.launch {
                for (client in current.queue) {
                    current.active.add(client)
                    try {
                        ignoreFailure { client.use { handleClient(it, expectedUid) } }
                    } finally {
                        current.active.remove(client)
                    }
                }
            }
        }
        current.scope.launch {
            while (isActive) {
                val client = try {
                    current.server.accept()
                } catch (_: IOException) {
                    if (!isActive) break
                    continue
                }
                if (current.queue.trySend(client).isFailure) ignoreFailure { client.close() }
            }
        }
    }

    private suspend fun handleClient(sock: LocalSocket, expectedUid: Int) {
        val jobContext = currentCoroutineContext()
        jobContext.ensureActive()
        sock.soTimeout = CLIENT_SO_TIMEOUT_MS
        if (sock.peerCredentials.uid != expectedUid) return
        val input = DataInputStream(sock.inputStream)
        val output = DataOutputStream(sock.outputStream)
        while (jobContext.isActive) {
            val req = DnsBridgeCodec.readRequest(input) ?: break
            val resp = resolveRaw(req)
            jobContext.ensureActive()
            DnsBridgeCodec.writeResponse(output, resp)
        }
    }

    private suspend fun resolveRaw(req: DnsBridgeRequest): DnsBridgeResponse {
        val network = physicalNetworkProvider()
            ?: return DnsBridgeResponse(req.requestId, DnsBridgeCodec.STATUS_NO_NETWORK, 0, ByteArray(0))
        val signal = CancellationSignal()
        return awaitDnsReply(req, signal::cancel) { complete ->
            dnsResolver.rawQuery(
                network, req.wireQuery, DnsResolver.FLAG_EMPTY, directExecutor, signal,
                object : DnsResolver.Callback<ByteArray> {
                    override fun onAnswer(answer: ByteArray, rcode: Int) = complete(answer, 0)
                    override fun onError(error: DnsResolver.DnsException) = complete(null, error.code)
                },
            )
        }
    }

    @Synchronized
    override fun close() {
        val current = session ?: return
        session = null
        current.scope.cancel()
        current.queue.cancel()
        ignoreFailure { current.server.close() }
        for (client in current.active) ignoreFailure { client.close() }
    }

    companion object {
        private const val MAX_WORKERS = 16
        private const val MAX_QUEUED_CLIENTS = 64
        private const val CLIENT_SO_TIMEOUT_MS = 30_000
    }
}
