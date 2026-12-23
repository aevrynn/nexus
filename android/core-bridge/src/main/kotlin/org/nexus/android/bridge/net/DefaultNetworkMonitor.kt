package org.nexus.android.bridge.net

import android.content.Context
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.os.Build
import android.os.Handler
import android.os.Looper
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch
import org.nexus.android.bridge.model.NetworkSnapshot
import org.nexus.android.bridge.model.PrivateDnsWarning
import java.util.concurrent.atomic.AtomicBoolean
import org.nexus.android.bridge.ignoreFailure

/**
 * Monitors the active non-VPN physical default network (Wi-Fi / Cellular / Ethernet)
 * and publishes debounced, deduplicated NetworkSnapshots + underlying Network handles
 * without requiring root or location permission.
 */
class DefaultNetworkMonitor(
    context: Context,
    private val scope: CoroutineScope,
    private val onUnderlyingNetworkChanged: (Network?, NetworkSnapshot?) -> Unit,
) {
    private val connectivityManager =
        context.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
    private val lock = Any()
    private val registered = AtomicBoolean(false)

    @Volatile
    private var activeNetwork: Network? = null

    private val changes = PendingNetworkChanges<Network>()

    private var debounceJob: Job? = null

    private val _snapshot = MutableStateFlow<NetworkSnapshot?>(null)
    val snapshot: StateFlow<NetworkSnapshot?> = _snapshot.asStateFlow()

    val currentPhysicalNetwork: Network? get() = activeNetwork

    private val callback = object : ConnectivityManager.NetworkCallback() {
        override fun onAvailable(network: Network) {
            scheduleRefresh(network)
        }

        override fun onCapabilitiesChanged(network: Network, caps: NetworkCapabilities) {
            if (!caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)) return
            scheduleRefresh(network, caps)
        }

        override fun onLinkPropertiesChanged(network: Network, linkProperties: LinkProperties) {
            scheduleRefresh(network, linkProperties = linkProperties)
        }

        override fun onLost(network: Network) {
            synchronized(lock) {
                if (activeNetwork == network) {
                    scheduleLocked(null, null)
                }
            }
        }
    }

    fun start() {
        synchronized(lock) {
            if (!registered.compareAndSet(false, true)) return
            val request = NetworkRequest.Builder()
                .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
                .build()
            val handler = Handler(Looper.getMainLooper())
            try {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                    connectivityManager.registerBestMatchingNetworkCallback(request, callback, handler)
                } else {
                    connectivityManager.registerNetworkCallback(request, callback, handler)
                }
            } catch (t: Throwable) {
                registered.set(false)
                throw t
            }
        }
    }

    fun stop() {
        synchronized(lock) {
            if (!registered.compareAndSet(true, false)) return
            debounceJob?.cancel()
            debounceJob = null
            ignoreFailure { connectivityManager.unregisterNetworkCallback(callback) }
            activeNetwork = null
            changes.reset()
            _snapshot.value = null
        }
    }

    private fun scheduleRefresh(
        network: Network,
        knownCaps: NetworkCapabilities? = null,
        linkProperties: LinkProperties? = null,
    ) {
        if (!registered.get()) return
        val caps = knownCaps ?: connectivityManager.getNetworkCapabilities(network) ?: return
        if (!caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN) ||
            !caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
        ) {
            return
        }
        val lp = linkProperties ?: connectivityManager.getLinkProperties(network) ?: return
        val next = NetworkSnapshot(
            interfaceName = lp.interfaceName,
            mtu = lp.mtu,
            dnsServers = lp.dnsServers.mapNotNull { it.hostAddress },
            searchDomains = lp.domains
                ?.split(',', ' ')
                ?.map { it.trim() }
                ?.filter { it.isNotEmpty() }
                ?: emptyList(),
            metered = !caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_METERED),
            privateDns = PrivateDnsWarning(
                active = lp.isPrivateDnsActive,
                strictHostname = lp.privateDnsServerName,
            ),
        )

        synchronized(lock) {
            if (!registered.get()) return
            scheduleLocked(network, next)
        }
    }

    private fun scheduleLocked(network: Network?, next: NetworkSnapshot?) {
        if (!registered.get() || !changes.update(network, next)) return
        activeNetwork = network
        debounceJob?.cancel()
        debounceJob = null
        if (!changes.pending) return

        val job = scope.launch {
            delay(DEBOUNCE_MS)
            val current = coroutineContext[Job]
            synchronized(lock) {
                if (!registered.get() || debounceJob !== current) return@launch
                debounceJob = null
                changes.publish()
                _snapshot.value = next
            }
            onUnderlyingNetworkChanged(network, next)
        }
        debounceJob = job
    }

    companion object {
        private const val DEBOUNCE_MS = 180L
    }
}

// Compare with the latest observation before deciding whether to cancel a
// pending notification. A -> B -> A must invalidate B even if A was published.
internal class PendingNetworkChanges<T> {
    private var observed: Pair<T?, NetworkSnapshot?>? = null
    private var published: Pair<T?, NetworkSnapshot?>? = null
    val pending: Boolean get() = observed != published

    fun update(network: T?, snapshot: NetworkSnapshot?): Boolean {
        if (observed?.first == network && observed?.second == snapshot) return false
        observed = if (network == null) null else network to snapshot
        return true
    }

    fun publish() { published = observed }

    fun reset() {
        observed = null
        published = null
    }
}
