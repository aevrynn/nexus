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
    private val candidates = PhysicalNetworks<Network>(bestOnly = Build.VERSION.SDK_INT >= Build.VERSION_CODES.S)

    private var debounceJob: Job? = null

    private val _snapshot = MutableStateFlow<NetworkSnapshot?>(null)
    val snapshot: StateFlow<NetworkSnapshot?> = _snapshot.asStateFlow()

    val currentPhysicalNetwork: Network? get() = activeNetwork

    private val callback = object : ConnectivityManager.NetworkCallback() {
        override fun onAvailable(network: Network) {
            synchronized(lock) { if (registered.get()) candidates.available(network) }
        }

        override fun onCapabilitiesChanged(network: Network, caps: NetworkCapabilities) {
            update {
                capabilities(
                    network,
                    usable = caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN) &&
                        caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET),
                    validated = caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED),
                    metered = !caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_METERED),
                )
            }
        }

        override fun onLinkPropertiesChanged(network: Network, linkProperties: LinkProperties) {
            val next = NetworkSnapshot(
                interfaceName = linkProperties.interfaceName,
                mtu = linkProperties.mtu,
                dnsServers = linkProperties.dnsServers.mapNotNull { it.hostAddress },
                searchDomains = linkProperties.domains?.split(',', ' ')?.map { it.trim() }?.filter { it.isNotEmpty() }.orEmpty(),
                metered = true, // Combined with the capabilities of this network below.
                privateDns = PrivateDnsWarning(linkProperties.isPrivateDnsActive, linkProperties.privateDnsServerName),
            )
            update { links(network, next) }
        }

        override fun onLost(network: Network) {
            update { lost(network) }
        }
    }

    // Android 10+ supplies both callbacks after onAvailable. Reading the
    // properties synchronously inside a callback can return a different link.
    private inline fun update(change: PhysicalNetworks<Network>.() -> Unit) {
        synchronized(lock) {
            if (!registered.get()) return
            candidates.change()
            val best = candidates.best(activeNetwork)
            scheduleLocked(best?.first, best?.second)
        }
    }

    fun start() {
        synchronized(lock) {
            if (!registered.compareAndSet(false, true)) return
            val request = NetworkRequest.Builder()
                .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
                .build()
            try {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                    connectivityManager.registerBestMatchingNetworkCallback(request, callback, Handler(Looper.getMainLooper()))
                } else {
                    connectivityManager.registerNetworkCallback(request, callback)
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
            candidates.clear()
            changes.reset()
            _snapshot.value = null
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
            if (current?.isActive == true && registered.get()) onUnderlyingNetworkChanged(network, next)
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

// Android 10/11 report all physical networks. Keep the previous link on ties
// and fall back immediately if the selected network goes away. Android 12+
// already selects the best match and may replace it without sending onLost.
internal class PhysicalNetworks<T : Any>(private val bestOnly: Boolean) {
    private class Candidate {
        var links: NetworkSnapshot? = null
        var rank = -1
        var metered = true
    }
    private val entries = mutableMapOf<T, Candidate>()

    fun available(network: T) {
        if (bestOnly) entries.clear()
        entries[network] = Candidate()
    }

    fun capabilities(network: T, usable: Boolean, validated: Boolean, metered: Boolean) {
        val entry = entries[network] ?: return
        entry.rank = if (!usable) -1 else (if (validated) 2 else 0) + (if (metered) 0 else 1)
        entry.metered = metered
    }

    fun links(network: T, snapshot: NetworkSnapshot) {
        entries[network]?.links = snapshot
    }

    fun best(active: T?): Pair<T, NetworkSnapshot>? {
        var bestRank = -1
        var best: T? = null
        for ((network, entry) in entries) {
            if (entry.rank < 0 || entry.links == null) continue
            if (entry.rank > bestRank || (entry.rank == bestRank && network == active)) {
                best = network
                bestRank = entry.rank
            }
        }
        val network = best ?: return null
        val entry = entries.getValue(network)
        return network to requireNotNull(entry.links).copy(metered = entry.metered)
    }

    fun lost(network: T) { entries.remove(network) }
    fun clear() = entries.clear()
}
