package org.nexus.android.bridge.workspace

import java.net.URLDecoder
import java.util.Base64

object SubscriptionInfoParser {
    fun parseHeaders(headers: Map<out String?, List<String>>): SubscriptionUsage {
        var userinfo = ""
        var title = ""
        for ((k, values) in headers) {
            val key = k?.trim() ?: continue
            when {
                key.equals("Subscription-Userinfo", ignoreCase = true) -> userinfo = values.firstOrNull { it.isNotBlank() } ?: continue
                key.equals("Profile-Title", ignoreCase = true) -> title = values.firstOrNull { it.isNotBlank() } ?: continue
            }
        }

        val (upload, download, total, expire) = parseUserinfo(userinfo)
        return SubscriptionUsage(
            uploadBytes = upload,
            downloadBytes = download,
            totalBytes = total,
            expireUnixSec = expire,
            profileTitle = decodeProfileTitle(title),
        )
    }

    fun parseUserinfo(raw: String): UserinfoQuad {
        var upload = -1L
        var download = -1L
        var total = -1L
        var expire = -1L
        for (part in raw.split(';')) {
            val eq = part.indexOf('=')
            if (eq <= 0) continue
            val key = part.substring(0, eq).trim().lowercase()
            val valueStr = part.substring(eq + 1).trim()
            val parsed = parseNonNegativeLong(valueStr) ?: continue
            when (key) {
                "upload" -> upload = parsed
                "download" -> download = parsed
                "total" -> total = parsed
                "expire" -> expire = parsed
            }
        }
        return UserinfoQuad(upload, download, total, expire)
    }

    fun decodeProfileTitle(raw: String): String {
        val trimmed = raw.trim()
        if (trimmed.isEmpty()) return ""
        val decoded = when {
            trimmed.startsWith("base64:", ignoreCase = true) -> {
                val b64 = trimmed.substring(7).trim()
                decodeBase64Relaxed(b64).ifBlank { trimmed }
            }
            trimmed.contains('%') -> runCatching {
                URLDecoder.decode(trimmed, "UTF-8")
            }.getOrDefault(trimmed)
            else -> trimmed
        }
        return sanitizeControlChars(decoded).take(128)
    }

    private fun parseNonNegativeLong(raw: String): Long? {
        if (raw.isEmpty()) return null
        val direct = raw.toLongOrNull()
        if (direct != null) return if (direct >= 0L) direct else null
        val asDouble = raw.toDoubleOrNull() ?: return null
        if (!asDouble.isFinite() || asDouble < 0.0 || asDouble > Long.MAX_VALUE.toDouble()) return null
        return asDouble.toLong()
    }

    private fun decodeBase64Relaxed(raw: String): String {
        val normalized = raw.replace('-', '+').replace('_', '/').replace(Regex("\\s+"), "")
        if (normalized.isEmpty()) return ""
        val padded = normalized + "=".repeat((4 - normalized.length % 4) % 4)
        return runCatching {
            String(Base64.getDecoder().decode(padded), Charsets.UTF_8)
        }.getOrDefault("")
    }

    private fun sanitizeControlChars(text: String): String = buildString(text.length) {
        for (ch in text) {
            if (ch.code >= 0x20 && ch.code != 0x7F) append(ch)
        }
    }

    data class UserinfoQuad(
        val uploadBytes: Long,
        val downloadBytes: Long,
        val totalBytes: Long,
        val expireUnixSec: Long,
    )
}
