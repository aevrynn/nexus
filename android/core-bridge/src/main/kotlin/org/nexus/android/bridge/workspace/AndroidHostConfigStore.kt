package org.nexus.android.bridge.workspace

import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import org.json.JSONObject
import org.nexus.android.bridge.model.RuntimeSocketPaths
import org.nexus.android.bridge.profile.SecretFileIO
import java.io.File
import java.security.KeyStore
import java.util.Base64
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

private data class StoredHostSecrets(
    val webdavPassword: String = "",
    val syncPassphrase: String = "",
    val inboundPasswords: Map<String, String> = emptyMap(),
)

// Only key acquisition differs between Android and the JVM test process.
fun interface HostSecretKey {
    fun get(create: Boolean): SecretKey?
}

object AndroidHostKey : HostSecretKey {
    private const val PROVIDER = "AndroidKeyStore"
    private const val ALIAS = "org.nexus.android.host_secrets.v1"

    @Synchronized
    override fun get(create: Boolean): SecretKey? {
        val ks = KeyStore.getInstance(PROVIDER)
        ks.load(null)
        (ks.getKey(ALIAS, null) as? SecretKey)?.let { return it }
        if (!create) return null
        val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, PROVIDER)
        val spec = KeyGenParameterSpec.Builder(
            ALIAS,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .setRandomizedEncryptionRequired(true)
            .build()
        generator.init(spec)
        return generator.generateKey()
    }
}

class AndroidHostConfigStore(
    val file: File,
    val db: NexusClientDatabase = NexusClientDatabase.inMemory(),
    val secretFile: File = File(file.parentFile ?: File("."), ".sync-secrets.json"),
    private val secretKey: HostSecretKey = AndroidHostKey,
) {
    fun load(paths: RuntimeSocketPaths? = null): AndroidHostConfig {
        val rawKv = db.getHostKv(NexusClientDatabase.KV_ANDROID_HOST_CONFIG)
        val base = rawKv?.let { runCatching { AndroidHostConfig.fromJson(it) }.getOrNull() } ?: AndroidHostConfig()
        val secrets = readSyncSecrets()
        val hydratedInbounds = if (secrets.inboundPasswords.isNotEmpty() && base.inbounds.isNotEmpty()) {
            base.inbounds.mapIndexed { idx, inb ->
                val key = inb.tag.ifEmpty { "#$idx" }
                val pw = secrets.inboundPasswords[key]
                if (!pw.isNullOrEmpty()) inb.copy(password = pw) else inb
            }
        } else {
            base.inbounds
        }
        val merged = base.copy(
            android = base.android.copy(
                webdavPassword = secrets.webdavPassword,
                syncPassphrase = secrets.syncPassphrase,
            ),
            inbounds = hydratedInbounds,
        )
        return if (paths != null) merged.boundToPaths(paths) else merged
    }

    fun save(config: AndroidHostConfig): AndroidHostConfig {
        val publicConfig = config.toJson(indentSpaces = 0, includeSecrets = false)
        val inboundPasswords = buildMap {
            config.inbounds.forEachIndexed { idx, inb ->
                if (inb.password.isNotEmpty()) put(inb.tag.ifEmpty { "#$idx" }, inb.password)
            }
        }
        writeSyncSecrets(
            StoredHostSecrets(
                webdavPassword = config.android.webdavPassword,
                syncPassphrase = config.android.syncPassphrase,
                inboundPasswords = inboundPasswords,
            ),
        )
        db.setHostKv(NexusClientDatabase.KV_ANDROID_HOST_CONFIG, publicConfig)
        return config
    }

    // A completed transfer only changes the public sync cursor. Updating it in
    // SQLite alongside the document avoids re-encrypting or replacing host keys.
    fun commitSyncIfUnchanged(
        paths: RuntimeSocketPaths,
        expectedHost: AndroidHostConfig,
        expectedWorkspace: WorkspaceDocument,
        replacement: WorkspaceDocument?,
        etag: String,
        revision: Long,
        beforeCommit: () -> Unit = {},
    ): Boolean {
        val previousHost = db.getHostKv(NexusClientDatabase.KV_ANDROID_HOST_CONFIG)
        val current = load(paths)
        val a = current.android
        val original = expectedHost.android
        if (a.webdavUrl != original.webdavUrl || a.webdavUsername != original.webdavUsername ||
            a.webdavPassword != original.webdavPassword || a.syncPassphrase != original.syncPassphrase ||
            a.lastSyncedEtag != original.lastSyncedEtag || a.lastSyncedRevision != original.lastSyncedRevision
        ) return false
        val nextHost = current.copy(android = a.copy(lastSyncedEtag = etag, lastSyncedRevision = revision))
        return db.commitWorkspaceIfUnchanged(expectedWorkspace, replacement, nextHost, previousHost, beforeCommit)
    }

    private fun readSyncSecrets(): StoredHostSecrets {
        if (!secretFile.isFile) return StoredHostSecrets()
        return runCatching {
            val rawObj = JSONObject(secretFile.readText(Charsets.UTF_8))
            val obj = unwrapSecretEnvelope(rawObj) ?: return@runCatching StoredHostSecrets()
            val inbMap = buildMap {
                obj.optJSONObject("inbound_passwords")?.let { m ->
                    val keys = m.keys()
                    while (keys.hasNext()) {
                        val k = keys.next()
                        val v = m.optString(k, "")
                        if (v.isNotEmpty()) put(k, v)
                    }
                }
            }
            StoredHostSecrets(
                webdavPassword = obj.optString("webdav_password", ""),
                syncPassphrase = obj.optString("sync_passphrase", ""),
                inboundPasswords = inbMap,
            )
        }.getOrDefault(StoredHostSecrets())
    }

    private fun unwrapSecretEnvelope(obj: JSONObject): JSONObject? {
        if (obj.optString("format") != ENVELOPE_FORMAT) return null
        val key = secretKey.get(create = false) ?: return null
        val decoder = Base64.getDecoder()
        val iv = decoder.decode(obj.getString("iv"))
        val ciphertext = decoder.decode(obj.getString("ciphertext"))
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, iv))
        cipher.updateAAD(ENVELOPE_AAD)
        val plain = cipher.doFinal(ciphertext)
        return try {
            JSONObject(String(plain, Charsets.UTF_8))
        } finally {
            plain.fill(0)
        }
    }

    private fun writeSyncSecrets(secrets: StoredHostSecrets) {
        if (secrets.webdavPassword.isEmpty() &&
            secrets.syncPassphrase.isEmpty() &&
            secrets.inboundPasswords.isEmpty()
        ) {
            SecretFileIO.wipeAndDeleteFile(secretFile)
            return
        }
        val key = checkNotNull(secretKey.get(create = true)) { "AndroidKeyStore is unavailable" }
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.ENCRYPT_MODE, key)
        cipher.updateAAD(ENVELOPE_AAD)
        val plain = JSONObject().apply {
            put("webdav_password", secrets.webdavPassword)
            put("sync_passphrase", secrets.syncPassphrase)
            if (secrets.inboundPasswords.isNotEmpty()) put("inbound_passwords", JSONObject(secrets.inboundPasswords))
        }.toString().toByteArray(Charsets.UTF_8)
        val encrypted = try {
            cipher.doFinal(plain)
        } finally {
            plain.fill(0)
        }
        val encoder = Base64.getEncoder()
        val wirePayload = JSONObject().apply {
            put("format", ENVELOPE_FORMAT)
            put("iv", encoder.encodeToString(cipher.iv))
            put("ciphertext", encoder.encodeToString(encrypted))
        }.toString()
        SecretFileIO.atomicWriteSecret0600(secretFile, wirePayload)
    }

    companion object {
        const val ENVELOPE_FORMAT = "nexus-host-secrets-enc-v1"
        private const val TRANSFORMATION = "AES/GCM/NoPadding"
        private val ENVELOPE_AAD = "$ENVELOPE_FORMAT:v1".toByteArray(Charsets.UTF_8)
    }
}
