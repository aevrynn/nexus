package org.nexus.android.bridge.workspace

import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import org.json.JSONObject
import org.nexus.android.bridge.model.RuntimeSocketPaths
import org.nexus.android.bridge.profile.SecretFileIO
import java.io.File
import java.security.KeyStore
import java.security.Security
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

/**
 * Pluggable AEAD cipher for `.sync-secrets.json` at-rest protection.
 * Returns `null` from [encrypt] when hardware/OS keystore is unavailable (e.g. JVM unit tests).
 */
interface HostSecretCipher {
    fun encrypt(plaintext: ByteArray, aad: ByteArray): Pair<ByteArray, ByteArray>?
    fun decrypt(iv: ByteArray, ciphertext: ByteArray, aad: ByteArray): ByteArray?
}

object AndroidKeystoreSecretCipher : HostSecretCipher {
    private const val KEYSTORE_PROVIDER = "AndroidKeyStore"
    private const val KEY_ALIAS = "org.nexus.android.host_secrets.v1"
    private const val TRANSFORMATION = "AES/GCM/NoPadding"
    private const val GCM_TAG_BITS = 128

    @Synchronized
    private fun getExistingKey(): SecretKey? = runCatching {
        val ks = KeyStore.getInstance(KEYSTORE_PROVIDER)
        ks.load(null)
        ks.getKey(KEY_ALIAS, null) as? SecretKey
    }.getOrNull()

    @Synchronized
    private fun getOrCreateKey(): SecretKey? = runCatching {
        val ks = KeyStore.getInstance(KEYSTORE_PROVIDER)
        ks.load(null)
        (ks.getKey(KEY_ALIAS, null) as? SecretKey)?.let { return@runCatching it }
        val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, KEYSTORE_PROVIDER)
        val spec = KeyGenParameterSpec.Builder(
            KEY_ALIAS,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .setRandomizedEncryptionRequired(true)
            .build()
        generator.init(spec)
        generator.generateKey()
    }.getOrNull()

    override fun encrypt(plaintext: ByteArray, aad: ByteArray): Pair<ByteArray, ByteArray>? = runCatching {
        val key = getOrCreateKey() ?: return@runCatching null
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.ENCRYPT_MODE, key)
        if (aad.isNotEmpty()) cipher.updateAAD(aad)
        val iv = cipher.iv ?: return@runCatching null
        val ct = cipher.doFinal(plaintext)
        iv to ct
    }.getOrNull()

    override fun decrypt(iv: ByteArray, ciphertext: ByteArray, aad: ByteArray): ByteArray? = runCatching {
        val key = getExistingKey() ?: return@runCatching null
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(GCM_TAG_BITS, iv))
        if (aad.isNotEmpty()) cipher.updateAAD(aad)
        cipher.doFinal(ciphertext)
    }.getOrNull()
}

class AndroidHostConfigStore(
    val file: File,
    val db: NexusClientDatabase = NexusClientDatabase.inMemory(),
    val secretFile: File = File(file.parentFile ?: File("."), ".sync-secrets.json"),
    private val secretCipher: HostSecretCipher = AndroidKeystoreSecretCipher,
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
        db.setHostKv(NexusClientDatabase.KV_ANDROID_HOST_CONFIG, config.toJson(indentSpaces = 0, includeSecrets = false))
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
        return config
    }

    fun writeCoreHostFile(targetFile: File, paths: RuntimeSocketPaths): File {
        writeCoreHostFileWithConfig(targetFile, paths)
        return targetFile
    }

    fun writeCoreHostFileWithConfig(targetFile: File, paths: RuntimeSocketPaths): AndroidHostConfig {
        val cfg = load(paths)
        SecretFileIO.atomicWriteSecret0600(targetFile, cfg.toCoreJson(indentSpaces = 2))
        return cfg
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
        val isEncryptedEnvelope = obj.optString("format", "") == ENVELOPE_FORMAT &&
            obj.optInt("version", 0) == ENVELOPE_VERSION
        if (!isEncryptedEnvelope) {
            // Graceful legacy plaintext read
            return obj
        }
        val ivB64 = obj.optString("iv", "")
        val ctB64 = obj.optString("ciphertext", "")
        if (ivB64.isEmpty() || ctB64.isEmpty()) return null
        val iv = Base64.getDecoder().decode(ivB64)
        val ct = Base64.getDecoder().decode(ctB64)
        val plain = secretCipher.decrypt(iv, ct, ENVELOPE_AAD) ?: return null
        return JSONObject(String(plain, Charsets.UTF_8))
    }

    private fun writeSyncSecrets(secrets: StoredHostSecrets) {
        if (secrets.webdavPassword.isEmpty() &&
            secrets.syncPassphrase.isEmpty() &&
            secrets.inboundPasswords.isEmpty()
        ) {
            SecretFileIO.wipeAndDeleteFile(secretFile)
            return
        }
        val plainJson = JSONObject().apply {
            put("webdav_password", secrets.webdavPassword)
            put("sync_passphrase", secrets.syncPassphrase)
            if (secrets.inboundPasswords.isNotEmpty()) {
                put("inbound_passwords", JSONObject(secrets.inboundPasswords))
            }
        }.toString(2) + "\n"

        val encrypted = secretCipher.encrypt(plainJson.toByteArray(Charsets.UTF_8), ENVELOPE_AAD)
        val wirePayload = if (encrypted != null) {
            val (iv, ct) = encrypted
            JSONObject().apply {
                put("format", ENVELOPE_FORMAT)
                put("version", ENVELOPE_VERSION)
                put("alg", "AES/GCM/NoPadding")
                put("iv", Base64.getEncoder().encodeToString(iv))
                put("ciphertext", Base64.getEncoder().encodeToString(ct))
            }.toString(2) + "\n"
        } else if (secretCipher === AndroidKeystoreSecretCipher && Security.getProvider("AndroidKeyStore") == null) {
            // Non-Android host JVM unit tests without an injected HostSecretCipher.
            plainJson
        } else {
            throw IllegalStateException("Failed to encrypt host secrets with AndroidKeyStore")
        }
        SecretFileIO.atomicWriteSecret0600(secretFile, wirePayload)
    }

    companion object {
        const val ENVELOPE_FORMAT = "nexus-host-secrets-enc-v1"
        const val ENVELOPE_VERSION = 1
        private val ENVELOPE_AAD = "$ENVELOPE_FORMAT:v$ENVELOPE_VERSION".toByteArray(Charsets.UTF_8)
    }
}
