package com.netpulse.vpn.core.security

import com.google.gson.Gson
import com.google.gson.annotations.SerializedName
import com.netpulse.vpn.core.model.VpnProfile
import java.nio.charset.StandardCharsets
import java.security.SecureRandom
import java.time.Instant
import java.util.Base64
import java.util.UUID
import javax.crypto.Cipher
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.PBEKeySpec
import javax.crypto.spec.SecretKeySpec

data class LockedConfigOptions(
    val password: String = "",
    val author: String = "",
    val note: String = "",
    val expiresAtUtcIso: String? = null,
    val hardwareIdLock: String = ""
)

data class LockedConfigEnvelope(
    @SerializedName("Magic") val magic: String = "NPV1",
    @SerializedName("RequiresPassword") val requiresPassword: Boolean = false,
    @SerializedName("Author") val author: String = "",
    @SerializedName("Note") val note: String = "",
    @SerializedName("ExpiresAtUtc") val expiresAtUtc: String? = null,
    @SerializedName("SaltBase64") val saltBase64: String = "",
    @SerializedName("NonceBase64") val nonceBase64: String = "",
    @SerializedName("TagBase64") val tagBase64: String = "",
    @SerializedName("CiphertextBase64") val ciphertextBase64: String = ""
)

/**
 * 100% wire-compatible with Windows NetPulseVPN LockedConfigCrypto (.npv / npv://).
 */
object LockedConfigCrypto {
    private const val APP_MASTER_PEPPER = "NetPulseVPN::Vault::2026::AES256GCM::v1"
    private const val KEY_BITS = 256
    private const val SALT_BYTES = 16
    private const val NONCE_BYTES = 12
    private const val TAG_BYTES = 16
    private const val ITERATIONS = 100_000
    private val gson = Gson()
    private val rng = SecureRandom()

    fun exportLockedConfig(source: VpnProfile, options: LockedConfigOptions): String {
        val lockedCopy = source.copy(
            id = UUID.randomUUID().toString().replace("-", ""),
            isLocked = true,
            lockedAuthor = options.author,
            lockedNote = options.note,
            expiresAtUtc = options.expiresAtUtcIso,
            hardwareIdLock = options.hardwareIdLock.trim()
        )

        val plainBytes = gson.toJson(lockedCopy).toByteArray(StandardCharsets.UTF_8)
        val salt = ByteArray(SALT_BYTES).also { rng.nextBytes(it) }
        val nonce = ByteArray(NONCE_BYTES).also { rng.nextBytes(it) }
        val key = deriveKey(options.password, salt)

        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(TAG_BYTES * 8, nonce))
        cipher.updateAAD("NPV1".toByteArray(StandardCharsets.UTF_8))

        val combined = cipher.doFinal(plainBytes)
        val cipherLen = combined.size - TAG_BYTES
        val ciphertext = combined.copyOfRange(0, cipherLen)
        val tag = combined.copyOfRange(cipherLen, combined.size)

        val envelope = LockedConfigEnvelope(
            magic = "NPV1",
            requiresPassword = options.password.isNotEmpty(),
            author = options.author,
            note = options.note,
            expiresAtUtc = options.expiresAtUtcIso,
            saltBase64 = Base64.getEncoder().encodeToString(salt),
            nonceBase64 = Base64.getEncoder().encodeToString(nonce),
            tagBase64 = Base64.getEncoder().encodeToString(tag),
            ciphertextBase64 = Base64.getEncoder().encodeToString(ciphertext)
        )

        val jsonBytes = gson.toJson(envelope).toByteArray(StandardCharsets.UTF_8)
        return "npv://" + Base64.getEncoder().encodeToString(jsonBytes)
    }

    fun inspectEnvelope(lockedContent: String): LockedConfigEnvelope {
        val json = unwrapPayload(lockedContent)
        val env = gson.fromJson(json, LockedConfigEnvelope::class.java)
            ?: throw IllegalArgumentException("Invalid .npv locked configuration.")
        require(env.magic == "NPV1") { "Unsupported locked configuration format version." }
        return env
    }

    fun importLockedConfig(
        lockedContent: String,
        password: String? = null,
        currentDeviceHardwareId: String? = null
    ): VpnProfile {
        val env = inspectEnvelope(lockedContent)
        if (env.requiresPassword && password.isNullOrEmpty()) {
            throw SecurityException("This locked configuration requires an unlock password.")
        }

        val salt = Base64.getDecoder().decode(env.saltBase64)
        val nonce = Base64.getDecoder().decode(env.nonceBase64)
        val tag = Base64.getDecoder().decode(env.tagBase64)
        val ciphertext = Base64.getDecoder().decode(env.ciphertextBase64)
        val combined = ByteArray(ciphertext.size + tag.size)
        System.arraycopy(ciphertext, 0, combined, 0, ciphertext.size)
        System.arraycopy(tag, 0, combined, ciphertext.size, tag.size)

        val key = deriveKey(password.orEmpty(), salt)
        val plainBytes = try {
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(TAG_BYTES * 8, nonce))
            cipher.updateAAD("NPV1".toByteArray(StandardCharsets.UTF_8))
            cipher.doFinal(combined)
        } catch (e: Exception) {
            throw SecurityException("Incorrect password or corrupted .npv locked configuration.")
        }

        val decoded = gson.fromJson(String(plainBytes, StandardCharsets.UTF_8), VpnProfile::class.java)
            ?: throw IllegalStateException("Failed to deserialize locked VPN profile.")

        if (!decoded.expiresAtUtc.isNullOrBlank()) {
            runCatching { Instant.parse(decoded.expiresAtUtc) }.getOrNull()?.let { exp ->
                if (Instant.now().isAfter(exp)) {
                    throw IllegalStateException("This locked configuration expired on ${decoded.expiresAtUtc}.")
                }
            }
        }

        if (decoded.hardwareIdLock.isNotBlank() &&
            !currentDeviceHardwareId.isNullOrBlank() &&
            !decoded.hardwareIdLock.trim().equals(currentDeviceHardwareId.trim(), ignoreCase = true)
        ) {
            throw SecurityException("This locked configuration is bound to a different Device ID.")
        }

        return decoded.copy(
            id = UUID.randomUUID().toString().replace("-", ""),
            isLocked = true
        )
    }

    private fun unwrapPayload(content: String): String {
        val trimmed = content.trim()
        return when {
            trimmed.startsWith("npv://", ignoreCase = true) -> {
                val b64 = trimmed.substring("npv://".length).trim()
                String(Base64.getDecoder().decode(b64), StandardCharsets.UTF_8)
            }
            trimmed.startsWith("{") -> trimmed
            else -> String(Base64.getDecoder().decode(trimmed), StandardCharsets.UTF_8)
        }
    }

    private fun deriveKey(userPassword: String, salt: ByteArray): ByteArray {
        val secret = "$APP_MASTER_PEPPER::$userPassword"
        val spec = PBEKeySpec(secret.toCharArray(), salt, ITERATIONS, KEY_BITS)
        return SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256").generateSecret(spec).encoded
    }
}
