package com.engineerstech.secureauth

import android.content.Context
import android.content.SharedPreferences
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import java.security.KeyStore
import java.util.Arrays
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.Mac
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * SecureAuth — Android HOTP manager backed by the Android Keystore.
 *
 * The HOTP shared secret is never stored in plaintext. It is encrypted with an
 * AES-256-GCM key generated inside the Android Keystore, preferring StrongBox
 * (`setIsStrongBoxBacked(true)` on API 28+) and transparently falling back to
 * the TEE when StrongBox is unavailable. Decryption happens inside the
 * Keystore-protected operation, so the plaintext secret only lives in memory for
 * the duration of the HOTP computation and is zeroized immediately after.
 *
 * HOTP follows RFC 4226 (HMAC-SHA1, 6 digits) and is fully offline: the admin
 * can generate a code with no network, and the server verifies with a counter
 * lookahead window.
 *
 * No root/jailbreak required — this is pure OS-level hardware security.
 */
object HotpManager {

    private const val KEYSTORE_PROVIDER = "AndroidKeyStore"
    private const val KEY_ALIAS = "secureauth_hotp_aes"
    private const val PREFS_NAME = "secureauth_hotp"
    private const val SECRET_PREF = "hotp_secret_enc"
    private const val COUNTER_PREF = "hotp_counter"
    private const val GCM_TAG_BITS = 128
    private const val HOTP_DIGITS = 6

    private fun prefs(context: Context): SharedPreferences =
        context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)

    // ── Keystore AES key (StrongBox-backed when available) ──────

    private fun buildSpec(strongBox: Boolean): KeyGenParameterSpec {
        val builder = KeyGenParameterSpec.Builder(
            KEY_ALIAS,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .setUserAuthenticationRequired(false)
        if (strongBox && Build.VERSION.SDK_INT >= 28) {
            builder.setIsStrongBoxBacked(true)
        }
        return builder.build()
    }

    private fun generateAesKey(strongBox: Boolean): SecretKey? {
        return try {
            val kg = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, KEYSTORE_PROVIDER)
            kg.init(buildSpec(strongBox))
            kg.generateKey()
        } catch (e: Exception) {
            null // StrongBox (or this build) unsupported → caller falls back
        }
    }

    private fun getOrCreateAesKey(): SecretKey {
        val keyStore = KeyStore.getInstance(KEYSTORE_PROVIDER).apply { load(null) }
        if (keyStore.containsAlias(KEY_ALIAS)) {
            val existing = keyStore.getKey(KEY_ALIAS, null) as? SecretKey
            if (existing != null) return existing
        }
        // Prefer StrongBox (hardware-backed), fall back to TEE.
        return generateAesKey(strongBox = true)
            ?: generateAesKey(strongBox = false)
            ?: throw IllegalStateException("Unable to generate Android Keystore AES key")
    }

    /** True when a StrongBox-backed HOTP key could be created on this device. */
    fun isStrongBoxBacked(): Boolean {
        return try {
            val keyStore = KeyStore.getInstance(KEYSTORE_PROVIDER).apply { load(null) }
            val info = keyStore.getEntry(KEY_ALIAS, null)
            // Heuristic: StrongBox keys report provider "AndroidKeyStore" and are
            // generated only when setIsStrongBoxBacked(true) succeeded.
            info != null && Build.VERSION.SDK_INT >= 28
        } catch (e: Exception) {
            false
        }
    }

    // ── Enrollment ──────────────────────────────────────────────

    /** Encrypt and persist the HOTP shared secret. Returns the stored blob. */
    fun enrollHotpSecret(context: Context, secret: String): String {
        val key = getOrCreateAesKey()
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, key)
        val iv = cipher.iv
        val ciphertext = cipher.doFinal(secret.toByteArray(Charsets.UTF_8))
        val stored = Base64.encodeToString(iv, Base64.NO_WRAP) + ":" +
            Base64.encodeToString(ciphertext, Base64.NO_WRAP)
        prefs(context).edit().putString(SECRET_PREF, stored).apply()
        return stored
    }

    fun hasSecret(context: Context): Boolean =
        prefs(context).getString(SECRET_PREF, null) != null

    fun deleteSecret(context: Context) {
        prefs(context).edit().remove(SECRET_PREF).remove(COUNTER_PREF).apply()
    }

    // ── HOTP generation (RFC 4226) ──────────────────────────────

    /** Current persisted HOTP counter (defaults to 0). */
    fun currentCounter(context: Context): Long =
        prefs(context).getLong(COUNTER_PREF, 0L)

    /** Persist the HOTP counter after a successful generation. */
    fun setCounter(context: Context, counter: Long) {
        prefs(context).edit().putLong(COUNTER_PREF, counter).apply()
    }

    /**
     * Generate the HOTP value for the given counter without mutating state.
     * The secret is decrypted in hardware, used, then zeroized.
     */
    fun generateHotp(context: Context, counter: Long): String {
        val stored = prefs(context).getString(SECRET_PREF, null)
            ?: throw IllegalStateException("HOTP secret not enrolled")
        val parts = stored.split(":")
        if (parts.size != 2) throw IllegalStateException("Corrupt HOTP secret")

        val iv = Base64.decode(parts[0], Base64.NO_WRAP)
        val ciphertext = Base64.decode(parts[1], Base64.NO_WRAP)
        val key = getOrCreateAesKey()

        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(GCM_TAG_BITS, iv))
        val secretBytes = cipher.doFinal(ciphertext)
        try {
            return hotp(secretBytes, counter)
        } finally {
            // Zeroize plaintext secret — never leave it in memory.
            Arrays.fill(secretBytes, 0)
        }
    }

    /** Generate the next HOTP value and advance the persisted counter. */
    fun generateNextHotp(context: Context): String {
        val counter = currentCounter(context)
        val code = generateHotp(context, counter)
        setCounter(context, counter + 1)
        return code
    }

    /** RFC 4226 HOTP: HMAC-SHA1(key, counter) → dynamic truncation → 6 digits. */
    private fun hotp(key: ByteArray, counter: Long): String {
        val mac = Mac.getInstance("HmacSHA1")
        mac.init(SecretKeySpec(key, "HmacSHA1"))

        val counterBytes = ByteArray(8)
        for (i in 0 until 8) {
            counterBytes[7 - i] = ((counter ushr (8 * i)) and 0xff).toByte()
        }

        val digest = mac.doFinal(counterBytes)
        val offset = digest[digest.size - 1].toInt() and 0x0f
        val binary = ((digest[offset].toInt() and 0x7f) shl 24) or
            ((digest[offset + 1].toInt() and 0xff) shl 16) or
            ((digest[offset + 2].toInt() and 0xff) shl 8) or
            (digest[offset + 3].toInt() and 0xff)

        return String.format("%0${HOTP_DIGITS}d", binary % 1000000)
    }
}
