package com.engineerstech.secureauth

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import androidx.biometric.BiometricManager as AndroidBiometricManager
import androidx.biometric.BiometricPrompt
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.Signature
import java.util.Base64

/**
 * SecureAuth — Android Biometric Manager
 *
 * Manages ECDSA P-256 key pairs in the Android Keystore gated by BiometricPrompt.
 * The private key never leaves the hardware-backed Keystore.
 *
 * Usage:
 *   1. enrollBiometricKey(activity, keyAlias) — generates P-256 key in Keystore
 *   2. getPublicKeySpki(keyAlias) — returns SPKI base64 to send to server
 *   3. signChallenge(activity, keyAlias, challenge) — prompts biometric, returns ECDSA signature
 */
object BiometricManager {

    private const val KEYSTORE_PROVIDER = "AndroidKeyStore"

    /**
     * Check if biometric authentication is available on this device
     */
    fun isAvailable(context: Context): Boolean {
        val manager = AndroidBiometricManager.from(context)
        return manager.canAuthenticate(
            AndroidBiometricManager.Authenticators.BIOMETRIC_STRONG or
            AndroidBiometricManager.Authenticators.DEVICE_CREDENTIAL
        ) == AndroidBiometricManager.BIOMETRIC_SUCCESS
    }

    /**
     * Generate an ECDSA P-256 key pair in the Android Keystore.
     * Prefers StrongBox (hardware-backed, API 28+) and falls back to the TEE
     * when StrongBox is unavailable. Key requires biometric or device credential
     * authentication before use.
     */
    fun enrollBiometricKey(keyAlias: String): String {
        val keyPairGenerator = KeyPairGenerator.getInstance(
            KeyProperties.KEY_ALGORITHM_EC, KEYSTORE_PROVIDER
        )

        // Try StrongBox first (real hardware security boundary), then TEE.
        val keyPair = if (android.os.Build.VERSION.SDK_INT >= 28) {
            try {
                keyPairGenerator.initialize(buildSpec(keyAlias, strongBox = true))
                keyPairGenerator.generateKeyPair()
            } catch (e: Exception) {
                keyPairGenerator.initialize(buildSpec(keyAlias, strongBox = false))
                keyPairGenerator.generateKeyPair()
            }
        } else {
            keyPairGenerator.initialize(buildSpec(keyAlias, strongBox = false))
            keyPairGenerator.generateKeyPair()
        }

        // Return SPKI-encoded public key as base64
        return Base64.getEncoder().encodeToString(keyPair.public.encoded)
    }

    private fun buildSpec(keyAlias: String, strongBox: Boolean): KeyGenParameterSpec {
        val builder = KeyGenParameterSpec.Builder(
            keyAlias,
            KeyProperties.PURPOSE_SIGN or KeyProperties.PURPOSE_VERIFY
        )
            .setAlgorithmParameterSpec(java.security.spec.ECGenParameterSpec("secp256r1"))
            .setDigests(KeyProperties.DIGEST_SHA256)
            .setUserAuthenticationRequired(true)
            .setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG or KeyProperties.AUTH_DEVICE_CREDENTIAL)
            .setInvalidatedByBiometricEnrollment(true)
        if (strongBox && android.os.Build.VERSION.SDK_INT >= 28) {
            builder.setIsStrongBoxBacked(true)
        }
        return builder.build()
    }

    /**
     * Get the SPKI base64 public key for an existing key alias
     */
    fun getPublicKeySpki(keyAlias: String): String? {
        val keyStore = KeyStore.getInstance(KEYSTORE_PROVIDER).apply { load(null) }
        val publicKey = keyStore.getCertificate(keyAlias)?.publicKey ?: return null
        return Base64.getEncoder().encodeToString(publicKey.encoded)
    }

    /**
     * Sign a challenge string with the Keystore key, gated by BiometricPrompt.
     * Returns ECDSA signature as base64, or throws on failure.
     */
    fun signChallenge(
        activity: FragmentActivity,
        keyAlias: String,
        challenge: String,
        onSuccess: (String) -> Unit,
        onError: (String) -> Unit,
    ) {
        val keyStore = KeyStore.getInstance(KEYSTORE_PROVIDER).apply { load(null) }
        val privateKey = keyStore.getKey(keyAlias, null) ?: run {
            onError("Key not found: $keyAlias"); return
        }

        val signature = Signature.getInstance("SHA256withECDSA").apply {
            initSign(privateKey as java.security.PrivateKey)
        }

        val cryptoObject = BiometricPrompt.CryptoObject(signature)

        val executor = ContextCompat.getMainExecutor(activity)
        val prompt = BiometricPrompt(activity, executor, object : BiometricPrompt.AuthenticationCallback() {
            override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                try {
                    val sig = result.cryptoObject?.signature ?: run { onError("No signature object"); return }
                    sig.update(challenge.toByteArray(Charsets.UTF_8))
                    val signatureBytes = sig.sign()
                    onSuccess(Base64.getEncoder().encodeToString(signatureBytes))
                } catch (e: Exception) {
                    onError("Signing failed: ${e.message}")
                }
            }
            override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                onError("Biometric error $errorCode: $errString")
            }
            override fun onAuthenticationFailed() {
                onError("Biometric authentication failed")
            }
        })

        val promptInfo = BiometricPrompt.PromptInfo.Builder()
            .setTitle("SecureAuth")
            .setSubtitle("Authenticate to sign in")
            .setAllowedAuthenticators(
                AndroidBiometricManager.Authenticators.BIOMETRIC_STRONG or
                AndroidBiometricManager.Authenticators.DEVICE_CREDENTIAL
            )
            .build()

        prompt.authenticate(promptInfo, cryptoObject)
    }
}
