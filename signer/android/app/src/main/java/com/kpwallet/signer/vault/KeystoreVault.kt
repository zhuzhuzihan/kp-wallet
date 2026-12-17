package com.kpwallet.signer.vault

import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.KeyProperties
import android.security.keystore.KeyInfo
import android.security.keystore.StrongBoxUnavailableException
import android.util.Base64
import java.security.KeyStore
import java.security.UnrecoverableKeyException
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.GCMParameterSpec

sealed interface KeyEnsureResult {
    data class Ok(val securityLevel: String) : KeyEnsureResult
    data class Err(val code: String, val detail: String) : KeyEnsureResult
}

sealed interface KeyWrapResult {
    data class Ok(val wrappedKteeB64: String, val securityLevel: String) : KeyWrapResult
    data class Err(val code: String, val detail: String) : KeyWrapResult
}

sealed interface KeyUnwrapResult {
    data class Ok(val kTee: ByteArray) : KeyUnwrapResult
    data class Err(val code: String, val detail: String) : KeyUnwrapResult
}

data class AliasInfo(
    val exists: Boolean,
    val securityLevel: String,
    val keyAlgorithm: String,
    val keySize: Int
)

/**
 * AndroidKeyStore wrapping factor for `k_tee`.
 *
 * Prototype scope: a non-exportable AES-256-GCM key under alias
 * `kp-wallet-tee-v1`, generated inside StrongBox when the device advertises
 * `android.hardware.strongbox_keystore` (falling back to TEE only if
 * StrongBox reports itself unavailable), otherwise TEE. The key wraps a random
 * 32-byte `k_tee`; the envelope stores `base64(iv || ciphertext || tag)`.
 *
 * NOT yet implemented (next increment, documented in README and Diagnostics):
 * `setUserAuthenticationRequired(true)` + `DEVICE_CREDENTIAL` per-use
 * authorisation via `BiometricPrompt` CryptoObject, and Key Attestation
 * verification. Until then possession of the unlocked device is sufficient to
 * use the key; the payment PIN (Argon2id inside the Rust envelope) is still
 * required to decrypt the envelope.
 */
object KeystoreVault {
    const val ALIAS = "kp-wallet-tee-v1"
    const val KEYSTORE = "AndroidKeyStore"
    const val TRANSFORMATION = "AES/GCM/NoPadding"
    const val IV_LEN = 12
    const val TAG_BITS = 128
    const val K_TEE_LEN = 32

    private const val WRAP_AAD = "kp-wallet/tee-wrap/v1"

    fun strongBoxAvailable(context: Context): Boolean =
        context.packageManager.hasSystemFeature(PackageManager.FEATURE_STRONGBOX_KEYSTORE)

    /** Human-readable security level the next generated key will request. */
    fun requestedSecurityLevel(context: Context): String =
        if (strongBoxAvailable(context)) "strongbox" else "tee"

    private fun keyStore(): KeyStore =
        KeyStore.getInstance(KEYSTORE).apply { load(null) }

    private fun generateKey(strongBox: Boolean) {
        val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, KEYSTORE)
        val builder = KeyGenParameterSpec.Builder(
            ALIAS,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .setRandomizedEncryptionRequired(true)
            // Prototype: DEVICE_CREDENTIAL / CryptoObject / attestation is the
            // next increment. The key is still non-exportable and device-bound.
            .setUserAuthenticationRequired(false)
            .setUnlockedDeviceRequired(true)
        if (strongBox) {
            builder.setIsStrongBoxBacked(true)
        }
        generator.init(builder.build())
        generator.generateKey()
    }

    /**
     * Ensures the wrapping key exists. Called only on the wallet-creation path:
     * it must never be used on unlock, where a missing key means key loss and
     * the wallet has to fail closed.
     */
    fun ensureKey(context: Context): KeyEnsureResult {
        return try {
            val ks = keyStore()
            if (ks.containsAlias(ALIAS)) {
                val info = describeKey(context)
                val level = when (info.securityLevel) {
                    "strongbox", "tee" -> info.securityLevel
                    else -> requestedSecurityLevel(context)
                }
                return KeyEnsureResult.Ok(level)
            }
            if (strongBoxAvailable(context)) {
                try {
                    generateKey(strongBox = true)
                    return KeyEnsureResult.Ok("strongbox")
                } catch (e: StrongBoxUnavailableException) {
                    // StrongBox advertised but unusable: generate a TEE key and
                    // report the real level instead of lying in the envelope.
                }
            }
            generateKey(strongBox = false)
            KeyEnsureResult.Ok("tee")
        } catch (t: Throwable) {
            KeyEnsureResult.Err("KEYSTORE_UNAVAILABLE", t.javaClass.simpleName)
        }
    }

    /** Wraps `k_tee` with the Keystore AES-GCM key, generating the key if absent. */
    fun wrap(context: Context, kTee: ByteArray): KeyWrapResult {
        if (kTee.size != K_TEE_LEN) {
            return KeyWrapResult.Err("BAD_K_TEE", "expected 32 bytes")
        }
        val ensured = when (val e = ensureKey(context)) {
            is KeyEnsureResult.Err -> return KeyWrapResult.Err(e.code, e.detail)
            is KeyEnsureResult.Ok -> e
        }
        return try {
            val key = keyStore().getKey(ALIAS, null) as? SecretKey
                ?: return KeyWrapResult.Err("KEYSTORE_UNAVAILABLE", "alias missing after ensureKey")
            val cipher = Cipher.getInstance(TRANSFORMATION)
            cipher.init(Cipher.ENCRYPT_MODE, key)
            cipher.updateAAD(WRAP_AAD.toByteArray(Charsets.UTF_8))
            val iv = cipher.iv
            if (iv == null || iv.size != IV_LEN) {
                return KeyWrapResult.Err("KEYSTORE_UNAVAILABLE", "unexpected IV length")
            }
            val ciphertext = cipher.doFinal(kTee)
            val combined = ByteArray(iv.size + ciphertext.size)
            System.arraycopy(iv, 0, combined, 0, iv.size)
            System.arraycopy(ciphertext, 0, combined, iv.size, ciphertext.size)
            val b64 = Base64.encodeToString(combined, Base64.NO_WRAP)
            KeyWrapResult.Ok(b64, ensured.securityLevel)
        } catch (t: Throwable) {
            KeyWrapResult.Err("KEYSTORE_UNAVAILABLE", t.javaClass.simpleName)
        }
    }

    /**
     * Unwraps `k_tee` on unlock. Never generates a replacement key: a missing,
     * invalidated or mismatched key is key loss and must fail closed.
     */
    fun unwrap(context: Context, wrappedKteeB64: String): KeyUnwrapResult {
        return try {
            val ks = keyStore()
            if (!ks.containsAlias(ALIAS)) {
                return KeyUnwrapResult.Err("KEY_UNAVAILABLE", "keystore alias missing")
            }
            val combined = try {
                Base64.decode(wrappedKteeB64, Base64.NO_WRAP)
            } catch (t: Throwable) {
                return KeyUnwrapResult.Err("KEY_UNWRAP_FAILED", "bad base64")
            }
            if (combined.size <= IV_LEN + 16) {
                return KeyUnwrapResult.Err("KEY_UNWRAP_FAILED", "wrapped blob too short")
            }
            val key = ks.getKey(ALIAS, null) as? SecretKey
                ?: return KeyUnwrapResult.Err("KEY_UNAVAILABLE", "alias is not a secret key")
            val iv = ByteArray(IV_LEN)
            System.arraycopy(combined, 0, iv, 0, IV_LEN)
            val ciphertext = ByteArray(combined.size - IV_LEN)
            System.arraycopy(combined, IV_LEN, ciphertext, 0, ciphertext.size)
            val cipher = Cipher.getInstance(TRANSFORMATION)
            cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(TAG_BITS, iv))
            cipher.updateAAD(WRAP_AAD.toByteArray(Charsets.UTF_8))
            val plain = cipher.doFinal(ciphertext)
            if (plain.size != K_TEE_LEN) {
                plain.fill(0)
                return KeyUnwrapResult.Err("KEY_UNWRAP_FAILED", "unexpected k_tee length")
            }
            KeyUnwrapResult.Ok(plain)
        } catch (e: KeyPermanentlyInvalidatedException) {
            KeyUnwrapResult.Err("KEY_UNAVAILABLE", "key permanently invalidated")
        } catch (e: UnrecoverableKeyException) {
            KeyUnwrapResult.Err("KEY_UNAVAILABLE", "key unrecoverable")
        } catch (t: Throwable) {
            // AEADBadTagException (key changed / blob tampered) and keystore
            // provider failures both land here; unlock stays failed-closed.
            KeyUnwrapResult.Err("KEY_UNWRAP_FAILED", t.javaClass.simpleName)
        }
    }

    fun describeKey(context: Context): AliasInfo {
        return try {
            val ks = keyStore()
            if (!ks.containsAlias(ALIAS)) {
                return AliasInfo(false, "none", "", 0)
            }
            val key = ks.getKey(ALIAS, null) as? SecretKey
                ?: return AliasInfo(true, "unknown", "", 0)
            var size = 0
            var level = "unknown"
            try {
                val factory = SecretKeyFactory.getInstance(key.algorithm, KEYSTORE)
                val info = factory.getKeySpec(key, KeyInfo::class.java) as KeyInfo
                size = info.keySize
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                    level = securityLevelName(info.securityLevel)
                } else {
                    level = "unknown(api<31)"
                }
            } catch (ignored: Throwable) {
                // Leave key size / level as unknown; presence and algorithm
                // are still reported truthfully.
            }
            AliasInfo(true, level, key.algorithm, size)
        } catch (t: Throwable) {
            AliasInfo(false, "error", "", 0)
        }
    }

    private fun securityLevelName(level: Int): String = when (level) {
        1 -> "tee"
        2 -> "strongbox"
        0 -> "software"
        else -> "unknown"
    }

    /** Deletes the wrapping key. Returns true if the alias no longer exists. */
    fun deleteKey(context: Context): Boolean {
        return try {
            val ks = keyStore()
            if (ks.containsAlias(ALIAS)) {
                ks.deleteEntry(ALIAS)
            }
            !keyStore().containsAlias(ALIAS)
        } catch (t: Throwable) {
            false
        }
    }
}
