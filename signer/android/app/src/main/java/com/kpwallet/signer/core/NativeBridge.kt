package com.kpwallet.signer.core

import org.json.JSONObject
import java.util.Locale

/** Result of a call into the Rust core, never carrying secret material in errors. */
sealed interface NativeResult<out T> {
    data class Ok<T>(val value: T) : NativeResult<T>
    data class Err(val code: String, val detail: String? = null) : NativeResult<Nothing>
}

data class MnemonicResult(val mnemonic: String, val words: Int)

data class AccountResult(
    val index: Int,
    val path: String,
    val address: String,
    val addressEip55: String
)

data class SealResult(val envelope: String)

data class UnlockResult(
    val index: Int,
    val address: String,
    val addressEip55: String,
    val path: String
)

/**
 * Thin JSON boundary over [NativeCore]. All native calls are wrapped so a
 * missing or broken `libwallet_jni.so` (UnsatisfiedLinkError) is reported as a
 * structured error instead of crashing the process.
 */
object NativeBridge {
    const val ERROR_NATIVE_UNAVAILABLE = "NATIVE_UNAVAILABLE"
    const val ERROR_MALFORMED_RESULT = "MALFORMED_RESULT"

    fun normalizeMnemonic(raw: String): String =
        raw.trim().lowercase(Locale.ROOT)
            .split(Regex("\\s+"))
            .filter { it.isNotEmpty() }
            .joinToString(" ")

    private fun parseEnvelopeResult(raw: String): NativeResult<JSONObject> {
        val obj = try {
            JSONObject(raw)
        } catch (t: Throwable) {
            return NativeResult.Err(ERROR_MALFORMED_RESULT)
        }
        if (!obj.optBoolean("ok", false)) {
            val code = obj.optString("error", "").ifBlank { "UNKNOWN" }
            return NativeResult.Err(code)
        }
        return NativeResult.Ok(obj)
    }

    private fun callString(block: () -> String): NativeResult<JSONObject> {
        val raw = try {
            block()
        } catch (t: Throwable) {
            return NativeResult.Err(ERROR_NATIVE_UNAVAILABLE, t.javaClass.simpleName)
        }
        return parseEnvelopeResult(raw)
    }

    fun selfTest(): NativeResult<JSONObject> =
        callString { NativeCore.selfTest() }

    fun generateMnemonic(): NativeResult<MnemonicResult> {
        val obj = when (val r = callString { NativeCore.generateMnemonic() }) {
            is NativeResult.Err -> return r
            is NativeResult.Ok -> r.value
        }
        val mnemonic = obj.optString("mnemonic", "")
        val words = normalizeMnemonic(mnemonic).split(" ").filter { it.isNotEmpty() }
        if (words.size != 24) return NativeResult.Err(ERROR_MALFORMED_RESULT)
        return NativeResult.Ok(MnemonicResult(mnemonic = words.joinToString(" "), words = words.size))
    }

    fun validateMnemonic(phrase: String): NativeResult<Boolean> =
        try {
            NativeResult.Ok(NativeCore.validateMnemonic(phrase))
        } catch (t: Throwable) {
            NativeResult.Err(ERROR_NATIVE_UNAVAILABLE, t.javaClass.simpleName)
        }

    fun deriveAccount(mnemonic: String, passphrase: String, index: Int): NativeResult<AccountResult> {
        val obj = when (val r = callString { NativeCore.deriveAccount(mnemonic, passphrase, index) }) {
            is NativeResult.Err -> return r
            is NativeResult.Ok -> r.value
        }
        val address = obj.optString("address", "")
        val eip55 = obj.optString("addressEip55", "").ifBlank { address }
        val path = obj.optString("path", "")
        if (address.isEmpty() || path.isEmpty()) return NativeResult.Err(ERROR_MALFORMED_RESULT)
        return NativeResult.Ok(
            AccountResult(
                index = obj.optInt("index", index),
                path = path,
                address = address,
                addressEip55 = eip55
            )
        )
    }

    fun sealWallet(
        walletId: String,
        mnemonic: String,
        passphrase: String,
        pin: String,
        kTeeHex: String,
        wrappedKteeB64: String,
        securityLevel: String,
        label: String,
        createdAt: Long
    ): NativeResult<SealResult> {
        val obj = when (
            val r = callString {
                NativeCore.sealWallet(
                    walletId, mnemonic, passphrase, pin, kTeeHex,
                    wrappedKteeB64, securityLevel, label, createdAt
                )
            }
        ) {
            is NativeResult.Err -> return r
            is NativeResult.Ok -> r.value
        }
        val envelope = obj.optString("envelope", "")
        if (envelope.isBlank()) return NativeResult.Err(ERROR_MALFORMED_RESULT)
        return NativeResult.Ok(SealResult(envelope = envelope))
    }

    fun unlockWallet(
        envelopeJson: String,
        pin: String,
        kTeeHex: String,
        index: Int
    ): NativeResult<UnlockResult> {
        val obj = when (
            val r = callString { NativeCore.unlockWallet(envelopeJson, pin, kTeeHex, index) }
        ) {
            is NativeResult.Err -> return r
            is NativeResult.Ok -> r.value
        }
        val address = obj.optString("address", "")
        val eip55 = obj.optString("addressEip55", "").ifBlank { address }
        val path = obj.optString("path", "")
        if (eip55.isEmpty() || path.isEmpty()) return NativeResult.Err(ERROR_MALFORMED_RESULT)
        return NativeResult.Ok(
            UnlockResult(
                index = obj.optInt("index", index),
                address = address,
                addressEip55 = eip55,
                path = path
            )
        )
    }
}
