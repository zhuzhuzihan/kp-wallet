package com.kpwallet.signer.core

/**
 * JNI surface of the Rust native core (`crates/wallet-jni`, packaged as
 * `libwallet_jni.so` in `jniLibs/<abi>/`).
 *
 * The class and method names/signatures are a hard contract with the Rust
 * side: `Java_com_kpwallet_signer_core_NativeCore_<method>`. Every function
 * returning [String] returns JSON shaped either `{"ok":true,...}` or
 * `{"ok":false,"error":"CODE"}`. Errors never contain mnemonics, seeds, PINs
 * or factor material.
 */
object NativeCore {
    init {
        System.loadLibrary("wallet_jni")
    }

    @JvmStatic
    external fun selfTest(): String

    @JvmStatic
    external fun generateMnemonic(): String

    @JvmStatic
    external fun validateMnemonic(phrase: String): Boolean

    @JvmStatic
    external fun deriveAccount(mnemonic: String, passphrase: String, index: Int): String

    @JvmStatic
    external fun sealWallet(
        walletId: String,
        mnemonic: String,
        passphrase: String,
        pin: String,
        kTeeHex: String,
        wrappedKteeB64: String,
        securityLevel: String,
        label: String,
        createdAt: Long
    ): String

    @JvmStatic
    external fun unlockWallet(
        envelopeJson: String,
        pin: String,
        kTeeHex: String,
        index: Int
    ): String
}
