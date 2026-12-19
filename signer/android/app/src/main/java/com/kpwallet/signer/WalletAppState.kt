package com.kpwallet.signer

import android.app.Application
import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import android.os.Handler
import android.os.Looper
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.lifecycle.AndroidViewModel
import com.kpwallet.signer.core.NativeBridge
import com.kpwallet.signer.core.NativeResult
import com.kpwallet.signer.vault.AliasInfo
import com.kpwallet.signer.vault.KeyEnsureResult
import com.kpwallet.signer.vault.KeyUnwrapResult
import com.kpwallet.signer.vault.KeyWrapResult
import com.kpwallet.signer.vault.KeystoreVault
import com.kpwallet.signer.vault.VaultStore
import org.json.JSONObject
import java.security.SecureRandom
import java.util.Locale
import java.util.concurrent.Executors

sealed interface Screen {
    data object Boot : Screen
    data object Onboarding : Screen
    data object CreateMnemonic : Screen
    data object ConfirmBackup : Screen
    data object RestoreInput : Screen
    data object PinSetup : Screen
    data object Unlock : Screen
    data object Home : Screen
    data object Diagnostics : Screen
    data object Settings : Screen
}

enum class MessageKind { Info, Error }

data class UiMessage(val text: String, val kind: MessageKind)

/** One backup-confirmation question: "word at [position] is?" with 4 options. */
data class ConfirmQuestion(
    val position: Int,
    val correct: String,
    val options: List<String>
)

/** Non-secret envelope metadata used for display while locked. */
data class EnvelopeMeta(
    val walletId: String,
    val label: String,
    val address: String,
    val path: String,
    val createdAt: Long,
    val mode: String,
    val keyAlias: String,
    val securityLevel: String
)

data class DiagnosticsData(
    val strongBoxFeature: Boolean,
    val requestedLevel: String,
    val alias: AliasInfo,
    val sdkInt: Int,
    val release: String,
    val manufacturer: String,
    val model: String,
    val permissions: List<String>,
    val envelopePresent: Boolean,
    val envelopeSize: Long,
    val selfTestJson: String,
    val selfTestOk: Boolean,
    val selfTestSummary: String,
    val appVersion: String
)

private class NativeFail(val code: String) : Exception(code)

private data class SetupOutcome(
    val envelopeJson: String,
    val meta: EnvelopeMeta,
    val addressEip55: String,
    val path: String,
    val securityLevel: String
)

private data class UnlockOutcome(
    val addressEip55: String,
    val path: String
)

/**
 * State machine for the prototype signer vertical slice. All UI state lives on
 * the main thread; native / Argon2id / Keystore work runs on one background
 * executor and results are posted back to the main looper. Secrets (mnemonic,
 * k_tee, PIN) are never logged and are cleared as soon as they are no longer
 * needed (with the documented JNI String limitation noted in the README).
 */
class WalletAppState(app: Application) : AndroidViewModel(app) {

    private val mainHandler = Handler(Looper.getMainLooper())
    private val ioExecutor = Executors.newSingleThreadExecutor()
    private val rng = SecureRandom()
    private var initialized = false

    var screen by mutableStateOf<Screen>(Screen.Boot)
        private set
    var busy by mutableStateOf(false)
        private set
    var busyLabel by mutableStateOf("")
        private set
    var message by mutableStateOf<UiMessage?>(null)
        private set

    /** Envelope JSON while this session holds it (ciphertext only, no secrets). */
    var envelopeJson by mutableStateOf<String?>(null)
        private set
    var envelopeMeta by mutableStateOf<EnvelopeMeta?>(null)
        private set
    var addressEip55 by mutableStateOf("")
        private set
    var path by mutableStateOf("")
        private set
    var walletId by mutableStateOf("")
        private set
    var backupConfirmedThisSession by mutableStateOf(false)
        private set
    var securityLevelUsed by mutableStateOf("")
        private set

    /** Transient setup material; cleared after sealing or on cancel/background. */
    var mnemonicWords by mutableStateOf<List<String>>(emptyList())
        private set
    var confirmQuestions by mutableStateOf<List<ConfirmQuestion>>(emptyList())
        private set
    var pendingRestore by mutableStateOf(false)
        private set
    private var mnemonicString: String = ""

    var failedUnlocks by mutableStateOf(0)
        private set
    var backoffUntil by mutableStateOf(0L)
        private set
    /** Incremented whenever transient input (e.g. a partially typed PIN) must be dropped. */
    var inputEpoch by mutableStateOf(0)
        private set

    /** True between Activity.onStop (non-rotation) and the next onStart. */
    private var backgrounded: Boolean = false

    var diagnostics by mutableStateOf<DiagnosticsData?>(null)
        private set
    var diagnosticsLoading by mutableStateOf(false)
        private set

    private val app: Application
        get() = getApplication()

    override fun onCleared() {
        clearMnemonic()
        ioExecutor.shutdownNow()
        super.onCleared()
    }

    // ---------------------------------------------------------------- helpers

    private fun runIo(label: String, block: () -> Any?, onDone: (Result<Any?>) -> Unit) {
        val epoch = inputEpoch
        busy = true
        busyLabel = label
        ioExecutor.execute {
            val result: Result<Any?> = try {
                Result.success(block())
            } catch (t: Throwable) {
                Result.failure(t)
            }
            mainHandler.post {
                busy = false
                busyLabel = ""
                if (epoch != inputEpoch) {
                    // A lock or background reset happened while this work ran.
                    // Never deliver a stale success into an unlocked UI: discard
                    // the result and only re-sync locked state from disk when the
                    // app is in the foreground (or will be, on next onStart).
                    // Failed unlock attempts still count toward PIN backoff so
                    // backgrounding mid-Argon2id cannot reset the failure counter.
                    if (label.startsWith("解锁信封")) {
                        val t = result.exceptionOrNull()
                        if (t != null && failCode(t) == "AEAD_FAILED") {
                            recordAeadFailure(showMessage = false)
                        }
                    }
                    if (!backgrounded) resyncLockedStateFromDisk()
                    return@post
                }
                onDone(result)
            }
        }
    }

    /** Re-enter the locked flow (or onboarding) without delivering stale IO results. */
    private fun resyncLockedStateFromDisk() {
        if (screen == Screen.Boot) return
        if (VaultStore.exists(app)) {
            loadExistingOrOnboarding(clearMessage = true)
        } else if (screen == Screen.Home || screen == Screen.Diagnostics ||
            screen == Screen.Settings || screen == Screen.Unlock
        ) {
            loadExistingOrOnboarding(clearMessage = true)
        }
    }

    private fun failCode(t: Throwable): String =
        (t as? NativeFail)?.code ?: t.javaClass.simpleName

    private fun clearMnemonic() {
        mnemonicWords = emptyList()
        confirmQuestions = emptyList()
        mnemonicString = ""
    }

    private fun hex(bytes: ByteArray): String {
        val sb = StringBuilder(bytes.size * 2)
        for (b in bytes) {
            sb.append(String.format(Locale.US, "%02x", b.toInt() and 0xFF))
        }
        return sb.toString()
    }

    private fun randomHex(bytes: Int): String {
        val buf = ByteArray(bytes)
        rng.nextBytes(buf)
        return hex(buf)
    }

    private fun parseMetaOrNull(json: String): EnvelopeMeta? = try {
        val obj = JSONObject(json)
        if (obj.optInt("v", -1) != 1) {
            null
        } else {
            val meta = obj.getJSONObject("meta")
            val tee = obj.getJSONObject("factors").getJSONObject("tee")
            EnvelopeMeta(
                walletId = obj.getString("walletId"),
                label = meta.optString("label", "").ifBlank { "Main Wallet" },
                address = meta.getString("address"),
                path = meta.getString("path"),
                createdAt = meta.optLong("createdAt", 0L),
                mode = obj.optString("mode", ""),
                keyAlias = tee.optString("keyAlias", KeystoreVault.ALIAS),
                securityLevel = tee.optString("securityLevel", "")
            )
        }
    } catch (t: Throwable) {
        null
    }

    private fun loadExistingOrOnboarding(clearMessage: Boolean) {
        if (clearMessage) message = null
        val ctx = app
        if (!VaultStore.exists(ctx)) {
            envelopeJson = null
            envelopeMeta = null
            walletId = ""
            screen = Screen.Onboarding
            return
        }
        val raw = VaultStore.read(ctx)
        val meta = raw?.let { parseMetaOrNull(it) }
        envelopeJson = raw
        envelopeMeta = meta
        walletId = meta?.walletId ?: ""
        addressEip55 = ""
        path = ""
        if (meta == null) {
            message = UiMessage(
                "本地信封损坏或版本不支持（INVALID_ENVELOPE）。旧文件不会被覆盖；只能使用助记词恢复。",
                MessageKind.Error
            )
        }
        screen = Screen.Unlock
    }

    // ------------------------------------------------------------- lifecycle

    fun start() {
        if (initialized) return
        initialized = true
        screen = Screen.Boot
        runIo("检查本地信封", { VaultStore.exists(app) }) { res ->
            res.onSuccess {
                loadExistingOrOnboarding(clearMessage = true)
            }.onFailure {
                message = UiMessage("初始化失败：${failCode(it)}", MessageKind.Error)
                screen = Screen.Onboarding
            }
        }
    }

    /**
     * Called from Activity.onStop when the configuration is not changing.
     * Stops are never skipped while IO is in flight: unlocked state and
     * onboarding material are always dropped, [inputEpoch] invalidates every
     * pending [runIo] result, and the next foreground must pass through the
     * PIN screen (or onboarding) even if a background sealing/unlock finished.
     */
    fun onBackground() {
        backgrounded = true
        if (screen == Screen.Boot) return
        inputEpoch += 1
        when (screen) {
            Screen.Home, Screen.Diagnostics, Screen.Settings, Screen.Unlock -> {
                lock()
            }
            Screen.Onboarding, Screen.CreateMnemonic, Screen.ConfirmBackup,
            Screen.PinSetup, Screen.RestoreInput -> {
                clearMnemonic()
                pendingRestore = false
                message = null
                loadExistingOrOnboarding(clearMessage = true)
            }
            else -> {
                clearMnemonic()
                pendingRestore = false
            }
        }
    }

    /** Called from Activity.onStart. Re-syncs locked state after a background stop. */
    fun onForeground() {
        if (!backgrounded) return
        backgrounded = false
        if (screen == Screen.Boot || busy) return
        when (screen) {
            Screen.Onboarding, Screen.Unlock,
            Screen.CreateMnemonic, Screen.ConfirmBackup, Screen.PinSetup, Screen.RestoreInput -> {
                clearMnemonic()
                pendingRestore = false
                loadExistingOrOnboarding(clearMessage = true)
            }
            else -> Unit
        }
    }

    // ------------------------------------------------------------ onboarding

    fun showOnboarding() {
        message = null
        screen = Screen.Onboarding
    }

    fun beginCreate() {
        message = null
        clearMnemonic()
        pendingRestore = false
        runIo("生成 24 词助记词", {
            when (val r = NativeBridge.generateMnemonic()) {
                is NativeResult.Ok -> r.value.mnemonic
                is NativeResult.Err -> throw NativeFail(r.code)
            }
        }) { res ->
            res.onSuccess { value ->
                val mnemonic = value as String
                val words = mnemonic.split(" ").filter { it.isNotEmpty() }
                if (words.size != 24) {
                    message = UiMessage("助记词生成返回了 ${words.size} 个单词，已中止。", MessageKind.Error)
                    screen = Screen.Onboarding
                } else {
                    mnemonicWords = words
                    mnemonicString = mnemonic
                    screen = Screen.CreateMnemonic
                }
            }.onFailure { t ->
                message = UiMessage("生成助记词失败：${failCode(t)}", MessageKind.Error)
                screen = Screen.Onboarding
            }
        }
    }

    fun cancelCreate() {
        clearMnemonic()
        pendingRestore = false
        message = null
        screen = Screen.Onboarding
    }

    fun beginBackupConfirmation() {
        val words = mnemonicWords
        if (words.size != 24) {
            message = UiMessage("助记词状态丢失，请重新创建。", MessageKind.Error)
            screen = Screen.Onboarding
            return
        }
        confirmQuestions = buildQuestions(words)
        message = null
        screen = Screen.ConfirmBackup
    }

    private fun buildQuestions(words: List<String>): List<ConfirmQuestion> {
        val positions = (0 until 24).toMutableList()
        java.util.Collections.shuffle(positions, rng)
        return positions.take(3).sorted().map { pos ->
            val correct = words[pos]
            val pool = words.withIndex()
                .filter { it.index != pos && it.value != correct }
                .map { it.value }
                .distinct()
                .toMutableList()
            java.util.Collections.shuffle(pool, rng)
            val options = (pool.take(3) + correct).toMutableList()
            java.util.Collections.shuffle(options, rng)
            ConfirmQuestion(position = pos, correct = correct, options = options.toList())
        }
    }

    fun backToMnemonic() {
        if (mnemonicWords.size == 24) {
            message = null
            screen = Screen.CreateMnemonic
        }
    }

    fun confirmBackupComplete() {
        if (mnemonicWords.size != 24) {
            message = UiMessage("助记词状态丢失，请重新创建。", MessageKind.Error)
            screen = Screen.Onboarding
            return
        }
        backupConfirmedThisSession = !pendingRestore
        message = null
        screen = Screen.PinSetup
    }

    // --------------------------------------------------------------- restore

    fun beginRestore() {
        message = null
        clearMnemonic()
        pendingRestore = false
        screen = Screen.RestoreInput
    }

    fun cancelRestore() {
        clearMnemonic()
        pendingRestore = false
        loadExistingOrOnboarding(clearMessage = true)
    }

    fun submitRestore(raw: String) {
        val normalized = NativeBridge.normalizeMnemonic(raw)
        val words = normalized.split(" ").filter { it.isNotEmpty() }
        if (words.size != 24) {
            message = UiMessage("需要恰好 24 个单词，当前输入 ${words.size} 个。", MessageKind.Error)
            return
        }
        message = null
        runIo("校验助记词（BIP39）", {
            when (val r = NativeBridge.validateMnemonic(normalized)) {
                is NativeResult.Ok -> r.value
                is NativeResult.Err -> throw NativeFail(r.code)
            }
        }) { res ->
            res.onSuccess { value ->
                val ok = value as Boolean
                if (!ok) {
                    message = UiMessage(
                        "助记词无效：不是合法的 24 词 BIP39 助记词（单词或校验和不正确），请核对后重试。",
                        MessageKind.Error
                    )
                } else {
                    mnemonicWords = words
                    mnemonicString = normalized
                    pendingRestore = true
                    backupConfirmedThisSession = false
                    message = null
                    screen = Screen.PinSetup
                }
            }.onFailure { t ->
                message = UiMessage("校验助记词失败：${failCode(t)}", MessageKind.Error)
            }
        }
    }

    // -------------------------------------------------------------- PIN setup

    fun cancelPinSetup() {
        clearMnemonic()
        pendingRestore = false
        loadExistingOrOnboarding(clearMessage = true)
    }

    fun setupWalletWithPin(pin: String) {
        if (pin.length < 8) {
            message = UiMessage("支付 PIN 至少 8 位数字。", MessageKind.Error)
            return
        }
        val mnemonic = mnemonicString
        if (mnemonic.isBlank() || mnemonicWords.size != 24) {
            message = UiMessage("助记词状态丢失，请返回重新开始。", MessageKind.Error)
            screen = Screen.Onboarding
            return
        }
        val restoreMode = pendingRestore
        val backupOk = backupConfirmedThisSession && !restoreMode
        message = null
        runIo("封装 Keystore 因子并创建信封（Argon2id 计算中）", {
            val ctx: Context = app
            val ensured = KeystoreVault.ensureKey(ctx)
            val requestedLevel = when (ensured) {
                is KeyEnsureResult.Ok -> ensured.securityLevel
                is KeyEnsureResult.Err -> throw NativeFail(ensured.code)
            }
            val kTee = ByteArray(KeystoreVault.K_TEE_LEN)
            rng.nextBytes(kTee)
            try {
                val kTeeHex = hex(kTee)
                val wrapped = when (val w = KeystoreVault.wrap(ctx, kTee)) {
                    is KeyWrapResult.Ok -> w
                    is KeyWrapResult.Err -> throw NativeFail(w.code)
                }
                val newWalletId = randomHex(16)
                val createdAt = System.currentTimeMillis() / 1000L
                val sealed = when (
                    val r = NativeBridge.sealWallet(
                        walletId = newWalletId,
                        mnemonic = mnemonic,
                        passphrase = "",
                        pin = pin,
                        kTeeHex = kTeeHex,
                        wrappedKteeB64 = wrapped.wrappedKteeB64,
                        securityLevel = wrapped.securityLevel,
                        label = "Main Wallet",
                        createdAt = createdAt
                    )
                ) {
                    is NativeResult.Ok -> r.value
                    is NativeResult.Err -> throw NativeFail(r.code)
                }
                // Verify the new envelope decrypts with the same factors before
                // it is ever written to disk (fail closed, no unverified envelope).
                val verified = when (
                    val r = NativeBridge.unlockWallet(sealed.envelope, pin, kTeeHex, 0)
                ) {
                    is NativeResult.Ok -> r.value
                    is NativeResult.Err -> throw NativeFail("VERIFY_" + r.code)
                }
                val meta = parseMetaOrNull(sealed.envelope)
                    ?: throw NativeFail("VERIFY_MALFORMED_ENVELOPE")
                SetupOutcome(
                    envelopeJson = sealed.envelope,
                    meta = meta,
                    addressEip55 = verified.addressEip55,
                    path = verified.path,
                    securityLevel = requestedLevel
                )
            } finally {
                kTee.fill(0)
            }
        }) { res ->
            res.onSuccess { value ->
                val out = value as SetupOutcome
                if (!VaultStore.writeAtomic(app, out.envelopeJson)) {
                    message = UiMessage(
                        "写入本地信封失败（原子写未完成）。信封未保存，请重试。",
                        MessageKind.Error
                    )
                } else {
                    envelopeJson = out.envelopeJson
                    envelopeMeta = out.meta
                    addressEip55 = out.addressEip55
                    path = out.path
                    walletId = out.meta.walletId
                    securityLevelUsed = out.securityLevel
                    backupConfirmedThisSession = backupOk
                    failedUnlocks = 0
                    backoffUntil = 0L
                    clearMnemonic()
                    pendingRestore = false
                    message = null
                    screen = Screen.Home
                }
            }.onFailure { t ->
                val code = failCode(t)
                val text = if (code.startsWith("VERIFY_")) {
                    "信封自检失败（${code.removePrefix("VERIFY_")}），未写入任何钱包数据。"
                } else {
                    "创建钱包失败：$code"
                }
                message = UiMessage(text, MessageKind.Error)
            }
        }
    }

    // ----------------------------------------------------------------- unlock

    fun attemptUnlock(pin: String) {
        val now = System.currentTimeMillis()
        if (now < backoffUntil) {
            val secs = (backoffUntil - now + 999L) / 1000L
            message = UiMessage("连续失败次数过多，请等待 ${secs} 秒后再试。", MessageKind.Error)
            return
        }
        if (pin.length < 8) {
            message = UiMessage("支付 PIN 至少 8 位数字。", MessageKind.Error)
            return
        }
        val ctx: Context = app
        val raw = VaultStore.read(ctx)
        if (raw == null) {
            message = UiMessage("本地信封不存在，请创建或恢复钱包。", MessageKind.Error)
            return
        }
        message = null
        runIo("解锁信封（Argon2id 计算中）", {
            val env = JSONObject(raw)
            val tee = env.getJSONObject("factors").getJSONObject("tee")
            val wrapped = tee.optString("wrappedKtee", "")
            if (wrapped.isEmpty()) throw NativeFail("ENVELOPE_NO_WRAPPED_KTEE")
            val kTee = when (val u = KeystoreVault.unwrap(ctx, wrapped)) {
                is KeyUnwrapResult.Ok -> u.kTee
                is KeyUnwrapResult.Err -> throw NativeFail(u.code)
            }
            try {
                when (val r = NativeBridge.unlockWallet(raw, pin, hex(kTee), 0)) {
                    is NativeResult.Ok -> UnlockOutcome(r.value.addressEip55, r.value.path)
                    is NativeResult.Err -> throw NativeFail(r.code)
                }
            } finally {
                kTee.fill(0)
            }
        }) { res ->
            res.onSuccess { value ->
                val out = value as UnlockOutcome
                val meta = parseMetaOrNull(raw)
                if (meta == null) {
                    message = UiMessage("信封解析失败（INVALID_ENVELOPE）。", MessageKind.Error)
                } else {
                    envelopeJson = raw
                    envelopeMeta = meta
                    walletId = meta.walletId
                    addressEip55 = out.addressEip55
                    path = out.path
                    securityLevelUsed = meta.securityLevel
                    backupConfirmedThisSession = false
                    failedUnlocks = 0
                    backoffUntil = 0L
                    message = null
                    screen = Screen.Home
                }
            }.onFailure { t ->
                val code = failCode(t)
                when (code) {
                    "AEAD_FAILED" -> recordAeadFailure(showMessage = true)
                    "KEY_UNAVAILABLE" -> message = UiMessage(
                        "Keystore 密钥不可用（KEY_UNAVAILABLE）：可能已卸载重装或密钥已失效。旧信封无法解密，只能使用助记词恢复（恢复会写入新信封并替换旧信封）。",
                        MessageKind.Error
                    )
                    "KEY_UNWRAP_FAILED" -> message = UiMessage(
                        "Keystore 解包失败（KEY_UNWRAP_FAILED）：密钥与信封不匹配或包装数据损坏。旧信封无法解密，只能使用助记词恢复。",
                        MessageKind.Error
                    )
                    "ENVELOPE_NO_WRAPPED_KTEE" -> message = UiMessage(
                        "信封缺少 wrappedKtee（ENVELOPE_NO_WRAPPED_KTEE），无法解锁，请使用助记词恢复。",
                        MessageKind.Error
                    )
                    "INVALID_ENVELOPE" -> message = UiMessage(
                        "信封损坏或版本不支持（INVALID_ENVELOPE），请使用助记词恢复。",
                        MessageKind.Error
                    )
                    "INVALID_PIN" -> message = UiMessage(
                        "PIN 不符合策略（INVALID_PIN），至少 8 位数字。",
                        MessageKind.Error
                    )
                    "ACCOUNT_MISMATCH" -> message = UiMessage(
                        "账户派生地址与信封不一致（ACCOUNT_MISMATCH），已拒绝解锁。",
                        MessageKind.Error
                    )
                    else -> message = UiMessage("解锁失败：$code", MessageKind.Error)
                }
            }
        }
    }

    /** Count an AEAD_FAILED unlock attempt and apply the escalating PIN backoff. */
    private fun recordAeadFailure(showMessage: Boolean) {
        failedUnlocks += 1
        if (failedUnlocks >= 3) {
            val shift = (failedUnlocks - 3).coerceIn(0, 4)
            val delayMs = (30_000L * (1L shl shift)).coerceAtMost(300_000L)
            backoffUntil = System.currentTimeMillis() + delayMs
            if (showMessage) {
                message = UiMessage(
                    "支付 PIN 错误或信封认证失败（AEAD_FAILED）。已连续失败 $failedUnlocks 次，需等待 ${delayMs / 1000} 秒后重试。",
                    MessageKind.Error
                )
            }
        } else if (showMessage) {
            message = UiMessage(
                "支付 PIN 错误或信封认证失败（AEAD_FAILED）。再失败 ${3 - failedUnlocks} 次将进入退避等待。",
                MessageKind.Error
            )
        }
    }

    // ------------------------------------------------------------------- lock

    fun lock() {
        clearMnemonic()
        inputEpoch += 1
        val restoredMeta = envelopeMeta ?: envelopeJson?.let { parseMetaOrNull(it) }
            ?: VaultStore.read(app)?.let { parseMetaOrNull(it) }
        envelopeMeta = restoredMeta
        walletId = restoredMeta?.walletId ?: walletId
        addressEip55 = ""
        path = ""
        backupConfirmedThisSession = false
        // failedUnlocks / backoffUntil intentionally survive manual lock and
        // backgrounding so leaving the screen cannot reset PIN backoff.
        message = null
        screen = Screen.Unlock
    }

    // ----------------------------------------------------------------- delete

    fun deleteWallet() {
        message = null
        runIo("删除本地信封与 Keystore 密钥", {
            val ctx: Context = app
            val keyDeleted = KeystoreVault.deleteKey(ctx)
            VaultStore.delete(ctx)
            keyDeleted
        }) { res ->
            res.onSuccess { value ->
                val keyDeleted = value as Boolean
                envelopeJson = null
                envelopeMeta = null
                addressEip55 = ""
                path = ""
                walletId = ""
                securityLevelUsed = ""
                backupConfirmedThisSession = false
                failedUnlocks = 0
                backoffUntil = 0L
                clearMnemonic()
                pendingRestore = false
                message = UiMessage(
                    if (keyDeleted) {
                        "钱包已删除：本地信封与 Keystore alias ${KeystoreVault.ALIAS} 已清除。"
                    } else {
                        "本地信封已删除；Keystore alias 清除未确认（可能本就不存在）。"
                    },
                    MessageKind.Info
                )
                screen = Screen.Onboarding
            }.onFailure { t ->
                message = UiMessage("删除钱包失败：${failCode(t)}", MessageKind.Error)
            }
        }
    }

    // ------------------------------------------------------------ navigation

    fun openHome() {
        if (addressEip55.isEmpty()) {
            loadExistingOrOnboarding(clearMessage = true)
        } else {
            message = null
            screen = Screen.Home
        }
    }

    fun openSettings() {
        if (addressEip55.isEmpty()) return
        message = null
        screen = Screen.Settings
    }

    fun openDiagnostics() {
        if (addressEip55.isEmpty()) return
        message = null
        screen = Screen.Diagnostics
        refreshDiagnostics()
    }

    fun refreshDiagnostics() {
        if (diagnosticsLoading) return
        diagnosticsLoading = true
        runIo("执行诊断", {
            val ctx: Context = app
            val pm = ctx.packageManager
            @Suppress("DEPRECATION")
            val pkgInfo = pm.getPackageInfo(ctx.packageName, PackageManager.GET_PERMISSIONS)
            @Suppress("DEPRECATION")
            val permissions = pkgInfo.requestedPermissions?.toList() ?: emptyList()
            val strongBox = pm.hasSystemFeature(PackageManager.FEATURE_STRONGBOX_KEYSTORE)
            val alias = KeystoreVault.describeKey(ctx)
            val envFile = VaultStore.envelopeFile(ctx)
            val envPresent = envFile.isFile && envFile.length() > 0L
            val envSize = if (envFile.isFile) envFile.length() else 0L
            var selfTestJson = "{\"ok\":false,\"error\":\"NATIVE_UNAVAILABLE\"}"
            var selfTestOk = false
            var selfTestSummary = "NativeCore 不可用"
            when (val r = NativeBridge.selfTest()) {
                is NativeResult.Ok -> {
                    selfTestJson = r.value.toString()
                    selfTestOk = true
                    val tests = r.value.optJSONArray("tests")
                    val names = mutableListOf<String>()
                    if (tests != null) {
                        for (i in 0 until tests.length()) names.add(tests.optString(i, "?"))
                    }
                    val count = r.value.optInt("count", names.size)
                    selfTestSummary = "通过 $count 项：${names.joinToString(", ")}"
                }
                is NativeResult.Err -> {
                    selfTestJson = "{\"ok\":false,\"error\":\"${r.code}\"}"
                    selfTestOk = false
                    selfTestSummary = "失败：${r.code}"
                }
            }
            DiagnosticsData(
                strongBoxFeature = strongBox,
                requestedLevel = KeystoreVault.requestedSecurityLevel(ctx),
                alias = alias,
                sdkInt = Build.VERSION.SDK_INT,
                release = Build.VERSION.RELEASE ?: "",
                manufacturer = Build.MANUFACTURER ?: "",
                model = Build.MODEL ?: "",
                permissions = permissions,
                envelopePresent = envPresent,
                envelopeSize = envSize,
                selfTestJson = selfTestJson,
                selfTestOk = selfTestOk,
                selfTestSummary = selfTestSummary,
                appVersion = BuildConfig.VERSION_NAME
            )
        }) { res ->
            diagnosticsLoading = false
            res.onSuccess { value ->
                diagnostics = value as DiagnosticsData
            }.onFailure { t ->
                message = UiMessage("诊断执行失败：${failCode(t)}", MessageKind.Error)
            }
        }
    }
}
