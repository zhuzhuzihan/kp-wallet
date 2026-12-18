package com.kpwallet.signer

import android.graphics.Color as AndroidColor
import android.os.Build
import android.os.Bundle
import android.view.ViewGroup
import android.view.WindowManager
import androidx.activity.ComponentActivity
import androidx.activity.SystemBarStyle
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.viewModels
import com.kpwallet.signer.ui.AppRoot
import com.kpwallet.signer.ui.VaultTheme

class MainActivity : ComponentActivity() {

    private val appState: WalletAppState by viewModels()

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        // No screenshots, screen recordings or recents thumbnails of wallet UI.
        window.setFlags(
            WindowManager.LayoutParams.FLAG_SECURE,
            WindowManager.LayoutParams.FLAG_SECURE
        )
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            // Hide overlays that could tapjack / obscure the UI (API 31+).
            window.setHideOverlayWindows(true)
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            setRecentsScreenshotEnabled(false)
        }

        enableEdgeToEdge(
            statusBarStyle = SystemBarStyle.dark(AndroidColor.TRANSPARENT),
            navigationBarStyle = SystemBarStyle.dark(AndroidColor.TRANSPARENT)
        )

        appState.start()
        setContent {
            VaultTheme {
                AppRoot(appState)
            }
        }
        hardenTouchFiltering()
    }

    /**
     * Compose does not expose a per-composable `filterTouchesWhenObscured`
     * modifier (Compose UI 1.7); the equivalent platform guarantee is enabled
     * on the ComposeView / decor view so touches arriving through an overlay
     * are dropped before Compose sees them. Combined with
     * `setHideOverlayWindows(true)` on API 31+.
     */
    private fun hardenTouchFiltering() {
        try {
            val content = findViewById<ViewGroup>(android.R.id.content)
            if (content != null) {
                for (i in 0 until content.childCount) {
                    content.getChildAt(i).filterTouchesWhenObscured = true
                }
            }
            window.decorView.filterTouchesWhenObscured = true
        } catch (ignored: Throwable) {
            // Best-effort hardening; FLAG_SECURE and setHideOverlayWindows stay.
        }
    }

    override fun onStart() {
        super.onStart()
        // Re-sync locked state after a background stop; in-flight IO results
        // were invalidated while stopped.
        appState.onForeground()
    }

    override fun onStop() {
        super.onStop()
        if (!isChangingConfigurations) {
            // Backgrounding always locks the wallet and wipes transient
            // onboarding material, even while an IO operation is in flight.
            appState.onBackground()
        }
    }
}
