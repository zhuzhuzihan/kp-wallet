package com.kpwallet.signer.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.windowInsetsPadding
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.safeDrawing
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.kpwallet.signer.Screen
import com.kpwallet.signer.WalletAppState

@Composable
fun AppRoot(state: WalletAppState) {
    Surface(modifier = Modifier.fillMaxSize(), color = KpColors.Bg) {
        Box(
            modifier = Modifier
                .fillMaxSize()
                .windowInsetsPadding(WindowInsets.safeDrawing)
        ) {
            when (state.screen) {
                Screen.Boot -> BootScreen()
                Screen.Onboarding -> OnboardingScreen(state)
                Screen.CreateMnemonic -> MnemonicScreen(state)
                Screen.ConfirmBackup -> BackupConfirmScreen(state)
                Screen.RestoreInput -> RestoreScreen(state)
                Screen.PinSetup -> PinSetupScreen(state)
                Screen.Unlock -> UnlockScreen(state)
                Screen.Home -> HomeScreen(state)
                Screen.Diagnostics -> DiagnosticsScreen(state)
                Screen.Settings -> SettingsScreen(state)
            }
            if (state.busy) {
                BusyOverlay(state.busyLabel)
            }
        }
    }
}

@Composable
private fun BootScreen() {
    Box(modifier = Modifier.fillMaxSize(), contentAlignment = Alignment.Center) {
        Column(
            horizontalAlignment = Alignment.CenterHorizontally,
            verticalArrangement = Arrangement.Center
        ) {
            CircularProgressIndicator(color = KpColors.Accent, strokeWidth = 3.dp)
            Spacer(Modifier.height(14.dp))
            Text(
                text = "正在检查本地信封…",
                color = KpColors.TextSecondary,
                fontSize = 14.sp
            )
        }
    }
}
