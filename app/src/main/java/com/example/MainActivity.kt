package com.example

import android.os.Bundle
import android.os.StrictMode
import android.view.WindowManager
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.ViewModelProvider
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.compose.currentStateAsState
import com.example.data.CveSyncManager
import com.example.data.SecurityRepository
import com.example.data.ThemePreferencesStore
import com.example.data.local.SecurityDatabase
import com.example.deep.DeepAnalysisViewModel
import com.example.engine.ScanEngine
import com.example.model.MainTab
import com.example.model.ThemeMode
import com.example.scanner.AccessibilityAuditScanner
import com.example.scanner.ApkSelfIntegrityModule
import com.example.scanner.AppPermissionScanner
import com.example.scanner.BankingAuditModule
import com.example.scanner.CryptoAuditModule
import com.example.scanner.CveCorrelationModule
import com.example.scanner.KnoxAuditModule
import com.example.scanner.NetworkAuditScanner
import com.example.scanner.SystemAuditScanner
import com.example.ui.SecurityViewModel
import com.example.ui.TitaniumGuardApp
import com.example.ui.theme.TitaniumGuardTheme
import com.example.util.IconSwitchResult
import com.example.util.LauncherIconManager

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        if (BuildConfig.DEBUG) {
            StrictMode.setThreadPolicy(
                StrictMode.ThreadPolicy.Builder()
                    .detectDiskReads()
                    .detectDiskWrites()
                    .detectNetwork()
                    .penaltyLog()
                    .build()
            )
            StrictMode.setVmPolicy(
                StrictMode.VmPolicy.Builder()
                    .detectLeakedClosableObjects()
                    .detectActivityLeaks()
                    .penaltyLog()
                    .build()
            )
        }
        enableEdgeToEdge()

        // Tapjacking / overlay defense on root window
        window.decorView.filterTouchesWhenObscured = true

        val appCtx = applicationContext
        val viewModel = ViewModelProvider(
            this,
            object : ViewModelProvider.Factory {
                @Suppress("UNCHECKED_CAST")
                override fun <T : androidx.lifecycle.ViewModel> create(modelClass: Class<T>): T {
                    require(modelClass.isAssignableFrom(SecurityViewModel::class.java)) {
                        "Unknown ViewModel class: ${modelClass.name}"
                    }
                    val db = SecurityDatabase.getInstance(appCtx)
                    val dao = db.securityDao()
                    val repository = SecurityRepository(appCtx, dao)
                    val themeStore = ThemePreferencesStore(appCtx)
                    val cveSyncManager = CveSyncManager(dao)
                    val systemScanner = SystemAuditScanner(appCtx)
                    val networkScanner = NetworkAuditScanner(appCtx)
                    val knoxModule = KnoxAuditModule(appCtx)
                    val appScanner = AppPermissionScanner(appCtx)
                    val accessibilityScanner = AccessibilityAuditScanner(appCtx)
                    val apkModule = ApkSelfIntegrityModule(appCtx)
                    val cveModule = CveCorrelationModule(dao, cveSyncManager)
                    val cryptoModule = CryptoAuditModule(appCtx)
                    val bankingModule = BankingAuditModule(appCtx)
                    val scanEngine = ScanEngine(
                        listOf(
                            systemScanner,
                            knoxModule,
                            appScanner,
                            accessibilityScanner,
                            networkScanner,
                            apkModule,
                            cveModule,
                            cryptoModule,
                            bankingModule
                        )
                    )
                    return SecurityViewModel(
                        scanEngine = scanEngine,
                        systemScanner = systemScanner,
                        networkScanner = networkScanner,
                        knoxModule = knoxModule,
                        apkModule = apkModule,
                        cveSyncManager = cveSyncManager,
                        repository = repository,
                        themeStore = themeStore
                    ) as T
                }
            }
        )[SecurityViewModel::class.java]

        val deepViewModel = ViewModelProvider(
            this,
            DeepAnalysisViewModel.Factory(appCtx)
        )[DeepAnalysisViewModel::class.java]

        // FLAG_SECURE remains opt-in default OFF on SHIELD so streaming emulators work cleanly.
        if (viewModel.uiState.value.flagSecureEnabled) {
            window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        } else {
            window.clearFlags(WindowManager.LayoutParams.FLAG_SECURE)
        }

        setContent {
            val state by viewModel.uiState.collectAsStateWithLifecycle()
            val shouldSecure = state.flagSecureEnabled ||
                state.selectedTab == MainTab.NETWORK ||
                state.selectedTab == MainTab.DEEP
            LaunchedEffect(shouldSecure) {
                if (shouldSecure) {
                    window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
                } else {
                    window.clearFlags(WindowManager.LayoutParams.FLAG_SECURE)
                }
            }

            val systemDark = isSystemInDarkTheme()
            val isDarkTheme = when (state.themeMode) {
                ThemeMode.AUTO -> systemDark
                ThemeMode.DARK -> true
                ThemeMode.LIGHT -> false
            }

            // Icon switches are NEVER executed silently mid-scan or during background composition:
            // they require user confirmation (or explicit ALWAYS_SWITCH opt-in) and wait for idle + RESUMED.
            val lifecycleOwner = LocalLifecycleOwner.current
            val lifecycleState by lifecycleOwner.lifecycle.currentStateAsState()
            LaunchedEffect(state.pendingIconApplyDark, state.isScanning, lifecycleState) {
                val targetDark = state.pendingIconApplyDark ?: return@LaunchedEffect
                if (state.isScanning) return@LaunchedEffect
                if (!lifecycleState.isAtLeast(Lifecycle.State.RESUMED)) {
                    return@LaunchedEffect
                }
                viewModel.consumePendingIconSwitch()
                val result = withContext(Dispatchers.IO) {
                    LauncherIconManager.applyIconForDarkTheme(appCtx, targetDark)
                }
                if (result != IconSwitchResult.NO_CHANGE) {
                    viewModel.notifyIconSwitchResult(result)
                }
            }

            val handleSelectThemeMode: (ThemeMode) -> Unit = { mode ->
                val targetIsDark = when (mode) {
                    ThemeMode.AUTO -> systemDark
                    ThemeMode.DARK -> true
                    ThemeMode.LIGHT -> false
                }
                val needsIconSwitch = LauncherIconManager.needsIconSwitch(appCtx, targetIsDark)
                viewModel.selectThemeMode(
                    mode = mode,
                    targetIsDark = targetIsDark,
                    iconNeedsSwitch = needsIconSwitch
                )
            }

            TitaniumGuardTheme(
                darkTheme = isDarkTheme,
                useDynamicColor = state.useDynamicColor,
                reduceTransparency = state.reduceTransparency
            ) {
                TitaniumGuardApp(
                    viewModel = viewModel,
                    deepViewModel = deepViewModel,
                    isDarkTheme = isDarkTheme,
                    onToggleTheme = { handleSelectThemeMode(state.themeMode.next()) },
                    onSelectThemeMode = handleSelectThemeMode
                )
            }
        }
    }
}
