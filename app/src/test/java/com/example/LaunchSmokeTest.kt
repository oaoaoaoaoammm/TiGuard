package com.example

import android.content.res.Configuration
import android.view.WindowManager
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.hasTestTag
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.compose.ui.test.onAllNodesWithTag
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.test.performScrollToNode
import com.example.data.SecurityRepository
import com.example.data.local.SecurityDatabase
import com.example.model.IconSyncPolicy
import com.example.model.ThemeMode
import com.example.util.LauncherIconManager
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36], qualifiers = "w412dp-h915dp-xxhdpi")
class LaunchSmokeTest {

    @get:Rule
    val composeRule = createAndroidComposeRule<MainActivity>()

    @Test
    fun chaosNavigationLanguageAndDoubleAuditDoNotCrash() {
        composeRule.waitForIdle()

        // Rapid double-tap on Run Audit immediately on launch
        composeRule.onNodeWithTag("run_audit_button").performClick()
        composeRule.onNodeWithTag("language_toggle_button").performClick()
        composeRule.onNodeWithTag("language_toggle_button").performClick()

        // Rapid tab hopping while audit runs in background
        composeRule.onNodeWithTag("nav_network").performClick()
        composeRule.onNodeWithTag("refresh_network_button").performClick()
        composeRule.onNodeWithTag("nav_knox").performClick()
        composeRule.onNodeWithTag("knox_filter_auto_blocker").performClick()
        composeRule.onNodeWithTag("knox_item_ab_enable").performClick()
        composeRule.onNodeWithTag("knox_item_ab_enable").performClick()
        composeRule.onNodeWithTag("knox_item_ab_enable").performClick()
        composeRule.onNodeWithTag("knox_filter_all").performClick()
        composeRule.onNodeWithTag("nav_history").performClick()
        composeRule.onNodeWithTag("nav_shield").performClick()

        // Toggle filter chips rapidly
        composeRule.onNodeWithTag("filter_chip_issues").performScrollTo().performClick()
        composeRule.onNodeWithTag("filter_chip_encryption").performScrollTo().performClick()
        composeRule.onNodeWithTag("filter_chip_all").performScrollTo().performClick()

        // Switch language to EN and back to RU on expanded check card
        composeRule.onNodeWithTag("language_toggle_button").performClick()
        composeRule.waitForIdle()
        composeRule.onNodeWithTag("nav_history").performClick()
        composeRule.waitForIdle()
    }

    @Test
    fun emptyHistoryCtaReturnsToShield() {
        composeRule.waitForIdle()
        composeRule.onNodeWithTag("nav_history").performClick()
        composeRule.waitForIdle()

        val ctaExists = composeRule.onAllNodesWithTag("history_empty_cta")
            .fetchSemanticsNodes().isNotEmpty()
        if (ctaExists) {
            composeRule.onNodeWithTag("history_empty_cta").performScrollTo().performClick()
            composeRule.waitForIdle()
            composeRule.onNodeWithTag("run_audit_button").assertExists()
        }
    }

    @Test
    fun knoxFiltersAndClearDialogSafeFlow() {
        composeRule.waitForIdle()
        composeRule.onNodeWithTag("nav_knox").performClick()
        composeRule.onNodeWithTag("knox_filter_knox_vault").performScrollTo().performClick()
        composeRule.onNodeWithTag("knox_filter_anti_theft").performScrollTo().performClick()
        composeRule.onNodeWithTag("knox_filter_privacy_permissions").performScrollTo().performClick()
        composeRule.onNodeWithTag("knox_filter_hardware").performScrollTo().performClick()
        composeRule.onNodeWithTag("knox_filter_all").performScrollTo().performClick()
        composeRule.waitForIdle()

        // Confirm activity recreation does not crash
        composeRule.activityRule.scenario.recreate()
        composeRule.waitForIdle()
        composeRule.onNodeWithTag("nav_shield").performClick()
        composeRule.waitForIdle()
    }

    @Test
    fun expandedFontScaleRendersWithoutCrash() {
        composeRule.waitForIdle()
        composeRule.activity.runOnUiThread {
            val config = composeRule.activity.resources.configuration
            config.fontScale = 2.0f
            @Suppress("DEPRECATION")
            composeRule.activity.resources.updateConfiguration(
                config,
                composeRule.activity.resources.displayMetrics
            )
        }
        composeRule.waitForIdle()
        composeRule.onNodeWithTag("nav_network").performClick()
        composeRule.waitForIdle()
        composeRule.onNodeWithTag("nav_knox").performClick()
        composeRule.waitForIdle()
        composeRule.onNodeWithTag("nav_shield").performClick()
        composeRule.waitForIdle()
    }

    @Test
    fun expandEveryFilterAndCheckCard() {
        composeRule.waitForIdle()
        composeRule.onNodeWithTag("run_audit_button").performClick()
        composeRule.waitForIdle()
        composeRule.onNodeWithTag("filter_chip_system").performScrollTo().performClick()
        composeRule.waitForIdle()
        // Wait for background scan to save and populate checks, then scroll to card
        val deadline = System.currentTimeMillis() + 10_000L
        var found = false
        while (!found && System.currentTimeMillis() < deadline) {
            composeRule.waitForIdle()
            found = runCatching {
                composeRule.onNodeWithTag("shield_lazy_list")
                    .performScrollToNode(hasTestTag("check_card_os_version"))
                true
            }.getOrDefault(false)
            if (!found) Thread.sleep(200)
        }
        composeRule.onNodeWithTag("check_card_os_version").performClick()
        composeRule.waitForIdle()
        composeRule.onNodeWithTag("check_card_os_version").performClick()
        composeRule.waitForIdle()
    }

    @Test
    fun themeToggleAcrossTabsDoesNotCrash() {
        composeRule.waitForIdle()
        composeRule.onNodeWithTag("theme_toggle_button").performClick()
        composeRule.waitForIdle()
        composeRule.onNodeWithTag("nav_network").performClick()
        composeRule.waitForIdle()
        composeRule.onNodeWithTag("nav_knox").performClick()
        composeRule.waitForIdle()
        composeRule.onNodeWithTag("nav_history").performClick()
        composeRule.waitForIdle()
        composeRule.onNodeWithTag("theme_toggle_button").performClick()
        composeRule.waitForIdle()
        composeRule.onNodeWithTag("nav_shield").performClick()
        composeRule.waitForIdle()
    }

    @Test
    fun scanModesAndSheetsOpenWithoutCrash() {
        composeRule.waitForIdle()
        composeRule.onNodeWithTag("scan_mode_emergency").performClick()
        composeRule.waitForIdle()
        composeRule.onNodeWithTag("scan_mode_deep").performClick()
        composeRule.waitForIdle()
        composeRule.onNodeWithTag("run_audit_button").performClick()
        composeRule.waitForIdle()
        composeRule.onNodeWithTag("explain_score_button").performScrollTo().performClick()
        composeRule.waitForIdle()
    }

    @Test
    fun defaultLaunchDoesNotSetFlagSecure() {
        composeRule.waitForIdle()
        val flags = composeRule.activity.window.attributes.flags
        assertEquals(0, flags and WindowManager.LayoutParams.FLAG_SECURE)
    }

    @Test
    fun networkTabEnablesFlagSecureAndLeavingClearsIt() {
        composeRule.waitForIdle()
        composeRule.onNodeWithTag("nav_network").performClick()
        composeRule.waitForIdle()
        val netFlags = composeRule.activity.window.attributes.flags
        assertEquals(
            WindowManager.LayoutParams.FLAG_SECURE,
            netFlags and WindowManager.LayoutParams.FLAG_SECURE
        )
        composeRule.onNodeWithTag("nav_shield").performClick()
        composeRule.waitForIdle()
        val shieldFlags = composeRule.activity.window.attributes.flags
        assertEquals(0, shieldFlags and WindowManager.LayoutParams.FLAG_SECURE)
    }

    @Test
    fun deepTabEnablesFlagSecureAndOpensFaq() {
        composeRule.waitForIdle()
        composeRule.onNodeWithTag("nav_deep").performClick()
        composeRule.waitForIdle()
        val deepFlags = composeRule.activity.window.attributes.flags
        assertEquals(
            WindowManager.LayoutParams.FLAG_SECURE,
            deepFlags and WindowManager.LayoutParams.FLAG_SECURE
        )
        composeRule.onNodeWithTag("deep_faq_button").performClick()
        composeRule.waitForIdle()
    }

    @Test
    fun iconSwitchConfirmDialog_keepCurrentPreservesAliasAndSwitchesTheme() {
        composeRule.waitForIdle()
        val initialAlias = LauncherIconManager.activeAlias(composeRule.activity)
        // Default theme is LIGHT -> toggle asks to switch to DARK icon
        composeRule.onNodeWithTag("theme_toggle_button").performClick()
        composeRule.waitForIdle()

        composeRule.onNodeWithTag("icon_switch_dialog").assertIsDisplayed()
        composeRule.onNodeWithTag("icon_switch_keep_button").performClick()
        composeRule.waitForIdle()

        assertTrue(
            composeRule.onAllNodesWithTag("icon_switch_dialog").fetchSemanticsNodes().isEmpty()
        )
        val repo = SecurityRepository(
            composeRule.activity,
            SecurityDatabase.getInstance(composeRule.activity).securityDao()
        )
        assertEquals(ThemeMode.DARK, repo.loadThemeMode())
        assertEquals(initialAlias, LauncherIconManager.activeAlias(composeRule.activity))
    }

    @Test
    fun iconSwitchConfirmDialog_dontAskAgainPersistsPolicyAndToolsReEnablesPrompt() {
        composeRule.waitForIdle()
        // 1. Toggle Light -> Dark with "Don't ask again" + Confirm
        composeRule.onNodeWithTag("theme_toggle_button").performClick()
        composeRule.waitForIdle()
        composeRule.onNodeWithTag("icon_switch_dialog").assertIsDisplayed()
        composeRule.onNodeWithTag("icon_switch_dont_ask_row").performClick()
        composeRule.onNodeWithTag("icon_switch_confirm_button").performClick()
        composeRule.waitForIdle()

        val repo = SecurityRepository(
            composeRule.activity,
            SecurityDatabase.getInstance(composeRule.activity).securityDao()
        )
        assertEquals(IconSyncPolicy.ALWAYS_SWITCH, repo.loadIconSyncPolicy())
        assertEquals(LauncherIconManager.ALIAS_DARK, LauncherIconManager.activeAlias(composeRule.activity))

        // 2. Toggle Dark -> Auto/Light: no dialog should appear now
        composeRule.onNodeWithTag("theme_toggle_button").performClick()
        composeRule.waitForIdle()
        assertTrue(
            composeRule.onAllNodesWithTag("icon_switch_dialog").fetchSemanticsNodes().isEmpty()
        )

        // 3. Re-enable "Ask each time" via Tools sheet and verify dialog returns
        composeRule.onNodeWithTag("tools_button").performClick()
        composeRule.waitForIdle()
        composeRule.onNodeWithTag("icon_sync_policy_ask_confirm").performScrollTo().performClick()
        composeRule.onNodeWithTag("theme_mode_light").performScrollTo().performClick()
        composeRule.waitForIdle()
        composeRule.activity.runOnUiThread {
            composeRule.activity.onBackPressedDispatcher.onBackPressed()
        }
        composeRule.waitForIdle()

        composeRule.onNodeWithTag("theme_toggle_button").performClick()
        composeRule.waitForIdle()
        composeRule.onNodeWithTag("icon_switch_dialog").assertIsDisplayed()
        composeRule.onNodeWithTag("icon_switch_keep_button").performClick()
        composeRule.waitForIdle()
    }

    @Test
    fun themeAutoModeSystemNightFlipAndRecreate_noCrashAndPersists() {
        composeRule.waitForIdle()
        composeRule.onNodeWithTag("tools_button").performClick()
        composeRule.waitForIdle()
        composeRule.onNodeWithTag("theme_mode_auto").performScrollTo().performClick()
        composeRule.waitForIdle()
        if (composeRule.onAllNodesWithTag("icon_switch_dialog").fetchSemanticsNodes().isNotEmpty()) {
            composeRule.onNodeWithTag("icon_switch_keep_button").performClick()
            composeRule.waitForIdle()
        }
        composeRule.activity.runOnUiThread {
            composeRule.activity.onBackPressedDispatcher.onBackPressed()
        }
        composeRule.waitForIdle()

        // Flip system UI night mode while in AUTO theme across tabs
        composeRule.activity.runOnUiThread {
            val config = Configuration(composeRule.activity.resources.configuration)
            config.uiMode = (config.uiMode and Configuration.UI_MODE_NIGHT_MASK.inv()) or
                Configuration.UI_MODE_NIGHT_YES
            @Suppress("DEPRECATION")
            composeRule.activity.resources.updateConfiguration(
                config,
                composeRule.activity.resources.displayMetrics
            )
        }
        composeRule.waitForIdle()
        composeRule.onNodeWithTag("nav_network").performClick()
        composeRule.onNodeWithTag("nav_deep").performClick()
        composeRule.onNodeWithTag("nav_knox").performClick()
        composeRule.onNodeWithTag("nav_history").performClick()
        composeRule.onNodeWithTag("nav_shield").performClick()
        composeRule.waitForIdle()

        // Recreate activity and confirm ThemeMode.AUTO stayed intact
        composeRule.activityRule.scenario.recreate()
        composeRule.waitForIdle()
        val repo = SecurityRepository(
            composeRule.activity,
            SecurityDatabase.getInstance(composeRule.activity).securityDao()
        )
        assertEquals(ThemeMode.AUTO, repo.loadThemeMode())
    }

    @Test
    fun themeToggleDuringActiveAuditDoesNotCrash() {
        composeRule.waitForIdle()
        composeRule.onNodeWithTag("run_audit_button").performClick()
        composeRule.onNodeWithTag("theme_toggle_button").performClick()
        composeRule.waitForIdle()
        if (composeRule.onAllNodesWithTag("icon_switch_dialog").fetchSemanticsNodes().isNotEmpty()) {
            composeRule.onNodeWithTag("icon_switch_confirm_button").performClick()
            composeRule.waitForIdle()
        }
        composeRule.onNodeWithTag("nav_network").performClick()
        composeRule.waitForIdle()
        composeRule.onNodeWithTag("nav_shield").performClick()
        composeRule.waitForIdle()
    }
}
