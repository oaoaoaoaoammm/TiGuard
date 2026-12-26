package com.example.util

import android.content.ComponentName
import android.content.Context
import android.content.pm.PackageManager

enum class IconSwitchResult {
    APPLIED,
    NO_CHANGE,
    UNSUPPORTED
}

/**
 * Idempotent launcher icon switcher using official `activity-alias` components:
 * - `.DefaultLauncherLight` (default enabled in manifest)
 * - `.DefaultLauncherDark` (default disabled in manifest)
 *
 * Guarantees at most one active alias by enabling the target first and
 * disabling the inactive alias second with DONT_KILL_APP. Also repairs corrupt
 * states where both aliases or neither alias appear enabled, and catches OEM
 * security/package exceptions gracefully.
 */
object LauncherIconManager {

    const val ALIAS_LIGHT = "com.example.DefaultLauncherLight"
    const val ALIAS_DARK = "com.example.DefaultLauncherDark"

    private fun isLightEffectivelyEnabled(state: Int): Boolean =
        state == PackageManager.COMPONENT_ENABLED_STATE_ENABLED ||
            state == PackageManager.COMPONENT_ENABLED_STATE_DEFAULT

    private fun isDarkEffectivelyEnabled(state: Int): Boolean =
        state == PackageManager.COMPONENT_ENABLED_STATE_ENABLED

    fun activeAlias(context: Context): String {
        val pm = context.packageManager
        val darkComp = ComponentName(context.packageName, ALIAS_DARK)
        val state = runCatching { pm.getComponentEnabledSetting(darkComp) }.getOrDefault(
            PackageManager.COMPONENT_ENABLED_STATE_DEFAULT
        )
        return if (isDarkEffectivelyEnabled(state)) ALIAS_DARK else ALIAS_LIGHT
    }

    fun isDarkIconActive(context: Context): Boolean = activeAlias(context) == ALIAS_DARK

    fun needsIconSwitch(context: Context, useDarkIcon: Boolean): Boolean = runCatching {
        val pm = context.packageManager
        val lightState = pm.getComponentEnabledSetting(ComponentName(context.packageName, ALIAS_LIGHT))
        val darkState = pm.getComponentEnabledSetting(ComponentName(context.packageName, ALIAS_DARK))
        val lightActive = isLightEffectivelyEnabled(lightState)
        val darkActive = isDarkEffectivelyEnabled(darkState)
        if (useDarkIcon) {
            !(darkActive && !lightActive)
        } else {
            !(lightActive && !darkActive)
        }
    }.getOrDefault(false)

    fun applyIconForDarkTheme(context: Context, useDarkIcon: Boolean): IconSwitchResult {
        return runCatching {
            val pm = context.packageManager
            val lightComp = ComponentName(context.packageName, ALIAS_LIGHT)
            val darkComp = ComponentName(context.packageName, ALIAS_DARK)

            val enableComp = if (useDarkIcon) darkComp else lightComp
            val disableComp = if (useDarkIcon) lightComp else darkComp

            val currentEnableState = pm.getComponentEnabledSetting(enableComp)
            val currentDisableState = pm.getComponentEnabledSetting(disableComp)

            val alreadyTargetEnabled = if (useDarkIcon) {
                isDarkEffectivelyEnabled(currentEnableState)
            } else {
                isLightEffectivelyEnabled(currentEnableState)
            }
            val alreadyOtherDisabled = currentDisableState == PackageManager.COMPONENT_ENABLED_STATE_DISABLED ||
                (!useDarkIcon && currentDisableState == PackageManager.COMPONENT_ENABLED_STATE_DEFAULT)

            if (alreadyTargetEnabled && alreadyOtherDisabled) {
                return@runCatching IconSwitchResult.NO_CHANGE
            }

            // Enable target FIRST so launcher never sees 0 active icons
            pm.setComponentEnabledSetting(
                enableComp,
                PackageManager.COMPONENT_ENABLED_STATE_ENABLED,
                PackageManager.DONT_KILL_APP
            )
            pm.setComponentEnabledSetting(
                disableComp,
                PackageManager.COMPONENT_ENABLED_STATE_DISABLED,
                PackageManager.DONT_KILL_APP
            )
            IconSwitchResult.APPLIED
        }.getOrDefault(IconSwitchResult.UNSUPPORTED)
    }
}
