package com.example.util

import android.content.Context
import android.content.Intent
import android.net.Uri
import android.provider.Settings
import com.example.model.SettingsTarget

object SettingsNavigator {

    fun intentChain(target: SettingsTarget): List<String> = when (target) {
        SettingsTarget.NONE,
        SettingsTarget.GENERAL_SETTINGS -> listOf(Settings.ACTION_SETTINGS)
        SettingsTarget.SECURITY_SETTINGS -> listOf(Settings.ACTION_SECURITY_SETTINGS, Settings.ACTION_SETTINGS)
        SettingsTarget.BIOMETRICS_SETTINGS -> listOf(
            "android.settings.BIOMETRIC_ENROLL",
            Settings.ACTION_SECURITY_SETTINGS,
            Settings.ACTION_SETTINGS
        )
        SettingsTarget.DEVICE_INFO -> listOf(Settings.ACTION_DEVICE_INFO_SETTINGS, Settings.ACTION_SETTINGS)
        SettingsTarget.SYSTEM_UPDATE -> listOf(
            "android.settings.SYSTEM_UPDATE_SETTINGS",
            Settings.ACTION_DEVICE_INFO_SETTINGS,
            Settings.ACTION_SETTINGS
        )
        SettingsTarget.DEVELOPER_OPTIONS -> listOf(
            Settings.ACTION_APPLICATION_DEVELOPMENT_SETTINGS,
            Settings.ACTION_SETTINGS
        )
        SettingsTarget.WIFI_SETTINGS -> listOf(Settings.ACTION_WIFI_SETTINGS, Settings.ACTION_SETTINGS)
        SettingsTarget.PRIVATE_DNS_SETTINGS -> listOf(
            Settings.ACTION_WIRELESS_SETTINGS,
            Settings.ACTION_SETTINGS
        )
        SettingsTarget.VPN_SETTINGS -> listOf(Settings.ACTION_VPN_SETTINGS, Settings.ACTION_WIRELESS_SETTINGS, Settings.ACTION_SETTINGS)
        SettingsTarget.NETWORK_SETTINGS -> listOf(Settings.ACTION_WIRELESS_SETTINGS, Settings.ACTION_SETTINGS)
        SettingsTarget.PRIVACY_SETTINGS -> listOf(Settings.ACTION_PRIVACY_SETTINGS, Settings.ACTION_SECURITY_SETTINGS, Settings.ACTION_SETTINGS)
        SettingsTarget.APP_NOTIFICATIONS -> listOf(
            "android.settings.LOCK_SCREEN_SETTINGS",
            Settings.ACTION_SECURITY_SETTINGS,
            Settings.ACTION_SETTINGS
        )
        SettingsTarget.LOCATION_SETTINGS -> listOf(Settings.ACTION_LOCATION_SOURCE_SETTINGS, Settings.ACTION_SETTINGS)
        SettingsTarget.ACCESSIBILITY_SETTINGS -> listOf(Settings.ACTION_ACCESSIBILITY_SETTINGS, Settings.ACTION_SETTINGS)
        SettingsTarget.APPS_SETTINGS -> listOf(Settings.ACTION_APPLICATION_SETTINGS, Settings.ACTION_SETTINGS)
        SettingsTarget.DEVICE_ADMIN_SETTINGS -> listOf(
            "android.app.action.DEVICE_ADMIN_SETTINGS",
            Settings.ACTION_SECURITY_SETTINGS,
            Settings.ACTION_SETTINGS
        )
    }

    fun primaryIntentAction(target: SettingsTarget): String = intentChain(target).firstOrNull().orEmpty()

    /**
     * Launches the closest Android/One UI settings screen safely without extra permissions.
     * Returns true if the target screen opened directly, false if it fell back to general settings.
     */
    fun open(context: Context, target: SettingsTarget): Boolean {
        val actions = intentChain(target)
        actions.forEachIndexed { index, action ->
            val ok = runCatching {
                val intent = Intent(action).apply {
                    addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                }
                context.startActivity(intent)
                true
            }.getOrDefault(false)
            if (ok) return index == 0
        }
        return false
    }

    fun openAppDetails(context: Context, packageName: String): Boolean {
        val ok = runCatching {
            val intent = Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS).apply {
                data = Uri.fromParts("package", packageName, null)
                addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            }
            context.startActivity(intent)
            true
        }.getOrDefault(false)
        return if (ok) true else open(context, SettingsTarget.APPS_SETTINGS)
    }
}
