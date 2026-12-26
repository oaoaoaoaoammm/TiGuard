package com.example.data

import android.content.Context
import androidx.datastore.core.DataStore
import androidx.datastore.core.handlers.ReplaceFileCorruptionHandler
import androidx.datastore.preferences.core.PreferenceDataStoreFactory
import androidx.datastore.preferences.core.Preferences
import androidx.datastore.preferences.core.edit
import androidx.datastore.preferences.core.emptyPreferences
import androidx.datastore.preferences.core.stringPreferencesKey
import androidx.datastore.preferences.preferencesDataStoreFile
import com.example.model.IconSyncPolicy
import com.example.model.ThemeMode
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.catch
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.map
import java.io.IOException
import java.util.concurrent.ConcurrentHashMap

data class StoredThemeSettings(
    val themeMode: ThemeMode?,
    val iconSyncPolicy: IconSyncPolicy?
)

/**
 * Persistent DataStore Preferences store for app ThemeMode (default = LIGHT)
 * and IconSyncPolicy (default = ASK_CONFIRM).
 * Keyed by canonical storage path so production uses a single process-wide DataStore
 * while multi-Application test sandboxes never leak stale instances across contexts,
 * and protected by ReplaceFileCorruptionHandler against truncated files.
 */
class ThemePreferencesStore(context: Context) {

    private val dataStore: DataStore<Preferences> = getOrCreateStore(context.applicationContext)

    val themeModeFlow: Flow<ThemeMode> = dataStore.data
        .catch { ex ->
            if (ex is IOException) emit(emptyPreferences()) else throw ex
        }
        .map { prefs ->
            ThemeMode.fromName(prefs[KEY_THEME_MODE])
        }

    suspend fun readStoredSettingsOnce(): StoredThemeSettings =
        runCatching {
            val prefs = dataStore.data
                .catch { ex ->
                    if (ex is IOException) emit(emptyPreferences()) else throw ex
                }
                .first()
            StoredThemeSettings(
                themeMode = prefs[KEY_THEME_MODE]?.let { ThemeMode.fromName(it) },
                iconSyncPolicy = prefs[KEY_ICON_SYNC_POLICY]?.let { IconSyncPolicy.fromName(it) }
            )
        }.getOrDefault(StoredThemeSettings(null, null))

    suspend fun saveThemeMode(mode: ThemeMode) {
        dataStore.edit { prefs ->
            prefs[KEY_THEME_MODE] = mode.name
        }
    }

    suspend fun saveIconSyncPolicy(policy: IconSyncPolicy) {
        dataStore.edit { prefs ->
            prefs[KEY_ICON_SYNC_POLICY] = policy.name
        }
    }

    companion object {
        private const val STORE_NAME = "ti_guard_settings"
        val KEY_THEME_MODE = stringPreferencesKey("theme_mode")
        val KEY_ICON_SYNC_POLICY = stringPreferencesKey("icon_sync_policy")

        private val storesByPath = ConcurrentHashMap<String, DataStore<Preferences>>()

        private fun getOrCreateStore(appContext: Context): DataStore<Preferences> {
            val file = appContext.preferencesDataStoreFile(STORE_NAME)
            val key = runCatching { file.canonicalPath }.getOrDefault(file.absolutePath)
            return storesByPath[key] ?: synchronized(this) {
                storesByPath.getOrPut(key) {
                    PreferenceDataStoreFactory.create(
                        corruptionHandler = ReplaceFileCorruptionHandler { emptyPreferences() },
                        produceFile = { file }
                    )
                }
            }
        }
    }
}
