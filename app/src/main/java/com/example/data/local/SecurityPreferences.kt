package com.example.data.local

import android.content.Context
import androidx.datastore.core.DataStore
import androidx.datastore.preferences.core.Preferences
import androidx.datastore.preferences.core.booleanPreferencesKey
import androidx.datastore.preferences.core.edit
import androidx.datastore.preferences.core.intPreferencesKey
import androidx.datastore.preferences.core.longPreferencesKey
import androidx.datastore.preferences.core.stringPreferencesKey
import androidx.datastore.preferences.core.stringSetPreferencesKey
import androidx.datastore.preferences.preferencesDataStore
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.map

private val Context.securityDataStore: DataStore<Preferences> by preferencesDataStore(
    name = "security_shield_prefs"
)

enum class ThemeMode { SYSTEM, LIGHT, DARK }

enum class AppLanguage(val code: String, val labelAr: String, val labelEn: String) {
    AR("ar", "العربية", "Arabic"),
    EN("en", "الإنجليزية", "English"),
}

enum class AutoScanInterval(val hours: Int, val labelAr: String, val labelEn: String) {
    HOURS_12(12, "كل 12 ساعة", "Every 12 hours"),
    DAILY(24, "يومياً", "Daily"),
    WEEKLY(168, "أسبوعياً", "Weekly"),
}

data class SecuritySettings(
    val masterProtectionEnabled: Boolean = true,
    val realTimeInstallScanEnabled: Boolean = true,
    val externalStorageAlertEnabled: Boolean = true,
    // VPN firewall is opt-in because a foreground VPN can materially increase battery use.
    val persistentFirewallEnabled: Boolean = false,
    // Scheduled scans are consent-only: nothing is queued until the user enables this.
    val autoScanEnabled: Boolean = false,
    val autoScanInterval: AutoScanInterval = AutoScanInterval.DAILY,
    // Deep/background scans run only while charging unless the user explicitly opts out.
    val scanOnlyWhileCharging: Boolean = true,
    val notificationsEnabled: Boolean = true,
    val lastScanMillis: Long = 0L,
    val lastSecurityScore: Int = 70,
    val lastThreatCount: Int = 0,
    val firewallLockdownMode: Boolean = false,
    val themeMode: ThemeMode = ThemeMode.SYSTEM,
    val appLanguage: AppLanguage = AppLanguage.AR,
    val totalBlockedPackets: Long = 0L,
    val totalBlockedBytes: Long = 0L,
    val savedStorageUris: Set<String> = emptySet(),
    val lastDbUpdateMillis: Long = 0L,
    val dnsThreatGuardEnabled: Boolean = false,
    val hasSeenOnboarding: Boolean = false,
    val webLinkProtectionEnabled: Boolean = true,
    val ransomwareCanaryEnabled: Boolean = false, // Explicit opt-in only
    val homographDetectorEnabled: Boolean = true,
    val clipboardGuardEnabled: Boolean = true,
    val integrityMonitorEnabled: Boolean = true,
    val manualFileScanEnabled: Boolean = true,
    val preferFullFileScan: Boolean = false,
)

class SecurityPreferences(private val context: Context) {

    private object Keys {
        val MASTER_PROTECTION = booleanPreferencesKey("master_protection")
        val REALTIME_INSTALL_SCAN = booleanPreferencesKey("realtime_install_scan")
        val EXTERNAL_STORAGE_ALERT = booleanPreferencesKey("external_storage_alert")
        val PERSISTENT_FIREWALL = booleanPreferencesKey("persistent_firewall")
        val DNS_THREAT_GUARD = booleanPreferencesKey("dns_threat_guard")
        val AUTO_SCAN_ENABLED = booleanPreferencesKey("auto_scan_enabled")
        val AUTO_SCAN_INTERVAL_HOURS = intPreferencesKey("auto_scan_interval_hours")
        val SCAN_CHARGING_ONLY = booleanPreferencesKey("scan_charging_only")
        val NOTIFICATIONS_ENABLED = booleanPreferencesKey("notifications_enabled")
        val LAST_SCAN_MILLIS = longPreferencesKey("last_scan_millis")
        val LAST_SECURITY_SCORE = intPreferencesKey("last_security_score")
        val LAST_THREAT_COUNT = intPreferencesKey("last_threat_count")
        val FIREWALL_LOCKDOWN = booleanPreferencesKey("firewall_lockdown")
        val THEME_MODE = stringPreferencesKey("theme_mode")
        val APP_LANGUAGE = stringPreferencesKey("app_language")
        val TOTAL_BLOCKED_PACKETS = longPreferencesKey("total_blocked_packets")
        val TOTAL_BLOCKED_BYTES = longPreferencesKey("total_blocked_bytes")
        val SAVED_STORAGE_URIS = stringSetPreferencesKey("saved_storage_uris")
        val LAST_DB_UPDATE_MILLIS = longPreferencesKey("last_db_update_millis")
        val HAS_SEEN_ONBOARDING = booleanPreferencesKey("has_seen_onboarding")
        val WEB_LINK_PROTECTION = booleanPreferencesKey("web_link_protection")
        val RANSOMWARE_CANARY = booleanPreferencesKey("ransomware_canary")
        val HOMOGRAPH_DETECTOR = booleanPreferencesKey("homograph_detector")
        val CLIPBOARD_GUARD = booleanPreferencesKey("clipboard_guard")
        val INTEGRITY_MONITOR = booleanPreferencesKey("integrity_monitor")
        val MANUAL_FILE_SCAN = booleanPreferencesKey("manual_file_scan")
        val PREFER_FULL_FILE_SCAN = booleanPreferencesKey("prefer_full_file_scan")
    }

    val settingsFlow: Flow<SecuritySettings> = context.securityDataStore.data.map { prefs ->
        val intervalHours = prefs[Keys.AUTO_SCAN_INTERVAL_HOURS] ?: 24
        val interval = AutoScanInterval.entries.firstOrNull { it.hours == intervalHours }
            ?: AutoScanInterval.DAILY
        val themeName = prefs[Keys.THEME_MODE] ?: ThemeMode.SYSTEM.name
        val themeMode = ThemeMode.entries.firstOrNull { it.name == themeName } ?: ThemeMode.SYSTEM
        val langCode = prefs[Keys.APP_LANGUAGE] ?: AppLanguage.AR.code
        val lang = AppLanguage.entries.firstOrNull { it.code == langCode } ?: AppLanguage.AR

        SecuritySettings(
            masterProtectionEnabled = prefs[Keys.MASTER_PROTECTION] ?: true,
            realTimeInstallScanEnabled = prefs[Keys.REALTIME_INSTALL_SCAN] ?: true,
            externalStorageAlertEnabled = prefs[Keys.EXTERNAL_STORAGE_ALERT] ?: true,
            persistentFirewallEnabled = prefs[Keys.PERSISTENT_FIREWALL] ?: false,
            dnsThreatGuardEnabled = prefs[Keys.DNS_THREAT_GUARD] ?: false,
            autoScanEnabled = prefs[Keys.AUTO_SCAN_ENABLED] ?: false,
            autoScanInterval = interval,
            scanOnlyWhileCharging = prefs[Keys.SCAN_CHARGING_ONLY] ?: true,
            notificationsEnabled = prefs[Keys.NOTIFICATIONS_ENABLED] ?: true,
            lastScanMillis = prefs[Keys.LAST_SCAN_MILLIS] ?: 0L,
            lastSecurityScore = prefs[Keys.LAST_SECURITY_SCORE] ?: 70,
            lastThreatCount = prefs[Keys.LAST_THREAT_COUNT] ?: 0,
            firewallLockdownMode = prefs[Keys.FIREWALL_LOCKDOWN] ?: false,
            themeMode = themeMode,
            appLanguage = lang,
            totalBlockedPackets = prefs[Keys.TOTAL_BLOCKED_PACKETS] ?: 0L,
            totalBlockedBytes = prefs[Keys.TOTAL_BLOCKED_BYTES] ?: 0L,
            savedStorageUris = prefs[Keys.SAVED_STORAGE_URIS] ?: emptySet(),
            lastDbUpdateMillis = prefs[Keys.LAST_DB_UPDATE_MILLIS] ?: 0L,
            hasSeenOnboarding = prefs[Keys.HAS_SEEN_ONBOARDING] ?: false,
            webLinkProtectionEnabled = prefs[Keys.WEB_LINK_PROTECTION] ?: true,
            ransomwareCanaryEnabled = prefs[Keys.RANSOMWARE_CANARY] ?: false,
            homographDetectorEnabled = prefs[Keys.HOMOGRAPH_DETECTOR] ?: true,
            clipboardGuardEnabled = prefs[Keys.CLIPBOARD_GUARD] ?: true,
            integrityMonitorEnabled = prefs[Keys.INTEGRITY_MONITOR] ?: true,
            manualFileScanEnabled = prefs[Keys.MANUAL_FILE_SCAN] ?: true,
            preferFullFileScan = prefs[Keys.PREFER_FULL_FILE_SCAN] ?: false,
        )
    }

    suspend fun setMasterProtectionEnabled(enabled: Boolean) {
        context.securityDataStore.edit { it[Keys.MASTER_PROTECTION] = enabled }
    }

    suspend fun setRealTimeInstallScanEnabled(enabled: Boolean) {
        context.securityDataStore.edit { it[Keys.REALTIME_INSTALL_SCAN] = enabled }
    }

    suspend fun setExternalStorageAlertEnabled(enabled: Boolean) {
        context.securityDataStore.edit { it[Keys.EXTERNAL_STORAGE_ALERT] = enabled }
    }

    suspend fun setPersistentFirewallEnabled(enabled: Boolean) {
        context.securityDataStore.edit { it[Keys.PERSISTENT_FIREWALL] = enabled }
    }

    suspend fun setDnsThreatGuardEnabled(enabled: Boolean) {
        context.securityDataStore.edit { it[Keys.DNS_THREAT_GUARD] = enabled }
    }

    suspend fun setAutoScanEnabled(enabled: Boolean) {
        context.securityDataStore.edit { it[Keys.AUTO_SCAN_ENABLED] = enabled }
    }

    suspend fun setAutoScanInterval(interval: AutoScanInterval) {
        context.securityDataStore.edit { it[Keys.AUTO_SCAN_INTERVAL_HOURS] = interval.hours }
    }

    suspend fun setScanOnlyWhileCharging(chargingOnly: Boolean) {
        context.securityDataStore.edit { it[Keys.SCAN_CHARGING_ONLY] = chargingOnly }
    }

    suspend fun setNotificationsEnabled(enabled: Boolean) {
        context.securityDataStore.edit { it[Keys.NOTIFICATIONS_ENABLED] = enabled }
    }

    suspend fun recordScanSummary(timestampMillis: Long, score: Int, threatCount: Int) {
        context.securityDataStore.edit {
            it[Keys.LAST_SCAN_MILLIS] = timestampMillis
            it[Keys.LAST_SECURITY_SCORE] = score
            it[Keys.LAST_THREAT_COUNT] = threatCount
        }
    }

    suspend fun setFirewallLockdownMode(enabled: Boolean) {
        context.securityDataStore.edit { it[Keys.FIREWALL_LOCKDOWN] = enabled }
    }

    suspend fun setThemeMode(mode: ThemeMode) {
        context.securityDataStore.edit { it[Keys.THEME_MODE] = mode.name }
    }

    suspend fun setAppLanguage(language: AppLanguage) {
        context.securityDataStore.edit { it[Keys.APP_LANGUAGE] = language.code }
    }

    suspend fun addBlockedTraffic(packets: Long, bytes: Long) {
        context.securityDataStore.edit {
            it[Keys.TOTAL_BLOCKED_PACKETS] = (it[Keys.TOTAL_BLOCKED_PACKETS] ?: 0L) + packets
            it[Keys.TOTAL_BLOCKED_BYTES] = (it[Keys.TOTAL_BLOCKED_BYTES] ?: 0L) + bytes
        }
    }

    suspend fun resetTrafficCounters() {
        context.securityDataStore.edit {
            it[Keys.TOTAL_BLOCKED_PACKETS] = 0L
            it[Keys.TOTAL_BLOCKED_BYTES] = 0L
        }
    }

    suspend fun addSavedStorageUri(uriString: String) {
        context.securityDataStore.edit {
            val current = it[Keys.SAVED_STORAGE_URIS] ?: emptySet()
            it[Keys.SAVED_STORAGE_URIS] = current + uriString
        }
    }

    suspend fun removeSavedStorageUri(uriString: String) {
        context.securityDataStore.edit {
            val current = it[Keys.SAVED_STORAGE_URIS] ?: emptySet()
            it[Keys.SAVED_STORAGE_URIS] = current - uriString
        }
    }

    suspend fun setLastDbUpdateMillis(millis: Long) {
        context.securityDataStore.edit { it[Keys.LAST_DB_UPDATE_MILLIS] = millis }
    }

    suspend fun setHasSeenOnboarding(seen: Boolean) {
        context.securityDataStore.edit { it[Keys.HAS_SEEN_ONBOARDING] = seen }
    }

    suspend fun setWebLinkProtectionEnabled(enabled: Boolean) {
        context.securityDataStore.edit { it[Keys.WEB_LINK_PROTECTION] = enabled }
    }

    suspend fun setRansomwareCanaryEnabled(enabled: Boolean) {
        context.securityDataStore.edit { it[Keys.RANSOMWARE_CANARY] = enabled }
    }

    suspend fun setHomographDetectorEnabled(enabled: Boolean) {
        context.securityDataStore.edit { it[Keys.HOMOGRAPH_DETECTOR] = enabled }
    }

    suspend fun setClipboardGuardEnabled(enabled: Boolean) {
        context.securityDataStore.edit { it[Keys.CLIPBOARD_GUARD] = enabled }
    }

    suspend fun setIntegrityMonitorEnabled(enabled: Boolean) {
        context.securityDataStore.edit { it[Keys.INTEGRITY_MONITOR] = enabled }
    }

    suspend fun setManualFileScanEnabled(enabled: Boolean) {
        context.securityDataStore.edit { it[Keys.MANUAL_FILE_SCAN] = enabled }
    }

    suspend fun setPreferFullFileScan(preferFull: Boolean) {
        context.securityDataStore.edit { it[Keys.PREFER_FULL_FILE_SCAN] = preferFull }
    }
}
