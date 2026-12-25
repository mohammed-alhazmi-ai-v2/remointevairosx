package com.example.data.repository

import com.example.data.local.AppLanguage
import com.example.data.local.AutoScanInterval
import com.example.data.local.BehavioralEventEntity
import com.example.data.local.FirewallEventEntity
import com.example.data.local.FirewallRuleEntity
import com.example.data.local.QuarantinedItemEntity
import com.example.data.local.ScanRecordEntity
import com.example.data.local.SecurityDao
import com.example.data.local.SecurityPreferences
import com.example.data.local.SecuritySettings
import com.example.data.local.ThemeMode
import kotlinx.coroutines.flow.Flow

class SecurityRepository(
    private val dao: SecurityDao,
    private val preferences: SecurityPreferences,
) {
    val settingsFlow: Flow<SecuritySettings> = preferences.settingsFlow
    val scanRecordsFlow: Flow<List<ScanRecordEntity>> = dao.observeScanRecords()
    val quarantinedItemsFlow: Flow<List<QuarantinedItemEntity>> = dao.observeQuarantinedItems()
    val firewallRulesFlow: Flow<List<FirewallRuleEntity>> = dao.observeFirewallRules()
    val firewallEventsFlow: Flow<List<FirewallEventEntity>> = dao.observeFirewallEvents()
    val behavioralEventsFlow: Flow<List<BehavioralEventEntity>> = dao.observeBehavioralEvents()

    suspend fun insertScanRecord(record: ScanRecordEntity) = dao.insertScanRecord(record)

    suspend fun clearScanRecords() = dao.clearScanRecords()

    suspend fun recordScanSummary(timestampMillis: Long, score: Int, threatCount: Int) =
        preferences.recordScanSummary(timestampMillis, score, threatCount)

    suspend fun getQuarantinedItemByKey(itemKey: String): QuarantinedItemEntity? =
        dao.getQuarantinedItemByKey(itemKey)

    suspend fun upsertQuarantinedItem(item: QuarantinedItemEntity) =
        dao.upsertQuarantinedItem(item)

    suspend fun deleteQuarantinedItem(itemKey: String) = dao.deleteQuarantinedItem(itemKey)

    suspend fun insertBehavioralEvent(event: BehavioralEventEntity) =
        dao.insertBehavioralEvent(event)

    suspend fun clearBehavioralEvents() = dao.clearBehavioralEvents()

    suspend fun setFirewallRule(packageName: String, appName: String, isBlocked: Boolean) {
        dao.upsertFirewallRule(
            FirewallRuleEntity(
                packageName = packageName,
                appName = appName,
                isBlocked = isBlocked,
                updatedAtMillis = System.currentTimeMillis(),
            )
        )
        dao.insertFirewallEvent(
            FirewallEventEntity(
                packageName = packageName,
                appName = appName,
                action = if (isBlocked) "RULE_ENABLED" else "RULE_DISABLED",
            )
        )
    }

    suspend fun getBlockedPackagesSnapshot(): List<String> = dao.getBlockedPackagesSnapshot()

    suspend fun logFirewallEvent(
        packageName: String,
        appName: String,
        action: String,
        bytesCount: Long = 0L,
    ) {
        dao.insertFirewallEvent(
            FirewallEventEntity(
                packageName = packageName,
                appName = appName,
                action = action,
                bytesCount = bytesCount,
            )
        )
        dao.trimFirewallEvents()
    }

    suspend fun clearFirewallEvents() = dao.clearFirewallEvents()

    suspend fun addBlockedTraffic(packets: Long, bytes: Long) =
        preferences.addBlockedTraffic(packets, bytes)

    suspend fun resetTrafficCounters() = preferences.resetTrafficCounters()

    suspend fun setMasterProtectionEnabled(enabled: Boolean) =
        preferences.setMasterProtectionEnabled(enabled)

    suspend fun setRealTimeInstallScanEnabled(enabled: Boolean) =
        preferences.setRealTimeInstallScanEnabled(enabled)

    suspend fun setExternalStorageAlertEnabled(enabled: Boolean) =
        preferences.setExternalStorageAlertEnabled(enabled)

    suspend fun setPersistentFirewallEnabled(enabled: Boolean) =
        preferences.setPersistentFirewallEnabled(enabled)

    suspend fun setDnsThreatGuardEnabled(enabled: Boolean) =
        preferences.setDnsThreatGuardEnabled(enabled)

    suspend fun setAutoScanEnabled(enabled: Boolean) = preferences.setAutoScanEnabled(enabled)

    suspend fun setAutoScanInterval(interval: AutoScanInterval) =
        preferences.setAutoScanInterval(interval)

    suspend fun setScanOnlyWhileCharging(chargingOnly: Boolean) =
        preferences.setScanOnlyWhileCharging(chargingOnly)

    suspend fun setNotificationsEnabled(enabled: Boolean) =
        preferences.setNotificationsEnabled(enabled)

    suspend fun setFirewallLockdownMode(enabled: Boolean) =
        preferences.setFirewallLockdownMode(enabled)

    suspend fun setThemeMode(mode: ThemeMode) = preferences.setThemeMode(mode)

    suspend fun setAppLanguage(language: AppLanguage) = preferences.setAppLanguage(language)

    suspend fun addSavedStorageUri(uriString: String) = preferences.addSavedStorageUri(uriString)

    suspend fun removeSavedStorageUri(uriString: String) = preferences.removeSavedStorageUri(uriString)

    suspend fun setLastDbUpdateMillis(millis: Long) = preferences.setLastDbUpdateMillis(millis)

    suspend fun setHasSeenOnboarding(seen: Boolean) = preferences.setHasSeenOnboarding(seen)

    suspend fun setWebLinkProtectionEnabled(enabled: Boolean) =
        preferences.setWebLinkProtectionEnabled(enabled)

    suspend fun setRansomwareCanaryEnabled(enabled: Boolean) =
        preferences.setRansomwareCanaryEnabled(enabled)

    suspend fun setHomographDetectorEnabled(enabled: Boolean) =
        preferences.setHomographDetectorEnabled(enabled)

    suspend fun setClipboardGuardEnabled(enabled: Boolean) =
        preferences.setClipboardGuardEnabled(enabled)

    suspend fun setIntegrityMonitorEnabled(enabled: Boolean) =
        preferences.setIntegrityMonitorEnabled(enabled)

    suspend fun setManualFileScanEnabled(enabled: Boolean) =
        preferences.setManualFileScanEnabled(enabled)

    suspend fun setPreferFullFileScan(preferFull: Boolean) =
        preferences.setPreferFullFileScan(preferFull)
}
