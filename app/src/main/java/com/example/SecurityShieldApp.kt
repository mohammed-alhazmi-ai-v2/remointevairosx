package com.example

import android.app.Application
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.os.Build
import com.example.data.local.SecurityDatabase
import com.example.data.local.SecurityPreferences
import com.example.data.repository.SecurityRepository
import com.example.security.quarantine.QuarantineVaultManager
import com.example.security.rules.SignedRuleRepository

class SecurityShieldApp : Application() {

    lateinit var database: SecurityDatabase
        private set
    lateinit var preferences: SecurityPreferences
        private set
    lateinit var repository: SecurityRepository
        private set
    lateinit var ruleRepository: SignedRuleRepository
        private set
    lateinit var quarantineVault: QuarantineVaultManager
        private set

    override fun onCreate() {
        super.onCreate()
        database = SecurityDatabase.getInstance(this)
        preferences = SecurityPreferences(this)
        repository = SecurityRepository(database.securityDao(), preferences)
        ruleRepository = SignedRuleRepository(this)
        quarantineVault = QuarantineVaultManager(this)
        createNotificationChannels()
    }

    private fun createNotificationChannels() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val manager = getSystemService(NotificationManager::class.java) ?: return

            val firewallChannel = NotificationChannel(
                CHANNEL_FIREWALL,
                getString(R.string.channel_firewall_name),
                NotificationManager.IMPORTANCE_LOW,
            ).apply {
                description = getString(R.string.channel_firewall_desc)
                setShowBadge(false)
                lockscreenVisibility = Notification.VISIBILITY_PUBLIC
            }

            val protectionChannel = NotificationChannel(
                CHANNEL_PROTECTION_STATUS,
                "حالة الحماية",
                NotificationManager.IMPORTANCE_LOW,
            ).apply {
                description = "إشعار صغير يوضح أن الحماية المحلية مفعّلة"
                setShowBadge(false)
                setSound(null, null)
                enableVibration(false)
                lockscreenVisibility = Notification.VISIBILITY_PUBLIC
            }

            val autoScanChannel = NotificationChannel(
                CHANNEL_AUTOSCAN,
                getString(R.string.channel_autoscan_name),
                NotificationManager.IMPORTANCE_DEFAULT,
            ).apply {
                description = getString(R.string.channel_autoscan_desc)
                lockscreenVisibility = Notification.VISIBILITY_PUBLIC
            }

            val realTimeChannel = NotificationChannel(
                CHANNEL_REALTIME,
                getString(R.string.channel_realtime_name),
                NotificationManager.IMPORTANCE_HIGH,
            ).apply {
                description = getString(R.string.channel_realtime_desc)
                lockscreenVisibility = Notification.VISIBILITY_PUBLIC
                enableVibration(true)
                enableLights(true)
            }

            val threatAlertsChannel = NotificationChannel(
                CHANNEL_THREAT_ALERTS,
                getString(R.string.channel_threats_name),
                NotificationManager.IMPORTANCE_HIGH,
            ).apply {
                description = getString(R.string.channel_threats_desc)
                lockscreenVisibility = Notification.VISIBILITY_PUBLIC
                enableVibration(true)
                vibrationPattern = longArrayOf(0L, 280L, 140L, 280L)
                enableLights(true)
                setShowBadge(true)
            }

            manager.createNotificationChannel(firewallChannel)
            manager.createNotificationChannel(protectionChannel)
            manager.createNotificationChannel(autoScanChannel)
            manager.createNotificationChannel(realTimeChannel)
            manager.createNotificationChannel(threatAlertsChannel)
        }
    }

    companion object {
        const val CHANNEL_FIREWALL = "security_firewall_channel"
        const val CHANNEL_PROTECTION_STATUS = "security_protection_status_channel"
        const val CHANNEL_AUTOSCAN = "security_autoscan_channel"
        const val CHANNEL_REALTIME = "security_realtime_channel"
        const val CHANNEL_THREAT_ALERTS = "security_threat_alerts_channel"
    }
}
