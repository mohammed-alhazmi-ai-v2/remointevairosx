package com.example.security.receiver

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.net.VpnService
import com.example.SecurityShieldApp
import com.example.security.firewall.SecurityFirewallVpnService
import com.example.security.notification.ThreatAlertNotifier
import com.example.security.scheduler.AutoScanScheduler
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch

/**
 * Restores periodic auto-scans and persistent firewall service on reboot or app update
 * whenever user consent & master protection are enabled.
 */
class BootCompletedReceiver : BroadcastReceiver() {

    override fun onReceive(context: Context, intent: Intent?) {
        val action = intent?.action ?: return
        if (action != Intent.ACTION_BOOT_COMPLETED &&
            action != Intent.ACTION_MY_PACKAGE_REPLACED &&
            action != "android.intent.action.QUICKBOOT_POWERON"
        ) {
            return
        }

        val app = context.applicationContext as? SecurityShieldApp ?: return
        val pendingResult = goAsync()

        CoroutineScope(SupervisorJob() + Dispatchers.IO).launch {
            try {
                val settings = app.repository.settingsFlow.first()
                ThreatAlertNotifier.notifyProtectionStatus(context, settings.masterProtectionEnabled)
                if (settings.masterProtectionEnabled && settings.autoScanEnabled) {
                    AutoScanScheduler.schedule(
                        context = context,
                        enabled = true,
                        interval = settings.autoScanInterval,
                        chargingOnly = settings.scanOnlyWhileCharging,
                    )
                }
                if (settings.masterProtectionEnabled &&
                    settings.persistentFirewallEnabled &&
                    VpnService.prepare(context) == null
                ) {
                    SecurityFirewallVpnService.start(context)
                }
            } catch (_: Exception) {
            } finally {
                pendingResult.finish()
            }
        }
    }
}
