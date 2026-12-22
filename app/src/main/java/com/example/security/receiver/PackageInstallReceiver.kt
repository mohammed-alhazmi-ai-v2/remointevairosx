package com.example.security.receiver

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import com.example.SecurityShieldApp
import com.example.data.local.ScanRecordEntity
import com.example.security.engine.AppSecurityScanner
import com.example.security.model.RiskLevel
import com.example.security.notification.ThreatAlertNotifier
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch

/**
 * Scans newly installed applications immediately and notifies the user on the
 * background/lock screen with either a clean verification badge or a direct
 * one-tap Uninstall action.
 */
class PackageInstallReceiver : BroadcastReceiver() {

    override fun onReceive(context: Context, intent: Intent?) {
        if (intent?.action != Intent.ACTION_PACKAGE_ADDED) return
        if (intent.getBooleanExtra(Intent.EXTRA_REPLACING, false)) return

        val packageName = intent.data?.schemeSpecificPart ?: return
        if (packageName == context.packageName) return

        val app = context.applicationContext as? SecurityShieldApp ?: return
        val pendingResult = goAsync()

        CoroutineScope(SupervisorJob() + Dispatchers.IO).launch {
            try {
                val settings = app.repository.settingsFlow.first()
                if (!settings.masterProtectionEnabled || !settings.realTimeInstallScanEnabled) {
                    return@launch
                }

                val pm = context.packageManager
                @Suppress("DEPRECATION")
                val legacyFlags = PackageManager.GET_PERMISSIONS or
                    PackageManager.GET_SERVICES or
                    PackageManager.GET_RECEIVERS or
                    PackageManager.GET_PROVIDERS or
                    PackageManager.GET_SIGNATURES
                val pkgInfo = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                    val flags = PackageManager.GET_PERMISSIONS.toLong() or
                        PackageManager.GET_SIGNING_CERTIFICATES.toLong() or
                        PackageManager.GET_SERVICES.toLong() or
                        PackageManager.GET_RECEIVERS.toLong() or
                        PackageManager.GET_PROVIDERS.toLong()
                    pm.getPackageInfo(packageName, PackageManager.PackageInfoFlags.of(flags))
                } else if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                    @Suppress("DEPRECATION")
                    val flags = PackageManager.GET_PERMISSIONS or
                        PackageManager.GET_SIGNING_CERTIFICATES or
                        PackageManager.GET_SERVICES or
                        PackageManager.GET_RECEIVERS or
                        PackageManager.GET_PROVIDERS
                    @Suppress("DEPRECATION")
                    pm.getPackageInfo(packageName, flags)
                } else {
                    @Suppress("DEPRECATION")
                    pm.getPackageInfo(packageName, legacyFlags)
                }

                val scanner = AppSecurityScanner(context)
                val result = scanner.inspectPackage(
                    packageInfo = pkgInfo,
                    computeApkHash = true,
                    includeIcons = false,
                )

                val behavioralMonitor = com.example.security.behavior.BehavioralMonitor(app.repository)
                if (result.findings.size >= 3 && result.riskLevel == RiskLevel.CRITICAL) {
                    val existing = app.repository.behavioralEventsFlow.first()
                    behavioralMonitor.recordMultiIndicatorSpikes(listOf(result), existing)
                }

                app.repository.insertScanRecord(
                    ScanRecordEntity(
                        scanType = "INSTALL",
                        timestampMillis = System.currentTimeMillis(),
                        totalScanned = 1,
                        highRiskCount = if (result.riskLevel == RiskLevel.CRITICAL) 1 else 0,
                        warningCount = if (result.riskLevel == RiskLevel.WARNING) 1 else 0,
                        durationMillis = 0L,
                        summary = "فحص تلقائي عند التثبيت: ${result.appName} — ${result.confidence.labelAr}",
                    )
                )

                if (settings.notificationsEnabled) {
                    when (result.riskLevel) {
                        RiskLevel.CRITICAL, RiskLevel.WARNING -> {
                            ThreatAlertNotifier.notifyAppInstallThreat(
                                context = context,
                                packageName = packageName,
                                appName = result.appName,
                                riskLevel = result.riskLevel,
                                topReason = result.findings.firstOrNull()?.titleAr,
                            )
                        }
                        RiskLevel.SAFE -> {
                            ThreatAlertNotifier.notifyAppInstallSafe(
                                context = context,
                                packageName = packageName,
                                appName = result.appName,
                            )
                        }
                    }
                }
            } catch (_: Exception) {
            } finally {
                pendingResult.finish()
            }
        }
    }
}
