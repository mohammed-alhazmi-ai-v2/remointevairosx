package com.example.security.scheduler

import android.app.job.JobParameters
import android.app.job.JobService
import com.example.SecurityShieldApp
import com.example.data.local.ScanRecordEntity
import com.example.security.engine.AppSecurityScanner
import com.example.security.engine.CanaryTrapStatus
import com.example.security.engine.DevicePostureAuditor
import com.example.security.engine.RansomwareCanaryEngine
import com.example.security.model.RiskLevel
import com.example.security.notification.ThreatAlertNotifier
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch

class AutoScanJobService : JobService() {

    private val jobScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)

    override fun onStartJob(params: JobParameters?): Boolean {
        val app = application as SecurityShieldApp
        jobScope.launch {
            val start = System.currentTimeMillis()
            try {
                val settings = app.repository.settingsFlow.first()
                if (!settings.masterProtectionEnabled || !settings.autoScanEnabled) {
                    return@launch
                }
                val scanner = AppSecurityScanner(applicationContext)
                val packages = scanner.listLaunchablePackages()
                val results = packages.map { pkg ->
                    val isSystem = (pkg.applicationInfo?.flags ?: 0) and android.content.pm.ApplicationInfo.FLAG_SYSTEM != 0
                    scanner.inspectPackage(pkg, computeApkHash = !isSystem, includeIcons = false)
                }
                val posture = DevicePostureAuditor(applicationContext).runAudit()
                val quarantined = app.repository.quarantinedItemsFlow.first()
                    .map { it.itemKey }.toSet()

                val active = results.filterNot { quarantined.contains(it.packageName) }
                val critical = active.count { it.riskLevel == RiskLevel.CRITICAL }
                val warnings = active.count { it.riskLevel == RiskLevel.WARNING }
                val topThreatName = active
                    .sortedByDescending { it.riskScore }
                    .firstOrNull { it.riskLevel != RiskLevel.SAFE }
                    ?.appName
                val postureWarnings = posture.count { it.riskLevel == RiskLevel.WARNING }
                val postureCritical = posture.count { it.riskLevel == RiskLevel.CRITICAL }
                val score = scanner.calculateOverallScore(
                    apps = results,
                    quarantinedKeys = quarantined,
                    postureWarnings = postureWarnings,
                    postureCritical = postureCritical,
                )

                val duration = System.currentTimeMillis() - start
                val now = System.currentTimeMillis()
                app.repository.insertScanRecord(
                    ScanRecordEntity(
                        scanType = "AUTO",
                        timestampMillis = now,
                        totalScanned = results.size,
                        highRiskCount = critical,
                        warningCount = warnings,
                        durationMillis = duration,
                        summary = if (critical + warnings == 0) {
                            "فحص تلقائي سليم — لم تُرصد مخاطر"
                        } else {
                            "رُصد $critical خطورة عالية و$warnings ملاحظة للمراجعة"
                        },
                    )
                )
                app.repository.recordScanSummary(now, score, critical + warnings)

                if (settings.notificationsEnabled && settings.ransomwareCanaryEnabled) {
                    val canaryReport = RansomwareCanaryEngine(applicationContext).checkIntegrity()
                    if (canaryReport.overallStatus == CanaryTrapStatus.BREACHED) {
                        ThreatAlertNotifier.notifyCanaryBreach(
                            context = applicationContext,
                            reason = canaryReport.breachReasonAr ?: "تم رصد عبث بأحد ملفات فخاخ الفدية!",
                        )
                    }
                }
                if (settings.notificationsEnabled) {
                    if (critical + warnings > 0) {
                        ThreatAlertNotifier.notifyAutoScanThreats(
                            context = applicationContext,
                            totalScanned = results.size,
                            criticalCount = critical,
                            warningCount = warnings,
                            topThreatName = topThreatName,
                        )
                    } else {
                        ThreatAlertNotifier.notifyAutoScanClean(
                            context = applicationContext,
                            totalScanned = results.size,
                        )
                    }
                }
            } catch (_: Exception) {
            } finally {
                jobFinished(params, false)
            }
        }
        return true
    }

    override fun onStopJob(params: JobParameters?): Boolean {
        return true
    }

    override fun onDestroy() {
        jobScope.cancel()
        super.onDestroy()
    }
}
