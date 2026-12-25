package com.example.security.scheduler

import android.app.job.JobParameters
import android.app.job.JobService
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import com.example.SecurityShieldApp
import com.example.data.local.ScanRecordEntity
import com.example.security.engine.AppSecurityScanner
import com.example.security.engine.CanaryTrapStatus
import com.example.security.engine.DevicePostureAuditor
import com.example.security.engine.RansomwareCanaryEngine
import com.example.security.engine.ThermalGuard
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
                // Thermal guard: skip the heavy scheduled pass while the device is hot.
                // The job is periodic, so the next run retries after the phone cools down.
                val thermalStatus = ThermalGuard.currentThermalStatus(applicationContext)
                if (ThermalGuard.shouldSkipHeavyWork(thermalStatus)) {
                    return@launch
                }
                val connectivity = getSystemService(ConnectivityManager::class.java)
                val network = connectivity?.activeNetwork
                val capabilities = connectivity?.getNetworkCapabilities(network)
                if (capabilities?.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET) == true) {
                    runCatching { app.ruleRepository.refreshDefaultSignedBundle() }
                }
                val scanner = AppSecurityScanner(applicationContext)
                val packages = scanner.listLaunchablePackages()
                val results = packages.map { pkg ->
                    // Automatic scans stay lightweight. Full APK hashing/DEX inspection is
                    // reserved for an explicit user scan to avoid excessive CPU and I/O.
                    scanner.inspectPackage(pkg, computeApkHash = false, includeIcons = false)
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
                val now = System.currentTimeMillis()
                val postureWarnings = posture.count { it.riskLevel == RiskLevel.WARNING }
                val postureCritical = posture.count { it.riskLevel == RiskLevel.CRITICAL }
                val rulesOutdated = app.ruleRepository.status.value.isOutdated
                val hasIncomplete = results.any {
                    it.completionStatus != com.example.security.model.ScanCompletionStatus.COMPLETE
                }
                val score = scanner.calculateOverallScore(
                    apps = results,
                    quarantinedKeys = quarantined,
                    postureWarnings = postureWarnings,
                    postureCritical = postureCritical,
                    lastScanMillis = now,
                    wasPartialScan = hasIncomplete,
                    rulesOutdated = rulesOutdated,
                )

                val behavioralMonitor = com.example.security.behavior.BehavioralMonitor(app.repository)
                val existingEvents = app.repository.behavioralEventsFlow.first()
                behavioralMonitor.recordMultiIndicatorSpikes(active, existingEvents)

                val duration = System.currentTimeMillis() - start
                app.repository.insertScanRecord(
                    ScanRecordEntity(
                        scanType = "AUTO",
                        timestampMillis = now,
                        totalScanned = results.size,
                        highRiskCount = critical,
                        warningCount = warnings,
                        durationMillis = duration,
                        summary = if (critical + warnings == 0) {
                            "فحص تلقائي: لم يُرصد تهديد وفق القواعد المحلية المتاحة"
                        } else {
                            "رُصد $critical خطورة عالية و$warnings ملاحظة للمراجعة"
                        },
                    )
                )
                app.repository.recordScanSummary(now, score, critical + warnings)

                if (settings.ransomwareCanaryEnabled) {
                    val canaryReport = RansomwareCanaryEngine(applicationContext).checkIntegrity()
                    if (canaryReport.overallStatus == CanaryTrapStatus.BREACHED) {
                        val reason = canaryReport.breachReasonAr ?: "تم رصد عبث بأحد ملفات فخاخ الفدية!"
                        behavioralMonitor.recordCanaryBreach(reason)
                        if (settings.notificationsEnabled) {
                            ThreatAlertNotifier.notifyCanaryBreach(
                                context = applicationContext,
                                reason = reason,
                            )
                        }
                    }
                }

                // Automatic scan of user-authorized saved folders & SD cards
                if (settings.savedStorageUris.isNotEmpty()) {
                    val volScanner = com.example.security.engine.StorageVolumeScanner(applicationContext)
                    var totalFolderFiles = 0
                    var folderThreats = 0
                    var folderWarnings = 0
                    var topFolderReason: String? = null
                    settings.savedStorageUris.take(4).forEach { uriStr ->
                        try {
                            val prog = volScanner.scanDocumentTree(
                                treeUri = android.net.Uri.parse(uriStr),
                                maxFiles = 100,
                                scanLimitConfig = com.example.security.model.ScanLimitConfig.QUICK_PRESET,
                            ) {}
                            totalFolderFiles += prog.scannedFiles
                            folderThreats += prog.threatsFound
                            folderWarnings += prog.warningsFound
                            if (topFolderReason == null) {
                                topFolderReason = prog.flaggedResults.firstOrNull()?.findings?.firstOrNull()?.titleAr
                            }
                        } catch (_: Exception) {
                        }
                    }
                    if (totalFolderFiles > 0) {
                        app.repository.insertScanRecord(
                            ScanRecordEntity(
                                scanType = "FOLDER",
                                timestampMillis = System.currentTimeMillis(),
                                totalScanned = totalFolderFiles,
                                highRiskCount = folderThreats,
                                warningCount = folderWarnings,
                                durationMillis = 0L,
                                summary = if (folderThreats + folderWarnings == 0) {
                                    "فحص تلقائي للمجلدات المحفوظة ($totalFolderFiles ملف) — لم يُرصد تهديد"
                                } else {
                                    "فحص تلقائي للمجلدات: رُصد $folderThreats تهديد و$folderWarnings تحذير"
                                },
                            )
                        )
                        if (settings.notificationsEnabled && (folderThreats + folderWarnings > 0)) {
                            ThreatAlertNotifier.notifyFileOrFolderThreat(
                                context = applicationContext,
                                targetName = "المجلدات المحفوظة",
                                riskLevel = if (folderThreats > 0) RiskLevel.CRITICAL else RiskLevel.WARNING,
                                reason = topFolderReason ?: "رُصدت ملفات مشبوهة أثناء الفحص التلقائي للمجلدات.",
                                isFolder = true,
                                flaggedCount = folderThreats + folderWarnings,
                            )
                        }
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
