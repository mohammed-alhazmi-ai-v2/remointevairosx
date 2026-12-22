package com.example.security.behavior

import com.example.data.local.BehavioralEventEntity
import com.example.data.repository.SecurityRepository
import com.example.security.engine.IntegritySnapshotSummary
import com.example.security.model.AppAuditResult
import com.example.security.model.RiskLevel
import com.example.security.model.ScanConfidence

/**
 * Safe, local-only behavioral analyzer.
 * Correlates multi-indicator app spikes, permission creep / installer or signing certificate drift,
 * canary trap tampering, and quarantine actions into persistent Room events without requiring
 * AccessibilityService or UsageStats.
 */
class BehavioralMonitor(private val repository: SecurityRepository) {

    suspend fun evaluateIntegrityDrift(
        summary: IntegritySnapshotSummary,
        existingEvents: List<BehavioralEventEntity>,
    ): Int {
        if (summary.alerts.isEmpty()) return 0
        var logged = 0
        summary.alerts.forEach { alert ->
            val type = when {
                alert.certChanged -> "CERT_CHANGED"
                alert.installerChanged -> "INSTALLER_HIJACK"
                else -> "PERM_CREEP"
            }
            val severity = if (alert.certChanged || alert.installerChanged) "CRITICAL" else "WARNING"
            val confidence = if (alert.certChanged) ScanConfidence.DETECTED.name else ScanConfidence.SUSPICIOUS.name
            val detail = buildString {
                if (alert.certChanged) append("تغيّر مفتاح توقيع الشهادة! ")
                if (alert.installerChanged) append("تبدّل مصدر التثبيت (${alert.oldInstaller} -> ${alert.newInstaller}). ")
                if (alert.addedPermissions.isNotEmpty()) {
                    append("صلاحيات حساسة مضافة: ${alert.addedPermissions.joinToString("، ")}")
                }
            }.trim()

            if (!isRecentDuplicate(existingEvents, type, alert.packageName, detail)) {
                repository.insertBehavioralEvent(
                    BehavioralEventEntity(
                        eventType = type,
                        packageName = alert.packageName,
                        targetTitle = alert.appName,
                        severity = severity,
                        confidence = confidence,
                        detail = detail,
                    )
                )
                logged++
            }
        }
        return logged
    }

    suspend fun recordMultiIndicatorSpikes(
        apps: List<AppAuditResult>,
        existingEvents: List<BehavioralEventEntity>,
    ): Int {
        var logged = 0
        apps.filter { !it.isSystemApp && it.findings.size >= 3 && it.riskLevel == RiskLevel.CRITICAL }
            .forEach { app ->
                val detail = "اجتمعت ${app.findings.size} مؤشرات خطورة (${app.findings.take(2).joinToString(" + ") { it.titleAr }})"
                if (!isRecentDuplicate(existingEvents, "MULTI_INDICATOR_SPIKE", app.packageName, detail)) {
                    repository.insertBehavioralEvent(
                        BehavioralEventEntity(
                            eventType = "MULTI_INDICATOR_SPIKE",
                            packageName = app.packageName,
                            targetTitle = app.appName,
                            severity = "CRITICAL",
                            confidence = app.confidence.name,
                            detail = detail,
                        )
                    )
                    logged++
                }
            }
        return logged
    }

    suspend fun recordCanaryBreach(reason: String) {
        repository.insertBehavioralEvent(
            BehavioralEventEntity(
                eventType = "CANARY_BREACH",
                packageName = "local.storage.canary",
                targetTitle = "فخ الفدية الموضعي (Canary)",
                severity = "CRITICAL",
                confidence = ScanConfidence.DETECTED.name,
                detail = reason,
            )
        )
    }

    suspend fun recordQuarantineAction(
        restored: Boolean,
        itemKey: String,
        title: String,
        detail: String,
    ) {
        repository.insertBehavioralEvent(
            BehavioralEventEntity(
                eventType = if (restored) "QUARANTINE_RESTORED" else "QUARANTINE_ISOLATED",
                packageName = itemKey,
                targetTitle = title,
                severity = "INFO",
                confidence = if (restored) ScanConfidence.WARNING.name else ScanConfidence.DETECTED.name,
                detail = detail,
            )
        )
    }

    private fun isRecentDuplicate(
        existing: List<BehavioralEventEntity>,
        type: String,
        packageName: String,
        detail: String,
    ): Boolean {
        val recentWindowMs = 12L * 60L * 60L * 1000L
        val cutoff = System.currentTimeMillis() - recentWindowMs
        return existing.any {
            it.eventType == type &&
                it.packageName == packageName &&
                it.detail == detail &&
                it.timestampMillis >= cutoff
        }
    }
}
