package com.example.security.model

import android.graphics.drawable.Drawable

enum class RiskLevel(val weight: Int, val labelAr: String, val labelEn: String) {
    SAFE(0, "لم يُرصد تهديد", "No threat detected"),
    WARNING(1, "يحتاج مراجعة", "Needs Review"),
    CRITICAL(2, "خطورة عالية", "High Risk"),
}

/**
 * Honest classification model replacing vague "Safe" claims.
 */
enum class ScanConfidence(val labelAr: String, val labelEn: String) {
    DETECTED("تهديد مرصود (ثقة عالية)", "Detected"),
    SUSPICIOUS("مشتبه به (مؤشرات متعددة)", "Suspicious"),
    WARNING("تحذير إعداد أو سلوك", "Warning"),
    NO_KNOWN_THREAT("لم يُرصد تهديد وفق القواعد المحلية المتاحة", "No known threat (local rules)"),
    NOT_FULLY_SCANNED("لم يكتمل الفحص أو تعذر التحقق", "Not fully scanned"),
}

enum class ScanCompletionStatus(val labelAr: String, val labelEn: String) {
    COMPLETE("اكتمل الفحص ضمن النطاق المعلن", "Completed within stated scope"),
    PARTIAL("فحص جزئي (ضمن حدود الحجم أو الصلاحيات)", "Partial (size/OS boundary)"),
    FAILED("تعذر الفحص الكامل", "Incomplete / Unreadable"),
}

data class ScanLimitConfig(
    val modeName: String,
    val maxArchiveInspectBytes: Long,
    val maxArchiveEntries: Int,
    val maxUncompressedArchiveBytes: Long,
    val maxZipBombRatio: Double,
    val maxApkEntryBytes: Int,
    val maxForensicsWindowBytes: Int,
    val maxFolderFiles: Int,
    val maxScanDurationMs: Long,
) {
    companion object {
        val QUICK_PRESET = ScanLimitConfig(
            modeName = "QUICK",
            maxArchiveInspectBytes = 20L * 1024L * 1024L,
            maxArchiveEntries = 300,
            maxUncompressedArchiveBytes = 64L * 1024L * 1024L,
            maxZipBombRatio = 100.0,
            maxApkEntryBytes = 1024 * 1024,
            maxForensicsWindowBytes = 1024 * 1024,
            maxFolderFiles = 150,
            maxScanDurationMs = 18_000L,
        )

        val FULL_PRESET = ScanLimitConfig(
            modeName = "FULL",
            maxArchiveInspectBytes = 60L * 1024L * 1024L,
            maxArchiveEntries = 1000,
            maxUncompressedArchiveBytes = 160L * 1024L * 1024L,
            maxZipBombRatio = 100.0,
            maxApkEntryBytes = 3 * 1024 * 1024,
            maxForensicsWindowBytes = 3 * 1024 * 1024,
            maxFolderFiles = 500,
            maxScanDurationMs = 60_000L,
        )
    }
}

enum class ScanMode(val code: String, val labelAr: String, val labelEn: String, val descriptionAr: String) {
    QUICK("QUICK", "فحص سريع", "Quick Scan", "فحص التطبيقات الظاهرة للمشغّل ومصادر التثبيت والصلاحيات الخطرة"),
    FULL("FULL", "فحص شامل", "Full Scan", "تحليل عميق لبصمات SHA-256 وDEX والمكوّنات المكشوفة وإعدادات الجهاز"),
    FILE("FILE", "فحص ملف", "File Scan", "اختيار ملف أو APK عبر منتقي النظام وفحص بصمته وترويسته وأحشائه"),
}

data class RiskFinding(
    val titleAr: String,
    val detailAr: String,
    val severity: RiskLevel,
    val points: Int,
    val titleEn: String = "",
    val detailEn: String = "",
    val remediationAr: String = "",
    val remediationEn: String = "",
    val ruleId: String? = null,
    val categoryId: String? = null,
    val confidence: ScanConfidence = when (severity) {
        RiskLevel.CRITICAL -> ScanConfidence.DETECTED
        RiskLevel.WARNING -> ScanConfidence.WARNING
        RiskLevel.SAFE -> ScanConfidence.NO_KNOWN_THREAT
    },
    val falsePositiveRisk: String = "MEDIUM",
)

data class AppAuditResult(
    val packageName: String,
    val appName: String,
    val versionName: String,
    val isSystemApp: Boolean,
    val isDebuggable: Boolean,
    val installerSource: String?,
    val isOfficialStore: Boolean,
    val requestedPermissions: List<String>,
    val dangerousPermissions: List<String>,
    val riskScore: Int,
    val riskLevel: RiskLevel,
    val findings: List<RiskFinding>,
    val sha256Prefix: String,
    val lastUpdateTime: Long,
    val icon: Drawable? = null,
    val signingCertSha256Prefix: String = "",
    val isDebugSigned: Boolean = false,
    val targetSdkVersion: Int = 0,
    val exportedRiskCount: Int = 0,
    val allowBackupExposed: Boolean = false,
    val cleartextTrafficAllowed: Boolean = false,
    val versionCode: Long = 0L,
    val minSdkVersion: Int = 0,
    val hasCertificateRotation: Boolean = false,
    val nativeLibCount: Int = 0,
    val confidence: ScanConfidence = when (riskLevel) {
        RiskLevel.CRITICAL -> ScanConfidence.DETECTED
        RiskLevel.WARNING -> ScanConfidence.WARNING
        RiskLevel.SAFE -> ScanConfidence.NO_KNOWN_THREAT
    },
    val completionStatus: ScanCompletionStatus = ScanCompletionStatus.COMPLETE,
    val scanScopeNoteAr: String = "",
)

data class FileScanResult(
    val fileName: String,
    val mimeType: String,
    val sizeBytes: Long,
    val sha256: String,
    val md5: String,
    val detectedFileType: String,
    val entropy: Double,
    val riskLevel: RiskLevel,
    val verdictTitleAr: String,
    val verdictDetailAr: String,
    val findings: List<RiskFinding>,
    val sourceUri: String? = null,
    val scanLimitsNoteAr: String? = null,
    val confidence: ScanConfidence = when (riskLevel) {
        RiskLevel.CRITICAL -> ScanConfidence.DETECTED
        RiskLevel.WARNING -> ScanConfidence.WARNING
        RiskLevel.SAFE -> ScanConfidence.NO_KNOWN_THREAT
    },
    val completionStatus: ScanCompletionStatus = ScanCompletionStatus.COMPLETE,
    val matchedRuleIds: List<String> = emptyList(),
    val scanModeLabel: String = "QUICK",
)

data class DeviceAuditItem(
    val id: String,
    val titleAr: String,
    val descriptionAr: String,
    val statusTextAr: String,
    val riskLevel: RiskLevel,
    val actionLabelAr: String? = null,
    val settingsAction: String? = null,
)

data class UrlCheckResult(
    val rawUrl: String,
    val normalizedUrl: String,
    val host: String,
    val riskLevel: RiskLevel,
    val riskScore: Int,
    val verdictAr: String,
    val findings: List<RiskFinding>,
    val resolvedIp: String? = null,
    val finalRedirectUrl: String? = null,
    val dnsSecurityVerdictAr: String? = null,
    val tlsSummaryAr: String? = null,
    val port: Int = -1,
    val confidence: ScanConfidence = when (riskLevel) {
        RiskLevel.CRITICAL -> ScanConfidence.DETECTED
        RiskLevel.WARNING -> ScanConfidence.WARNING
        RiskLevel.SAFE -> ScanConfidence.NO_KNOWN_THREAT
    },
    val dnsChecked: Boolean = false,
    val verificationComplete: Boolean = true,
)

data class PermissionCategoryAudit(
    val id: String,
    val titleAr: String,
    val permissionNames: List<String>,
    val appsHoldingPermission: List<AppAuditResult>,
)

data class FirewallAppItem(
    val packageName: String,
    val appName: String,
    val isSystemApp: Boolean,
    val hasInternetPermission: Boolean,
    val isBlocked: Boolean,
    val riskLevel: RiskLevel,
    val icon: Drawable? = null,
)

data class ScanProgressState(
    val isScanning: Boolean = false,
    val activeMode: ScanMode = ScanMode.QUICK,
    val progress: Float = 0f,
    val currentTargetName: String = "",
    val scannedCount: Int = 0,
    val totalCount: Int = 0,
    val highRiskFound: Int = 0,
    val warningFound: Int = 0,
    val isPartialScope: Boolean = true,
    val scopeSummaryAr: String = "",
)
