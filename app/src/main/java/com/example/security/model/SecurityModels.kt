package com.example.security.model

import android.graphics.drawable.Drawable

enum class RiskLevel(val weight: Int, val labelAr: String) {
    SAFE(0, "آمن"),
    WARNING(1, "يحتاج مراجعة"),
    CRITICAL(2, "خطورة عالية"),
}

enum class ScanMode(val code: String, val labelAr: String, val descriptionAr: String) {
    QUICK("QUICK", "فحص سريع", "فحص التطبيقات المثبتة والمصادر غير المعروفة والصلاحيات الخطرة"),
    FULL("FULL", "فحص شامل", "تحليل عميق للبصمات الرقمية SHA-256 وتركيبات الصلاحيات وإعدادات الجهاز"),
    FILE("FILE", "فحص ملف", "اختيار ملف أو APK عبر منتقي النظام وفحص بصمته وترويسته"),
}

data class RiskFinding(
    val titleAr: String,
    val detailAr: String,
    val severity: RiskLevel,
    val points: Int,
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
)
