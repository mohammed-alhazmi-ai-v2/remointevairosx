package com.example.security.engine

import com.example.data.local.SecuritySettings
import com.example.security.firewall.FirewallLiveState
import com.example.security.model.AppAuditResult
import com.example.security.model.DeviceAuditItem
import com.example.security.model.RiskLevel

data class RadarAxisScore(
    val id: String,
    val labelAr: String,
    val score: Int, // 0..100 (100 = strongest protection)
    val noteAr: String,
)

data class AttackSurfaceReport(
    val axes: List<RadarAxisScore>,
    val averageScore: Int,
    val dormantRiskyApps: List<AppAuditResult>,
    val toxicComboApps: List<AppAuditResult>,
)

/**
 * Exclusive Attack-Surface Radar & Dormant-Risk / Toxic-Permission Matrix analyzer.
 */
object SecurityRadarEngine {

    private const val EIGHTEEN_MONTHS_MS = 18L * 30L * 24L * 60L * 60L * 1000L

    fun evaluate(
        apps: List<AppAuditResult>,
        deviceAudit: List<DeviceAuditItem>,
        settings: SecuritySettings,
        firewallState: FirewallLiveState,
        canaryReport: CanaryTrapReport,
        integrityCaptured: Boolean,
    ): AttackSurfaceReport {
        val criticalApps = apps.count { it.riskLevel == RiskLevel.CRITICAL }
        val warningApps = apps.count { it.riskLevel == RiskLevel.WARNING }
        val appScore = (100 - criticalApps * 20 - warningApps * 6).coerceIn(15, 100)

        val netScore = buildScore(
            base = 55,
            bonuses = listOf(
                (if (firewallState.isRunning) 25 else 0),
                (if (settings.dnsThreatGuardEnabled) 10 else 0),
                (if (settings.persistentFirewallEnabled) 10 else 0),
            ),
            penalties = listOf(
                if (deviceAudit.any { it.id == "network_state" && it.riskLevel == RiskLevel.WARNING }) 25 else 0
            ),
        )

        val heavyPermApps = apps.count { !it.isSystemApp && it.dangerousPermissions.size >= 4 }
        val privacyScore = (100 - heavyPermApps * 12).coerceIn(20, 100)

        val osPenalties = deviceAudit.sumOf {
            when (it.riskLevel) {
                RiskLevel.CRITICAL -> 30
                RiskLevel.WARNING -> 14
                RiskLevel.SAFE -> 0
            }
        }
        val osScore = (100 - osPenalties).coerceIn(20, 100)

        val storageScore = buildScore(
            base = 50,
            bonuses = listOf(
                if (settings.autoScanEnabled) 20 else 0,
                if (canaryReport.overallStatus == CanaryTrapStatus.INTACT) 20 else 0,
                if (integrityCaptured) 10 else 0,
            ),
            penalties = listOf(
                if (canaryReport.overallStatus == CanaryTrapStatus.BREACHED) 70 else 0,
            ),
        )

        val axes = listOf(
            RadarAxisScore(
                id = "network",
                labelAr = "الشبكة",
                score = netScore,
                noteAr = if (firewallState.isRunning) "جدار الحماية ودرع DNS يحميان الاتصال" else "شغّل الجدار الناري الدائم لرفع الحماية",
            ),
            RadarAxisScore(
                id = "apps",
                labelAr = "التطبيقات",
                score = appScore,
                noteAr = if (criticalApps == 0) "لا توجد تطبيقات حرجة غير معزولة" else "$criticalApps تطبيق مرتفع الخطورة",
            ),
            RadarAxisScore(
                id = "privacy",
                labelAr = "الخصوصية",
                score = privacyScore,
                noteAr = if (heavyPermApps == 0) "توزيع الصلاحيات متوازن" else "$heavyPermApps تطبيق يطلب 4+ صلاحيات حساسة",
            ),
            RadarAxisScore(
                id = "os",
                labelAr = "النظام",
                score = osScore,
                noteAr = if (osPenalties == 0) "إعدادات النظام الأمنية ممتازة" else "راجع قفل الشاشة وتصحيح USB",
            ),
            RadarAxisScore(
                id = "storage",
                labelAr = "الذاكرة",
                score = storageScore,
                noteAr = when (canaryReport.overallStatus) {
                    CanaryTrapStatus.BREACHED -> "تحذير! تم المساس بفخاخ الفدية"
                    CanaryTrapStatus.INTACT -> "فخاخ الفدية نشطة وسليمة"
                    CanaryTrapStatus.UNARMED -> "فعّل فخاخ الفدية لاكتشاف التشفير فوراً"
                },
            ),
        )

        val now = System.currentTimeMillis()
        val dormantRisky = apps.filter {
            !it.isSystemApp &&
                it.dangerousPermissions.isNotEmpty() &&
                it.lastUpdateTime > 0L &&
                (now - it.lastUpdateTime) > EIGHTEEN_MONTHS_MS
        }.sortedByDescending { it.dangerousPermissions.size }

        val toxicCombos = apps.filter { a ->
            !a.isSystemApp && (
                (a.requestedPermissions.contains("android.permission.READ_SMS") &&
                    a.requestedPermissions.contains("android.permission.INTERNET")) ||
                    (a.requestedPermissions.contains("android.permission.BIND_ACCESSIBILITY_SERVICE") &&
                        a.requestedPermissions.contains("android.permission.SYSTEM_ALERT_WINDOW")) ||
                    (a.requestedPermissions.contains("android.permission.RECORD_AUDIO") &&
                        a.requestedPermissions.contains("android.permission.ACCESS_FINE_LOCATION") &&
                        !a.isOfficialStore)
                )
        }

        val avg = axes.map { it.score }.average().toInt()
        return AttackSurfaceReport(
            axes = axes,
            averageScore = avg,
            dormantRiskyApps = dormantRisky,
            toxicComboApps = toxicCombos,
        )
    }

    fun buildShareablePassportText(
        securityScore: Int,
        report: AttackSurfaceReport,
        firewallActive: Boolean,
        canaryStatus: CanaryTrapStatus,
        appCount: Int,
    ): String {
        val sb = StringBuilder()
        sb.appendLine("🛡 تقرير الأمان التنفيذي — ريمو انتيفيروس")
        sb.appendLine("━━━━━━━━━━━━━━━━━━━━")
        sb.appendLine("• درجة الحماية الإجمالية: $securityScore%")
        sb.appendLine("• مؤشر سطح الهجوم: ${report.averageScore}%")
        sb.appendLine("• عدد التطبيقات المفحوصة: $appCount")
        sb.appendLine("• جدار الحماية الدائم: ${if (firewallActive) "نشط ✅" else "متوقف ⚠️"}")
        sb.appendLine("• فخاخ الفدية (Canary): ${canaryStatus.labelAr}")
        sb.appendLine("• تطبيقات بتركيبات صلاحيات حرجة: ${report.toxicComboApps.size}")
        sb.appendLine("• تطبيقات قديمة ذات صلاحيات حساسة: ${report.dormantRiskyApps.size}")
        sb.appendLine()
        sb.appendLine("تفصيل المحاور:")
        report.axes.forEach { axis ->
            sb.appendLine(" - ${axis.labelAr}: ${axis.score}% (${axis.noteAr})")
        }
        sb.appendLine("━━━━━━━━━━━━━━━━━━━━")
        sb.append("تم توليد التقرير محلياً داخل الجهاز عبر ريمو انتيفيروس بدون رفع أي بيانات.")
        return sb.toString()
    }

    private fun buildScore(base: Int, bonuses: List<Int>, penalties: List<Int>): Int =
        (base + bonuses.sum() - penalties.sum()).coerceIn(10, 100)
}
