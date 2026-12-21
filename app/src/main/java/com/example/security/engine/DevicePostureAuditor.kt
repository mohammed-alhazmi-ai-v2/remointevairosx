package com.example.security.engine

import android.app.KeyguardManager
import android.content.Context
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.os.Build
import android.provider.Settings
import com.example.security.model.DeviceAuditItem
import com.example.security.model.RiskLevel
import java.io.File

class DevicePostureAuditor(private val context: Context) {

    fun runAudit(): List<DeviceAuditItem> {
        val items = mutableListOf<DeviceAuditItem>()

        // 1. Screen Lock check
        val keyguard = context.getSystemService(Context.KEYGUARD_SERVICE) as? KeyguardManager
        val isDeviceSecure = keyguard?.isDeviceSecure == true
        items.add(
            DeviceAuditItem(
                id = "screen_lock",
                titleAr = "قفل الشاشة الآمن",
                descriptionAr = if (isDeviceSecure) {
                    "جهازك محمي بكلمة مرور أو نمط أو بصمة لمنع الوصول غير المصرح به."
                } else {
                    "لا يوجد قفل شاشة مفعّل حالياً مما يعرض بياناتك للخطر في حال فقدان الهاتف."
                },
                statusTextAr = if (isDeviceSecure) "مفعّل" else "غير مفعّل",
                riskLevel = if (isDeviceSecure) RiskLevel.SAFE else RiskLevel.CRITICAL,
                actionLabelAr = if (isDeviceSecure) null else "ضبط القفل",
                settingsAction = if (isDeviceSecure) null else Settings.ACTION_SECURITY_SETTINGS,
            )
        )

        // 2. USB Debugging (ADB) check
        val adbEnabled = try {
            Settings.Global.getInt(context.contentResolver, Settings.Global.ADB_ENABLED, 0) == 1
        } catch (_: Exception) {
            false
        }
        items.add(
            DeviceAuditItem(
                id = "adb_debug",
                titleAr = "تصحيح أخطاء USB",
                descriptionAr = if (adbEnabled) {
                    "ميزة تصحيح USB مفعلة، ويُنصح بإيقافها عند عدم استخدام أدوات المطورين."
                } else {
                    "ميزة تصحيح USB متوقفة لحماية الجهاز من الوصول البرمجي المباشر."
                },
                statusTextAr = if (adbEnabled) "مفعّل" else "معطّل",
                riskLevel = if (adbEnabled) RiskLevel.WARNING else RiskLevel.SAFE,
                actionLabelAr = if (adbEnabled) "إعدادات المطور" else null,
                settingsAction = if (adbEnabled) Settings.ACTION_APPLICATION_DEVELOPMENT_SETTINGS else null,
            )
        )

        // 3. Root / System modification heuristic check (safe file checks, no shell exec)
        val rootIndicators = detectRootIndicators()
        items.add(
            DeviceAuditItem(
                id = "root_check",
                titleAr = "سلامة صلاحيات النظام (Root)",
                descriptionAr = if (rootIndicators.isEmpty()) {
                    "لم يتم رصد مؤشرات تعديل أو كسر حماية النظام (Root)."
                } else {
                    "تم رصد مؤشر نظام غير معتاد: ${rootIndicators.joinToString("، ")}."
                },
                statusTextAr = if (rootIndicators.isEmpty()) "سليم" else "تحذير",
                riskLevel = if (rootIndicators.isEmpty()) RiskLevel.SAFE else RiskLevel.WARNING,
            )
        )

        // 4. Android Security Patch check
        val patch = Build.VERSION.SECURITY_PATCH.orEmpty()
        val apiLevel = Build.VERSION.SDK_INT
        val isOldApi = apiLevel < Build.VERSION_CODES.Q
        items.add(
            DeviceAuditItem(
                id = "os_patch",
                titleAr = "التحديث الأمني للنظام",
                descriptionAr = "إصدار أندرويد ${Build.VERSION.RELEASE} (API $apiLevel) • آخر تصحيح أمني: ${patch.ifBlank { "غير متوفر" }}.",
                statusTextAr = if (isOldApi) "إصدار قديم" else "محدّث",
                riskLevel = if (isOldApi) RiskLevel.WARNING else RiskLevel.SAFE,
                actionLabelAr = if (isOldApi) "تحديث النظام" else null,
                settingsAction = if (isOldApi) Settings.ACTION_SETTINGS else null,
            )
        )

        // 5. Network connection posture
        val netStatus = inspectActiveNetwork()
        items.add(netStatus)

        return items
    }

    private fun detectRootIndicators(): List<String> {
        val found = mutableListOf<String>()
        val suPaths = listOf(
            "/system/bin/su",
            "/system/xbin/su",
            "/sbin/su",
            "/system/app/Superuser.apk",
            "/data/local/bin/su",
        )
        if (suPaths.any { path ->
                try {
                    File(path).exists()
                } catch (_: Exception) {
                    false
                }
            }
        ) {
            found.add("ملف su")
        }
        val tags = Build.TAGS.orEmpty()
        if (tags.contains("test-keys", ignoreCase = true)) {
            found.add("مفاتيح اختبار test-keys")
        }
        return found
    }

    private fun inspectActiveNetwork(): DeviceAuditItem {
        val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
        val network = cm?.activeNetwork
        val caps = if (network != null) cm.getNetworkCapabilities(network) else null

        if (caps == null) {
            return DeviceAuditItem(
                id = "network_state",
                titleAr = "حالة اتصال الشبكة",
                descriptionAr = "الجهاز غير متصل بالإنترنت حالياً.",
                statusTextAr = "غير متصل",
                riskLevel = RiskLevel.SAFE,
            )
        }

        val hasVpn = caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)
        val hasWifi = caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)
        val hasCellular = caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR)
        val isCaptive = caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_CAPTIVE_PORTAL)
        val linkProps = try {
            cm?.getLinkProperties(network)
        } catch (_: Exception) {
            null
        }
        val privateDnsActive = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            linkProps?.isPrivateDnsActive == true
        } else {
            false
        }
        val dnsNote = when {
            Build.VERSION.SDK_INT >= Build.VERSION_CODES.P && privateDnsActive ->
                " • نظام Private DNS مشفّر (نشط)."
            Build.VERSION.SDK_INT >= Build.VERSION_CODES.P ->
                " • نظام Private DNS غير مفعّل (يُنصح بتفعيله)."
            else -> ""
        }

        return when {
            isCaptive -> DeviceAuditItem(
                id = "network_state",
                titleAr = "حالة اتصال الشبكة",
                descriptionAr = "شبكة Wi-Fi مفتوحة تتطلب تسجيل دخول — تجنب إدخال كلمات مرور أو بيانات بنكية.$dnsNote",
                statusTextAr = "شبكة عامة",
                riskLevel = RiskLevel.WARNING,
                actionLabelAr = "إعدادات Wi-Fi",
                settingsAction = Settings.ACTION_WIFI_SETTINGS,
            )
            hasVpn -> DeviceAuditItem(
                id = "network_state",
                titleAr = "حالة اتصال الشبكة",
                descriptionAr = "الاتصال يمر عبر نفق VPN/جدار حماية محلي نشط.$dnsNote",
                statusTextAr = "محمي بـ VPN",
                riskLevel = RiskLevel.SAFE,
            )
            hasWifi -> DeviceAuditItem(
                id = "network_state",
                titleAr = "حالة اتصال الشبكة",
                descriptionAr = "متصل عبر شبكة Wi-Fi مستقرة. فعّل جدار الحماية للتحكم بتطبيقات الخلفية.$dnsNote",
                statusTextAr = if (privateDnsActive) "Wi-Fi آمن" else "Wi-Fi",
                riskLevel = RiskLevel.SAFE,
            )
            hasCellular -> DeviceAuditItem(
                id = "network_state",
                titleAr = "حالة اتصال الشبكة",
                descriptionAr = "متصل عبر بيانات الهاتف الخلوية.$dnsNote",
                statusTextAr = "بيانات الهاتف",
                riskLevel = RiskLevel.SAFE,
            )
            else -> DeviceAuditItem(
                id = "network_state",
                titleAr = "حالة اتصال الشبكة",
                descriptionAr = "اتصال شبكة نشط.$dnsNote",
                statusTextAr = "متصل",
                riskLevel = RiskLevel.SAFE,
            )
        }
    }
}
