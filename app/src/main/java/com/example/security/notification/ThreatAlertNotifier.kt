package com.example.security.notification

import android.Manifest
import android.app.Notification
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import androidx.core.app.NotificationCompat
import androidx.core.app.NotificationManagerCompat
import androidx.core.content.ContextCompat
import com.example.MainActivity
import com.example.R
import com.example.SecurityShieldApp
import com.example.security.model.RiskLevel

/**
 * Centralized high-priority threat notification helper ensuring malware and virus
 * detections reliably alert the user in the background and on the lock screen.
 */
object ThreatAlertNotifier {

    private const val ID_PROTECTION_STATUS = 9001
    private const val ID_AUTOSCAN_CLEAN = 9102
    private const val ID_AUTOSCAN_THREAT = 9105
    private const val ID_CANARY_BREACH = 9104
    private const val ID_MANUAL_SCAN_THREAT = 9201
    private const val ID_FILE_THREAT_BASE = 9300

    fun isPermissionGranted(context: Context): Boolean {
        return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            ContextCompat.checkSelfPermission(
                context,
                Manifest.permission.POST_NOTIFICATIONS,
            ) == PackageManager.PERMISSION_GRANTED
        } else {
            true
        }
    }

    fun areNotificationsEnabled(context: Context): Boolean {
        return isPermissionGranted(context) &&
            NotificationManagerCompat.from(context).areNotificationsEnabled()
    }

    fun notifyProtectionStatus(context: Context, enabled: Boolean) {
        if (!enabled) {
            NotificationManagerCompat.from(context).cancel(ID_PROTECTION_STATUS)
            return
        }
        if (!isPermissionGranted(context)) return
        val openPending = buildOpenScanPendingIntent(context, ID_PROTECTION_STATUS, openStorageScan = false)
        val notification = NotificationCompat.Builder(context, SecurityShieldApp.CHANNEL_PROTECTION_STATUS)
            .setSmallIcon(android.R.drawable.ic_lock_lock)
            .setContentTitle("ريمو انتيفيروس: الحماية مفعّلة")
            .setContentText("الحماية المحلية تعمل في الخلفية وفق القواعد المحلية.")
            .setContentIntent(openPending)
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setShowWhen(false)
            .setVisibility(NotificationCompat.VISIBILITY_PUBLIC)
            .setPriority(NotificationCompat.PRIORITY_LOW)
            .build()
        postSafely(context, ID_PROTECTION_STATUS, notification)
    }

    fun notifyAppInstallThreat(
        context: Context,
        packageName: String,
        appName: String,
        riskLevel: RiskLevel,
        topReason: String?,
    ) {
        if (!isPermissionGranted(context)) return

        val uninstallIntent = Intent(Intent.ACTION_DELETE).apply {
            data = Uri.parse("package:$packageName")
            flags = Intent.FLAG_ACTIVITY_NEW_TASK
        }
        val uninstallPending = PendingIntent.getActivity(
            context,
            packageName.hashCode() + 1,
            uninstallIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )

        val title = if (riskLevel == RiskLevel.CRITICAL) {
            "تحذير فيروس: $appName يحتوي على مؤشرات خطرة!"
        } else {
            "تطبيق مشبوه تم تثبيته: $appName"
        }
        val body = topReason
            ?: "تم رصد صلاحيات مرتفعة أو مؤشرات برمجيات خبيثة — يُنصح بإلغاء تثبيت التطبيق فوراً."

        val notificationId = 5000 + (packageName.hashCode() and 0x7FFF)
        val notif = buildLockScreenThreatNotification(
            context = context,
            title = title,
            body = body,
            requestCode = notificationId,
            openStorageScan = false,
            urgent = riskLevel == RiskLevel.CRITICAL,
        )
            .addAction(
                android.R.drawable.ic_menu_delete,
                "إلغاء التثبيت",
                uninstallPending,
            )
            .build()

        postSafely(
            context = context,
            id = notificationId,
            notification = notif,
        )
    }

    fun notifyAutoScanClean(context: Context, totalScanned: Int) {
        // Clean periodic scans are intentionally silent. Only confirmed threats interrupt users.
    }

    fun notifyAutoScanThreats(
        context: Context,
        totalScanned: Int,
        criticalCount: Int,
        warningCount: Int,
        topThreatName: String?,
    ) {
        if (!isPermissionGranted(context)) return
        if (criticalCount <= 0) return
        val totalFlagged = criticalCount
        val title = if (criticalCount > 0) {
            "تحذير أمني خطير: اكتشاف $criticalCount تهديد!"
        } else {
            context.getString(R.string.autoscan_notif_alert_title)
        }
        val detail = buildString {
            append(context.getString(R.string.autoscan_notif_alert_body, totalFlagged, totalScanned))
            if (!topThreatName.isNullOrBlank()) {
                append(" أخطر عنصر: $topThreatName.")
            }
            append(" اضغط لمراجعة التهديدات وإزالتها فوراً.")
        }

        val notif = buildLockScreenThreatNotification(
            context = context,
            title = title,
            body = detail,
            requestCode = 9105,
            openStorageScan = false,
            urgent = criticalCount > 0,
        ).build()

        postSafely(context, ID_AUTOSCAN_THREAT, notif)
    }

    fun notifyManualScanThreats(
        context: Context,
        totalScanned: Int,
        criticalCount: Int,
        warningCount: Int,
        topThreatName: String?,
    ) {
        if (!isPermissionGranted(context)) return
        val totalFlagged = criticalCount + warningCount
        if (criticalCount <= 0) return

        val title = if (criticalCount > 0) {
            "تم اكتشاف $criticalCount فيروس / تهديد خطير!"
        } else {
            "رُصدت $warningCount تنبيهات أمنية في جهازك"
        }
        val body = buildString {
            append("فحص ريمو انتيفيروس $totalScanned تطبيق")
            if (!topThreatName.isNullOrBlank()) {
                append(" • أبرز خطر: $topThreatName")
            }
            append(". اضغط لاتخاذ إجراء فوري أو الإزالة.")
        }

        val notif = buildLockScreenThreatNotification(
            context = context,
            title = title,
            body = body,
            requestCode = 9201,
            openStorageScan = false,
            urgent = criticalCount > 0,
        ).build()

        postSafely(context, ID_MANUAL_SCAN_THREAT, notif)
    }

    fun notifyFileOrFolderThreat(
        context: Context,
        targetName: String,
        riskLevel: RiskLevel,
        reason: String,
        isFolder: Boolean,
        flaggedCount: Int = 1,
    ) {
        if (!isPermissionGranted(context)) return
        if (riskLevel != RiskLevel.CRITICAL) return

        val title = when {
            isFolder && riskLevel == RiskLevel.CRITICAL ->
                "فيروس مكتشف في الذاكرة: $flaggedCount ملف ضار!"
            isFolder ->
                "تحذير في مجلد/ذاكرة: $flaggedCount ملف مشبوه"
            riskLevel == RiskLevel.CRITICAL ->
                "تم اكتشاف ملف خبيث: $targetName"
            else ->
                "ملف يحتاج مراجعة أمنية: $targetName"
        }

        val body = if (isFolder) {
            "تم رصد ملفات مشبوهة أثناء فحص «$targetName» ($reason). افتح الفاحص لحذفها نهائياً."
        } else {
            "$reason • افتح ريمو انتيفيروس لحذف «$targetName» نهائياً أو وضعه في الحجر الصحي."
        }

        val notificationId = ID_FILE_THREAT_BASE + (targetName.hashCode() and 0x1FF)
        val notif = buildLockScreenThreatNotification(
            context = context,
            title = title,
            body = body,
            requestCode = notificationId,
            openStorageScan = true,
            urgent = riskLevel == RiskLevel.CRITICAL,
        ).build()

        postSafely(
            context = context,
            id = notificationId,
            notification = notif,
        )
    }

    fun notifyCanaryBreach(context: Context, reason: String) {
        if (!isPermissionGranted(context)) return

        val notif = buildLockScreenThreatNotification(
            context = context,
            title = "تحذير فدية عاجل: تم المساس بفخاخ الكناري!",
            body = reason,
            requestCode = 9103,
            openStorageScan = false,
            urgent = true,
        ).build()

        postSafely(context, ID_CANARY_BREACH, notif)
    }

    private fun buildLockScreenThreatNotification(
        context: Context,
        title: String,
        body: String,
        requestCode: Int,
        openStorageScan: Boolean,
        urgent: Boolean,
    ): NotificationCompat.Builder {
        val openPending = buildOpenScanPendingIntent(context, requestCode, openStorageScan)
        val publicVersion: Notification = NotificationCompat.Builder(
            context,
            SecurityShieldApp.CHANNEL_THREAT_ALERTS,
        )
            .setSmallIcon(android.R.drawable.stat_sys_warning)
            .setContentTitle(title)
            .setContentText(body)
            .setVisibility(NotificationCompat.VISIBILITY_PUBLIC)
            .build()

        return NotificationCompat.Builder(context, SecurityShieldApp.CHANNEL_THREAT_ALERTS)
            .setSmallIcon(android.R.drawable.stat_sys_warning)
            .setContentTitle(title)
            .setContentText(body)
            .setStyle(NotificationCompat.BigTextStyle().bigText(body))
            .setAutoCancel(true)
            .setContentIntent(openPending)
            .setVisibility(NotificationCompat.VISIBILITY_PUBLIC)
            .setPublicVersion(publicVersion)
            .setCategory(if (urgent) NotificationCompat.CATEGORY_ALARM else NotificationCompat.CATEGORY_ERROR)
            .setPriority(NotificationCompat.PRIORITY_HIGH)
            .setDefaults(NotificationCompat.DEFAULT_ALL)
            .setOnlyAlertOnce(true)
            .addAction(
                android.R.drawable.ic_menu_view,
                "فتح الفحص والإزالة",
                openPending,
            )
            .addAction(
                android.R.drawable.ic_menu_close_clear_cancel,
                "تجاهل",
                buildDismissPendingIntent(context, requestCode),
            )
    }

    private fun buildOpenScanPendingIntent(
        context: Context,
        requestCode: Int,
        openStorageScan: Boolean,
    ): PendingIntent {
        val intent = Intent(context, MainActivity::class.java).apply {
            flags = Intent.FLAG_ACTIVITY_SINGLE_TOP
            putExtra("open_tab", "scan")
            if (openStorageScan) {
                putExtra("open_storage_scan", true)
            }
        }
        return PendingIntent.getActivity(
            context,
            requestCode,
            intent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )
    }

    private fun buildDismissPendingIntent(context: Context, requestCode: Int): PendingIntent {
        val intent = Intent(context, com.example.security.receiver.DismissNotificationReceiver::class.java).apply {
            putExtra(com.example.security.receiver.DismissNotificationReceiver.EXTRA_NOTIFICATION_ID, requestCode)
        }
        return PendingIntent.getBroadcast(
            context,
            requestCode + 70000,
            intent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )
    }

    private fun postSafely(context: Context, id: Int, notification: Notification) {
        try {
            NotificationManagerCompat.from(context).notify(id, notification)
        } catch (_: SecurityException) {
        }
    }
}
