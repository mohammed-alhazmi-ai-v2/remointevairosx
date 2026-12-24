package com.example.security.receiver

import android.Manifest
import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import android.os.BatteryManager
import androidx.core.app.NotificationCompat
import androidx.core.app.NotificationManagerCompat
import androidx.core.content.ContextCompat
import com.example.MainActivity
import com.example.SecurityShieldApp
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch

/**
 * Detects external SD card / USB storage mount events and prompts the user
 * to launch a Play-compliant SAF scan of the newly attached volume.
 */
class StorageMountReceiver : BroadcastReceiver() {

    override fun onReceive(context: Context, intent: Intent?) {
        if (intent?.action != Intent.ACTION_MEDIA_MOUNTED) return
        val app = context.applicationContext as? SecurityShieldApp ?: return
        val pendingResult = goAsync()

        CoroutineScope(SupervisorJob() + Dispatchers.IO).launch {
            try {
                val settings = app.repository.settingsFlow.first()
                if (!settings.masterProtectionEnabled ||
                    !settings.externalStorageAlertEnabled ||
                    !settings.notificationsEnabled
                ) {
                    return@launch
                }

                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                    val granted = ContextCompat.checkSelfPermission(
                        context,
                        Manifest.permission.POST_NOTIFICATIONS,
                    ) == PackageManager.PERMISSION_GRANTED
                    if (!granted) return@launch
                }

                val charging = context.registerReceiver(
                    null,
                    android.content.IntentFilter(Intent.ACTION_BATTERY_CHANGED),
                )?.let { battery ->
                    val status = battery.getIntExtra(BatteryManager.EXTRA_STATUS, -1)
                    status == BatteryManager.BATTERY_STATUS_CHARGING ||
                        status == BatteryManager.BATTERY_STATUS_FULL
                } ?: false
                if (settings.scanOnlyWhileCharging && !charging) return@launch

                var autoScannedFiles = 0
                var autoThreats = 0
                var autoWarnings = 0
                var topReason: String? = null
                if (settings.savedStorageUris.isNotEmpty()) {
                    val volScanner = com.example.security.engine.StorageVolumeScanner(context.applicationContext)
                    settings.savedStorageUris.take(3).forEach { uriStr ->
                        try {
                            val prog = volScanner.scanDocumentTree(
                                treeUri = android.net.Uri.parse(uriStr),
                                maxFiles = 80,
                            ) {}
                            autoScannedFiles += prog.scannedFiles
                            autoThreats += prog.threatsFound
                            autoWarnings += prog.warningsFound
                            if (topReason == null) {
                                topReason = prog.flaggedResults.firstOrNull()?.findings?.firstOrNull()?.titleAr
                            }
                        } catch (_: Exception) {
                        }
                    }
                    if (autoScannedFiles > 0) {
                        app.repository.insertScanRecord(
                            com.example.data.local.ScanRecordEntity(
                                scanType = "FOLDER",
                                timestampMillis = System.currentTimeMillis(),
                                totalScanned = autoScannedFiles,
                                highRiskCount = autoThreats,
                                warningCount = autoWarnings,
                                durationMillis = 0L,
                                summary = "فحص تلقائي عند تركيب الذاكرة: $autoScannedFiles ملف — $autoThreats تهديد",
                            )
                        )
                    }
                }

                val openIntent = Intent(context, MainActivity::class.java).apply {
                    flags = Intent.FLAG_ACTIVITY_SINGLE_TOP
                    putExtra("open_tab", "scan")
                    putExtra("open_storage_scan", true)
                }
                val pi = PendingIntent.getActivity(
                    context,
                    7701,
                    openIntent,
                    PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
                )

                val (title, body) = when {
                    autoThreats > 0 || autoWarnings > 0 -> {
                        "تحذير: رُصدت ملفات ضارة على الذاكرة!" to
                            "تم فحص $autoScannedFiles ملف تلقائياً ورُصد $autoThreats تهديد ($topReason). اضغط لفتح الفاحص وحذفها."
                    }
                    autoScannedFiles > 0 -> {
                        "تم توصيل وفحص الذاكرة ($autoScannedFiles ملف سليم)" to
                            "الذاكرة المحفوظة سليمة. إذا أوصلت بطاقة جديدة لأول مرة، اضغط لمنح إذن فحصها الكامل."
                    }
                    else -> {
                        "تم توصيل ذاكرة خارجية جديدة" to
                            "اضغط لفتح فاحص الذاكرة الخارجية في ريمو انتيفيروس والتحقق من خلوها من الملفات الضارة."
                    }
                }

                val notif = NotificationCompat.Builder(context, SecurityShieldApp.CHANNEL_AUTOSCAN)
                    .setSmallIcon(android.R.drawable.ic_menu_save)
                    .setContentTitle(title)
                    .setContentText(body)
                    .setStyle(NotificationCompat.BigTextStyle().bigText(body))
                    .setAutoCancel(true)
                    .setVisibility(NotificationCompat.VISIBILITY_PUBLIC)
                    .setContentIntent(pi)
                    .setPriority(NotificationCompat.PRIORITY_HIGH)
                    .build()

                try {
                    NotificationManagerCompat.from(context).notify(7702, notif)
                } catch (_: SecurityException) {
                }
            } catch (_: Exception) {
            } finally {
                pendingResult.finish()
            }
        }
    }
}
