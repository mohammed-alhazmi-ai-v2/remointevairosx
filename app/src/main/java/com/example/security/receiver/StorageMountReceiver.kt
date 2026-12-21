package com.example.security.receiver

import android.Manifest
import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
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

                val notif = NotificationCompat.Builder(context, SecurityShieldApp.CHANNEL_AUTOSCAN)
                    .setSmallIcon(android.R.drawable.ic_menu_save)
                    .setContentTitle("تم توصيل ذاكرة خارجية جديدة")
                    .setContentText("اضغط لفتح فاحص الذاكرة الخارجية في ريمو انتيفيروس والتحقق من خلوها من الملفات الضارة.")
                    .setStyle(
                        NotificationCompat.BigTextStyle().bigText(
                            "اضغط لفتح فاحص الذاكرة الخارجية في ريمو انتيفيروس والتحقق من خلوها من الملفات الضارة."
                        )
                    )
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
