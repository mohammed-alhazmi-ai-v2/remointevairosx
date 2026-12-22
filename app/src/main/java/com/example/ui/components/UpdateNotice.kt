package com.example.ui.components

import android.content.ActivityNotFoundException
import android.content.Context
import android.content.Intent
import android.net.Uri
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.Download
import androidx.compose.material.icons.filled.SystemUpdate
import androidx.compose.material3.Button
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.google.firebase.firestore.FirebaseFirestore

private data class AvailableUpdate(
    val versionCode: Long,
    val versionName: String,
    val downloadUrl: String,
    val title: String,
    val message: String,
    val releaseNotes: String,
)

@Composable
fun UpdateNoticeHost(database: FirebaseFirestore?) {
    val context = LocalContext.current
    var availableUpdate by remember { mutableStateOf<AvailableUpdate?>(null) }
    var dismissed by remember { mutableStateOf(false) }

    LaunchedEffect(database) {
        if (database == null) return@LaunchedEffect
        val currentVersionCode = try {
            val packageInfo = context.packageManager.getPackageInfo(context.packageName, 0)
            if (android.os.Build.VERSION.SDK_INT >= android.os.Build.VERSION_CODES.P) {
                packageInfo.longVersionCode
            } else {
                @Suppress("DEPRECATION") packageInfo.versionCode.toLong()
            }
        } catch (_: Exception) {
            0L
        }

        database.collection("app_config").document("android_release").get()
            .addOnSuccessListener { document ->
                val remoteVersionCode = document.getLong("versionCode") ?: 0L
                val downloadUrl = document.getString("downloadUrl").orEmpty().trim()
                if (document.exists() && remoteVersionCode > currentVersionCode && downloadUrl.startsWith("https://")) {
                    availableUpdate = AvailableUpdate(
                        versionCode = remoteVersionCode,
                        versionName = document.getString("versionName").orEmpty().ifBlank { remoteVersionCode.toString() },
                        downloadUrl = downloadUrl,
                        title = document.getString("title").orEmpty().ifBlank { "تحديث جديد متاح" },
                        message = document.getString("message").orEmpty().ifBlank { "يتوفر إصدار أحدث من Remo Antivirus مع تحسينات وتحديثات جديدة." },
                        releaseNotes = document.getString("releaseNotes").orEmpty(),
                    )
                }
            }
    }

    val update = availableUpdate ?: return
    if (dismissed) return

    Surface(
        modifier = Modifier
            .fillMaxWidth()
            .padding(horizontal = 14.dp, vertical = 12.dp),
        shape = MaterialTheme.shapes.large,
        color = MaterialTheme.colorScheme.primaryContainer,
        shadowElevation = 10.dp,
        tonalElevation = 4.dp,
    ) {
        Column(Modifier.padding(start = 16.dp, top = 12.dp, end = 6.dp, bottom = 14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Row(verticalAlignment = Alignment.Top) {
                Icon(Icons.Default.SystemUpdate, contentDescription = null, tint = MaterialTheme.colorScheme.primary, modifier = Modifier.size(28.dp))
                Column(Modifier.weight(1f).padding(horizontal = 10.dp)) {
                    Text(update.title, style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.Bold)
                    Text("الإصدار ${update.versionName} متاح الآن", style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.primary)
                }
                IconButton(onClick = { dismissed = true }) {
                    Icon(Icons.Default.Close, contentDescription = "إغلاق إشعار التحديث")
                }
            }
            Text(update.message, style = MaterialTheme.typography.bodyMedium)
            if (update.releaseNotes.isNotBlank()) {
                Text(update.releaseNotes, style = MaterialTheme.typography.bodySmall, maxLines = 3, overflow = TextOverflow.Ellipsis, color = MaterialTheme.colorScheme.onPrimaryContainer.copy(alpha = 0.78f))
            }
            Button(
                onClick = { openUpdateUrl(context, update.downloadUrl) },
                modifier = Modifier.fillMaxWidth(),
            ) {
                Icon(Icons.Default.Download, contentDescription = null, modifier = Modifier.size(18.dp))
                Spacer(Modifier.size(8.dp))
                Text("تحميل التحديث")
            }
        }
    }
}

private fun openUpdateUrl(context: Context, url: String) {
    try {
        context.startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(url)))
    } catch (_: ActivityNotFoundException) {
        // No browser available; keep the app stable and leave the notice visible.
    }
}
