package com.example.ui.screens

import android.content.Intent
import android.net.Uri
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Image
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.ArrowBack
import androidx.compose.material.icons.rounded.DeleteForever
import androidx.compose.material.icons.rounded.DeleteSweep
import androidx.compose.material.icons.rounded.EnhancedEncryption
import androidx.compose.material.icons.rounded.Restore
import androidx.compose.material.icons.rounded.Timeline
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.example.R
import com.example.data.local.BehavioralEventEntity
import com.example.data.local.QuarantinedItemEntity
import com.example.security.model.RiskLevel
import com.example.security.model.ScanConfidence
import com.example.ui.components.RiskBadge
import com.example.ui.components.formatArabicDateTime
import com.example.ui.components.formatBytesArabic
import com.example.ui.components.statusColorFor

@Composable
fun EncryptedQuarantineVaultView(
    items: List<QuarantinedItemEntity>,
    pendingRestoreItem: QuarantinedItemEntity?,
    isArabic: Boolean,
    onBack: () -> Unit,
    onConfirmRestore: (String) -> Unit,
    onCompleteRestoreDestination: (Uri) -> Unit,
    onCancelPendingRestore: () -> Unit,
    onPermanentDelete: (String) -> Unit,
) {
    val context = LocalContext.current
    var restoreConfirmTarget by remember { mutableStateOf<QuarantinedItemEntity?>(null) }
    var deleteConfirmTarget by remember { mutableStateOf<QuarantinedItemEntity?>(null) }

    val createRestoreDocLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.CreateDocument("*/*"),
    ) { destUri ->
        if (destUri != null) {
            onCompleteRestoreDestination(destUri)
        } else {
            onCancelPendingRestore()
        }
    }

    LaunchedEffect(pendingRestoreItem?.itemKey) {
        val pending = pendingRestoreItem
        if (pending != null) {
            createRestoreDocLauncher.launch(pending.title)
        }
    }

    restoreConfirmTarget?.let { target ->
        AlertDialog(
            onDismissRequest = { restoreConfirmTarget = null },
            title = {
                Text(
                    if (isArabic) "استعادة من الحجر الصحي؟" else "Restore from Quarantine?",
                    fontWeight = FontWeight.Bold,
                )
            },
            text = {
                Text(
                    if (isArabic) {
                        if (target.itemType == "FILE" && target.vaultFileName.isNotBlank()) {
                            "سيتم فك تشفير «${target.title}» والتحقق من بصمة SHA-256 ثم استعادته إلى التخزين. تأكد أنك تثق بهذا الملف."
                        } else {
                            "سيتم رفع العزل عن «${target.title}»."
                        }
                    } else {
                        "Decrypt, verify SHA-256, and restore \"${target.title}\"? Only restore files you trust."
                    }
                )
            },
            confirmButton = {
                Button(
                    onClick = {
                        val key = target.itemKey
                        restoreConfirmTarget = null
                        onConfirmRestore(key)
                    },
                ) {
                    Text(if (isArabic) "تأكيد الاستعادة" else "Restore")
                }
            },
            dismissButton = {
                TextButton(onClick = { restoreConfirmTarget = null }) {
                    Text(if (isArabic) "إلغاء" else "Cancel")
                }
            },
        )
    }

    deleteConfirmTarget?.let { target ->
        AlertDialog(
            onDismissRequest = { deleteConfirmTarget = null },
            title = {
                Text(
                    if (isArabic) "حذف نهائي من الخزينة؟" else "Delete Permanently?",
                    fontWeight = FontWeight.Bold,
                )
            },
            text = {
                Text(
                    if (isArabic) {
                        "سيتم مسح النسخة المشفرة من «${target.title}» وسجلها نهائياً دون إمكانية استرجاع."
                    } else {
                        "Permanently erase the encrypted vault copy and record for \"${target.title}\"?"
                    }
                )
            },
            confirmButton = {
                Button(
                    onClick = {
                        val key = target.itemKey
                        deleteConfirmTarget = null
                        onPermanentDelete(key)
                    },
                    colors = ButtonDefaults.buttonColors(containerColor = statusColorFor(RiskLevel.CRITICAL)),
                ) {
                    Text(if (isArabic) "حذف نهائي" else "Delete")
                }
            },
            dismissButton = {
                TextButton(onClick = { deleteConfirmTarget = null }) {
                    Text(if (isArabic) "إلغاء" else "Cancel")
                }
            },
        )
    }

    LazyColumn(
        modifier = Modifier.fillMaxSize().widthIn(max = 680.dp),
        contentPadding = PaddingValues(start = 16.dp, end = 16.dp, top = 8.dp, bottom = 24.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        item {
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                IconButton(onClick = onBack) {
                    Icon(
                        Icons.AutoMirrored.Rounded.ArrowBack,
                        contentDescription = if (isArabic) "رجوع" else "Back",
                    )
                }
                Text(
                    text = if (isArabic) "خزينة الحجر الصحي المشفّرة" else "Encrypted Quarantine Vault",
                    style = MaterialTheme.typography.titleLarge,
                    fontWeight = FontWeight.Bold,
                )
            }
        }

        if (items.isEmpty()) {
            item {
                Surface(
                    modifier = Modifier.fillMaxWidth(),
                    shape = RoundedCornerShape(24.dp),
                    color = MaterialTheme.colorScheme.surface,
                    border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
                ) {
                    Column(
                        modifier = Modifier.padding(28.dp),
                        horizontalAlignment = Alignment.CenterHorizontally,
                        verticalArrangement = Arrangement.spacedBy(12.dp),
                    ) {
                        Image(
                            painter = painterResource(id = R.drawable.img_quarantine_empty),
                            contentDescription = if (isArabic) "الحجر الصحي فارغ" else "Quarantine vault empty",
                            contentScale = ContentScale.Crop,
                            modifier = Modifier.size(148.dp).clip(RoundedCornerShape(24.dp)),
                        )
                        Text(
                            if (isArabic) "خزينة الحجر الصحي فارغة" else "Quarantine Vault is Empty",
                            style = MaterialTheme.typography.titleMedium,
                            fontWeight = FontWeight.Bold,
                        )
                        Text(
                            if (isArabic) {
                                "عند عزل أي ملف عبر منتقي النظام يُشفّر محلياً بـ AES-256-GCM مع التحقق من بصمة SHA-256، وتُدار استعادته أو حذفه من هنا."
                            } else {
                                "Files isolated from Scan are encrypted locally with AES-256-GCM and SHA-256 verification and can be restored or purged here."
                            },
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                }
            }
        } else {
            items(items, key = { it.itemKey }) { item ->
                val level = RiskLevel.entries.firstOrNull { it.name == item.riskLevel } ?: RiskLevel.WARNING
                val hasEncryptedVaultFile = item.vaultFileName.isNotBlank()
                Surface(
                    modifier = Modifier.fillMaxWidth(),
                    shape = RoundedCornerShape(18.dp),
                    color = MaterialTheme.colorScheme.surface,
                    border = BorderStroke(1.dp, statusColorFor(level).copy(alpha = 0.35f)),
                ) {
                    Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Column(modifier = Modifier.weight(1f)) {
                                Text(item.title, style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.Bold)
                                Text(
                                    "${if (item.status == "ISOLATED") (if (isArabic) "معزول" else "Isolated") else (if (isArabic) "تم تجاهله" else "Ignored")} • ${formatArabicDateTime(item.quarantinedAtMillis)}",
                                    style = MaterialTheme.typography.labelSmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                )
                            }
                            RiskBadge(level = level)
                        }

                        if (hasEncryptedVaultFile) {
                            Row(
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(6.dp),
                            ) {
                                Icon(
                                    Icons.Rounded.EnhancedEncryption,
                                    contentDescription = null,
                                    tint = MaterialTheme.colorScheme.primary,
                                    modifier = Modifier.size(16.dp),
                                )
                                Text(
                                    text = if (isArabic) {
                                        "مشفّر بالخزينة (AES-256-GCM) • ${formatBytesArabic(item.originalSizeBytes)}"
                                    } else {
                                        "Encrypted in Vault (AES-256-GCM) • ${formatBytesArabic(item.originalSizeBytes)}"
                                    },
                                    style = MaterialTheme.typography.labelSmall,
                                    color = MaterialTheme.colorScheme.primary,
                                    fontWeight = FontWeight.SemiBold,
                                )
                            }
                        }

                        if (item.sha256Hash.isNotBlank()) {
                            Text(
                                text = "SHA-256: ${item.sha256Hash.take(24)}…",
                                style = MaterialTheme.typography.labelSmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                        }
                        Text(item.reason, style = MaterialTheme.typography.bodySmall)

                        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            if (item.itemType == "APP") {
                                Button(
                                    onClick = {
                                        val i = Intent(Intent.ACTION_DELETE).apply {
                                            data = Uri.parse("package:${item.itemKey}")
                                        }
                                        context.startActivity(i)
                                    },
                                    modifier = Modifier.weight(1f).height(48.dp),
                                    shape = RoundedCornerShape(12.dp),
                                ) {
                                    Icon(Icons.Rounded.DeleteForever, null, Modifier.size(16.dp))
                                    Spacer(Modifier.size(4.dp))
                                    Text(if (isArabic) "إلغاء التثبيت" else "Uninstall")
                                }
                            } else {
                                Button(
                                    onClick = { deleteConfirmTarget = item },
                                    modifier = Modifier
                                        .weight(1f)
                                        .height(48.dp)
                                        .testTag("quarantine_delete_${item.itemKey}"),
                                    shape = RoundedCornerShape(12.dp),
                                    colors = ButtonDefaults.buttonColors(
                                        containerColor = statusColorFor(RiskLevel.CRITICAL),
                                    ),
                                ) {
                                    Icon(Icons.Rounded.DeleteForever, null, Modifier.size(16.dp))
                                    Spacer(Modifier.size(4.dp))
                                    Text(if (isArabic) "حذف نهائي" else "Purge")
                                }
                            }
                            OutlinedButton(
                                onClick = { restoreConfirmTarget = item },
                                modifier = Modifier
                                    .weight(1f)
                                    .height(48.dp)
                                    .testTag("quarantine_restore_${item.itemKey}"),
                                shape = RoundedCornerShape(12.dp),
                            ) {
                                Icon(Icons.Rounded.Restore, null, Modifier.size(16.dp))
                                Spacer(Modifier.size(4.dp))
                                Text(
                                    if (hasEncryptedVaultFile) (if (isArabic) "استعادة" else "Restore")
                                    else (if (isArabic) "إزالة من القائمة" else "Remove"),
                                )
                            }
                        }
                    }
                }
            }
        }
    }
}

@Composable
fun BehavioralEventsLogCard(
    events: List<BehavioralEventEntity>,
    isArabic: Boolean,
    onClearEvents: () -> Unit,
) {
    Surface(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(20.dp),
        color = MaterialTheme.colorScheme.surface,
        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
    ) {
        Column(
            modifier = Modifier.padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp),
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    modifier = Modifier.weight(1f),
                ) {
                    Icon(Icons.Rounded.Timeline, contentDescription = null, tint = MaterialTheme.colorScheme.primary)
                    Column {
                        Text(
                            text = if (isArabic) "سجل المؤشرات السلوكية المحلي" else "Local Behavioral Event Log",
                            style = MaterialTheme.typography.titleSmall,
                            fontWeight = FontWeight.Bold,
                        )
                        Text(
                            text = if (isArabic) {
                                "يتابع تغيّر الصلاحيات، تبدّل مصدر التثبيت، تراكم المؤشرات، وفخاخ الفدية محلياً"
                            } else {
                                "Correlates permission creep, installer drift, multi-indicator spikes & canary alerts locally"
                            },
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                }
                if (events.isNotEmpty()) {
                    IconButton(
                        onClick = onClearEvents,
                        modifier = Modifier.testTag("clear_behavioral_events_button"),
                    ) {
                        Icon(
                            Icons.Rounded.DeleteSweep,
                            contentDescription = if (isArabic) "مسح سجل السلوك" else "Clear behavioral log",
                        )
                    }
                }
            }

            if (events.isEmpty()) {
                Text(
                    text = if (isArabic) {
                        "لا توجد أحداث سلوكية مسجّلة حتى الآن وفق المراقبة المحلية المتاحة."
                    } else {
                        "No local behavioral anomalies recorded yet."
                    },
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            } else {
                events.take(8).forEach { ev ->
                    val level = when (ev.severity) {
                        "CRITICAL" -> RiskLevel.CRITICAL
                        "WARNING" -> RiskLevel.WARNING
                        else -> RiskLevel.SAFE
                    }
                    val confLabel = ScanConfidence.entries.firstOrNull { it.name == ev.confidence }?.let {
                        if (isArabic) it.labelAr else it.labelEn
                    } ?: ev.confidence
                    Surface(
                        modifier = Modifier.fillMaxWidth(),
                        shape = RoundedCornerShape(12.dp),
                        color = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.55f),
                    ) {
                        Column(
                            modifier = Modifier.padding(10.dp),
                            verticalArrangement = Arrangement.spacedBy(3.dp),
                        ) {
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.SpaceBetween,
                                verticalAlignment = Alignment.CenterVertically,
                            ) {
                                Text(
                                    text = ev.targetTitle,
                                    style = MaterialTheme.typography.labelLarge,
                                    fontWeight = FontWeight.Bold,
                                    modifier = Modifier.weight(1f),
                                )
                                RiskBadge(level = level, customLabel = confLabel)
                            }
                            Text(ev.detail, style = MaterialTheme.typography.bodySmall)
                            Text(
                                text = "${ev.eventType} • ${formatArabicDateTime(ev.timestampMillis)}",
                                style = MaterialTheme.typography.labelSmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                        }
                    }
                }
            }
        }
    }
}
