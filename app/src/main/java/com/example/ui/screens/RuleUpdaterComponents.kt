package com.example.ui.screens

import android.net.Uri
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.CloudDownload
import androidx.compose.material.icons.rounded.DeleteSweep
import androidx.compose.material.icons.rounded.ExpandLess
import androidx.compose.material.icons.rounded.ExpandMore
import androidx.compose.material.icons.rounded.FileOpen
import androidx.compose.material.icons.rounded.History
import androidx.compose.material.icons.rounded.Refresh
import androidx.compose.material.icons.rounded.Science
import androidx.compose.material.icons.rounded.Storage
import androidx.compose.material.icons.rounded.VerifiedUser
import androidx.compose.material.icons.rounded.WarningAmber
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.example.security.model.RiskLevel
import com.example.security.rules.BundleVerificationStatus
import com.example.security.rules.RuleBundleStatus
import com.example.security.rules.RuleCategory
import com.example.security.rules.SignedRuleRepository
import com.example.ui.components.RiskBadge
import com.example.ui.components.formatArabicDateTime
import com.example.ui.components.formatBytesArabic
import com.example.ui.components.statusColorFor
import com.example.ui.components.statusContainerFor

@Composable
fun RuleBundleManagementCard(
    status: RuleBundleStatus,
    isUpdating: Boolean,
    lastCheckMillis: Long,
    isOnline: Boolean,
    isArabic: Boolean,
    onVerifyLocalRules: () -> Unit,
    onImportSignedBundleUri: (Uri) -> Unit,
    onDownloadBundleUrl: (String) -> Unit,
    onRunEicarTest: () -> Unit,
    onClearHistory: () -> Unit,
) {
    var showCategories by remember { mutableStateOf(false) }
    var showHistory by remember { mutableStateOf(false) }
    var showHttpsDialog by remember { mutableStateOf(false) }
    var httpsFeedUrl by remember { mutableStateOf(SignedRuleRepository.DEFAULT_RULE_FEED_URL) }

    val jsonPickerLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.OpenDocument(),
    ) { uri ->
        if (uri != null) onImportSignedBundleUri(uri)
    }

    if (showHttpsDialog) {
        AlertDialog(
            onDismissRequest = { showHttpsDialog = false },
            title = {
                Text(
                    if (isArabic) "تحديث من مصدر HTTPS موقّع" else "Download Signed Rule Bundle",
                    fontWeight = FontWeight.Bold,
                )
            },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text(
                        text = if (isArabic) {
                            "أدخل رابط ملف JSON الموقّع بـ ECDSA عبر HTTPS. سيُرفض أي ملف بدون توقيع صحيح أو بإصدار أقدم."
                        } else {
                            "Enter an HTTPS URL pointing to an ECDSA-signed JSON rule bundle. Unsigned or downgraded bundles are rejected."
                        },
                        style = MaterialTheme.typography.bodySmall,
                    )
                    OutlinedTextField(
                        value = httpsFeedUrl,
                        onValueChange = { httpsFeedUrl = it },
                        singleLine = true,
                        label = { Text(if (isArabic) "رابط حزمة القواعد (https://)" else "Rule Feed URL (https://)") },
                        modifier = Modifier
                            .fillMaxWidth()
                            .testTag("rule_https_url_input"),
                    )
                }
            },
            confirmButton = {
                Button(
                    onClick = {
                        showHttpsDialog = false
                        onDownloadBundleUrl(httpsFeedUrl)
                    },
                    enabled = httpsFeedUrl.trim().startsWith("https://", ignoreCase = true) && !isUpdating,
                ) {
                    Text(if (isArabic) "تنزيل والتحقق" else "Fetch & Verify")
                }
            },
            dismissButton = {
                TextButton(onClick = { showHttpsDialog = false }) {
                    Text(if (isArabic) "إلغاء" else "Cancel")
                }
            },
        )
    }

    Surface(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(22.dp),
        color = MaterialTheme.colorScheme.surface,
        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
    ) {
        Column(
            modifier = Modifier.padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp),
        ) {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(12.dp))
                    .clickable { showCategories = !showCategories }
                    .padding(vertical = 4.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween,
            ) {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(10.dp),
                    modifier = Modifier.weight(1f),
                ) {
                    Icon(Icons.Rounded.Storage, null, tint = MaterialTheme.colorScheme.primary)
                    Column {
                        Text(
                            text = if (isArabic) "محرك القواعد المحلية الموقّعة" else "Signed Local Rule Bundle",
                            style = MaterialTheme.typography.titleSmall,
                            fontWeight = FontWeight.Bold,
                        )
                        Text(
                            text = if (isArabic) {
                                "v${status.versionName} (#${status.versionCode}) • ${status.rulesCount} قاعدة"
                            } else {
                                "v${status.versionName} (#${status.versionCode}) • ${status.rulesCount} rules"
                            },
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                }
                Icon(
                    if (showCategories) Icons.Rounded.ExpandLess else Icons.Rounded.ExpandMore,
                    contentDescription = if (isArabic) "عرض الفئات" else "Toggle categories",
                )
            }

            // Verification status pill
            val verifiedOk = status.verificationStatus != BundleVerificationStatus.UNVERIFIED_OR_INVALID
            Surface(
                shape = RoundedCornerShape(12.dp),
                color = statusContainerFor(if (verifiedOk) RiskLevel.SAFE else RiskLevel.CRITICAL).copy(alpha = 0.5f),
                modifier = Modifier.fillMaxWidth(),
            ) {
                Row(
                    modifier = Modifier.padding(10.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    Icon(
                        imageVector = if (verifiedOk) Icons.Rounded.VerifiedUser else Icons.Rounded.WarningAmber,
                        contentDescription = null,
                        tint = statusColorFor(if (verifiedOk) RiskLevel.SAFE else RiskLevel.CRITICAL),
                        modifier = Modifier.size(18.dp),
                    )
                    Column(modifier = Modifier.weight(1f)) {
                        Text(
                            text = if (isArabic) status.verificationStatus.labelAr else status.verificationStatus.labelEn,
                            style = MaterialTheme.typography.labelMedium,
                            fontWeight = FontWeight.Bold,
                        )
                        val meta = buildString {
                            append(status.sourceLabel)
                            if (status.createdAtIso.isNotBlank()) append(" • ${status.createdAtIso}")
                            if (status.sizeBytes > 0L) append(" • ${formatBytesArabic(status.sizeBytes)}")
                        }
                        Text(
                            text = meta,
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                }
            }

            if (status.isOutdated) {
                Surface(
                    shape = RoundedCornerShape(12.dp),
                    color = statusContainerFor(RiskLevel.WARNING).copy(alpha = 0.45f),
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Row(
                        modifier = Modifier.padding(10.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        Icon(
                            Icons.Rounded.WarningAmber,
                            contentDescription = null,
                            tint = statusColorFor(RiskLevel.WARNING),
                            modifier = Modifier.size(18.dp),
                        )
                        Text(
                            text = if (isArabic) {
                                "تنبيه: مضى أكثر من 14 يوماً على إصدار القواعد المحلية — يمكنك استيراد حزمة موقّعة أحدث."
                            } else {
                                "Warning: Local rule bundle is over 14 days old — consider importing a newer signed bundle."
                            },
                            style = MaterialTheme.typography.labelSmall,
                            color = statusColorFor(RiskLevel.WARNING),
                        )
                    }
                }
            }

            if (lastCheckMillis > 0L) {
                Text(
                    text = if (isArabic) {
                        "آخر فحص سلامة محلي: ${formatArabicDateTime(lastCheckMillis)}"
                    } else {
                        "Last local integrity check: ${formatArabicDateTime(lastCheckMillis)}"
                    },
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.primary,
                )
            }

            AnimatedVisibility(visible = showCategories) {
                Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    RuleCategory.entries.forEach { cat ->
                        val count = status.categoryCounts[cat] ?: 0
                        Surface(
                            color = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.6f),
                            shape = RoundedCornerShape(12.dp),
                            modifier = Modifier.fillMaxWidth(),
                        ) {
                            Column(modifier = Modifier.padding(10.dp)) {
                                Row(
                                    modifier = Modifier.fillMaxWidth(),
                                    horizontalArrangement = Arrangement.SpaceBetween,
                                ) {
                                    Text(
                                        text = if (isArabic) cat.nameAr else cat.nameEn,
                                        style = MaterialTheme.typography.labelLarge,
                                        fontWeight = FontWeight.Bold,
                                    )
                                    RiskBadge(
                                        level = if (count > 0) RiskLevel.SAFE else RiskLevel.WARNING,
                                        customLabel = if (isArabic) "$count قاعدة" else "$count rules",
                                    )
                                }
                                Text(
                                    text = if (isArabic) cat.descriptionAr else cat.descriptionEn,
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                )
                            }
                        }
                    }
                }
            }

            if (status.history.isNotEmpty()) {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(RoundedCornerShape(10.dp))
                        .clickable { showHistory = !showHistory }
                        .padding(vertical = 4.dp),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(6.dp),
                    ) {
                        Icon(Icons.Rounded.History, null, Modifier.size(16.dp), tint = MaterialTheme.colorScheme.primary)
                        Text(
                            text = if (isArabic) "سجل تحديثات القواعد (${status.history.size})" else "Rule Update History (${status.history.size})",
                            style = MaterialTheme.typography.labelLarge,
                            fontWeight = FontWeight.Bold,
                            color = MaterialTheme.colorScheme.primary,
                        )
                    }
                    Icon(
                        if (showHistory) Icons.Rounded.ExpandLess else Icons.Rounded.ExpandMore,
                        contentDescription = null,
                    )
                }
                AnimatedVisibility(visible = showHistory) {
                    Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                        status.history.take(5).forEach { h ->
                            Surface(
                                color = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.45f),
                                shape = RoundedCornerShape(10.dp),
                                modifier = Modifier.fillMaxWidth(),
                            ) {
                                Text(
                                    text = "v${h.versionName} (#${h.versionCode}) • +${h.addedCount}/-${h.removedCount} • ${h.sourceLabel} • ${formatArabicDateTime(h.appliedAtMillis)}",
                                    style = MaterialTheme.typography.labelSmall,
                                    modifier = Modifier.padding(8.dp),
                                )
                            }
                        }
                    }
                }
            }

            Button(
                onClick = onVerifyLocalRules,
                enabled = !isUpdating,
                modifier = Modifier
                    .fillMaxWidth()
                    .height(48.dp)
                    .testTag("settings_verify_rules_button"),
                shape = RoundedCornerShape(12.dp),
            ) {
                if (isUpdating) {
                    CircularProgressIndicator(
                        modifier = Modifier.size(18.dp),
                        strokeWidth = 2.dp,
                        color = MaterialTheme.colorScheme.onPrimary,
                    )
                } else {
                    Icon(Icons.Rounded.Refresh, null, Modifier.size(18.dp))
                }
                Spacer(Modifier.size(6.dp))
                Text(if (isArabic) "تحقق من سلامة القواعد المحلية" else "Verify Local Rules Integrity")
            }

            Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                OutlinedButton(
                    onClick = { jsonPickerLauncher.launch(arrayOf("application/json", "*/*")) },
                    enabled = !isUpdating,
                    modifier = Modifier
                        .weight(1f)
                        .height(48.dp)
                        .testTag("settings_import_rules_button"),
                    shape = RoundedCornerShape(12.dp),
                ) {
                    Icon(Icons.Rounded.FileOpen, null, Modifier.size(16.dp))
                    Spacer(Modifier.size(4.dp))
                    Text(if (isArabic) "استيراد حزمة موقّعة" else "Import Signed", maxLines = 1)
                }
                OutlinedButton(
                    onClick = { showHttpsDialog = true },
                    enabled = isOnline && !isUpdating,
                    modifier = Modifier
                        .weight(1f)
                        .height(48.dp)
                        .testTag("settings_https_rules_button"),
                    shape = RoundedCornerShape(12.dp),
                ) {
                    Icon(Icons.Rounded.CloudDownload, null, Modifier.size(16.dp))
                    Spacer(Modifier.size(4.dp))
                    Text(if (isArabic) "تحديث HTTPS" else "HTTPS Feed", maxLines = 1)
                }
            }

            Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                OutlinedButton(
                    onClick = onRunEicarTest,
                    modifier = Modifier
                        .weight(1f)
                        .height(48.dp),
                    shape = RoundedCornerShape(12.dp),
                ) {
                    Icon(Icons.Rounded.Science, null, Modifier.size(18.dp))
                    Spacer(Modifier.size(6.dp))
                    Text(if (isArabic) "اختبار المحرك" else "Self-Test")
                }
                OutlinedButton(
                    onClick = onClearHistory,
                    modifier = Modifier
                        .weight(1f)
                        .height(48.dp),
                    shape = RoundedCornerShape(12.dp),
                ) {
                    Icon(Icons.Rounded.DeleteSweep, null, Modifier.size(18.dp))
                    Spacer(Modifier.size(6.dp))
                    Text(if (isArabic) "مسح السجل" else "Clear Logs")
                }
            }
        }
    }
}
