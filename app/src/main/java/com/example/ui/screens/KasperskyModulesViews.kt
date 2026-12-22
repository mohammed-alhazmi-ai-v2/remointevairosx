package com.example.ui.screens

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.provider.Settings
import androidx.compose.foundation.BorderStroke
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
import androidx.compose.material.icons.rounded.AutoAwesome
import androidx.compose.material.icons.rounded.CheckCircle
import androidx.compose.material.icons.rounded.ContentCopy
import androidx.compose.material.icons.rounded.Key
import androidx.compose.material.icons.rounded.NetworkCheck
import androidx.compose.material.icons.rounded.Password
import androidx.compose.material.icons.rounded.Refresh
import androidx.compose.material.icons.rounded.Security
import androidx.compose.material.icons.rounded.Settings
import androidx.compose.material.icons.rounded.Shield
import androidx.compose.material.icons.rounded.Visibility
import androidx.compose.material.icons.rounded.VisibilityOff
import androidx.compose.material.icons.rounded.Warning
import androidx.compose.material.icons.rounded.WifiProtectedSetup
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.unit.dp
import com.example.security.engine.PasswordHealthResult
import com.example.security.engine.PasswordLeakChecker
import com.example.security.engine.WifiSecurityReport
import com.example.security.model.RiskLevel
import com.example.ui.components.RiskBadge
import com.example.ui.components.statusColorFor
import com.example.ui.components.statusContainerFor
import com.example.ui.i18n.tr

@Composable
fun WifiInspectorView(
    report: WifiSecurityReport,
    onBack: () -> Unit,
    onRefresh: () -> Unit,
    onEnableDnsGuard: () -> Unit,
) {
    val context = LocalContext.current
    val s = tr()
    val accent = statusColorFor(report.overallLevel)

    LazyColumn(
        modifier = Modifier.fillMaxSize().widthIn(max = 680.dp),
        contentPadding = PaddingValues(start = 16.dp, end = 16.dp, top = 8.dp, bottom = 24.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        item {
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween,
            ) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    IconButton(onClick = onBack) {
                        Icon(
                            Icons.AutoMirrored.Rounded.ArrowBack,
                            contentDescription = if (s.isArabic) "رجوع" else "Back",
                        )
                    }
                    Text(
                        text = if (s.isArabic) "فاحص شبكة Wi-Fi والأمان" else "Wi-Fi & Network Inspector",
                        style = MaterialTheme.typography.titleLarge,
                        fontWeight = FontWeight.Bold,
                    )
                }
                IconButton(onClick = onRefresh, modifier = Modifier.testTag("wifi_refresh_button")) {
                    Icon(
                        Icons.Rounded.Refresh,
                        contentDescription = if (s.isArabic) "إعادة الفحص" else "Refresh",
                    )
                }
            }
        }

        item {
            Surface(
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(24.dp),
                color = statusContainerFor(report.overallLevel).copy(alpha = 0.45f),
                border = BorderStroke(1.5.dp, accent.copy(alpha = 0.45f)),
            ) {
                Column(
                    modifier = Modifier.padding(18.dp),
                    verticalArrangement = Arrangement.spacedBy(10.dp),
                ) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(10.dp),
                        ) {
                            Icon(
                                imageVector = Icons.Rounded.NetworkCheck,
                                contentDescription = null,
                                tint = accent,
                                modifier = Modifier.size(32.dp),
                            )
                            Column {
                                Text(
                                    text = if (s.isArabic) report.transportLabelAr else report.transportLabelEn,
                                    style = MaterialTheme.typography.titleMedium,
                                    fontWeight = FontWeight.Bold,
                                )
                                Text(
                                    text = if (s.isArabic) "درجة أمان الشبكة: ${report.networkScore}%" else "Network Safety: ${report.networkScore}%",
                                    style = MaterialTheme.typography.bodySmall,
                                    color = accent,
                                    fontWeight = FontWeight.SemiBold,
                                )
                            }
                        }
                        RiskBadge(level = report.overallLevel)
                    }

                    LinearProgressIndicator(
                        progress = { report.networkScore / 100f },
                        modifier = Modifier.fillMaxWidth().height(7.dp),
                        color = accent,
                    )

                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.fillMaxWidth()) {
                        OutlinedButton(
                            onClick = {
                                try {
                                    context.startActivity(Intent(Settings.ACTION_WIRELESS_SETTINGS))
                                } catch (_: Exception) {
                                    try {
                                        context.startActivity(Intent(Settings.ACTION_WIFI_SETTINGS))
                                    } catch (_: Exception) {
                                    }
                                }
                            },
                            modifier = Modifier.weight(1f).height(46.dp),
                            shape = RoundedCornerShape(12.dp),
                        ) {
                            Icon(Icons.Rounded.Settings, null, Modifier.size(16.dp))
                            Spacer(Modifier.size(6.dp))
                            Text(if (s.isArabic) "إعدادات DNS / الشبكة" else "Network Settings", maxLines = 1)
                        }
                        Button(
                            onClick = onEnableDnsGuard,
                            modifier = Modifier.weight(1f).height(46.dp),
                            shape = RoundedCornerShape(12.dp),
                        ) {
                            Icon(Icons.Rounded.Shield, null, Modifier.size(16.dp))
                            Spacer(Modifier.size(6.dp))
                            Text(if (s.isArabic) "تفعيل درع DNS" else "Enable DNS Guard", maxLines = 1)
                        }
                    }
                }
            }
        }

        items(report.checks, key = { it.id }) { check ->
            val checkColor = statusColorFor(check.riskLevel)
            Surface(
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(18.dp),
                color = MaterialTheme.colorScheme.surface,
                border = BorderStroke(
                    1.dp,
                    if (check.riskLevel == RiskLevel.SAFE) MaterialTheme.colorScheme.outlineVariant
                    else checkColor.copy(alpha = 0.45f),
                ),
            ) {
                Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Text(
                            text = if (s.isArabic) check.titleAr else check.titleEn,
                            style = MaterialTheme.typography.titleSmall,
                            fontWeight = FontWeight.Bold,
                            modifier = Modifier.weight(1f),
                        )
                        RiskBadge(
                            level = check.riskLevel,
                            customLabel = if (s.isArabic) check.statusAr else check.statusEn,
                        )
                    }
                    Text(
                        text = if (s.isArabic) check.detailAr else check.detailEn,
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
            }
        }
    }
}

@Composable
fun BreachPasswordGuardView(
    result: PasswordHealthResult?,
    isCheckingOnline: Boolean,
    onBack: () -> Unit,
    onAuditPassword: (String, Boolean) -> Unit,
) {
    val context = LocalContext.current
    val s = tr()
    var password by remember { mutableStateOf("") }
    var visible by remember { mutableStateOf(false) }
    var copiedNotice by remember { mutableStateOf(false) }

    LazyColumn(
        modifier = Modifier.fillMaxSize().widthIn(max = 680.dp),
        contentPadding = PaddingValues(start = 16.dp, end = 16.dp, top = 8.dp, bottom = 24.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        item {
            Row(verticalAlignment = Alignment.CenterVertically) {
                IconButton(onClick = onBack) {
                    Icon(
                        Icons.AutoMirrored.Rounded.ArrowBack,
                        contentDescription = if (s.isArabic) "رجوع" else "Back",
                    )
                }
                Text(
                    text = if (s.isArabic) "فاحص كلمات المرور والتسريب" else "Password & Breach Guard",
                    style = MaterialTheme.typography.titleLarge,
                    fontWeight = FontWeight.Bold,
                )
            }
        }

        item {
            Surface(
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(20.dp),
                color = MaterialTheme.colorScheme.primaryContainer.copy(alpha = 0.45f),
            ) {
                Row(
                    modifier = Modifier.padding(14.dp),
                    verticalAlignment = Alignment.Top,
                    horizontalArrangement = Arrangement.spacedBy(10.dp),
                ) {
                    Icon(Icons.Rounded.Security, null, tint = MaterialTheme.colorScheme.primary)
                    Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                        Text(
                            text = if (s.isArabic) "خصوصية مطلقة (k-Anonymity)" else "Zero-Knowledge Privacy (k-Anonymity)",
                            style = MaterialTheme.typography.titleSmall,
                            fontWeight = FontWeight.Bold,
                        )
                        Text(
                            text = if (s.isArabic) {
                                "لا تُغادر كلمة مرورك هاتفك أبداً. الفحص المحلي يحلل القوة والعشوائية بالكامل دون إنترنت، وعند طلب فحص التسريبات يُرسل فقط أول 5 أحرف من بصمة SHA-1."
                            } else {
                                "Your password never leaves your device. Offline checks analyze entropy locally, and breach lookups send only the first 5 chars of SHA-1."
                            },
                            style = MaterialTheme.typography.bodySmall,
                        )
                    }
                }
            }
        }

        item {
            Surface(
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(22.dp),
                color = MaterialTheme.colorScheme.surface,
                border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
            ) {
                Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
                    OutlinedTextField(
                        value = password,
                        onValueChange = {
                            password = it
                            copiedNotice = false
                        },
                        modifier = Modifier.fillMaxWidth().testTag("password_audit_input"),
                        label = { Text(if (s.isArabic) "كلمة المرور للفحص أو التوليد" else "Password to audit or generate") },
                        singleLine = true,
                        visualTransformation = if (visible) VisualTransformation.None else PasswordVisualTransformation(),
                        leadingIcon = { Icon(Icons.Rounded.Password, null) },
                        trailingIcon = {
                            IconButton(onClick = { visible = !visible }) {
                                Icon(
                                    imageVector = if (visible) Icons.Rounded.VisibilityOff else Icons.Rounded.Visibility,
                                    contentDescription = if (s.isArabic) "إظهار أو إخفاء" else "Toggle visibility",
                                )
                            }
                        },
                        shape = RoundedCornerShape(14.dp),
                    )

                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.fillMaxWidth()) {
                        OutlinedButton(
                            onClick = { onAuditPassword(password, false) },
                            enabled = password.isNotEmpty() && !isCheckingOnline,
                            modifier = Modifier.weight(1f).height(48.dp).testTag("password_local_check_button"),
                            shape = RoundedCornerShape(14.dp),
                        ) {
                            Icon(Icons.Rounded.Key, null, Modifier.size(16.dp))
                            Spacer(Modifier.size(4.dp))
                            Text(if (s.isArabic) "فحص محلي" else "Local Audit", maxLines = 1)
                        }
                        Button(
                            onClick = { onAuditPassword(password, true) },
                            enabled = password.isNotEmpty() && !isCheckingOnline,
                            modifier = Modifier.weight(1f).height(48.dp).testTag("password_breach_check_button"),
                            shape = RoundedCornerShape(14.dp),
                        ) {
                            if (isCheckingOnline) {
                                CircularProgressIndicator(
                                    modifier = Modifier.size(18.dp),
                                    strokeWidth = 2.dp,
                                    color = MaterialTheme.colorScheme.onPrimary,
                                )
                            } else {
                                Icon(Icons.Rounded.WifiProtectedSetup, null, Modifier.size(16.dp))
                                Spacer(Modifier.size(4.dp))
                                Text(if (s.isArabic) "فحص التسريب" else "Breach Check", maxLines = 1)
                            }
                        }
                    }

                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.fillMaxWidth()) {
                        OutlinedButton(
                            onClick = {
                                val generated = PasswordLeakChecker.generateStrongPassword(16)
                                password = generated
                                visible = true
                                copiedNotice = false
                                onAuditPassword(generated, false)
                            },
                            modifier = Modifier.weight(1f).height(46.dp).testTag("generate_password_button"),
                            shape = RoundedCornerShape(12.dp),
                        ) {
                            Icon(Icons.Rounded.AutoAwesome, null, Modifier.size(16.dp))
                            Spacer(Modifier.size(4.dp))
                            Text(if (s.isArabic) "توليد كلمة قوية" else "Generate Strong", maxLines = 1)
                        }
                        if (password.isNotEmpty()) {
                            OutlinedButton(
                                onClick = {
                                    val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager
                                    cm?.setPrimaryClip(ClipData.newPlainText("password", password))
                                    copiedNotice = true
                                },
                                modifier = Modifier.height(46.dp),
                                shape = RoundedCornerShape(12.dp),
                            ) {
                                Icon(Icons.Rounded.ContentCopy, null, Modifier.size(16.dp))
                                Spacer(Modifier.size(4.dp))
                                Text(if (s.isArabic) "نسخ" else "Copy")
                            }
                        }
                    }
                    if (copiedNotice) {
                        Text(
                            text = if (s.isArabic) "تم النسخ للحافظة (يُنصح بمسحها بعد اللصق من حارس الحافظة)." else "Copied to clipboard.",
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.primary,
                        )
                    }
                }
            }
        }

        if (result != null) {
            item {
                val accent = statusColorFor(result.riskLevel)
                Surface(
                    modifier = Modifier.fillMaxWidth(),
                    shape = RoundedCornerShape(22.dp),
                    color = statusContainerFor(result.riskLevel).copy(alpha = 0.45f),
                    border = BorderStroke(1.5.dp, accent.copy(alpha = 0.45f)),
                ) {
                    Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Column(modifier = Modifier.weight(1f)) {
                                Text(
                                    text = if (s.isArabic) result.strengthLabelAr else result.strengthLabelEn,
                                    style = MaterialTheme.typography.titleMedium,
                                    fontWeight = FontWeight.Bold,
                                    color = accent,
                                )
                                Text(
                                    text = if (s.isArabic) {
                                        "القوة: ${result.score}/100 • العشوائية: ${result.entropyBits} بت"
                                    } else {
                                        "Score: ${result.score}/100 • Entropy: ${result.entropyBits} bits"
                                    },
                                    style = MaterialTheme.typography.bodySmall,
                                )
                            }
                            RiskBadge(level = result.riskLevel)
                        }

                        LinearProgressIndicator(
                            progress = { result.score / 100f },
                            modifier = Modifier.fillMaxWidth().height(7.dp),
                            color = accent,
                        )

                        val statusNote = if (s.isArabic) result.onlineStatusNoteAr else result.onlineStatusNoteEn
                        if (!statusNote.isNullOrBlank()) {
                            Surface(
                                color = MaterialTheme.colorScheme.surface.copy(alpha = 0.85f),
                                shape = RoundedCornerShape(12.dp),
                                modifier = Modifier.fillMaxWidth(),
                            ) {
                                Row(
                                    modifier = Modifier.padding(10.dp),
                                    verticalAlignment = Alignment.CenterVertically,
                                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                                ) {
                                    Icon(
                                        imageVector = if (result.breachCount > 0) Icons.Rounded.Warning else Icons.Rounded.CheckCircle,
                                        contentDescription = null,
                                        tint = if (result.breachCount > 0) statusColorFor(RiskLevel.CRITICAL) else statusColorFor(RiskLevel.SAFE),
                                        modifier = Modifier.size(18.dp),
                                    )
                                    Text(statusNote, style = MaterialTheme.typography.bodySmall)
                                }
                            }
                        }

                        val warnings = if (s.isArabic) result.warningsAr else result.warningsEn
                        warnings.forEach { warn ->
                            Surface(
                                color = MaterialTheme.colorScheme.surface.copy(alpha = 0.85f),
                                shape = RoundedCornerShape(12.dp),
                                modifier = Modifier.fillMaxWidth(),
                            ) {
                                Text(
                                    text = "• $warn",
                                    style = MaterialTheme.typography.bodySmall,
                                    modifier = Modifier.padding(10.dp),
                                )
                            }
                        }
                    }
                }
            }
        }
    }
}
