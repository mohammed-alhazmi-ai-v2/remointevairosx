package com.example.ui.screens

import android.content.Intent
import android.net.Uri
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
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
import androidx.compose.material.icons.rounded.BugReport
import androidx.compose.material.icons.rounded.CheckCircle
import androidx.compose.material.icons.rounded.DeleteOutline
import androidx.compose.material.icons.rounded.FolderOpen
import androidx.compose.material.icons.rounded.GppBad
import androidx.compose.material.icons.rounded.Hub
import androidx.compose.material.icons.rounded.Refresh
import androidx.compose.material.icons.rounded.Search
import androidx.compose.material.icons.rounded.Security
import androidx.compose.material.icons.rounded.Share
import androidx.compose.material.icons.rounded.Warning
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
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
import androidx.compose.ui.unit.dp
import com.example.security.engine.AttackSurfaceReport
import com.example.security.engine.CanaryTrapReport
import com.example.security.engine.CanaryTrapStatus
import com.example.security.engine.HomographAnalysisResult
import com.example.security.engine.SecurityRadarEngine
import com.example.security.model.RiskLevel
import com.example.ui.components.AppIconImage
import com.example.ui.components.RadarExposureChart
import com.example.ui.components.RiskBadge
import com.example.ui.components.formatArabicDateTime
import com.example.ui.components.statusColorFor
import com.example.ui.components.statusContainerFor

@Composable
fun AttackSurfaceRadarView(
    securityScore: Int,
    report: AttackSurfaceReport,
    firewallActive: Boolean,
    canaryStatus: CanaryTrapStatus,
    totalAppsCount: Int,
    onBack: () -> Unit,
) {
    val context = LocalContext.current
    val overallLevel = when {
        report.averageScore >= 80 -> RiskLevel.SAFE
        report.averageScore >= 55 -> RiskLevel.WARNING
        else -> RiskLevel.CRITICAL
    }

    LazyColumn(
        modifier = Modifier.fillMaxSize().widthIn(max = 680.dp),
        contentPadding = PaddingValues(start = 16.dp, end = 16.dp, top = 8.dp, bottom = 24.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp),
    ) {
        item {
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween,
            ) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    IconButton(onClick = onBack) {
                        Icon(Icons.AutoMirrored.Rounded.ArrowBack, contentDescription = "رجوع")
                    }
                    Text("خريطة الهجوم الصامت", style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.Bold)
                }
                IconButton(
                    onClick = {
                        val passport = SecurityRadarEngine.buildShareablePassportText(
                            securityScore = securityScore,
                            report = report,
                            firewallActive = firewallActive,
                            canaryStatus = canaryStatus,
                            appCount = totalAppsCount,
                        )
                        val shareIntent = Intent(Intent.ACTION_SEND).apply {
                            type = "text/plain"
                            putExtra(Intent.EXTRA_TEXT, passport)
                        }
                        context.startActivity(Intent.createChooser(shareIntent, "مشاركة تقرير الأمان"))
                    },
                    modifier = Modifier.testTag("share_security_passport_button"),
                ) {
                    Icon(Icons.Rounded.Share, contentDescription = "مشاركة تقرير الأمان")
                }
            }
        }

        // Radar Polygon Hero Card
        item {
            Surface(
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(24.dp),
                color = MaterialTheme.colorScheme.surface,
                border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
                tonalElevation = 1.dp,
            ) {
                Column(
                    modifier = Modifier.fillMaxWidth().padding(18.dp),
                    horizontalAlignment = Alignment.CenterHorizontally,
                    verticalArrangement = Arrangement.spacedBy(10.dp),
                ) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Column {
                            Text("مؤشر صلابة الدفاع", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.Bold)
                            Text("تحليل حي عبر 5 محاور أمنية", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                        }
                        RiskBadge(level = overallLevel, customLabel = "${report.averageScore}%")
                    }
                    RadarExposureChart(
                        axes = report.axes,
                        accentColor = statusColorFor(overallLevel),
                        size = 264.dp,
                    )
                    Button(
                        onClick = {
                            val passport = SecurityRadarEngine.buildShareablePassportText(
                                securityScore = securityScore,
                                report = report,
                                firewallActive = firewallActive,
                                canaryStatus = canaryStatus,
                                appCount = totalAppsCount,
                            )
                            val shareIntent = Intent(Intent.ACTION_SEND).apply {
                                type = "text/plain"
                                putExtra(Intent.EXTRA_TEXT, passport)
                            }
                            context.startActivity(Intent.createChooser(shareIntent, "تصدير جواز الأمان"))
                        },
                        modifier = Modifier.fillMaxWidth().height(48.dp),
                        shape = RoundedCornerShape(14.dp),
                    ) {
                        Icon(Icons.Rounded.Share, null, Modifier.size(18.dp))
                        Spacer(Modifier.size(6.dp))
                        Text("مشاركة تقرير الأمان التنفيذي")
                    }
                }
            }
        }

        // Per-Axis Breakdown
        items(report.axes, key = { it.id }) { axis ->
            val level = when {
                axis.score >= 80 -> RiskLevel.SAFE
                axis.score >= 55 -> RiskLevel.WARNING
                else -> RiskLevel.CRITICAL
            }
            Surface(
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(16.dp),
                color = MaterialTheme.colorScheme.surface,
                border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
            ) {
                Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                    ) {
                        Text(axis.labelAr, style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.Bold)
                        Text("${axis.score}%", style = MaterialTheme.typography.labelLarge, color = statusColorFor(level), fontWeight = FontWeight.Bold)
                    }
                    LinearProgressIndicator(
                        progress = { axis.score / 100f },
                        modifier = Modifier.fillMaxWidth().height(6.dp),
                        color = statusColorFor(level),
                    )
                    Text(axis.noteAr, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                }
            }
        }

        // Toxic Permission Combos
        if (report.toxicComboApps.isNotEmpty()) {
            item {
                Text(
                    "تطبيقات ذات تركيبات صلاحيات خطرة (${report.toxicComboApps.size})",
                    style = MaterialTheme.typography.titleMedium,
                    fontWeight = FontWeight.Bold,
                )
            }
            items(report.toxicComboApps, key = { "toxic_${it.packageName}" }) { app ->
                Surface(
                    modifier = Modifier.fillMaxWidth(),
                    shape = RoundedCornerShape(16.dp),
                    color = statusContainerFor(RiskLevel.CRITICAL).copy(alpha = 0.4f),
                ) {
                    Row(
                        modifier = Modifier.padding(12.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(10.dp),
                    ) {
                        AppIconImage(app.icon, app.appName, size = 38.dp)
                        Column(modifier = Modifier.weight(1f)) {
                            Text(app.appName, style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.Bold)
                            Text(
                                app.findings.firstOrNull()?.titleAr ?: "تركيبة صلاحيات حرجة",
                                style = MaterialTheme.typography.bodySmall,
                            )
                        }
                        RiskBadge(RiskLevel.CRITICAL)
                    }
                }
            }
        }

        // Dormant Risky Apps (unupdated 18+ months)
        if (report.dormantRiskyApps.isNotEmpty()) {
            item {
                Text(
                    "رادار التطبيقات المهجورة (${report.dormantRiskyApps.size})",
                    style = MaterialTheme.typography.titleMedium,
                    fontWeight = FontWeight.Bold,
                )
            }
            items(report.dormantRiskyApps.take(6), key = { "dormant_${it.packageName}" }) { app ->
                Surface(
                    modifier = Modifier.fillMaxWidth(),
                    shape = RoundedCornerShape(16.dp),
                    color = MaterialTheme.colorScheme.surface,
                    border = BorderStroke(1.dp, statusColorFor(RiskLevel.WARNING).copy(alpha = 0.35f)),
                ) {
                    Row(
                        modifier = Modifier.padding(12.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(10.dp),
                    ) {
                        AppIconImage(app.icon, app.appName, size = 38.dp)
                        Column(modifier = Modifier.weight(1f)) {
                            Text(app.appName, style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.Bold)
                            Text(
                                "لم يُحدّث منذ +18 شهراً ويحتفظ بـ ${app.dangerousPermissions.size} صلاحية حساسة",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                        }
                        RiskBadge(RiskLevel.WARNING, customLabel = "قديم")
                    }
                }
            }
        }
    }
}

@Composable
fun CanaryTrapView(
    report: CanaryTrapReport,
    onBack: () -> Unit,
    onArm: () -> Unit,
    onArmSharedFolder: (Uri) -> Unit,
    onCheck: () -> Unit,
    onDisarm: () -> Unit,
    onTriggerPanic: () -> Unit,
) {
    val folderPicker = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.OpenDocumentTree(),
    ) { uri ->
        if (uri != null) onArmSharedFolder(uri)
    }
    val level = when (report.overallStatus) {
        CanaryTrapStatus.INTACT -> RiskLevel.SAFE
        CanaryTrapStatus.UNARMED -> RiskLevel.WARNING
        CanaryTrapStatus.BREACHED -> RiskLevel.CRITICAL
    }

    LazyColumn(
        modifier = Modifier.fillMaxSize().widthIn(max = 680.dp),
        contentPadding = PaddingValues(start = 16.dp, end = 16.dp, top = 8.dp, bottom = 24.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp),
    ) {
        item {
            Row(verticalAlignment = Alignment.CenterVertically) {
                IconButton(onClick = onBack) {
                    Icon(Icons.AutoMirrored.Rounded.ArrowBack, contentDescription = "رجوع")
                }
                Text("فخاخ الفدية الطُعم (Canary)", style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.Bold)
            }
        }
        item {
            Surface(
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(24.dp),
                color = statusContainerFor(level).copy(alpha = 0.45f),
                border = BorderStroke(1.5.dp, statusColorFor(level).copy(alpha = 0.45f)),
            ) {
                Column(
                    modifier = Modifier.padding(20.dp),
                    horizontalAlignment = Alignment.CenterHorizontally,
                    verticalArrangement = Arrangement.spacedBy(10.dp),
                ) {
                    Icon(
                        imageVector = when (report.overallStatus) {
                            CanaryTrapStatus.INTACT -> Icons.Rounded.Security
                            CanaryTrapStatus.UNARMED -> Icons.Rounded.BugReport
                            CanaryTrapStatus.BREACHED -> Icons.Rounded.GppBad
                        },
                        contentDescription = null,
                        tint = statusColorFor(level),
                        modifier = Modifier.size(54.dp),
                    )
                    RiskBadge(level = level, customLabel = report.overallStatus.labelAr)
                    Text(
                        text = "مراقبة ملفات طُعم محلية (نطاق محدد)",
                        style = MaterialTheme.typography.titleSmall,
                        fontWeight = FontWeight.Bold,
                    )
                    Text(
                        text = report.breachReasonAr
                            ?: "يزرع ريمو 3 ملفات طُعم غير ضارة ببصمات SHA-256 داخل منطقة التطبيق أو مجلد SAF مختار؛ وأي تعديل لها يُسجّل تنبيهاً.",
                        style = MaterialTheme.typography.bodySmall,
                    )
                    Text(
                        text = report.scopeLimitationAr,
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                    if (report.lastCheckedMillis > 0L) {
                        Text(
                            text = "آخر فحص للنزاهة: ${formatArabicDateTime(report.lastCheckedMillis)}",
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                    Row(horizontalArrangement = Arrangement.spacedBy(10.dp), modifier = Modifier.fillMaxWidth()) {
                        if (report.overallStatus == CanaryTrapStatus.UNARMED) {
                            Button(
                                onClick = onArm,
                                modifier = Modifier.weight(1f).height(48.dp).testTag("arm_canary_button"),
                                shape = RoundedCornerShape(14.dp),
                            ) {
                                Icon(Icons.Rounded.Security, null, Modifier.size(18.dp))
                                Spacer(Modifier.size(6.dp))
                                Text("نشر وتفعيل الفخاخ")
                            }
                        } else {
                            Button(
                                onClick = onCheck,
                                modifier = Modifier.weight(1f).height(48.dp).testTag("check_canary_button"),
                                shape = RoundedCornerShape(14.dp),
                            ) {
                                Icon(Icons.Rounded.Refresh, null, Modifier.size(18.dp))
                                Spacer(Modifier.size(6.dp))
                                Text("فحص النزاهة الآن")
                            }
                            OutlinedButton(
                                onClick = onDisarm,
                                modifier = Modifier.weight(1f).height(48.dp),
                                shape = RoundedCornerShape(14.dp),
                            ) {
                                Icon(Icons.Rounded.DeleteOutline, null, Modifier.size(18.dp))
                                Spacer(Modifier.size(6.dp))
                                Text("تعطيل الفخاخ")
                            }
                        }
                    }
                    OutlinedButton(
                        onClick = { folderPicker.launch(null) },
                        modifier = Modifier.fillMaxWidth().height(46.dp).testTag("arm_shared_canary_button"),
                        shape = RoundedCornerShape(14.dp),
                    ) {
                        Icon(Icons.Rounded.FolderOpen, null, Modifier.size(18.dp))
                        Spacer(Modifier.size(6.dp))
                        Text("زرع فخ حقيقي في مجلد مشترك (Download / SD)")
                    }
                    if (report.overallStatus == CanaryTrapStatus.BREACHED) {
                        Button(
                            onClick = onTriggerPanic,
                            modifier = Modifier.fillMaxWidth().height(48.dp),
                            shape = RoundedCornerShape(14.dp),
                            colors = ButtonDefaults.buttonColors(containerColor = MaterialTheme.colorScheme.error),
                        ) {
                            Text("تفعيل وضع الطوارئ الأقصى فوراً")
                        }
                    }
                }
            }
        }
        items(report.files, key = { "${it.locationLabel}_${it.fileName}" }) { file ->
            val fLevel = if (file.currentStatus == CanaryTrapStatus.INTACT) RiskLevel.SAFE else RiskLevel.CRITICAL
            Surface(
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(16.dp),
                color = MaterialTheme.colorScheme.surface,
                border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
            ) {
                Row(
                    modifier = Modifier.padding(14.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(12.dp),
                ) {
                    Icon(
                        if (fLevel == RiskLevel.SAFE) Icons.Rounded.CheckCircle else Icons.Rounded.Warning,
                        null,
                        tint = statusColorFor(fLevel),
                    )
                    Column(modifier = Modifier.weight(1f)) {
                        Text(file.fileName, style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.Bold)
                        Text("${file.locationLabel} • SHA-256: ${file.expectedHashPrefix}…", style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    }
                    RiskBadge(level = fLevel, customLabel = file.currentStatus.labelAr)
                }
            }
        }
    }
}

@Composable
fun HomographLabView(
    result: HomographAnalysisResult?,
    onBack: () -> Unit,
    onAnalyze: (String) -> Unit,
) {
    var input by remember { mutableStateOf("") }

    LazyColumn(
        modifier = Modifier.fillMaxSize().widthIn(max = 680.dp),
        contentPadding = PaddingValues(start = 16.dp, end = 16.dp, top = 8.dp, bottom = 24.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp),
    ) {
        item {
            Row(verticalAlignment = Alignment.CenterVertically) {
                IconButton(onClick = onBack) {
                    Icon(Icons.AutoMirrored.Rounded.ArrowBack, contentDescription = "رجوع")
                }
                Text("مختبر الخداع البصري للروابط", style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.Bold)
            }
        }
        item {
            Surface(
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(20.dp),
                color = MaterialTheme.colorScheme.surface,
                border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
            ) {
                Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        Icon(Icons.Rounded.Hub, null, tint = MaterialTheme.colorScheme.primary)
                        Text("كشف انتحال النطاقات والأحرف المموّهة", style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.Bold)
                    }
                    Text(
                        "يكتشف خلط الأحرف اللاتينية مع السيريلية/اليونانية (مثل gооgle.com) ويحسب مسافة Levenshtein لكشف التقليد مثل paypa1.com أو alrajh1.com.",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                    OutlinedTextField(
                        value = input,
                        onValueChange = { input = it },
                        modifier = Modifier.fillMaxWidth().testTag("homograph_input"),
                        placeholder = { Text("paypa1.com أو https://alrajh1.com") },
                        singleLine = true,
                        shape = RoundedCornerShape(14.dp),
                    )
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        Button(
                            onClick = { onAnalyze(input) },
                            enabled = input.isNotBlank(),
                            modifier = Modifier.weight(1f).height(48.dp).testTag("homograph_analyze_button"),
                            shape = RoundedCornerShape(14.dp),
                        ) {
                            Icon(Icons.Rounded.Search, null, Modifier.size(18.dp))
                            Spacer(Modifier.size(6.dp))
                            Text("فحص عميق")
                        }
                        OutlinedButton(
                            onClick = {
                                val sample = "https://pаypal.com" // Cyrillic 'а' U+0430 demo test!
                                input = sample
                                onAnalyze(sample)
                            },
                            modifier = Modifier.height(48.dp),
                            shape = RoundedCornerShape(14.dp),
                        ) {
                            Text("تجربة مثال")
                        }
                    }
                }
            }
        }
        if (result != null) {
            item {
                Surface(
                    modifier = Modifier.fillMaxWidth(),
                    shape = RoundedCornerShape(20.dp),
                    color = statusContainerFor(result.riskLevel).copy(alpha = 0.45f),
                    border = BorderStroke(1.dp, statusColorFor(result.riskLevel).copy(alpha = 0.45f)),
                ) {
                    Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Text(result.verdictAr, style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.Bold, color = statusColorFor(result.riskLevel), modifier = Modifier.weight(1f))
                            RiskBadge(result.riskLevel)
                        }
                        Text(result.explanationAr, style = MaterialTheme.typography.bodySmall)
                        if (result.suspectedBrandMatch != null) {
                            Text(
                                "العلامة المحتمل انتحالها: ${result.suspectedBrandMatch} (فارق التعديل: ${result.editDistance})",
                                style = MaterialTheme.typography.labelLarge,
                                fontWeight = FontWeight.Bold,
                            )
                        }
                        result.homographChars.forEach { alert ->
                            Surface(
                                color = MaterialTheme.colorScheme.surface.copy(alpha = 0.85f),
                                shape = RoundedCornerShape(12.dp),
                                modifier = Modifier.fillMaxWidth(),
                            ) {
                                Row(
                                    modifier = Modifier.padding(10.dp),
                                    horizontalArrangement = Arrangement.SpaceBetween,
                                ) {
                                    Text("الحرف المموّه: «${alert.char}» (${alert.unicodeHex})", style = MaterialTheme.typography.labelLarge, fontWeight = FontWeight.Bold)
                                    Text(alert.scriptLabelAr, style = MaterialTheme.typography.bodySmall, color = statusColorFor(RiskLevel.CRITICAL))
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}
