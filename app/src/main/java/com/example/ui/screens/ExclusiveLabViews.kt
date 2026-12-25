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
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.TextButton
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
import com.example.security.engine.PasteLinkReport
import com.example.security.engine.PerformanceBooster
import com.example.security.engine.PerformanceReport
import com.example.security.engine.SecurityRadarEngine
import com.example.security.engine.ThermalSnapshot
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

@Composable
fun PasteLinkInspectorView(
    report: PasteLinkReport?,
    onBack: () -> Unit,
    onInspect: (String) -> Unit,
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
                Text("مفحّص الروابط اللاصقة", style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.Bold)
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
                        Icon(Icons.Rounded.Security, null, tint = MaterialTheme.colorScheme.primary)
                        Text("افحص أي نص قبل لصقه في المتصفح", style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.Bold)
                    }
                    Text(
                        "الصق أي رابط أو نص مشبوه هنا أولًا. نكشف الوجهات المخفية بترميز Base64/Hex، والروابط القصيرة، وانتحال النطاقات، ومعاملات تسجيل الدخول الخادعة — كل ذلك محليًا دون إرسال النص لأي خادم.",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                    OutlinedTextField(
                        value = input,
                        onValueChange = { input = it },
                        modifier = Modifier.fillMaxWidth().testTag("paste_link_input"),
                        placeholder = { Text("الصق الرابط أو النص المشبوه هنا") },
                        shape = RoundedCornerShape(14.dp),
                        minLines = 2,
                    )
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        Button(
                            onClick = { onInspect(input) },
                            enabled = input.isNotBlank(),
                            modifier = Modifier.weight(1f).height(48.dp).testTag("paste_link_inspect_button"),
                            shape = RoundedCornerShape(14.dp),
                        ) {
                            Icon(Icons.Rounded.Search, null, Modifier.size(18.dp))
                            Spacer(Modifier.size(6.dp))
                            Text("افحص قبل اللصق")
                        }
                        OutlinedButton(
                            onClick = {
                                val sample = "aHR0cHM6Ly9wYXlwYWwtdmVyaWZ5LmV4YW1wbGUtdGVzdC5jb20vbG9naW4/aXNzZXQ9cGFzc3dvcmQ9eA=="
                                input = sample
                                onInspect(sample)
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
        if (report != null) {
            item {
                Surface(
                    modifier = Modifier.fillMaxWidth().testTag("paste_link_report"),
                    shape = RoundedCornerShape(20.dp),
                    color = statusContainerFor(report.verdict.level).copy(alpha = 0.45f),
                    border = BorderStroke(1.dp, statusColorFor(report.verdict.level).copy(alpha = 0.45f)),
                ) {
                    Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Text(report.verdict.labelAr, style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.Bold, color = statusColorFor(report.verdict.level), modifier = Modifier.weight(1f))
                            RiskBadge(report.verdict.level)
                        }
                        Text("النطاق: ${report.host} • البروتوكول: ${report.scheme}", style = MaterialTheme.typography.labelLarge)
                        report.decodedText?.let { decoded ->
                            Text("الوجهة المخفية المكتشفة: $decoded", style = MaterialTheme.typography.bodySmall)
                        }
                        report.findings.forEach { finding ->
                            Surface(
                                color = MaterialTheme.colorScheme.surface.copy(alpha = 0.85f),
                                shape = RoundedCornerShape(12.dp),
                                modifier = Modifier.fillMaxWidth(),
                            ) {
                                Column(modifier = Modifier.padding(10.dp), verticalArrangement = Arrangement.spacedBy(3.dp)) {
                                    Text(finding.titleAr, style = MaterialTheme.typography.labelLarge, fontWeight = FontWeight.Bold)
                                    Text(finding.detailAr, style = MaterialTheme.typography.bodySmall)
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

@Composable
fun ThermalPulseView(
    snapshot: ThermalSnapshot?,
    isRefreshing: Boolean,
    onBack: () -> Unit,
    onRefresh: () -> Unit,
) {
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
                Text("نبض البطارية والحرارة", style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.Bold)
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
                    Text(
                        "قراءة فورية من نظام Android لحالة الحرارة والبطارية. عند السخونة الشديدة نؤجل الفحص المجدول الثقيل تلقائيًا بدل أن يسخن الجهاز أكثر.",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                    if (snapshot != null) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                                Text(snapshot.level.labelAr, style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.Bold)
                                Text(snapshot.chargingTextAr, style = MaterialTheme.typography.bodySmall)
                            }
                            RiskBadge(
                                when (snapshot.level) {
                                    com.example.security.engine.ThermalLevel.COOL -> RiskLevel.SAFE
                                    com.example.security.engine.ThermalLevel.WARM -> RiskLevel.WARNING
                                    else -> RiskLevel.CRITICAL
                                },
                            )
                        }
                        Text(snapshot.hintAr, style = MaterialTheme.typography.bodySmall)
                        if (snapshot.batteryPercent >= 0) {
                            LinearProgressIndicator(
                                progress = { snapshot.batteryPercent.coerceIn(0, 100) / 100f },
                                modifier = Modifier.fillMaxWidth().height(10.dp),
                            )
                        }
                    } else {
                        Text("اضغط تحديث لقراءة حرارة الجهاز الحالية.", style = MaterialTheme.typography.bodySmall)
                    }
                    Button(
                        onClick = onRefresh,
                        enabled = !isRefreshing,
                        modifier = Modifier.fillMaxWidth().height(48.dp).testTag("thermal_refresh_button"),
                        shape = RoundedCornerShape(14.dp),
                    ) {
                        Icon(Icons.Rounded.Refresh, null, Modifier.size(18.dp))
                        Spacer(Modifier.size(6.dp))
                        Text(if (isRefreshing) "جارٍ القراءة…" else "تحديث القراءة")
                    }
                }
            }
        }
    }
}

@Composable
fun PerformanceBoosterView(
    report: PerformanceReport?,
    isScanning: Boolean,
    cleanupResult: PerformanceBooster.CleanupResult? = null,
    isBoosting: Boolean = false,
    onBack: () -> Unit,
    onScan: () -> Unit,
    onBoost: () -> Unit = {},
    onOpenAppControls: (String) -> Unit,
    onOpenBatterySettings: () -> Unit,
) {
    val context = LocalContext.current
    var pendingPackage by remember { mutableStateOf<Pair<String, String>?>(null) }

    if (pendingPackage != null) {
        val (pkg, label) = pendingPackage!!
        AlertDialog(
            onDismissRequest = { pendingPackage = null },
            title = { Text("إيقاف تطبيق الخلفية؟") },
            text = {
                Text(
                    "سيفتح ريمو صفحة إعدادات Android الرسمية لتطبيق «$label». " +
                        "اضغط «فرض الإيقاف» هناك فقط إذا كنت متأكدًا؛ لن يوقف ريمو أي تطبيق تلقائيًا. " +
                        "إيقاف تطبيقات المراسلة أو الخدمات قد يمنع وصول إشعاراتها.",
                )
            },
            confirmButton = {
                TextButton(
                    onClick = {
                        pendingPackage = null
                        onOpenAppControls(pkg)
                    },
                    modifier = Modifier.testTag("perf_confirm_stop_button"),
                ) { Text("نعم، افتح إعدادات التطبيق") }
            },
            dismissButton = {
                TextButton(onClick = { pendingPackage = null }) { Text("إلغاء") }
            },
        )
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
                Text("مسرّع الهاتف وفحص الرام", style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.Bold)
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
                    Text(
                        "فحص فوري لذاكرة RAM وحرارة الجهاز وتطبيقات الخلفية. أي إيقاف يتم فقط بعد تأكيدك، وعبر صفحة Android الرسمية — لا إيقاف تلقائي ولا قتل عمليات خفي.",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                    Button(
                        onClick = onScan,
                        enabled = !isScanning,
                        modifier = Modifier.fillMaxWidth().height(48.dp).testTag("perf_scan_button"),
                        shape = RoundedCornerShape(14.dp),
                    ) {
                        Icon(Icons.Rounded.Refresh, null, Modifier.size(18.dp))
                        Spacer(Modifier.size(6.dp))
                        Text(if (isScanning) "جارٍ الفحص…" else "فحص الرام والأداء الآن")
                    }
                    Button(
                        onClick = onBoost,
                        enabled = !isBoosting,
                        modifier = Modifier.fillMaxWidth().height(48.dp).testTag("perf_clean_button"),
                        shape = RoundedCornerShape(14.dp),
                    ) {
                        Icon(Icons.Rounded.Refresh, null, Modifier.size(18.dp))
                        Spacer(Modifier.size(6.dp))
                        Text(if (isBoosting) "جارٍ تنظيف المؤقتات…" else "تنظيف المؤقتات والمخلفات الآن")
                    }
                    if (cleanupResult != null) {
                        Text(
                            "حُرّرت ${PerformanceBooster.formatBytes(cleanupResult.freedBytes)} (${cleanupResult.filesDeleted} ملف) — الحماية وجدار الحماية ما زالا يعملان",
                            style = MaterialTheme.typography.bodySmall,
                            fontWeight = FontWeight.Bold,
                            modifier = Modifier.testTag("perf_cleanup_result"),
                        )
                        cleanupResult.detailsAr.forEach { detail ->
                            Text(detail, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                        }
                    }
                    if (report != null) {
                        val score = PerformanceBooster.healthScore(report)
                        val level = PerformanceBooster.riskLevelFor(report)
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                                Text("صحة الأداء: $score٪", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.Bold)
                                Text(
                                    "RAM: ${PerformanceBooster.formatBytes(report.ram.availableBytes)} متاح من ${PerformanceBooster.formatBytes(report.ram.totalBytes)} (${report.ram.usedPercent}٪ مستخدم)",
                                    style = MaterialTheme.typography.bodySmall,
                                )
                                Text("ضغط الذاكرة: ${report.ram.pressure.labelAr}", style = MaterialTheme.typography.bodySmall)
                                Text("استهلاك ريمو نفسه: نحو ${PerformanceBooster.formatBytes(report.ownProcessPssBytes)}", style = MaterialTheme.typography.bodySmall)
                                Text("الحرارة: ${report.thermal.level.labelAr} — ${report.thermal.chargingTextAr}", style = MaterialTheme.typography.bodySmall)
                            }
                            RiskBadge(level, customLabel = "$score٪")
                        }
                        LinearProgressIndicator(
                            progress = { report.ram.usedPercent.coerceIn(0, 100) / 100f },
                            modifier = Modifier.fillMaxWidth().height(10.dp).testTag("perf_ram_bar"),
                            color = statusColorFor(level),
                        )
                        report.suggestionsAr.forEach { suggestion ->
                            Text("• $suggestion", style = MaterialTheme.typography.bodySmall)
                        }
                        OutlinedButton(
                            onClick = onOpenBatterySettings,
                            modifier = Modifier.fillMaxWidth().height(46.dp).testTag("perf_battery_settings_button"),
                            shape = RoundedCornerShape(14.dp),
                        ) {
                            Text("فتح إعدادات تحسين بطارية التطبيقات")
                        }
                    }
                }
            }
        }
        if (report != null && report.boostCandidates.isNotEmpty()) {
            item {
                Text(
                    "مرشحات الإيقاف في الخلفية (${report.boostCandidates.size}) — بإذنك فقط",
                    style = MaterialTheme.typography.titleMedium,
                    fontWeight = FontWeight.Bold,
                )
            }
            items(report.boostCandidates, key = { it.packageName }) { app ->
                Surface(
                    modifier = Modifier.fillMaxWidth(),
                    shape = RoundedCornerShape(16.dp),
                    color = MaterialTheme.colorScheme.surface,
                    border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
                ) {
                    Row(
                        modifier = Modifier.padding(12.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(10.dp),
                    ) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text(app.label, style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.Bold)
                            Text(
                                "${app.importanceLabelAr} • ذاكرة: ${PerformanceBooster.formatBytes(app.pssBytes)} • ${app.packageName}",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                        }
                        OutlinedButton(
                            onClick = { pendingPackage = app.packageName to app.label },
                            modifier = Modifier.testTag("perf_stop_${app.packageName}"),
                            shape = RoundedCornerShape(12.dp),
                        ) {
                            Text("إيقاف…")
                        }
                    }
                }
            }
        }
        if (report != null && report.runningApps.isNotEmpty()) {
            item {
                Text(
                    "كل العمليات الجارية (${report.runningApps.size})",
                    style = MaterialTheme.typography.titleMedium,
                    fontWeight = FontWeight.Bold,
                )
            }
            items(report.runningApps.take(25), key = { "all_${it.packageName}" }) { app ->
                Surface(
                    modifier = Modifier.fillMaxWidth(),
                    shape = RoundedCornerShape(16.dp),
                    color = MaterialTheme.colorScheme.surface,
                    border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
                ) {
                    Row(modifier = Modifier.padding(12.dp), horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text(app.label, style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.Bold)
                            Text(
                                "${app.importanceLabelAr} • ${PerformanceBooster.formatBytes(app.pssBytes)}${if (app.isSystemApp) " • نظام" else ""}",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                        }
                    }
                }
            }
        }
    }
}
