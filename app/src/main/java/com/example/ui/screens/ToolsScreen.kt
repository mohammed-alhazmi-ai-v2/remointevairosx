package com.example.ui.screens

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.Build
import android.provider.Settings
import androidx.activity.compose.BackHandler
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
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
import androidx.compose.material.icons.rounded.AdminPanelSettings
import androidx.compose.material.icons.rounded.ContentPasteSearch
import androidx.compose.material.icons.rounded.DeleteSweep
import androidx.compose.material.icons.rounded.Emergency
import androidx.compose.material.icons.rounded.Fingerprint
import androidx.compose.material.icons.rounded.HealthAndSafety
import androidx.compose.material.icons.rounded.Hub
import androidx.compose.material.icons.rounded.Language
import androidx.compose.material.icons.rounded.Lock
import androidx.compose.material.icons.rounded.NetworkCheck
import androidx.compose.material.icons.rounded.Password
import androidx.compose.material.icons.rounded.Radar
import androidx.compose.material.icons.rounded.Refresh
import androidx.compose.material.icons.rounded.Search
import androidx.compose.material.icons.rounded.Security
import androidx.compose.material.icons.rounded.Speed
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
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
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.annotation.DrawableRes
import com.example.R
import com.example.data.local.BehavioralEventEntity
import com.example.data.local.QuarantinedItemEntity
import com.example.data.local.SecuritySettings
import com.example.security.engine.AttackSurfaceReport
import com.example.security.engine.CanaryTrapReport
import com.example.security.engine.CanaryTrapStatus
import com.example.security.engine.ClipboardAuditResult
import com.example.security.engine.HomographAnalysisResult
import com.example.security.engine.IntegritySnapshotSummary
import com.example.security.engine.PasswordHealthResult
import com.example.security.engine.WifiSecurityReport
import com.example.security.model.DeviceAuditItem
import com.example.security.model.PermissionCategoryAudit
import com.example.security.model.RiskLevel
import com.example.security.model.ScanConfidence
import com.example.security.model.UrlCheckResult
import com.example.ui.components.AppIconImage
import com.example.ui.components.FeatureEnableDisableRow
import com.example.ui.components.FeatureHeroBanner
import com.example.ui.components.FeatureIconArt
import com.example.ui.components.RiskBadge
import com.example.ui.components.formatArabicDateTime
import com.example.ui.components.statusColorFor
import com.example.ui.components.statusContainerFor
import com.example.ui.i18n.tr
import com.example.ui.navigation.ToolSection

@Composable
fun ToolsScreen(
    activeSection: ToolSection,
    onSelectSection: (ToolSection) -> Unit,
    settings: SecuritySettings,
    securityScore: Int,
    firewallActive: Boolean,
    totalAppsCount: Int,
    deviceAuditItems: List<DeviceAuditItem>,
    permissionCategories: List<PermissionCategoryAudit>,
    quarantinedItems: List<QuarantinedItemEntity>,
    urlCheckResult: UrlCheckResult?,
    isCheckingUrl: Boolean,
    integritySummary: IntegritySnapshotSummary,
    clipboardResult: ClipboardAuditResult?,
    attackSurfaceReport: AttackSurfaceReport,
    canaryReport: CanaryTrapReport,
    homographResult: HomographAnalysisResult?,
    pasteLinkReport: com.example.security.engine.PasteLinkReport?,
    thermalSnapshot: com.example.security.engine.ThermalSnapshot?,
    isRefreshingThermal: Boolean,
    performanceReport: com.example.security.engine.PerformanceReport?,
    isScanningPerformance: Boolean,
    cleanupResult: com.example.security.engine.PerformanceBooster.CleanupResult?,
    isBoosting: Boolean,
    wifiReport: WifiSecurityReport,
    passwordResult: PasswordHealthResult?,
    isCheckingPasswordBreach: Boolean,
    onSetWebLinkProtection: (Boolean) -> Unit,
    onSetRansomwareCanary: (Boolean) -> Unit,
    onSetHomographDetector: (Boolean) -> Unit,
    onSetClipboardGuard: (Boolean) -> Unit,
    onSetIntegrityMonitor: (Boolean) -> Unit,
    onEnableDnsGuard: () -> Unit,
    onRefreshDeviceAudit: () -> Unit,
    onRefreshWifiInspection: () -> Unit,
    onAuditPassword: (String, Boolean) -> Unit,
    onCheckUrl: (String) -> Unit,
    onCaptureBaseline: () -> Unit,
    onRefreshIntegrity: () -> Unit,
    onInspectClipboard: (String) -> Unit,
    onArmCanary: () -> Unit,
    onArmSharedCanary: (Uri) -> Unit,
    onCheckCanary: () -> Unit,
    onDisarmCanary: () -> Unit,
    onAnalyzeHomograph: (String) -> Unit,
    onInspectPasteLink: (String) -> Unit,
    onRefreshThermal: () -> Unit,
    onScanPerformance: () -> Unit,
    onBoostPhone: () -> Unit,
    onActivatePanicLockdown: () -> Unit,
    behavioralEvents: List<BehavioralEventEntity>,
    pendingRestoreItem: QuarantinedItemEntity?,
    onConfirmRestoreQuarantined: (String) -> Unit,
    onCompleteRestoreDestination: (Uri) -> Unit,
    onCancelPendingRestore: () -> Unit,
    onPermanentDeleteQuarantined: (String) -> Unit,
    onClearBehavioralEvents: () -> Unit,
    modifier: Modifier = Modifier,
) {
    val s = tr()
    val context = LocalContext.current
    if (activeSection != ToolSection.OVERVIEW) {
        BackHandler { onSelectSection(ToolSection.OVERVIEW) }
    }

    Box(
        modifier = modifier.fillMaxSize(),
        contentAlignment = Alignment.TopCenter,
    ) {
        when (activeSection) {
            ToolSection.OVERVIEW -> ToolsOverview(
                settings = settings,
                deviceIssuesCount = deviceAuditItems.count { it.riskLevel != RiskLevel.SAFE },
                quarantinedCount = quarantinedItems.size,
                sensitiveCategoriesCount = permissionCategories.count { it.appsHoldingPermission.isNotEmpty() },
                integrityAlertsCount = integritySummary.alerts.size,
                radarScore = attackSurfaceReport.averageScore,
                wifiReport = wifiReport,
                canaryStatus = canaryReport.overallStatus,
                pasteLinkReport = pasteLinkReport,
                thermalSnapshot = thermalSnapshot,
                performanceReport = performanceReport,
                behavioralEvents = behavioralEvents,
                onSelectSection = onSelectSection,
                onSetWebLinkProtection = onSetWebLinkProtection,
                onSetRansomwareCanary = onSetRansomwareCanary,
                onSetHomographDetector = onSetHomographDetector,
                onSetClipboardGuard = onSetClipboardGuard,
                onSetIntegrityMonitor = onSetIntegrityMonitor,
                onActivatePanicLockdown = onActivatePanicLockdown,
                onClearBehavioralEvents = onClearBehavioralEvents,
            )
            ToolSection.RADAR_LAB -> AttackSurfaceRadarView(
                securityScore = securityScore,
                report = attackSurfaceReport,
                firewallActive = firewallActive,
                canaryStatus = canaryReport.overallStatus,
                totalAppsCount = totalAppsCount,
                onBack = { onSelectSection(ToolSection.OVERVIEW) },
            )
            ToolSection.WIFI_INSPECTOR -> WifiInspectorView(
                report = wifiReport,
                onBack = { onSelectSection(ToolSection.OVERVIEW) },
                onRefresh = onRefreshWifiInspection,
                onEnableDnsGuard = onEnableDnsGuard,
            )
            ToolSection.BREACH_CHECK -> BreachPasswordGuardView(
                result = passwordResult,
                isCheckingOnline = isCheckingPasswordBreach,
                onBack = { onSelectSection(ToolSection.OVERVIEW) },
                onAuditPassword = onAuditPassword,
            )
            ToolSection.CANARY_TRAP -> CanaryTrapView(
                report = canaryReport,
                onBack = { onSelectSection(ToolSection.OVERVIEW) },
                onArm = onArmCanary,
                onArmSharedFolder = onArmSharedCanary,
                onCheck = onCheckCanary,
                onDisarm = onDisarmCanary,
                onTriggerPanic = onActivatePanicLockdown,
            )
            ToolSection.HOMOGRAPH_LAB -> HomographLabView(
                result = homographResult,
                onBack = { onSelectSection(ToolSection.OVERVIEW) },
                onAnalyze = onAnalyzeHomograph,
            )
            ToolSection.PASTE_LINK -> PasteLinkInspectorView(
                report = pasteLinkReport,
                onBack = { onSelectSection(ToolSection.OVERVIEW) },
                onInspect = onInspectPasteLink,
            )
            ToolSection.THERMAL_PULSE -> ThermalPulseView(
                snapshot = thermalSnapshot,
                isRefreshing = isRefreshingThermal,
                onBack = { onSelectSection(ToolSection.OVERVIEW) },
                onRefresh = onRefreshThermal,
            )
            ToolSection.PERFORMANCE -> PerformanceBoosterView(
                report = performanceReport,
                isScanning = isScanningPerformance,
                cleanupResult = cleanupResult,
                isBoosting = isBoosting,
                onBack = { onSelectSection(ToolSection.OVERVIEW) },
                onScan = onScanPerformance,
                onBoost = onBoostPhone,
                onOpenAppControls = { pkg ->
                    val intent = com.example.security.engine.PerformanceBooster.appInfoIntent(context, pkg)
                    runCatching { context.startActivity(intent) }
                },
                onOpenBatterySettings = {
                    val intent = com.example.security.engine.PerformanceBooster.batteryOptimizationIntent()
                    runCatching { context.startActivity(intent) }
                },
            )
            ToolSection.DEVICE_AUDIT -> DeviceAuditView(
                items = deviceAuditItems,
                onBack = { onSelectSection(ToolSection.OVERVIEW) },
                onRefresh = onRefreshDeviceAudit,
            )
            ToolSection.URL_CHECKER -> UrlCheckerView(
                result = urlCheckResult,
                isCheckingLive = isCheckingUrl,
                onBack = { onSelectSection(ToolSection.OVERVIEW) },
                onCheckUrl = onCheckUrl,
            )
            ToolSection.INTEGRITY_WATCH -> IntegrityWatchView(
                summary = integritySummary,
                onBack = { onSelectSection(ToolSection.OVERVIEW) },
                onCaptureBaseline = onCaptureBaseline,
                onRefresh = onRefreshIntegrity,
            )
            ToolSection.CLIPBOARD_GUARD -> ClipboardGuardView(
                result = clipboardResult,
                onBack = { onSelectSection(ToolSection.OVERVIEW) },
                onInspect = onInspectClipboard,
            )
            ToolSection.PERMISSIONS -> PermissionAuditorView(
                categories = permissionCategories,
                onBack = { onSelectSection(ToolSection.OVERVIEW) },
            )
            ToolSection.QUARANTINE -> EncryptedQuarantineVaultView(
                items = quarantinedItems,
                pendingRestoreItem = pendingRestoreItem,
                isArabic = s.isArabic,
                onBack = { onSelectSection(ToolSection.OVERVIEW) },
                onConfirmRestore = onConfirmRestoreQuarantined,
                onCompleteRestoreDestination = onCompleteRestoreDestination,
                onCancelPendingRestore = onCancelPendingRestore,
                onPermanentDelete = onPermanentDeleteQuarantined,
            )
        }
    }
}

@Composable
private fun ToolsOverview(
    settings: SecuritySettings,
    deviceIssuesCount: Int,
    quarantinedCount: Int,
    sensitiveCategoriesCount: Int,
    integrityAlertsCount: Int,
    radarScore: Int,
    wifiReport: WifiSecurityReport,
    canaryStatus: CanaryTrapStatus,
    pasteLinkReport: com.example.security.engine.PasteLinkReport?,
    thermalSnapshot: com.example.security.engine.ThermalSnapshot?,
    performanceReport: com.example.security.engine.PerformanceReport?,
    behavioralEvents: List<BehavioralEventEntity>,
    onSelectSection: (ToolSection) -> Unit,
    onSetWebLinkProtection: (Boolean) -> Unit,
    onSetRansomwareCanary: (Boolean) -> Unit,
    onSetHomographDetector: (Boolean) -> Unit,
    onSetClipboardGuard: (Boolean) -> Unit,
    onSetIntegrityMonitor: (Boolean) -> Unit,
    onActivatePanicLockdown: () -> Unit,
    onClearBehavioralEvents: () -> Unit,
) {
    val s = tr()
    LazyColumn(
        modifier = Modifier
            .fillMaxSize()
            .widthIn(max = 680.dp),
        contentPadding = PaddingValues(start = 16.dp, end = 16.dp, top = 12.dp, bottom = 24.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        item {
            FeatureHeroBanner(
                backgroundResId = R.drawable.img_bg_tools,
                iconResId = R.drawable.img_icon_canary,
                title = s.toolsTitle,
                subtitle = s.toolsSubtitle,
                statusLabel = if (s.isArabic) "درجة الدفاع $radarScore%" else "Defense $radarScore%",
                isActive = radarScore >= 70,
            )
        }

        // Exclusive Feature: Emergency Panic Lockdown Shield
        item {
            Surface(
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(22.dp),
                color = MaterialTheme.colorScheme.errorContainer.copy(alpha = 0.65f),
                border = BorderStroke(1.dp, MaterialTheme.colorScheme.error.copy(alpha = 0.35f)),
            ) {
                Row(
                    modifier = Modifier.padding(16.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(12.dp),
                ) {
                    Icon(Icons.Rounded.Emergency, null, tint = MaterialTheme.colorScheme.error, modifier = Modifier.size(30.dp))
                    Column(modifier = Modifier.weight(1f)) {
                        Text(
                            text = if (s.isArabic) "وضع الطوارئ الأقصى (حصري)" else "Emergency Panic Shield",
                            style = MaterialTheme.typography.titleSmall,
                            fontWeight = FontWeight.Bold,
                            color = MaterialTheme.colorScheme.error,
                        )
                        Text(
                            text = if (s.isArabic) "يحفظ وضع إغلاق الشبكة المحلي؛ يحتاج VPN إلى موافقة Android، ولا يفعّل تصفية DNS." else "Enables local network lockdown; Android VPN approval is required and DNS filtering is not active.",
                            style = MaterialTheme.typography.bodySmall,
                        )
                    }
                    Button(
                        onClick = onActivatePanicLockdown,
                        shape = RoundedCornerShape(12.dp),
                        colors = ButtonDefaults.buttonColors(containerColor = MaterialTheme.colorScheme.error),
                        modifier = Modifier.testTag("panic_lockdown_button"),
                    ) {
                        Text(if (s.isArabic) "تفعيل" else "Lock")
                    }
                }
            }
        }

        item {
            ToolRowCard(
                title = "خريطة الهجوم الصامت (مبتكر)",
                subtitle = "رادار بياني حي لـ 5 محاور أمان مع كشف التطبيقات المهجورة وتصدير جواز الأمان",
                badge = "$radarScore%",
                badgeLevel = if (radarScore >= 80) RiskLevel.SAFE else if (radarScore >= 55) RiskLevel.WARNING else RiskLevel.CRITICAL,
                icon = Icons.Rounded.Radar,
                iconResId = R.drawable.img_icon_scan,
                onClick = { onSelectSection(ToolSection.RADAR_LAB) },
                testTag = "tool_radar_lab",
            )
        }
        item {
            ToolRowCard(
                title = if (s.isArabic) "فاحص أمان Wi-Fi والشبكة (متقدم)" else "Wi-Fi & Network Inspector",
                subtitle = if (s.isArabic) "كشف وكيل MITM وتزوير DNS وحالة التشفير Private DNS والشبكات العامة" else "Detect MITM proxies, DNS spoofing & Private DNS posture",
                badge = "${wifiReport.networkScore}%",
                badgeLevel = wifiReport.overallLevel,
                icon = Icons.Rounded.NetworkCheck,
                iconResId = R.drawable.img_icon_firewall,
                onClick = { onSelectSection(ToolSection.WIFI_INSPECTOR) },
                testTag = "tool_wifi_inspector",
            )
        }
        item {
            ToolRowCard(
                title = if (s.isArabic) "فاحص كلمات المرور والتسريب (k-Anonymity)" else "Password & Breach Guard",
                subtitle = if (s.isArabic) "قياس قوة التشفير محلياً وفحص تسريبات البيانات دون مغادرة كلمة المرور" else "Audit password entropy & data breaches privately",
                badge = if (s.isArabic) "خصوصية" else "Private",
                badgeLevel = RiskLevel.SAFE,
                icon = Icons.Rounded.Password,
                iconResId = R.drawable.img_icon_privacy,
                onClick = { onSelectSection(ToolSection.BREACH_CHECK) },
                testTag = "tool_breach_check",
            )
        }
        item {
            ToolRowCard(
                title = "فخاخ الفدية الطُعم (Canary)",
                subtitle = "ملفات طُعم ببصمات SHA-256 لاكتشاف التشفير أو العبث فوراً قبل خسارة بياناتك",
                badge = if (settings.ransomwareCanaryEnabled) canaryStatus.labelAr else "متوقفة",
                badgeLevel = when {
                    !settings.ransomwareCanaryEnabled -> RiskLevel.WARNING
                    canaryStatus == CanaryTrapStatus.INTACT -> RiskLevel.SAFE
                    canaryStatus == CanaryTrapStatus.UNARMED -> RiskLevel.WARNING
                    else -> RiskLevel.CRITICAL
                },
                icon = Icons.Rounded.Security,
                iconResId = R.drawable.img_icon_canary,
                onClick = { onSelectSection(ToolSection.CANARY_TRAP) },
                testTag = "tool_canary_trap",
                featureEnabled = settings.ransomwareCanaryEnabled,
                onEnableFeature = { onSetRansomwareCanary(true) },
                onDisableFeature = { onSetRansomwareCanary(false) },
                isArabic = s.isArabic,
            )
        }
        item {
            ToolRowCard(
                title = "مختبر الخداع البصري للروابط",
                subtitle = "كشف أحرف Unicode المموّهة (Cyrillic/Greek) وانتحال العلامات التجارية",
                badge = if (settings.homographDetectorEnabled) "مفعّلة" else "متوقفة",
                badgeLevel = if (settings.homographDetectorEnabled) RiskLevel.SAFE else RiskLevel.WARNING,
                icon = Icons.Rounded.Hub,
                iconResId = R.drawable.img_icon_web,
                onClick = { onSelectSection(ToolSection.HOMOGRAPH_LAB) },
                testTag = "tool_homograph_lab",
                featureEnabled = settings.homographDetectorEnabled,
                onEnableFeature = { onSetHomographDetector(true) },
                onDisableFeature = { onSetHomographDetector(false) },
                isArabic = s.isArabic,
            )
        }
        item {
            ToolRowCard(
                title = "حارس التصفح الآمن وفاحص الروابط",
                subtitle = "اعتراض الروابط المشبوهة قبل فتح المتصفح وكشف مواقع التصيد وروابط APK",
                badge = if (settings.webLinkProtectionEnabled) "مفعّلة" else "متوقفة",
                badgeLevel = if (settings.webLinkProtectionEnabled) RiskLevel.SAFE else RiskLevel.WARNING,
                icon = Icons.Rounded.Language,
                iconResId = R.drawable.img_icon_web,
                onClick = { onSelectSection(ToolSection.URL_CHECKER) },
                testTag = "tool_url_checker",
                featureEnabled = settings.webLinkProtectionEnabled,
                onEnableFeature = { onSetWebLinkProtection(true) },
                onDisableFeature = { onSetWebLinkProtection(false) },
                isArabic = s.isArabic,
            )
        }
        item {
            ToolRowCard(
                title = if (s.isArabic) "مفحّص الروابط اللاصقة (حصري)" else "Paste-Link Inspector",
                subtitle = if (s.isArabic) "افحص أي نص قبل لصقه: وجهات Base64/Hex مخفية، روابط قصيرة، وانتحال نطاقات — محليًا بالكامل" else "Inspect any text before pasting: hidden Base64/Hex destinations, short links and look-alike domains — fully on-device",
                badge = pasteLinkReport?.verdict?.labelAr ?: if (s.isArabic) "جديد" else "New",
                badgeLevel = pasteLinkReport?.verdict?.level ?: RiskLevel.SAFE,
                icon = Icons.Rounded.ContentPasteSearch,
                iconResId = R.drawable.img_icon_web,
                onClick = { onSelectSection(ToolSection.PASTE_LINK) },
                testTag = "tool_paste_link",
            )
        }
        item {
            ToolRowCard(
                title = if (s.isArabic) "نبض البطارية والحرارة (حصري)" else "Battery & Thermal Pulse",
                subtitle = if (s.isArabic) "قراءة فورية لحرارة الجهاز والشحن، مع تأجيل الفحص الثقيل تلقائيًا عند السخونة" else "Live thermal and charging read-out; heavy scans auto-defer when the device is hot",
                badge = thermalSnapshot?.level?.labelAr ?: if (s.isArabic) "جديد" else "New",
                badgeLevel = thermalSnapshot?.let { com.example.security.engine.ThermalGuard.riskLevelFor(it.level) } ?: RiskLevel.SAFE,
                icon = Icons.Rounded.HealthAndSafety,
                iconResId = R.drawable.img_icon_scan,
                onClick = { onSelectSection(ToolSection.THERMAL_PULSE) },
                testTag = "tool_thermal_pulse",
            )
        }
        item {
            ToolRowCard(
                title = if (s.isArabic) "مسرّع الهاتف وفحص الرام (حصري)" else "Phone Booster & RAM Check",
                subtitle = if (s.isArabic) "فحص RAM والحرارة وتطبيقات الخلفية؛ الإيقاف بإذنك فقط عبر إعدادات Android" else "RAM, heat and background-app check; stopping is consent-only via Android settings",
                badge = performanceReport?.let { "${com.example.security.engine.PerformanceBooster.healthScore(it)}٪" } ?: if (s.isArabic) "جديد" else "New",
                badgeLevel = performanceReport?.let { com.example.security.engine.PerformanceBooster.riskLevelFor(it) } ?: RiskLevel.SAFE,
                icon = Icons.Rounded.Speed,
                iconResId = R.drawable.img_icon_scan,
                onClick = { onSelectSection(ToolSection.PERFORMANCE) },
                testTag = "tool_performance_booster",
            )
        }
        item {
            ToolRowCard(
                title = "بصمة سلامة التطبيقات (حصري)",
                subtitle = "مراقبة التغيرات الصامتة في صلاحيات التطبيقات ومصدر تثبيتها بعد التحديثات",
                badge = if (!settings.integrityMonitorEnabled) "متوقفة" else if (integrityAlertsCount == 0) "مستقر" else "$integrityAlertsCount تغير",
                badgeLevel = if (!settings.integrityMonitorEnabled || integrityAlertsCount > 0) RiskLevel.WARNING else RiskLevel.SAFE,
                icon = Icons.Rounded.Fingerprint,
                iconResId = R.drawable.img_icon_privacy,
                onClick = { onSelectSection(ToolSection.INTEGRITY_WATCH) },
                testTag = "tool_integrity_watch",
                featureEnabled = settings.integrityMonitorEnabled,
                onEnableFeature = { onSetIntegrityMonitor(true) },
                onDisableFeature = { onSetIntegrityMonitor(false) },
                isArabic = s.isArabic,
            )
        }
        item {
            ToolRowCard(
                title = "حارس الحافظة الذكي (حصري)",
                subtitle = "فحص يدوي للنص المنسوخ لكشف روابط التصيد وعناوين المحافظ وأرقام البطاقات",
                badge = if (settings.clipboardGuardEnabled) "مفعّلة" else "متوقفة",
                badgeLevel = if (settings.clipboardGuardEnabled) RiskLevel.SAFE else RiskLevel.WARNING,
                icon = Icons.Rounded.ContentPasteSearch,
                iconResId = R.drawable.img_icon_privacy,
                onClick = { onSelectSection(ToolSection.CLIPBOARD_GUARD) },
                testTag = "tool_clipboard_guard",
                featureEnabled = settings.clipboardGuardEnabled,
                onEnableFeature = { onSetClipboardGuard(true) },
                onDisableFeature = { onSetClipboardGuard(false) },
                isArabic = s.isArabic,
            )
        }
        item {
            ToolRowCard(
                title = "فحص إعدادات الجهاز والنظام",
                subtitle = "قفل الشاشة، تصحيح USB، مؤشرات Root، وتحديثات الأمان",
                badge = if (deviceIssuesCount == 0) "سليم" else "$deviceIssuesCount ملاحظة",
                badgeLevel = if (deviceIssuesCount == 0) RiskLevel.SAFE else RiskLevel.WARNING,
                icon = Icons.Rounded.HealthAndSafety,
                iconResId = R.drawable.img_icon_scan,
                onClick = { onSelectSection(ToolSection.DEVICE_AUDIT) },
                testTag = "tool_device_audit",
            )
        }
        item {
            ToolRowCard(
                title = "مدقق الصلاحيات والخصوصية",
                subtitle = "معرفة التطبيقات التي تصل إلى الكاميرا والميكروفون والرسائل والموقع",
                badge = "$sensitiveCategoriesCount فئة",
                badgeLevel = RiskLevel.SAFE,
                icon = Icons.Rounded.AdminPanelSettings,
                iconResId = R.drawable.img_icon_privacy,
                onClick = { onSelectSection(ToolSection.PERMISSIONS) },
                testTag = "tool_permissions",
            )
        }
        item {
            ToolRowCard(
                title = if (s.isArabic) "الحجر الصحي المشفّر والعزل" else "Encrypted Quarantine Vault",
                subtitle = if (s.isArabic) "إدارة الملفات المعزولة بـ AES-256-GCM والتطبيقات المجمّدة" else "Manage AES-256-GCM encrypted files and isolated apps",
                badge = if (quarantinedCount == 0) (if (s.isArabic) "فارغ" else "Empty") else "$quarantinedCount",
                badgeLevel = if (quarantinedCount == 0) RiskLevel.SAFE else RiskLevel.CRITICAL,
                icon = Icons.Rounded.Lock,
                iconResId = R.drawable.img_icon_storage,
                onClick = { onSelectSection(ToolSection.QUARANTINE) },
                testTag = "tool_quarantine",
            )
        }

        item {
            BehavioralEventsLogCard(
                events = behavioralEvents,
                isArabic = s.isArabic,
                onClearEvents = onClearBehavioralEvents,
            )
        }
    }
}

@Composable
private fun IntegrityWatchView(
    summary: IntegritySnapshotSummary,
    onBack: () -> Unit,
    onCaptureBaseline: () -> Unit,
    onRefresh: () -> Unit,
) {
    LazyColumn(
        modifier = Modifier.fillMaxSize().widthIn(max = 680.dp),
        contentPadding = PaddingValues(start = 16.dp, end = 16.dp, top = 8.dp, bottom = 24.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        item {
            SubScreenTopBar(
                title = "بصمة سلامة التطبيقات",
                onBack = onBack,
                trailing = {
                    IconButton(onClick = onRefresh) {
                        Icon(Icons.Rounded.Refresh, contentDescription = "إعادة المقارنة")
                    }
                },
            )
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
                        text = "ميزة حصرية لاكتشاف «توسع الصلاحيات الصامت»",
                        style = MaterialTheme.typography.titleSmall,
                        fontWeight = FontWeight.Bold,
                    )
                    Text(
                        text = "احفظ لقطة مرجعية لتطبيقاتك الآن، وسيكتشف ريمو تلقائياً أي تطبيق يضيف صلاحيات خطرة جديدة أو يغير مصدر تثبيته بعد التحديثات.",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                    if (summary.capturedAtMillis > 0L) {
                        Text(
                            text = "آخر لقطة مرجعية: ${formatArabicDateTime(summary.capturedAtMillis)} • (${summary.appCount} تطبيق)",
                            style = MaterialTheme.typography.labelMedium,
                            color = MaterialTheme.colorScheme.primary,
                        )
                    }
                    Button(
                        onClick = onCaptureBaseline,
                        modifier = Modifier.fillMaxWidth().height(48.dp).testTag("capture_baseline_button"),
                        shape = RoundedCornerShape(14.dp),
                    ) {
                        Icon(Icons.Rounded.Fingerprint, null, Modifier.size(18.dp))
                        Spacer(Modifier.size(6.dp))
                        Text(if (summary.capturedAtMillis > 0L) "تحديث البصمة المرجعية" else "إنشاء البصمة المرجعية الآن")
                    }
                }
            }
        }
        if (summary.capturedAtMillis > 0L && summary.alerts.isEmpty()) {
            item {
                Surface(
                    modifier = Modifier.fillMaxWidth(),
                    shape = RoundedCornerShape(16.dp),
                    color = statusContainerFor(RiskLevel.SAFE).copy(alpha = 0.5f),
                ) {
                    Text(
                        text = "ممتاز! لم يتغير مصدر التثبيت أو الصلاحيات الحساسة لأي تطبيق منذ آخر لقطة مرجعية.",
                        style = MaterialTheme.typography.bodySmall,
                        modifier = Modifier.padding(14.dp),
                    )
                }
            }
        } else {
            items(summary.alerts, key = { it.packageName }) { alert ->
                Surface(
                    modifier = Modifier.fillMaxWidth(),
                    shape = RoundedCornerShape(18.dp),
                    color = statusContainerFor(RiskLevel.WARNING).copy(alpha = 0.4f),
                    border = BorderStroke(1.dp, statusColorFor(RiskLevel.WARNING).copy(alpha = 0.4f)),
                ) {
                    Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Text(alert.appName, style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.Bold)
                            RiskBadge(level = RiskLevel.WARNING, customLabel = "تغيّر")
                        }
                        if (alert.addedPermissions.isNotEmpty()) {
                            Text(
                                text = "صلاحيات مضافة: ${alert.addedPermissions.joinToString("، ")}",
                                style = MaterialTheme.typography.bodySmall,
                            )
                        }
                        if (alert.installerChanged) {
                            Text(
                                text = "تغير مصدر التثبيت: ${alert.oldInstaller} → ${alert.newInstaller}",
                                style = MaterialTheme.typography.bodySmall,
                            )
                        }
                        if (alert.certChanged) {
                            Text(
                                text = "تحذير: تغيرت شهادة التوقيع الرقمي للتطبيق!",
                                style = MaterialTheme.typography.bodySmall,
                                color = statusColorFor(RiskLevel.CRITICAL),
                                fontWeight = FontWeight.Bold,
                            )
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun ClipboardGuardView(
    result: ClipboardAuditResult?,
    onBack: () -> Unit,
    onInspect: (String) -> Unit,
) {
    val context = LocalContext.current
    val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager
    var clearedNotice by remember { mutableStateOf(false) }

    LazyColumn(
        modifier = Modifier.fillMaxSize().widthIn(max = 680.dp),
        contentPadding = PaddingValues(start = 16.dp, end = 16.dp, top = 8.dp, bottom = 24.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        item {
            SubScreenTopBar(title = "حارس الحافظة الذكي", onBack = onBack)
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
                        text = "يفحص ريمو الحافظة فقط عند ضغطك على الزر — لا يقرأها أبداً في الخلفية — لاكتشاف روابط التصيد، عناوين المحافظ الرقمية، أرقام البطاقات ورموز OTP.",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                    Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                        Button(
                            onClick = {
                                clearedNotice = false
                                val text = cm?.primaryClip?.getItemAt(0)?.coerceToText(context)?.toString().orEmpty()
                                onInspect(text)
                            },
                            modifier = Modifier.weight(1f).height(48.dp).testTag("inspect_clipboard_button"),
                            shape = RoundedCornerShape(14.dp),
                        ) {
                            Icon(Icons.Rounded.ContentPasteSearch, null, Modifier.size(18.dp))
                            Spacer(Modifier.size(6.dp))
                            Text("فحص الحافظة")
                        }
                        OutlinedButton(
                            onClick = {
                                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                                    cm?.clearPrimaryClip()
                                } else {
                                    cm?.setPrimaryClip(ClipData.newPlainText("", ""))
                                }
                                clearedNotice = true
                            },
                            modifier = Modifier.weight(1f).height(48.dp),
                            shape = RoundedCornerShape(14.dp),
                        ) {
                            Icon(Icons.Rounded.DeleteSweep, null, Modifier.size(18.dp))
                            Spacer(Modifier.size(6.dp))
                            Text("مسح الحافظة")
                        }
                    }
                    if (clearedNotice) {
                        Text(
                            text = "تم مسح الحافظة بأمان.",
                            style = MaterialTheme.typography.labelMedium,
                            color = statusColorFor(RiskLevel.SAFE),
                        )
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
                    border = BorderStroke(1.dp, statusColorFor(result.riskLevel).copy(alpha = 0.4f)),
                ) {
                    Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Text("نتيجة الفحص", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.Bold)
                            RiskBadge(level = result.riskLevel)
                        }
                        Text(result.verdictAr, style = MaterialTheme.typography.bodyMedium)
                        result.findings.forEach { f ->
                            Surface(
                                color = MaterialTheme.colorScheme.surface.copy(alpha = 0.85f),
                                shape = RoundedCornerShape(12.dp),
                                modifier = Modifier.fillMaxWidth(),
                            ) {
                                Column(modifier = Modifier.padding(10.dp)) {
                                    Text(f.titleAr, style = MaterialTheme.typography.labelLarge, color = statusColorFor(f.severity), fontWeight = FontWeight.Bold)
                                    Text(f.detailAr, style = MaterialTheme.typography.bodySmall)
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
private fun ToolRowCard(
    title: String,
    subtitle: String,
    badge: String,
    badgeLevel: RiskLevel,
    icon: ImageVector,
    onClick: () -> Unit,
    testTag: String,
    @DrawableRes iconResId: Int? = null,
    featureEnabled: Boolean? = null,
    onEnableFeature: (() -> Unit)? = null,
    onDisableFeature: (() -> Unit)? = null,
    isArabic: Boolean = true,
) {
    Surface(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(20.dp))
            .clickable(onClick = onClick)
            .testTag(testTag),
        shape = RoundedCornerShape(20.dp),
        color = MaterialTheme.colorScheme.surface,
        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
        tonalElevation = 1.dp,
    ) {
        Column(
            modifier = Modifier.padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(14.dp),
            ) {
                if (iconResId != null) {
                    FeatureIconArt(
                        iconResId = iconResId,
                        contentDescription = title,
                        size = 50.dp,
                    )
                } else {
                    Box(
                        modifier = Modifier
                            .size(48.dp)
                            .background(MaterialTheme.colorScheme.primaryContainer, RoundedCornerShape(14.dp)),
                        contentAlignment = Alignment.Center,
                    ) {
                        Icon(icon, null, tint = MaterialTheme.colorScheme.primary, modifier = Modifier.size(24.dp))
                    }
                }
                Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                    Text(title, style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.Bold)
                    Text(subtitle, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                }
                RiskBadge(level = badgeLevel, customLabel = badge)
            }

            if (featureEnabled != null && onEnableFeature != null && onDisableFeature != null) {
                FeatureEnableDisableRow(
                    enabled = featureEnabled,
                    isArabic = isArabic,
                    testTagPrefix = testTag,
                    onEnable = onEnableFeature,
                    onDisable = onDisableFeature,
                )
            }
        }
    }
}

@Composable
private fun SubScreenTopBar(
    title: String,
    onBack: () -> Unit,
    trailing: @Composable (() -> Unit)? = null,
) {
    Row(
        modifier = Modifier.fillMaxWidth(),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.SpaceBetween,
    ) {
        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(4.dp)) {
            IconButton(onClick = onBack) {
                Icon(Icons.AutoMirrored.Rounded.ArrowBack, contentDescription = "رجوع")
            }
            Text(title, style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.Bold)
        }
        trailing?.invoke()
    }
}

@Composable
private fun DeviceAuditView(
    items: List<DeviceAuditItem>,
    onBack: () -> Unit,
    onRefresh: () -> Unit,
) {
    val context = LocalContext.current
    LazyColumn(
        modifier = Modifier.fillMaxSize().widthIn(max = 680.dp),
        contentPadding = PaddingValues(start = 16.dp, end = 16.dp, top = 8.dp, bottom = 24.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        item {
            SubScreenTopBar(
                title = "فحص إعدادات الجهاز",
                onBack = onBack,
                trailing = {
                    IconButton(onClick = onRefresh) {
                        Icon(Icons.Rounded.Refresh, contentDescription = "تحديث الفحص")
                    }
                },
            )
        }
        items(items, key = { it.id }) { item ->
            Surface(
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(18.dp),
                color = MaterialTheme.colorScheme.surface,
                border = BorderStroke(
                    1.dp,
                    if (item.riskLevel == RiskLevel.SAFE) MaterialTheme.colorScheme.outlineVariant
                    else statusColorFor(item.riskLevel).copy(alpha = 0.4f),
                ),
            ) {
                Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Text(item.titleAr, style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.Bold, modifier = Modifier.weight(1f))
                        RiskBadge(level = item.riskLevel, customLabel = item.statusTextAr)
                    }
                    Text(item.descriptionAr, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    if (item.actionLabelAr != null && item.settingsAction != null) {
                        OutlinedButton(
                            onClick = {
                                try {
                                    context.startActivity(Intent(item.settingsAction))
                                } catch (_: Exception) {
                                }
                            },
                            shape = RoundedCornerShape(12.dp),
                            modifier = Modifier.height(44.dp),
                        ) {
                            Text(item.actionLabelAr)
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun UrlCheckerView(
    result: UrlCheckResult?,
    isCheckingLive: Boolean,
    onBack: () -> Unit,
    onCheckUrl: (String) -> Unit,
) {
    val context = LocalContext.current
    var urlInput by remember { mutableStateOf("") }

    LazyColumn(
        modifier = Modifier.fillMaxSize().widthIn(max = 680.dp),
        contentPadding = PaddingValues(start = 16.dp, end = 16.dp, top = 8.dp, bottom = 24.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp),
    ) {
        item {
            SubScreenTopBar(title = "حارس التصفح والروابط", onBack = onBack)
        }
        item {
            Surface(
                shape = RoundedCornerShape(20.dp),
                color = MaterialTheme.colorScheme.primaryContainer.copy(alpha = 0.55f),
                modifier = Modifier.fillMaxWidth(),
            ) {
                Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    Text(
                        text = "حماية التصفح التلقائية من أي تطبيق",
                        style = MaterialTheme.typography.titleSmall,
                        fontWeight = FontWeight.Bold,
                    )
                    Text(
                        text = "يمكنك مشاركة أي رابط من واتساب أو الرسائل إلى «فحص الرابط — ريمو» أو تعيينه كخيار لفتح الروابط لفحصها قبل المتصفح.",
                        style = MaterialTheme.typography.bodySmall,
                    )
                    OutlinedButton(
                        onClick = {
                            try {
                                context.startActivity(Intent(Settings.ACTION_MANAGE_DEFAULT_APPS_SETTINGS))
                            } catch (_: Exception) {
                            }
                        },
                        shape = RoundedCornerShape(12.dp),
                    ) {
                        Text("إعدادات التطبيقات الافتراضية")
                    }
                }
            }
        }
        item {
            Surface(
                shape = RoundedCornerShape(20.dp),
                color = MaterialTheme.colorScheme.surface,
                border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
                modifier = Modifier.fillMaxWidth(),
            ) {
                Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
                    OutlinedTextField(
                        value = urlInput,
                        onValueChange = { urlInput = it },
                        modifier = Modifier.fillMaxWidth().testTag("url_checker_input"),
                        placeholder = { Text("https://example.com") },
                        singleLine = true,
                        shape = RoundedCornerShape(14.dp),
                    )
                    Button(
                        onClick = { onCheckUrl(urlInput) },
                        enabled = urlInput.isNotBlank(),
                        modifier = Modifier.fillMaxWidth().height(48.dp).testTag("url_checker_button"),
                        shape = RoundedCornerShape(14.dp),
                    ) {
                        Icon(Icons.Rounded.Search, null, Modifier.size(18.dp))
                        Spacer(Modifier.size(6.dp))
                        Text("تحليل الرابط الآن")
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
                    border = BorderStroke(1.dp, statusColorFor(result.riskLevel).copy(alpha = 0.4f)),
                ) {
                    Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Text(
                                text = "درجة الخطورة: ${result.riskScore}/100",
                                style = MaterialTheme.typography.titleMedium,
                                fontWeight = FontWeight.Bold,
                                color = statusColorFor(result.riskLevel),
                            )
                            RiskBadge(level = result.riskLevel, customLabel = result.confidence.labelAr)
                        }
                        Text(result.verdictAr, style = MaterialTheme.typography.bodyMedium)
                        if (isCheckingLive) {
                            Text(
                                text = "جارٍ التحقق الحي عبر Cloudflare DNS الأمني (1.1.1.2) وتتبع التحويلات وشهادة SSL...",
                                style = MaterialTheme.typography.labelSmall,
                                color = MaterialTheme.colorScheme.primary,
                            )
                        } else if (!result.dnsChecked || result.confidence == ScanConfidence.NOT_FULLY_SCANNED) {
                            Surface(
                                color = statusContainerFor(RiskLevel.WARNING).copy(alpha = 0.55f),
                                shape = RoundedCornerShape(10.dp),
                                modifier = Modifier.fillMaxWidth().testTag("url_offline_partial_notice"),
                            ) {
                                Text(
                                    text = "تنبيه: تعذر إتمام التحقق الحي عبر الشبكة أو DNS (قد تكون غير متصل) — النتيجة تعتمد على القواعد المحلية للرابط فقط ولا تعني سلامة الوجهة الفعلية.",
                                    style = MaterialTheme.typography.labelSmall,
                                    color = statusColorFor(RiskLevel.WARNING),
                                    modifier = Modifier.padding(10.dp),
                                )
                            }
                        }
                        if (result.host.isNotBlank()) {
                            Text("النطاق المكتشف: ${result.host}", style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
                        }
                        if (!result.resolvedIp.isNullOrBlank()) {
                            Text("عنوان الخادم (IP): ${result.resolvedIp}", style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                        }
                        if (!result.dnsSecurityVerdictAr.isNullOrBlank()) {
                            Text("فحص DNS الأمني: ${result.dnsSecurityVerdictAr}", style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.primary)
                        }
                        if (!result.tlsSummaryAr.isNullOrBlank()) {
                            Text(result.tlsSummaryAr, style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                        }
                        if (!result.finalRedirectUrl.isNullOrBlank()) {
                            Text("الوجهة النهائية: ${result.finalRedirectUrl}", style = MaterialTheme.typography.labelSmall, color = statusColorFor(RiskLevel.WARNING))
                        }
                        result.findings.forEach { f ->
                            Surface(
                                color = MaterialTheme.colorScheme.surface.copy(alpha = 0.85f),
                                shape = RoundedCornerShape(12.dp),
                                modifier = Modifier.fillMaxWidth(),
                            ) {
                                Column(modifier = Modifier.padding(10.dp)) {
                                    Text(f.titleAr, style = MaterialTheme.typography.labelLarge, fontWeight = FontWeight.Bold, color = statusColorFor(f.severity))
                                    Text(f.detailAr, style = MaterialTheme.typography.bodySmall)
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
private fun PermissionAuditorView(
    categories: List<PermissionCategoryAudit>,
    onBack: () -> Unit,
) {
    val context = LocalContext.current
    var expandedId by remember { mutableStateOf<String?>(null) }

    LazyColumn(
        modifier = Modifier.fillMaxSize().widthIn(max = 680.dp),
        contentPadding = PaddingValues(start = 16.dp, end = 16.dp, top = 8.dp, bottom = 24.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        item { SubScreenTopBar(title = "مدقق الصلاحيات الحساسة", onBack = onBack) }
        items(categories, key = { it.id }) { cat ->
            val expanded = expandedId == cat.id
            Surface(
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(18.dp))
                    .clickable { expandedId = if (expanded) null else cat.id },
                shape = RoundedCornerShape(18.dp),
                color = MaterialTheme.colorScheme.surface,
                border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
            ) {
                Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Text(cat.titleAr, style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.Bold)
                        RiskBadge(
                            level = if (cat.appsHoldingPermission.size > 6) RiskLevel.WARNING else RiskLevel.SAFE,
                            customLabel = "${cat.appsHoldingPermission.size} تطبيق",
                        )
                    }
                    if (expanded && cat.appsHoldingPermission.isNotEmpty()) {
                        cat.appsHoldingPermission.forEach { app ->
                            Row(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .clip(RoundedCornerShape(12.dp))
                                    .clickable {
                                        val i = Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS).apply {
                                            data = Uri.parse("package:${app.packageName}")
                                        }
                                        context.startActivity(i)
                                    }
                                    .padding(vertical = 6.dp, horizontal = 4.dp),
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(10.dp),
                            ) {
                                AppIconImage(drawable = app.icon, contentDescription = app.appName, size = 34.dp)
                                Text(app.appName, style = MaterialTheme.typography.bodyMedium, modifier = Modifier.weight(1f), maxLines = 1, overflow = TextOverflow.Ellipsis)
                                Text("إعدادات", style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.primary)
                            }
                        }
                    } else if (expanded) {
                        Text("لا توجد تطبيقات تطلب هذه الصلاحية حالياً.", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    }
                }
            }
        }
    }
}
