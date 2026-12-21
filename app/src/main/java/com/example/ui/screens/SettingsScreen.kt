package com.example.ui.screens

import android.Manifest
import android.content.ActivityNotFoundException
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.Build
import android.os.PowerManager
import android.provider.Settings
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.foundation.BorderStroke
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
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.AccountCircle
import androidx.compose.material.icons.rounded.AutoMode
import androidx.compose.material.icons.rounded.BatteryChargingFull
import androidx.compose.material.icons.rounded.CheckCircle
import androidx.compose.material.icons.rounded.CloudOff
import androidx.compose.material.icons.rounded.CloudSync
import androidx.compose.material.icons.rounded.DeleteOutline
import androidx.compose.material.icons.rounded.DeleteSweep
import androidx.compose.material.icons.rounded.ExpandLess
import androidx.compose.material.icons.rounded.ExpandMore
import androidx.compose.material.icons.rounded.InstallMobile
import androidx.compose.material.icons.rounded.Language
import androidx.compose.material.icons.rounded.LockClock
import androidx.compose.material.icons.rounded.Login
import androidx.compose.material.icons.rounded.Logout
import androidx.compose.material.icons.rounded.Notifications
import androidx.compose.material.icons.rounded.OpenInNew
import androidx.compose.material.icons.rounded.Palette
import androidx.compose.material.icons.rounded.PowerSettingsNew
import androidx.compose.material.icons.rounded.PrivacyTip
import androidx.compose.material.icons.rounded.Refresh
import androidx.compose.material.icons.rounded.Science
import androidx.compose.material.icons.rounded.SdStorage
import androidx.compose.material.icons.rounded.Storage
import androidx.compose.material.icons.rounded.WarningAmber
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.SegmentedButton
import androidx.compose.material3.SegmentedButtonDefaults
import androidx.compose.material3.SingleChoiceSegmentedButtonRow
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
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
import androidx.compose.ui.unit.dp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.lifecycle.compose.LocalLifecycleOwner
import com.example.R
import com.example.data.cloud.CloudScanReport
import com.example.data.cloud.CloudUiState
import com.example.data.cloud.UserSecurityProfile
import com.example.data.local.AppLanguage
import com.example.data.local.AutoScanInterval
import com.example.data.local.SecuritySettings
import com.example.data.local.ThemeMode
import com.example.security.engine.ThreatSignatureDatabase
import com.example.security.notification.ThreatAlertNotifier
import com.example.ui.auth.isFirebaseConfigured
import com.example.ui.components.FeatureEnableDisableRow
import com.example.ui.components.FeatureIconArt
import com.example.ui.components.formatArabicDateTime
import com.example.ui.i18n.tr

@Composable
fun SettingsScreen(
    settings: SecuritySettings,
    autoScanScheduled: Boolean,
    isOnline: Boolean,
    userDisplayName: String,
    userEmail: String,
    isOfflineLocalMode: Boolean,
    onRequestSignIn: () -> Unit,
    cloudProfileState: CloudUiState<UserSecurityProfile?>,
    cloudReportsState: CloudUiState<List<CloudScanReport>>,
    isCloudSyncing: Boolean,
    onSyncNow: () -> Unit,
    onDeleteCloudReport: (String) -> Unit,
    onSignOut: () -> Unit,
    onSetMasterProtection: (Boolean) -> Unit,
    onSetRealTimeInstallScan: (Boolean) -> Unit,
    onSetExternalStorageAlert: (Boolean) -> Unit,
    onSetAutoScanEnabled: (Boolean) -> Unit,
    onSetAutoScanInterval: (AutoScanInterval) -> Unit,
    onSetChargingOnly: (Boolean) -> Unit,
    onSetNotificationsEnabled: (Boolean) -> Unit,
    onSetManualFileScan: (Boolean) -> Unit,
    onSetPersistentFirewall: (Boolean) -> Unit,
    onSetDnsThreatGuard: (Boolean) -> Unit,
    onSetWebLinkProtection: (Boolean) -> Unit,
    onSetRansomwareCanary: (Boolean) -> Unit,
    onSetHomographDetector: (Boolean) -> Unit,
    onSetClipboardGuard: (Boolean) -> Unit,
    onSetIntegrityMonitor: (Boolean) -> Unit,
    onSetThemeMode: (ThemeMode) -> Unit,
    onSetLanguage: (AppLanguage) -> Unit,
    onRefreshSignatures: () -> Unit,
    onRunEicarTest: () -> Unit,
    onClearHistory: () -> Unit,
    modifier: Modifier = Modifier,
) {
    val s = tr()
    var showCategories by remember { mutableStateOf(false) }

    val notificationPermissionLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.RequestPermission(),
    ) { granted ->
        onSetNotificationsEnabled(granted)
    }

    Box(
        modifier = modifier.fillMaxSize(),
        contentAlignment = Alignment.TopCenter,
    ) {
        LazyColumn(
            modifier = Modifier
                .fillMaxSize()
                .widthIn(max = 680.dp),
            contentPadding = PaddingValues(start = 16.dp, end = 16.dp, top = 12.dp, bottom = 24.dp),
            verticalArrangement = Arrangement.spacedBy(14.dp),
        ) {
            item {
                Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                    Text(
                        text = s.settingsTitle,
                        style = MaterialTheme.typography.headlineSmall,
                        fontWeight = FontWeight.Bold,
                    )
                    Text(
                        text = s.settingsSubtitle,
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
            }

            // Firebase Account & Cloud Sync Card
            item {
                CloudAccountCard(
                    isArabic = s.isArabic,
                    isOnline = isOnline,
                    displayName = userDisplayName,
                    email = userEmail,
                    isOfflineLocalMode = isOfflineLocalMode,
                    onRequestSignIn = onRequestSignIn,
                    profileState = cloudProfileState,
                    reportsState = cloudReportsState,
                    isSyncing = isCloudSyncing,
                    onSyncNow = onSyncNow,
                    onDeleteReport = onDeleteCloudReport,
                    onSignOut = onSignOut,
                )
            }

            // Background & Lock-Screen Battery Optimization Card
            item {
                BackgroundPersistenceCard(isArabic = s.isArabic)
            }

            // Master Protection Control Card
            item {
                Surface(
                    modifier = Modifier.fillMaxWidth(),
                    shape = RoundedCornerShape(22.dp),
                    color = if (settings.masterProtectionEnabled) {
                        MaterialTheme.colorScheme.primaryContainer.copy(alpha = 0.65f)
                    } else {
                        MaterialTheme.colorScheme.errorContainer.copy(alpha = 0.65f)
                    },
                    border = BorderStroke(
                        1.dp,
                        if (settings.masterProtectionEnabled) {
                            MaterialTheme.colorScheme.primary.copy(alpha = 0.35f)
                        } else {
                            MaterialTheme.colorScheme.error.copy(alpha = 0.35f)
                        },
                    ),
                ) {
                    Column(
                        modifier = Modifier.padding(16.dp),
                        verticalArrangement = Arrangement.spacedBy(12.dp),
                    ) {
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(12.dp),
                        ) {
                            FeatureIconArt(
                                iconResId = R.drawable.img_icon_scan,
                                contentDescription = s.masterProtection,
                                size = 48.dp,
                            )
                            Column(modifier = Modifier.weight(1f)) {
                                Text(
                                    text = s.masterProtection,
                                    style = MaterialTheme.typography.titleMedium,
                                    fontWeight = FontWeight.Bold,
                                )
                                Text(
                                    text = s.masterProtectionDesc,
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                )
                            }
                        }
                        FeatureEnableDisableRow(
                            enabled = settings.masterProtectionEnabled,
                            isArabic = s.isArabic,
                            testTagPrefix = "settings_master_protection",
                            onEnable = { onSetMasterProtection(true) },
                            onDisable = { onSetMasterProtection(false) },
                        )
                    }
                }
            }

            // Individual Feature Controls (Separate Enable / Disable Buttons)
            item {
                Surface(
                    modifier = Modifier.fillMaxWidth(),
                    shape = RoundedCornerShape(22.dp),
                    color = MaterialTheme.colorScheme.surface,
                    border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
                ) {
                    Column(
                        modifier = Modifier.padding(16.dp),
                        verticalArrangement = Arrangement.spacedBy(16.dp),
                    ) {
                        Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
                            Text(
                                text = if (s.isArabic) "التحكم الفردي بكل ميزة" else "Individual Feature Controls",
                                style = MaterialTheme.typography.titleMedium,
                                fontWeight = FontWeight.Bold,
                            )
                            Text(
                                text = if (s.isArabic) "زر تفعيل وزر إيقاف مستقل لكل ميزة حماية داخل التطبيق." else "Dedicated Enable and Disable buttons for every protection feature.",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                        }

                        FeatureControlItem(
                            iconResId = R.drawable.img_icon_scan,
                            title = s.realTimeInstallScan,
                            subtitle = s.realTimeInstallScanDesc,
                            enabled = settings.realTimeInstallScanEnabled,
                            parentEnabled = settings.masterProtectionEnabled,
                            isArabic = s.isArabic,
                            testTagPrefix = "settings_install_scan",
                            onEnable = { onSetRealTimeInstallScan(true) },
                            onDisable = { onSetRealTimeInstallScan(false) },
                        )
                        HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)

                        FeatureControlItem(
                            iconResId = R.drawable.img_icon_storage,
                            title = if (s.isArabic) "الفحص اليدوي للملفات والمجلدات (SD)" else "Manual File & SD Scanner",
                            subtitle = if (s.isArabic) "اختيار أي ملف أو مجلد وفحصه وحذف الفيروسات نهائياً" else "Pick any file or folder to scan and delete malware",
                            enabled = settings.manualFileScanEnabled,
                            parentEnabled = settings.masterProtectionEnabled,
                            isArabic = s.isArabic,
                            testTagPrefix = "settings_manual_file_scan",
                            onEnable = { onSetManualFileScan(true) },
                            onDisable = { onSetManualFileScan(false) },
                        )
                        HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)

                        FeatureControlItem(
                            iconResId = R.drawable.img_icon_storage,
                            title = s.externalStorageAlert,
                            subtitle = s.externalStorageAlertDesc,
                            enabled = settings.externalStorageAlertEnabled,
                            parentEnabled = settings.masterProtectionEnabled,
                            isArabic = s.isArabic,
                            testTagPrefix = "settings_sd_alert",
                            onEnable = { onSetExternalStorageAlert(true) },
                            onDisable = { onSetExternalStorageAlert(false) },
                        )
                        HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)

                        FeatureControlItem(
                            iconResId = R.drawable.img_icon_scan,
                            title = s.autoScanTitle,
                            subtitle = if (settings.masterProtectionEnabled && settings.autoScanEnabled && autoScanScheduled) {
                                if (s.isArabic) "مجدول عبر النظام (${settings.autoScanInterval.labelAr})"
                                else "Scheduled (${settings.autoScanInterval.labelEn})"
                            } else if (settings.autoScanEnabled) {
                                if (s.isArabic) "مفعّل" else "Enabled"
                            } else {
                                if (s.isArabic) "متوقف" else "Disabled"
                            },
                            enabled = settings.autoScanEnabled,
                            parentEnabled = settings.masterProtectionEnabled,
                            isArabic = s.isArabic,
                            testTagPrefix = "settings_autoscan",
                            onEnable = { onSetAutoScanEnabled(true) },
                            onDisable = { onSetAutoScanEnabled(false) },
                        )

                        if (settings.autoScanEnabled && settings.masterProtectionEnabled) {
                            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                AutoScanInterval.entries.forEach { interval ->
                                    FilterChip(
                                        selected = settings.autoScanInterval == interval,
                                        onClick = { onSetAutoScanInterval(interval) },
                                        label = {
                                            Text(
                                                if (s.isArabic) interval.labelAr else interval.labelEn,
                                                style = MaterialTheme.typography.labelMedium,
                                            )
                                        },
                                    )
                                }
                            }
                            SettingsSwitchRow(
                                icon = Icons.Rounded.BatteryChargingFull,
                                title = if (s.isArabic) "أثناء الشحن فقط" else "Charging only",
                                subtitle = if (s.isArabic) "تنفيذ الفحص عند توصيل الشاحن لتوفير البطارية" else "Run scheduled scans only while charging",
                                checked = settings.scanOnlyWhileCharging,
                                onCheckedChange = onSetChargingOnly,
                                testTag = "settings_charging_switch",
                            )
                        }

                        HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)

                        FeatureControlItem(
                            iconResId = R.drawable.img_icon_firewall,
                            title = if (s.isArabic) "جدار الحماية الدائم (VPN)" else "Persistent VPN Firewall",
                            subtitle = if (s.isArabic) "حجب التطبيقات المحظورة وإعادة التشغيل التلقائي بالخلفية" else "Block selected apps persistently in background",
                            enabled = settings.persistentFirewallEnabled,
                            parentEnabled = settings.masterProtectionEnabled,
                            isArabic = s.isArabic,
                            testTagPrefix = "settings_persistent_firewall",
                            onEnable = { onSetPersistentFirewall(true) },
                            onDisable = { onSetPersistentFirewall(false) },
                        )
                        HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)

                        FeatureControlItem(
                            iconResId = R.drawable.img_icon_firewall,
                            title = if (s.isArabic) "درع DNS لحجب النطاقات الخبيثة" else "DNS Threat Guard",
                            subtitle = if (s.isArabic) "منع مواقع التصيد والتعدين والبرمجيات الخبيثة على مستوى الشبكة" else "Block phishing & malware domains system-wide",
                            enabled = settings.dnsThreatGuardEnabled,
                            parentEnabled = settings.masterProtectionEnabled,
                            isArabic = s.isArabic,
                            testTagPrefix = "settings_dns_guard",
                            onEnable = { onSetDnsThreatGuard(true) },
                            onDisable = { onSetDnsThreatGuard(false) },
                        )
                        HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)

                        FeatureControlItem(
                            iconResId = R.drawable.img_icon_web,
                            title = if (s.isArabic) "حماية التصفح وفحص الروابط" else "Web Link Protection",
                            subtitle = if (s.isArabic) "فحص الروابط قبل فتحها في المتصفح للتأكد من سلامتها" else "Inspect web links before opening in browser",
                            enabled = settings.webLinkProtectionEnabled,
                            parentEnabled = settings.masterProtectionEnabled,
                            isArabic = s.isArabic,
                            testTagPrefix = "settings_web_link",
                            onEnable = { onSetWebLinkProtection(true) },
                            onDisable = { onSetWebLinkProtection(false) },
                        )
                        HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)

                        FeatureControlItem(
                            iconResId = R.drawable.img_icon_canary,
                            title = if (s.isArabic) "مصائد الفدية الذكية (Canary)" else "Ransomware Canary Traps",
                            subtitle = if (s.isArabic) "نشر ملفات فخية لكشف أي تشفير فدية فور حدوثه" else "Deploy decoy files to detect ransomware tampering",
                            enabled = settings.ransomwareCanaryEnabled,
                            parentEnabled = settings.masterProtectionEnabled,
                            isArabic = s.isArabic,
                            testTagPrefix = "settings_canary",
                            onEnable = { onSetRansomwareCanary(true) },
                            onDisable = { onSetRansomwareCanary(false) },
                        )
                        HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)

                        FeatureControlItem(
                            iconResId = R.drawable.img_icon_web,
                            title = if (s.isArabic) "كاشف انتحال الروابط والأحرف" else "Homograph Link Detector",
                            subtitle = if (s.isArabic) "كشف نطاقات Punycode وتقليد العلامات التجارية" else "Catch Punycode & lookalike phishing domains",
                            enabled = settings.homographDetectorEnabled,
                            parentEnabled = settings.masterProtectionEnabled,
                            isArabic = s.isArabic,
                            testTagPrefix = "settings_homograph",
                            onEnable = { onSetHomographDetector(true) },
                            onDisable = { onSetHomographDetector(false) },
                        )
                        HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)

                        FeatureControlItem(
                            iconResId = R.drawable.img_icon_privacy,
                            title = if (s.isArabic) "فاحص الحافظة الذكي" else "Clipboard Threat Guard",
                            subtitle = if (s.isArabic) "تحليل الروابط والنصوص المنسوخة لكشف محاولات الاحتيال" else "Scan copied text & links for scams and phishing",
                            enabled = settings.clipboardGuardEnabled,
                            parentEnabled = settings.masterProtectionEnabled,
                            isArabic = s.isArabic,
                            testTagPrefix = "settings_clipboard",
                            onEnable = { onSetClipboardGuard(true) },
                            onDisable = { onSetClipboardGuard(false) },
                        )
                        HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)

                        FeatureControlItem(
                            iconResId = R.drawable.img_icon_privacy,
                            title = if (s.isArabic) "مراقبة بصمة التطبيقات وسلامتها" else "App Integrity Monitor",
                            subtitle = if (s.isArabic) "اكتشاف أي تعديل أو إعادة توقيع غير مصرح به للتطبيقات" else "Detect unauthorized app tampering or re-signing",
                            enabled = settings.integrityMonitorEnabled,
                            parentEnabled = settings.masterProtectionEnabled,
                            isArabic = s.isArabic,
                            testTagPrefix = "settings_integrity",
                            onEnable = { onSetIntegrityMonitor(true) },
                            onDisable = { onSetIntegrityMonitor(false) },
                        )
                        HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)

                        FeatureControlItem(
                            iconResId = R.drawable.img_icon_scan,
                            title = if (s.isArabic) "إشعارات الخلفية وقفل الشاشة" else "Background & Lock-Screen Alerts",
                            subtitle = if (s.isArabic) "تنبيه فوري عالي الأولوية عند رصد أي فيروس أو تهديد" else "High-priority alerts on lock screen for malware",
                            enabled = settings.notificationsEnabled,
                            parentEnabled = true,
                            isArabic = s.isArabic,
                            testTagPrefix = "settings_notifications",
                            onEnable = {
                                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                                    notificationPermissionLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
                                } else {
                                    onSetNotificationsEnabled(true)
                                }
                            },
                            onDisable = { onSetNotificationsEnabled(false) },
                        )
                    }
                }
            }

            // Language Switcher Card
            item {
                Surface(
                    modifier = Modifier.fillMaxWidth(),
                    shape = RoundedCornerShape(22.dp),
                    color = MaterialTheme.colorScheme.surface,
                    border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
                ) {
                    Column(
                        modifier = Modifier.padding(16.dp),
                        verticalArrangement = Arrangement.spacedBy(12.dp),
                    ) {
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(10.dp),
                        ) {
                            Icon(Icons.Rounded.Language, null, tint = MaterialTheme.colorScheme.primary)
                            Text(s.languageTitle, style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.Bold)
                        }
                        SingleChoiceSegmentedButtonRow(modifier = Modifier.fillMaxWidth()) {
                            AppLanguage.entries.forEachIndexed { idx, lang ->
                                SegmentedButton(
                                    selected = settings.appLanguage == lang,
                                    onClick = { onSetLanguage(lang) },
                                    shape = SegmentedButtonDefaults.itemShape(idx, AppLanguage.entries.size),
                                    modifier = Modifier.testTag("settings_lang_${lang.code}"),
                                ) {
                                    Text(if (lang == AppLanguage.AR) "العربية" else "English")
                                }
                            }
                        }
                    }
                }
            }

            // Theme Card
            item {
                Surface(
                    modifier = Modifier.fillMaxWidth(),
                    shape = RoundedCornerShape(22.dp),
                    color = MaterialTheme.colorScheme.surface,
                    border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
                ) {
                    Column(
                        modifier = Modifier.padding(16.dp),
                        verticalArrangement = Arrangement.spacedBy(12.dp),
                    ) {
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(10.dp),
                        ) {
                            Icon(Icons.Rounded.Palette, null, tint = MaterialTheme.colorScheme.primary)
                            Text(s.themeTitle, style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.Bold)
                        }
                        SingleChoiceSegmentedButtonRow(modifier = Modifier.fillMaxWidth()) {
                            val options = listOf(
                                ThemeMode.SYSTEM to s.themeSystem,
                                ThemeMode.LIGHT to s.themeLight,
                                ThemeMode.DARK to s.themeDark,
                            )
                            options.forEachIndexed { idx, (mode, label) ->
                                SegmentedButton(
                                    selected = settings.themeMode == mode,
                                    onClick = { onSetThemeMode(mode) },
                                    shape = SegmentedButtonDefaults.itemShape(idx, options.size),
                                ) {
                                    Text(label, style = MaterialTheme.typography.labelMedium)
                                }
                            }
                        }
                    }
                }
            }

            // Expanded Malware Categories & Signature Database Card
            item {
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
                                Text(s.malwareDbTitle, style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.Bold)
                            }
                            Icon(
                                if (showCategories) Icons.Rounded.ExpandLess else Icons.Rounded.ExpandMore,
                                contentDescription = "عرض الفئات",
                            )
                        }
                        Text(
                            text = "الإصدار: ${ThreatSignatureDatabase.DB_VERSION} • ${ThreatSignatureDatabase.totalRulesCount()} قاعدة كشف نشطة",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                        if (settings.lastDbUpdateMillis > 0L) {
                            Text(
                                text = "آخر تحقق من القواعد: ${formatArabicDateTime(settings.lastDbUpdateMillis)}",
                                style = MaterialTheme.typography.labelSmall,
                                color = MaterialTheme.colorScheme.primary,
                            )
                        }

                        AnimatedVisibility(visible = showCategories) {
                            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                                ThreatSignatureDatabase.malwareCategories.forEach { cat ->
                                    Surface(
                                        color = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.6f),
                                        shape = RoundedCornerShape(12.dp),
                                        modifier = Modifier.fillMaxWidth(),
                                    ) {
                                        Column(modifier = Modifier.padding(10.dp)) {
                                            Text(
                                                text = if (s.isArabic) "${cat.nameAr} • ${cat.rulesCount} قاعدة" else "${cat.nameEn} • ${cat.rulesCount} rules",
                                                style = MaterialTheme.typography.labelLarge,
                                                fontWeight = FontWeight.Bold,
                                            )
                                            Text(
                                                text = cat.descriptionAr,
                                                style = MaterialTheme.typography.bodySmall,
                                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                                            )
                                        }
                                    }
                                }
                            }
                        }

                        Spacer(modifier = Modifier.height(2.dp))
                        Button(
                            onClick = onRefreshSignatures,
                            modifier = Modifier.fillMaxWidth().height(46.dp),
                            shape = RoundedCornerShape(12.dp),
                        ) {
                            Icon(Icons.Rounded.Refresh, null, Modifier.size(18.dp))
                            Spacer(Modifier.size(6.dp))
                            Text(s.updateSignatures)
                        }
                        Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                            OutlinedButton(
                                onClick = onRunEicarTest,
                                modifier = Modifier.weight(1f).height(46.dp),
                                shape = RoundedCornerShape(12.dp),
                            ) {
                                Icon(Icons.Rounded.Science, null, Modifier.size(18.dp))
                                Spacer(Modifier.size(6.dp))
                                Text(if (s.isArabic) "اختبار المحرك" else "Self-Test")
                            }
                            OutlinedButton(
                                onClick = onClearHistory,
                                modifier = Modifier.weight(1f).height(46.dp),
                                shape = RoundedCornerShape(12.dp),
                            ) {
                                Icon(Icons.Rounded.DeleteSweep, null, Modifier.size(18.dp))
                                Spacer(Modifier.size(6.dp))
                                Text(if (s.isArabic) "مسح السجل" else "Clear Logs")
                            }
                        }
                    }
                }
            }

            // Local Privacy & Android Platform Transparency Card
            item {
                Surface(
                    modifier = Modifier.fillMaxWidth(),
                    shape = RoundedCornerShape(22.dp),
                    color = MaterialTheme.colorScheme.primaryContainer.copy(alpha = 0.55f),
                ) {
                    Row(
                        modifier = Modifier.padding(16.dp),
                        verticalAlignment = Alignment.Top,
                        horizontalArrangement = Arrangement.spacedBy(12.dp),
                    ) {
                        Icon(
                            imageVector = Icons.Rounded.PrivacyTip,
                            contentDescription = null,
                            tint = MaterialTheme.colorScheme.primary,
                            modifier = Modifier.size(24.dp),
                        )
                        Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                            Text(
                                text = if (s.isArabic) "شفافية الحماية والخصوصية في أندرويد" else "Privacy & Android Platform Note",
                                style = MaterialTheme.typography.titleSmall,
                                fontWeight = FontWeight.Bold,
                            )
                            Text(
                                text = if (s.isArabic) {
                                    "يعمل ريمو انتيفيروس محلياً بالكامل داخل جهازك دون إرسال ملفاتك إلى أي خادم خارجي. على أنظمة أندرويد الحديثة، يتم فحص التطبيقات الجديدة فور تثبيتها مع إشعار إلغاء تثبيت مباشر، وتُفحص الذاكرة الخارجية والمجلدات بأمان عبر منتقي النظام الرسمي (SAF) دون طلب صلاحيات تخزين واسعة. كما يمكنك تفعيل «VPN الدائم» من إعدادات النظام لإبقاء جدار الحماية متصلاً دوماً."
                                } else {
                                    "Remo Antivirus runs fully on-device without uploading your files. On modern Android, newly installed apps are scanned immediately with a direct Uninstall notification action, and folders/SD cards are scanned safely via Android SAF without broad storage permissions."
                                },
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onPrimaryContainer,
                            )
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun FeatureControlItem(
    @androidx.annotation.DrawableRes iconResId: Int,
    title: String,
    subtitle: String,
    enabled: Boolean,
    parentEnabled: Boolean,
    isArabic: Boolean,
    testTagPrefix: String,
    onEnable: () -> Unit,
    onDisable: () -> Unit,
) {
    Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            FeatureIconArt(
                iconResId = iconResId,
                contentDescription = title,
                size = 44.dp,
            )
            Column(modifier = Modifier.weight(1f)) {
                Text(
                    text = title,
                    style = MaterialTheme.typography.titleSmall,
                    fontWeight = FontWeight.Bold,
                )
                Text(
                    text = subtitle,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
        }
        FeatureEnableDisableRow(
            enabled = enabled,
            isArabic = isArabic,
            parentEnabled = parentEnabled,
            testTagPrefix = testTagPrefix,
            onEnable = onEnable,
            onDisable = onDisable,
        )
    }
}

@Composable
private fun SettingsSwitchRow(
    icon: ImageVector,
    title: String,
    subtitle: String,
    checked: Boolean,
    enabled: Boolean = true,
    onCheckedChange: (Boolean) -> Unit,
    testTag: String,
) {
    Row(
        modifier = Modifier.fillMaxWidth(),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        Icon(
            imageVector = icon,
            contentDescription = null,
            tint = if (enabled) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.onSurfaceVariant,
            modifier = Modifier.size(24.dp),
        )
        Column(modifier = Modifier.weight(1f)) {
            Text(
                text = title,
                style = MaterialTheme.typography.titleSmall,
                fontWeight = FontWeight.Bold,
            )
            Text(
                text = subtitle,
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
        Switch(
            checked = checked,
            enabled = enabled,
            onCheckedChange = onCheckedChange,
            modifier = Modifier.testTag(testTag),
        )
    }
}

@Composable
private fun BackgroundPersistenceCard(isArabic: Boolean) {
    val context = LocalContext.current
    val lifecycleOwner = LocalLifecycleOwner.current

    fun checkIgnoringBatteryOptimizations(): Boolean {
        val pm = context.getSystemService(Context.POWER_SERVICE) as? PowerManager ?: return false
        return pm.isIgnoringBatteryOptimizations(context.packageName)
    }

    var isUnrestricted by remember(context) { mutableStateOf(checkIgnoringBatteryOptimizations()) }
    var notifReady by remember(context) { mutableStateOf(ThreatAlertNotifier.areNotificationsEnabled(context)) }

    DisposableEffect(lifecycleOwner, context) {
        val observer = LifecycleEventObserver { _, event ->
            if (event == Lifecycle.Event.ON_RESUME) {
                isUnrestricted = checkIgnoringBatteryOptimizations()
                notifReady = ThreatAlertNotifier.areNotificationsEnabled(context)
            }
        }
        lifecycleOwner.lifecycle.addObserver(observer)
        onDispose { lifecycleOwner.lifecycle.removeObserver(observer) }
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
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(10.dp),
            ) {
                Icon(
                    imageVector = Icons.Rounded.LockClock,
                    contentDescription = null,
                    tint = MaterialTheme.colorScheme.primary,
                    modifier = Modifier.size(24.dp),
                )
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = if (isArabic) "التشغيل بالخلفية وقفل الشاشة" else "Background & Lock-Screen Protection",
                        style = MaterialTheme.typography.titleSmall,
                        fontWeight = FontWeight.Bold,
                    )
                    Text(
                        text = if (isArabic) {
                            "استثناء التطبيق من تحسين البطارية وتفعيل إشعارات التهديدات يضمن تنبيهك فوراً عند اكتشاف أي فيروس أو برنامج خبيث."
                        } else {
                            "Unrestricted battery and high-priority threat notifications ensure instant malware alerts even when locked."
                        },
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
            }

            Surface(
                shape = RoundedCornerShape(12.dp),
                color = if (notifReady) {
                    MaterialTheme.colorScheme.primaryContainer.copy(alpha = 0.55f)
                } else {
                    MaterialTheme.colorScheme.errorContainer.copy(alpha = 0.45f)
                },
                modifier = Modifier.fillMaxWidth(),
            ) {
                Row(
                    modifier = Modifier.padding(horizontal = 12.dp, vertical = 10.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    Icon(
                        imageVector = if (notifReady) Icons.Rounded.CheckCircle else Icons.Rounded.WarningAmber,
                        contentDescription = null,
                        tint = if (notifReady) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.error,
                        modifier = Modifier.size(20.dp),
                    )
                    Text(
                        text = if (notifReady) {
                            if (isArabic) "إشعارات الخلفية وقفل الشاشة للتهديدات مفعّلة" else "Lock-screen threat alerts enabled"
                        } else {
                            if (isArabic) "إذن الإشعارات متوقف — لن تظهر تنبيهات الفيروسات!" else "Notifications disabled — threat alerts blocked!"
                        },
                        style = MaterialTheme.typography.labelMedium,
                        fontWeight = FontWeight.Bold,
                        color = if (notifReady) MaterialTheme.colorScheme.onPrimaryContainer else MaterialTheme.colorScheme.onErrorContainer,
                    )
                }
            }

            Surface(
                shape = RoundedCornerShape(12.dp),
                color = if (isUnrestricted) {
                    MaterialTheme.colorScheme.primaryContainer.copy(alpha = 0.55f)
                } else {
                    MaterialTheme.colorScheme.errorContainer.copy(alpha = 0.45f)
                },
                modifier = Modifier.fillMaxWidth(),
            ) {
                Row(
                    modifier = Modifier.padding(horizontal = 12.dp, vertical = 10.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    Icon(
                        imageVector = if (isUnrestricted) Icons.Rounded.CheckCircle else Icons.Rounded.WarningAmber,
                        contentDescription = null,
                        tint = if (isUnrestricted) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.error,
                        modifier = Modifier.size(20.dp),
                    )
                    Text(
                        text = if (isUnrestricted) {
                            if (isArabic) "التشغيل بالخلفية غير مقيّد (مستمر)" else "Unrestricted background operation active"
                        } else {
                            if (isArabic) "قيود البطارية قد تؤثر على العمل أثناء قفل الشاشة" else "Battery optimization may restrict lock-screen scans"
                        },
                        style = MaterialTheme.typography.labelMedium,
                        fontWeight = FontWeight.Bold,
                        color = if (isUnrestricted) MaterialTheme.colorScheme.onPrimaryContainer else MaterialTheme.colorScheme.onErrorContainer,
                    )
                }
            }

            OutlinedButton(
                onClick = {
                    val intent = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                        Intent(Settings.ACTION_APP_NOTIFICATION_SETTINGS).apply {
                            putExtra(Settings.EXTRA_APP_PACKAGE, context.packageName)
                            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                        }
                    } else {
                        Intent(
                            Settings.ACTION_APPLICATION_DETAILS_SETTINGS,
                            Uri.parse("package:${context.packageName}"),
                        ).apply {
                            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                        }
                    }
                    try {
                        context.startActivity(intent)
                    } catch (_: ActivityNotFoundException) {
                    }
                },
                modifier = Modifier
                    .fillMaxWidth()
                    .height(48.dp)
                    .testTag("settings_lockscreen_notifications_button"),
                shape = RoundedCornerShape(12.dp),
            ) {
                Icon(Icons.Rounded.Notifications, contentDescription = null, modifier = Modifier.size(18.dp))
                Spacer(Modifier.size(6.dp))
                Text(
                    if (isArabic) "إعدادات إشعارات الخلفية وشاشة القفل" else "Lock-Screen Notification Settings",
                )
            }

            OutlinedButton(
                onClick = {
                    val intent = Intent(Settings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS).apply {
                        addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                    }
                    try {
                        context.startActivity(intent)
                    } catch (_: ActivityNotFoundException) {
                        try {
                            context.startActivity(
                                Intent(Settings.ACTION_SETTINGS).apply {
                                    addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                                },
                            )
                        } catch (_: ActivityNotFoundException) {
                        }
                    }
                },
                modifier = Modifier
                    .fillMaxWidth()
                    .height(48.dp)
                    .testTag("settings_battery_optimization_button"),
                shape = RoundedCornerShape(12.dp),
            ) {
                Icon(Icons.Rounded.OpenInNew, contentDescription = null, modifier = Modifier.size(18.dp))
                Spacer(Modifier.size(6.dp))
                Text(
                    if (isArabic) "إعدادات البطارية والعمل بالخلفية" else "Battery Optimization Settings",
                )
            }
        }
    }
}

@Composable
private fun CloudAccountCard(
    isArabic: Boolean,
    isOnline: Boolean,
    displayName: String,
    email: String,
    isOfflineLocalMode: Boolean,
    onRequestSignIn: () -> Unit,
    profileState: CloudUiState<UserSecurityProfile?>,
    reportsState: CloudUiState<List<CloudScanReport>>,
    isSyncing: Boolean,
    onSyncNow: () -> Unit,
    onDeleteReport: (String) -> Unit,
    onSignOut: () -> Unit,
) {
    var showReports by remember { mutableStateOf(false) }
    val context = LocalContext.current
    val firebaseReady = remember(context) { isFirebaseConfigured(context) }

    Surface(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(22.dp),
        color = MaterialTheme.colorScheme.surface,
        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
    ) {
        Column(
            modifier = Modifier.padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(12.dp),
            ) {
                Icon(
                    imageVector = if (isOfflineLocalMode) Icons.Rounded.CloudOff else Icons.Rounded.AccountCircle,
                    contentDescription = null,
                    tint = MaterialTheme.colorScheme.primary,
                    modifier = Modifier.size(38.dp),
                )
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = displayName,
                        style = MaterialTheme.typography.titleSmall,
                        fontWeight = FontWeight.Bold,
                    )
                    if (isOfflineLocalMode) {
                        Text(
                            text = if (isArabic) {
                                "الحماية المحلية والفحص وجدار الحماية تعمل كاملة دون إنترنت."
                            } else {
                                "On-device scanning, file deletion & firewall work fully offline."
                            },
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    } else if (email.isNotBlank()) {
                        Text(
                            text = email,
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                }
            }

            if (isOfflineLocalMode) {
                Text(
                    text = when {
                        !firebaseReady -> if (isArabic) {
                            "إعداد السحابة (google-services.json) غير متوفر في هذه النسخة — وضع الحماية المحلية يعمل بالكامل دون اتصال."
                        } else {
                            "Firebase cloud config (google-services.json) is not present in this build — local protection works completely offline."
                        }
                        isOnline -> if (isArabic) {
                            "الإنترنت متاح الآن — يمكنك تسجيل الدخول لمزامنة تقاريرك سحابياً."
                        } else {
                            "Internet available — sign in to sync your reports."
                        }
                        else -> if (isArabic) {
                            "وضع عدم الاتصال نشط — جميع ميزات الفحص والحذف والجدار الناري تعمل بكفاءة كاملة."
                        } else {
                            "Offline mode active — all scanning, deletion & firewall features are ready."
                        }
                    },
                    style = MaterialTheme.typography.bodySmall,
                    color = if (firebaseReady) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.error,
                )
                Button(
                    onClick = onRequestSignIn,
                    enabled = isOnline && firebaseReady,
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(48.dp)
                        .testTag("settings_offline_sign_in_button"),
                    shape = RoundedCornerShape(12.dp),
                ) {
                    Icon(Icons.Rounded.Login, contentDescription = null, modifier = Modifier.size(18.dp))
                    Spacer(Modifier.size(6.dp))
                    Text(
                        when {
                            !firebaseReady -> if (isArabic) "السحابة غير مهيأة في هذه النسخة" else "Cloud Not Configured"
                            isOnline -> if (isArabic) "تسجيل الدخول لتفعيل المزامنة" else "Sign In for Cloud Sync"
                            else -> if (isArabic) "المزامنة متاحة عند الاتصال بالإنترنت" else "Sync Available When Online"
                        },
                    )
                }
                return@Column
            }

            if (!isOnline) {
                Text(
                    text = if (isArabic) {
                        "لا يوجد اتصال بالإنترنت حالياً — جميع ميزات الحماية تعمل محلياً وستُزامَن التغييرات فور عودة الاتصال."
                    } else {
                        "Currently offline — all local security features work normally and cloud changes sync when back online."
                    },
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.primary,
                )
            }

            when (profileState) {
                is CloudUiState.Loading -> {
                    Text(
                        text = if (isArabic) "جارٍ الاتصال بالسحابة..." else "Connecting to cloud...",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
                is CloudUiState.Error -> {
                    Text(
                        text = profileState.message,
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.error,
                    )
                }
                is CloudUiState.Success -> {
                    val profile = profileState.data
                    val info = if (profile != null) {
                        val updatedMillis = profile.updatedAt?.toDate()?.time ?: 0L
                        val dateText = if (updatedMillis > 0L) formatArabicDateTime(updatedMillis) else ""
                        if (isArabic) {
                            "آخر درجة أمان محفوظة: ${profile.lastSecurityScore}% • التقارير: ${profile.totalSyncedScans}" +
                                if (dateText.isNotEmpty()) " • $dateText" else ""
                        } else {
                            "Last saved score: ${profile.lastSecurityScore}% • Reports: ${profile.totalSyncedScans}" +
                                if (dateText.isNotEmpty()) " • $dateText" else ""
                        }
                    } else {
                        if (isArabic) "لم تتم مزامنة بياناتك السحابية بعد." else "No cloud backup synced yet."
                    }
                    Text(
                        text = info,
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
            }

            Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                Button(
                    onClick = onSyncNow,
                    enabled = !isSyncing,
                    modifier = Modifier
                        .weight(1f)
                        .height(48.dp)
                        .testTag("settings_cloud_sync_button"),
                    shape = RoundedCornerShape(12.dp),
                ) {
                    if (isSyncing) {
                        CircularProgressIndicator(
                            modifier = Modifier.size(18.dp),
                            color = MaterialTheme.colorScheme.onPrimary,
                            strokeWidth = 2.dp,
                        )
                    } else {
                        Icon(Icons.Rounded.CloudSync, null, Modifier.size(18.dp))
                    }
                    Spacer(Modifier.size(6.dp))
                    Text(if (isArabic) "مزامنة الآن" else "Sync Now")
                }
                OutlinedButton(
                    onClick = onSignOut,
                    modifier = Modifier
                        .weight(1f)
                        .height(48.dp)
                        .testTag("settings_sign_out_button"),
                    shape = RoundedCornerShape(12.dp),
                ) {
                    Icon(Icons.Rounded.Logout, null, Modifier.size(18.dp))
                    Spacer(Modifier.size(6.dp))
                    Text(if (isArabic) "تسجيل الخروج" else "Sign Out")
                }
            }

            val reports = (reportsState as? CloudUiState.Success)?.data.orEmpty()
            if (reports.isNotEmpty()) {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(RoundedCornerShape(12.dp))
                        .clickable { showReports = !showReports }
                        .padding(vertical = 4.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween,
                ) {
                    Text(
                        text = if (isArabic) "التقارير المحفوظة في السحابة (${reports.size})" else "Cloud Scan Reports (${reports.size})",
                        style = MaterialTheme.typography.labelLarge,
                        fontWeight = FontWeight.Bold,
                        color = MaterialTheme.colorScheme.primary,
                    )
                    Icon(
                        imageVector = if (showReports) Icons.Rounded.ExpandLess else Icons.Rounded.ExpandMore,
                        contentDescription = if (isArabic) "عرض التقارير السحابية" else "Toggle cloud reports",
                    )
                }

                AnimatedVisibility(visible = showReports) {
                    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        reports.take(5).forEach { rep ->
                            Surface(
                                shape = RoundedCornerShape(12.dp),
                                color = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.5f),
                                modifier = Modifier.fillMaxWidth(),
                            ) {
                                Row(
                                    modifier = Modifier.padding(start = 12.dp, top = 8.dp, bottom = 8.dp, end = 4.dp),
                                    verticalAlignment = Alignment.CenterVertically,
                                ) {
                                    Column(modifier = Modifier.weight(1f)) {
                                        Text(
                                            text = "${rep.scanType} • ${rep.securityScore}%",
                                            style = MaterialTheme.typography.labelLarge,
                                            fontWeight = FontWeight.Bold,
                                        )
                                        Text(
                                            text = rep.summary.ifBlank {
                                                if (isArabic) "تم فحص ${rep.scannedCount} عنصر" else "Scanned ${rep.scannedCount} items"
                                            },
                                            style = MaterialTheme.typography.bodySmall,
                                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                                        )
                                    }
                                    IconButton(
                                        onClick = { onDeleteReport(rep.id) },
                                    ) {
                                        Icon(
                                            imageVector = Icons.Rounded.DeleteOutline,
                                            contentDescription = if (isArabic) "حذف التقرير السحابي" else "Delete cloud report",
                                            tint = MaterialTheme.colorScheme.error,
                                        )
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

