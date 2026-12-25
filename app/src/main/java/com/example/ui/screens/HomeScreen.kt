package com.example.ui.screens

import androidx.compose.animation.AnimatedVisibility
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
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.AutoMode
import androidx.compose.material.icons.rounded.FolderZip
import androidx.compose.material.icons.rounded.Link
import androidx.compose.material.icons.rounded.Lock
import androidx.compose.material.icons.rounded.PlayArrow
import androidx.compose.material.icons.rounded.Radar
import androidx.compose.material.icons.rounded.Shield
import androidx.compose.material.icons.rounded.VerifiedUser
import androidx.compose.material.icons.rounded.Wifi
import androidx.compose.material.icons.rounded.WifiOff
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.example.data.local.QuarantinedItemEntity
import com.example.data.local.SecuritySettings
import com.example.security.firewall.FirewallLiveState
import com.example.security.model.AppAuditResult
import com.example.security.model.DeviceAuditItem
import com.example.security.model.RiskLevel
import com.example.security.model.ScanMode
import com.example.security.model.ScanProgressState
import com.example.ui.components.AppIconImage
import com.example.ui.components.ModuleTileCard
import com.example.ui.components.RiskBadge
import com.example.ui.components.SectionHeader
import com.example.ui.components.ShieldHeroGauge
import com.example.ui.components.formatArabicDateTime
import com.example.ui.components.statusColorFor
import com.example.ui.i18n.tr
import com.example.ui.navigation.SecurityTab
import com.example.ui.navigation.ToolSection
import com.example.ui.theme.SecurityThemeExtras

@Composable
fun HomeScreen(
    securityScore: Int,
    settings: SecuritySettings,
    scanProgress: ScanProgressState,
    auditedApps: List<AppAuditResult>,
    quarantinedItems: List<QuarantinedItemEntity>,
    deviceAuditItems: List<DeviceAuditItem>,
    firewallLiveState: FirewallLiveState,
    blockedAppsCount: Int,
    isOnline: Boolean,
    onStartScan: (ScanMode) -> Unit,
    onNavigateTab: (SecurityTab) -> Unit,
    onOpenStorageScan: () -> Unit,
    onOpenTool: (ToolSection) -> Unit,
    performanceReport: com.example.security.engine.PerformanceReport? = null,
    cleanupResult: com.example.security.engine.PerformanceBooster.CleanupResult? = null,
    isBoosting: Boolean = false,
    onBoostPhone: () -> Unit = {},
    modifier: Modifier = Modifier,
) {
    val s = tr()
    val qKeys = quarantinedItems.map { it.itemKey }.toSet()
    val flaggedApps = auditedApps.filter {
        it.riskLevel != RiskLevel.SAFE && !qKeys.contains(it.packageName)
    }
    val criticalCount = flaggedApps.count { it.riskLevel == RiskLevel.CRITICAL }
    val warningCount = flaggedApps.count { it.riskLevel == RiskLevel.WARNING }
    val postureIssues = deviceAuditItems.count { it.riskLevel != RiskLevel.SAFE }

    val overallLevel = when {
        !settings.masterProtectionEnabled -> RiskLevel.CRITICAL
        criticalCount > 0 -> RiskLevel.CRITICAL
        warningCount > 0 || postureIssues > 0 -> RiskLevel.WARNING
        else -> RiskLevel.SAFE
    }

    val heroTitle = when {
        !settings.masterProtectionEnabled -> s.pausedTitle
        settings.lastScanMillis <= 0L && overallLevel == RiskLevel.SAFE -> if (s.isArabic) "الحماية مفعّلة وقوية" else "Protection is Active"
        overallLevel == RiskLevel.SAFE -> s.protectedTitle
        overallLevel == RiskLevel.WARNING -> s.warningTitle
        else -> s.criticalTitle
    }
    val heroSubtitle = when {
        !settings.masterProtectionEnabled -> if (s.isArabic) "اضغط على الإعدادات لإعادة تفعيل الحماية الفورية" else "Open Settings to re-enable protection"
        scanProgress.isScanning -> if (s.isArabic) "جارٍ فحص: ${scanProgress.currentTargetName}" else "Scanning: ${scanProgress.currentTargetName}"
        settings.lastScanMillis <= 0L -> if (s.isArabic) "الحماية الفورية تعمل محلياً — شغّل الفحص الأول للتحقق التفصيلي" else "Real-time protection is active locally — run the first scan for details"
        flaggedApps.isEmpty() -> if (s.isArabic) "آخر فحص محلي: ${formatArabicDateTime(settings.lastScanMillis)}" else "Last local scan: ${formatArabicDateTime(settings.lastScanMillis)}"
        else -> if (s.isArabic) "تم رصد $criticalCount خطورة عالية و$warningCount تطبيق للمراجعة" else "$criticalCount critical and $warningCount review alerts"
    }

    val extras = SecurityThemeExtras.statusColors

    Box(
        modifier = modifier.fillMaxSize(),
        contentAlignment = Alignment.TopCenter,
    ) {
        LazyColumn(
            modifier = Modifier
                .fillMaxSize()
                .widthIn(max = 680.dp),
            contentPadding = PaddingValues(start = 16.dp, end = 16.dp, top = 12.dp, bottom = 24.dp),
            verticalArrangement = Arrangement.spacedBy(16.dp),
        ) {
            item {
                Surface(
                    modifier = Modifier.fillMaxWidth(),
                    shape = RoundedCornerShape(28.dp),
                    shadowElevation = 4.dp,
                ) {
                    Box(
                        modifier = Modifier
                            .fillMaxWidth()
                            .background(
                                Brush.linearGradient(
                                    colors = listOf(
                                        extras.heroGradientStart,
                                        extras.heroGradientEnd,
                                    )
                                )
                            )
                            .padding(20.dp),
                    ) {
                        Column(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalAlignment = Alignment.CenterHorizontally,
                        ) {
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.SpaceBetween,
                                verticalAlignment = Alignment.CenterVertically,
                            ) {
                                Row(
                                    verticalAlignment = Alignment.CenterVertically,
                                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                                ) {
                                    Box(
                                        modifier = Modifier
                                            .size(34.dp)
                                            .background(Color.White.copy(alpha = 0.16f), CircleShape),
                                        contentAlignment = Alignment.Center,
                                    ) {
                                        Icon(
                                            imageVector = Icons.Rounded.VerifiedUser,
                                            contentDescription = null,
                                            tint = Color(0xFF5CF2D6),
                                            modifier = Modifier.size(20.dp),
                                        )
                                    }
                                    Column {
                                        Text(
                                            text = s.appName,
                                            style = MaterialTheme.typography.titleMedium,
                                            fontWeight = FontWeight.Bold,
                                            color = Color.White,
                                        )
                                        Text(
                                            text = s.tagline,
                                            style = MaterialTheme.typography.labelSmall,
                                            color = Color.White.copy(alpha = 0.78f),
                                        )
                                    }
                                }

                                Surface(
                                    color = if (firewallLiveState.isRunning) {
                                        Color(0xFF00E5B8).copy(alpha = 0.24f)
                                    } else {
                                        Color.White.copy(alpha = 0.14f)
                                    },
                                    shape = RoundedCornerShape(50),
                                    modifier = Modifier
                                        .clip(RoundedCornerShape(50))
                                        .clickable { onNavigateTab(SecurityTab.FIREWALL) },
                                ) {
                                    Row(
                                        modifier = Modifier.padding(horizontal = 10.dp, vertical = 6.dp),
                                        verticalAlignment = Alignment.CenterVertically,
                                        horizontalArrangement = Arrangement.spacedBy(5.dp),
                                    ) {
                                        Box(
                                            modifier = Modifier
                                                .size(7.dp)
                                                .background(
                                                    if (firewallLiveState.isRunning) Color(0xFF47F5D6) else Color(0xFFFFD166),
                                                    CircleShape,
                                                )
                                        )
                                        Text(
                                            text = if (firewallLiveState.isRunning) s.firewallActive else s.firewallStopped,
                                            style = MaterialTheme.typography.labelSmall,
                                            color = Color.White,
                                            fontWeight = FontWeight.Bold,
                                        )
                                    }
                                }
                            }

                            Spacer(modifier = Modifier.height(10.dp))

                            Surface(
                                color = Color.White.copy(alpha = 0.14f),
                                shape = RoundedCornerShape(50),
                                modifier = Modifier.testTag("home_connectivity_badge"),
                            ) {
                                Row(
                                    modifier = Modifier.padding(horizontal = 12.dp, vertical = 5.dp),
                                    verticalAlignment = Alignment.CenterVertically,
                                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                                ) {
                                    Icon(
                                        imageVector = if (isOnline) Icons.Rounded.Wifi else Icons.Rounded.WifiOff,
                                        contentDescription = null,
                                        tint = if (isOnline) Color(0xFF5CF2D6) else Color(0xFFFFD166),
                                        modifier = Modifier.size(14.dp),
                                    )
                                    Text(
                                        text = when {
                                            isOnline && s.isArabic -> "متصل • الحماية محلية والمزامنة/تحديث القواعد اختياري"
                                            isOnline -> "Online • Offline-first local protection & optional sync"
                                            s.isArabic -> "بدون إنترنت • الفحص والحماية يعملان محلياً"
                                            else -> "Offline • All local scan & protection features active"
                                        },
                                        style = MaterialTheme.typography.labelSmall,
                                        color = Color.White.copy(alpha = 0.92f),
                                        fontWeight = FontWeight.Medium,
                                    )
                                }
                            }

                            Spacer(modifier = Modifier.height(12.dp))

                            ShieldHeroGauge(
                                score = securityScore,
                                level = overallLevel,
                                isScanning = scanProgress.isScanning,
                                size = 168.dp,
                            )

                            Spacer(modifier = Modifier.height(10.dp))

                            Text(
                                text = heroTitle,
                                style = MaterialTheme.typography.headlineSmall,
                                fontWeight = FontWeight.Bold,
                                color = Color.White,
                            )
                            Spacer(modifier = Modifier.height(4.dp))
                            Text(
                                text = heroSubtitle,
                                style = MaterialTheme.typography.bodyMedium,
                                color = Color.White.copy(alpha = 0.85f),
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                            )

                            Spacer(modifier = Modifier.height(18.dp))

                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.spacedBy(10.dp),
                            ) {
                                Button(
                                    onClick = {
                                        onStartScan(ScanMode.QUICK)
                                        onNavigateTab(SecurityTab.SCAN)
                                    },
                                    modifier = Modifier
                                        .weight(1f)
                                        .height(48.dp)
                                        .testTag("home_quick_scan_button"),
                                    shape = RoundedCornerShape(14.dp),
                                    colors = ButtonDefaults.buttonColors(
                                        containerColor = Color.White,
                                        contentColor = extras.heroGradientStart,
                                    ),
                                ) {
                                    Icon(Icons.Rounded.PlayArrow, null, Modifier.size(20.dp))
                                    Spacer(modifier = Modifier.size(6.dp))
                                    Text(
                                        text = s.quickScan,
                                        style = MaterialTheme.typography.labelLarge,
                                        fontWeight = FontWeight.Bold,
                                    )
                                }

                                OutlinedButton(
                                    onClick = {
                                        onStartScan(ScanMode.FULL)
                                        onNavigateTab(SecurityTab.SCAN)
                                    },
                                    modifier = Modifier
                                        .weight(1f)
                                        .height(48.dp)
                                        .testTag("home_full_scan_button"),
                                    shape = RoundedCornerShape(14.dp),
                                    border = BorderStroke(1.2.dp, Color.White.copy(alpha = 0.55f)),
                                    colors = ButtonDefaults.outlinedButtonColors(
                                        contentColor = Color.White,
                                    ),
                                ) {
                                    Icon(Icons.Rounded.Radar, null, Modifier.size(18.dp))
                                    Spacer(modifier = Modifier.size(6.dp))
                                    Text(
                                        text = s.fullScan,
                                        style = MaterialTheme.typography.labelLarge,
                                    )
                                }
                            }
                        }
                    }
                }
            }

            // Prominent one-tap phone boost: diagnose slowness causes, clean
            // temp/cache leftovers, and keep the protection shield visible.
            item {
                val boostScore = performanceReport?.let {
                    com.example.security.engine.PerformanceBooster.healthScore(it)
                }
                val boostLevel = performanceReport?.let {
                    com.example.security.engine.PerformanceBooster.riskLevelFor(it)
                } ?: RiskLevel.SAFE
                Surface(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(RoundedCornerShape(20.dp))
                        .testTag("home_boost_card"),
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
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(12.dp),
                        ) {
                            Box(
                                modifier = Modifier
                                    .size(46.dp)
                                    .background(MaterialTheme.colorScheme.primary, RoundedCornerShape(14.dp)),
                                contentAlignment = Alignment.Center,
                            ) {
                                Icon(
                                    imageVector = Icons.Rounded.AutoMode,
                                    contentDescription = null,
                                    tint = MaterialTheme.colorScheme.onPrimary,
                                    modifier = Modifier.size(24.dp),
                                )
                            }
                            Column(modifier = Modifier.weight(1f)) {
                                Text(
                                    text = if (s.isArabic) "تسريع الهاتف وتنظيفه" else "Boost & Clean Phone",
                                    style = MaterialTheme.typography.titleSmall,
                                    fontWeight = FontWeight.Bold,
                                )
                                Text(
                                    text = when {
                                        isBoosting -> if (s.isArabic) "جارٍ تشخيص البطء وتنظيف المؤقتات…" else "Diagnosing slowness and cleaning caches…"
                                        cleanupResult != null -> if (s.isArabic) {
                                            "حُرّرت ${com.example.security.engine.PerformanceBooster.formatBytes(cleanupResult.freedBytes)} من المؤقتات والمخلفات"
                                        } else {
                                            "Freed ${com.example.security.engine.PerformanceBooster.formatBytes(cleanupResult.freedBytes)} of caches & leftovers"
                                        }
                                        performanceReport != null -> if (s.isArabic) {
                                            "RAM ${performanceReport.ram.usedPercent}٪ • الحرارة ${performanceReport.thermal.level.labelAr} • صحة الأداء $boostScore٪"
                                        } else {
                                            "RAM ${performanceReport.ram.usedPercent}% • Heat ${performanceReport.thermal.level.labelAr} • Health $boostScore%"
                                        }
                                        else -> if (s.isArabic) "تنظيف المؤقتات والمخلفات وفحص أسباب البطء بلمسة واحدة" else "One-tap cache cleanup and slowness diagnosis"
                                    },
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                )
                            }
                            if (boostScore != null) {
                                RiskBadge(level = boostLevel, customLabel = "$boostScore٪")
                            }
                        }

                        // Why the phone feels slow — shown before cleaning so the
                        // user understands the causes, then fixed in one tap.
                        if (performanceReport != null) {
                            performanceReport.suggestionsAr.take(3).forEach { cause ->
                                Text("• $cause", style = MaterialTheme.typography.bodySmall)
                            }
                        }
                        if (cleanupResult != null && !isBoosting) {
                            cleanupResult.detailsAr.take(3).forEach { detail ->
                                Text(detail, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                            }
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(8.dp),
                            ) {
                                Icon(
                                    imageVector = Icons.Rounded.VerifiedUser,
                                    contentDescription = null,
                                    tint = MaterialTheme.colorScheme.primary,
                                    modifier = Modifier.size(18.dp),
                                )
                                Text(
                                    text = if (s.isArabic) "اكتمل التسريع — شعار الحماية وحالة الجدار الناري ما زالا ظاهرين ويعملان" else "Boost complete — protection shield & firewall status remain visible and active",
                                    style = MaterialTheme.typography.bodySmall,
                                    fontWeight = FontWeight.Medium,
                                )
                            }
                        }

                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.spacedBy(10.dp),
                        ) {
                            Button(
                                onClick = onBoostPhone,
                                enabled = !isBoosting,
                                modifier = Modifier
                                    .weight(1f)
                                    .height(48.dp)
                                    .testTag("home_boost_button"),
                                shape = RoundedCornerShape(14.dp),
                            ) {
                                Icon(Icons.Rounded.PlayArrow, null, Modifier.size(18.dp))
                                Spacer(modifier = Modifier.size(6.dp))
                                Text(if (isBoosting) (if (s.isArabic) "جارٍ التسريع…" else "Boosting…") else (if (s.isArabic) "سرّع هاتفي الآن" else "Boost My Phone"))
                            }
                            OutlinedButton(
                                onClick = { onOpenTool(ToolSection.PERFORMANCE) },
                                modifier = Modifier
                                    .weight(1f)
                                    .height(48.dp)
                                    .testTag("home_boost_details_button"),
                                shape = RoundedCornerShape(14.dp),
                            ) {
                                Text(if (s.isArabic) "تفاصيل الرام والخلفية" else "RAM & Background Details")
                            }
                        }
                    }
                }
            }

            item {
                SectionHeader(title = s.protectionModules)
                Spacer(modifier = Modifier.height(10.dp))
                Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(12.dp),
                    ) {
                        ModuleTileCard(
                            title = s.autoScanTitle,
                            subtitle = if (settings.masterProtectionEnabled && settings.autoScanEnabled) {
                                if (s.isArabic) settings.autoScanInterval.labelAr else settings.autoScanInterval.labelEn
                            } else {
                                if (s.isArabic) "متوقف حالياً" else "Paused"
                            },
                            icon = Icons.Rounded.AutoMode,
                            badgeText = if (settings.masterProtectionEnabled && settings.autoScanEnabled) {
                                if (s.isArabic) "نشط" else "ON"
                            } else {
                                if (s.isArabic) "معطل" else "OFF"
                            },
                            accentColor = if (settings.masterProtectionEnabled && settings.autoScanEnabled) extras.safe else MaterialTheme.colorScheme.onSurfaceVariant,
                            onClick = { onNavigateTab(SecurityTab.SETTINGS) },
                            modifier = Modifier.weight(1f).testTag("module_auto_scan"),
                        )
                        ModuleTileCard(
                            title = s.firewallTitle,
                            subtitle = if (s.isArabic) "$blockedAppsCount تطبيق محظور" else "$blockedAppsCount blocked apps",
                            icon = Icons.Rounded.Shield,
                            badgeText = if (firewallLiveState.isRunning) {
                                if (s.isArabic) "دائم" else "ON"
                            } else {
                                if (s.isArabic) "جاهز" else "READY"
                            },
                            accentColor = if (firewallLiveState.isRunning) extras.safe else extras.warning,
                            onClick = { onNavigateTab(SecurityTab.FIREWALL) },
                            modifier = Modifier.weight(1f).testTag("module_firewall"),
                        )
                    }
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(12.dp),
                    ) {
                        ModuleTileCard(
                            title = s.quarantineTitle,
                            subtitle = if (s.isArabic) "${quarantinedItems.size} عنصر معزول" else "${quarantinedItems.size} isolated",
                            icon = Icons.Rounded.Lock,
                            badgeText = if (quarantinedItems.isEmpty()) {
                                if (s.isArabic) "فارغ" else "0"
                            } else "${quarantinedItems.size}",
                            accentColor = if (quarantinedItems.isEmpty()) MaterialTheme.colorScheme.primary else extras.critical,
                            onClick = { onOpenTool(ToolSection.QUARANTINE) },
                            modifier = Modifier.weight(1f).testTag("module_quarantine"),
                        )
                        ModuleTileCard(
                            title = s.urlCheckerTitle,
                            subtitle = if (s.isArabic) "كشف التصيد الاحتيالي" else "Phishing detector",
                            icon = Icons.Rounded.Link,
                            badgeText = if (s.isArabic) "محلي" else "Local",
                            accentColor = MaterialTheme.colorScheme.primary,
                            onClick = { onOpenTool(ToolSection.URL_CHECKER) },
                            modifier = Modifier.weight(1f).testTag("module_url_checker"),
                        )
                    }
                }
            }

            // Direct Manual File & External SD Card Banner
            item {
                Surface(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(RoundedCornerShape(20.dp))
                        .clickable { onOpenStorageScan() }
                        .testTag("home_storage_scan_banner"),
                    shape = RoundedCornerShape(20.dp),
                    color = MaterialTheme.colorScheme.primaryContainer.copy(alpha = 0.65f),
                    border = BorderStroke(1.dp, MaterialTheme.colorScheme.primary.copy(alpha = 0.22f)),
                ) {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(16.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(12.dp),
                    ) {
                        Box(
                            modifier = Modifier
                                .size(46.dp)
                                .background(MaterialTheme.colorScheme.primary, RoundedCornerShape(14.dp)),
                            contentAlignment = Alignment.Center,
                        ) {
                            Icon(
                                imageVector = Icons.Rounded.FolderZip,
                                contentDescription = null,
                                tint = MaterialTheme.colorScheme.onPrimary,
                                modifier = Modifier.size(24.dp),
                            )
                        }
                        Column(modifier = Modifier.weight(1f)) {
                            Text(
                                text = s.storageScanTitle,
                                style = MaterialTheme.typography.titleSmall,
                                fontWeight = FontWeight.Bold,
                                color = MaterialTheme.colorScheme.onPrimaryContainer,
                            )
                            Text(
                                text = s.storageScanSubtitle,
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onPrimaryContainer.copy(alpha = 0.8f),
                            )
                        }
                    }
                }
            }

            item {
                SectionHeader(
                    title = if (flaggedApps.isNotEmpty()) {
                        if (s.isArabic) "تطبيقات تحتاج مراجعة" else "Apps needing review"
                    } else {
                        if (s.isArabic) "ملخص حالة الجهاز" else "Device Security Summary"
                    },
                    actionLabel = s.viewAll,
                    onActionClick = {
                        if (flaggedApps.isNotEmpty()) {
                            onNavigateTab(SecurityTab.SCAN)
                        } else {
                            onOpenTool(ToolSection.DEVICE_AUDIT)
                        }
                    },
                )
            }

            item {
                AnimatedVisibility(visible = flaggedApps.isNotEmpty()) {
                    Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                        flaggedApps.take(3).forEach { appItem ->
                            Surface(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .clip(RoundedCornerShape(18.dp))
                                    .clickable { onNavigateTab(SecurityTab.SCAN) },
                                shape = RoundedCornerShape(18.dp),
                                color = MaterialTheme.colorScheme.surface,
                                border = BorderStroke(
                                    1.dp,
                                    statusColorFor(appItem.riskLevel).copy(alpha = 0.30f),
                                ),
                            ) {
                                Row(
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .padding(14.dp),
                                    verticalAlignment = Alignment.CenterVertically,
                                    horizontalArrangement = Arrangement.spacedBy(12.dp),
                                ) {
                                    AppIconImage(
                                        drawable = appItem.icon,
                                        contentDescription = appItem.appName,
                                        size = 44.dp,
                                    )
                                    Column(modifier = Modifier.weight(1f)) {
                                        Text(
                                            text = appItem.appName,
                                            style = MaterialTheme.typography.titleSmall,
                                            fontWeight = FontWeight.Bold,
                                            maxLines = 1,
                                            overflow = TextOverflow.Ellipsis,
                                        )
                                        Text(
                                            text = appItem.findings.firstOrNull()?.titleAr
                                                ?: "صلاحيات مرتفعة الحساسية",
                                            style = MaterialTheme.typography.bodySmall,
                                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                                            maxLines = 1,
                                            overflow = TextOverflow.Ellipsis,
                                        )
                                    }
                                    RiskBadge(level = appItem.riskLevel)
                                }
                            }
                        }
                    }
                }

                AnimatedVisibility(visible = flaggedApps.isEmpty()) {
                    Surface(
                        modifier = Modifier.fillMaxWidth(),
                        shape = RoundedCornerShape(18.dp),
                        color = MaterialTheme.colorScheme.surface,
                        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
                    ) {
                        Column(
                            modifier = Modifier.padding(16.dp),
                            verticalArrangement = Arrangement.spacedBy(10.dp),
                        ) {
                            deviceAuditItems.take(3).forEach { audit ->
                                Row(
                                    modifier = Modifier.fillMaxWidth(),
                                    horizontalArrangement = Arrangement.SpaceBetween,
                                    verticalAlignment = Alignment.CenterVertically,
                                ) {
                                    Text(
                                        text = audit.titleAr,
                                        style = MaterialTheme.typography.bodyLarge,
                                        color = MaterialTheme.colorScheme.onSurface,
                                    )
                                    RiskBadge(
                                        level = audit.riskLevel,
                                        customLabel = audit.statusTextAr,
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
