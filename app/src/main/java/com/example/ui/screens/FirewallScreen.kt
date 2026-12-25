package com.example.ui.screens

import android.app.Activity
import android.content.Intent
import android.net.VpnService
import android.provider.Settings
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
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
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.AllInclusive
import androidx.compose.material.icons.rounded.Block
import androidx.compose.material.icons.rounded.CheckCircle
import androidx.compose.material.icons.rounded.DeleteSweep
import androidx.compose.material.icons.rounded.Lock
import androidx.compose.material.icons.rounded.Search
import androidx.compose.material.icons.rounded.Settings
import androidx.compose.material.icons.rounded.Shield
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.SwitchDefaults
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.example.R
import com.example.data.local.FirewallEventEntity
import com.example.data.local.SecuritySettings
import com.example.security.firewall.FirewallLiveState
import com.example.security.firewall.FirewallStateBus
import com.example.security.firewall.SecurityFirewallVpnService
import com.example.security.model.FirewallAppItem
import com.example.security.model.RiskLevel
import com.example.ui.components.AppIconImage
import com.example.ui.components.FeatureEnableDisableRow
import com.example.ui.components.FeatureIconArt
import com.example.ui.components.MetricPillBox
import com.example.ui.components.RiskBadge
import com.example.ui.components.SectionHeader
import com.example.ui.components.formatArabicDateTime
import com.example.ui.components.formatBytesArabic
import com.example.ui.components.statusColorFor
import com.example.ui.i18n.tr

private enum class FirewallFilter(val labelAr: String) {
    ALL("الكل"),
    BLOCKED("المحظورة"),
    RISKY("عالية الخطورة"),
}

@Composable
fun FirewallScreen(
    settings: SecuritySettings,
    liveState: FirewallLiveState,
    firewallApps: List<FirewallAppItem>,
    firewallEvents: List<FirewallEventEntity>,
    onToggleAppRule: (FirewallAppItem, Boolean) -> Unit,
    onBlockAllRisky: () -> Unit,
    onToggleLockdown: (Boolean) -> Unit,
    onTogglePersistent: (Boolean) -> Unit,
    onClearEvents: () -> Unit,
    modifier: Modifier = Modifier,
) {
    val context = LocalContext.current
    val s = tr()
    var searchQuery by remember { mutableStateOf("") }
    var filter by remember { mutableStateOf(FirewallFilter.ALL) }

    val vpnPermissionLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.StartActivityForResult(),
    ) { result ->
        if (result.resultCode == Activity.RESULT_OK) {
            SecurityFirewallVpnService.start(context)
        }
    }

    val toggleVpnMaster = { enable: Boolean ->
        if (enable) {
            val prepareIntent = VpnService.prepare(context)
            if (prepareIntent != null) {
                vpnPermissionLauncher.launch(prepareIntent)
            } else {
                SecurityFirewallVpnService.start(context)
            }
        } else {
            SecurityFirewallVpnService.stop(context)
        }
    }

    val blockedCount = remember(firewallApps) { firewallApps.count { it.isBlocked } }
    val filteredApps = remember(firewallApps, searchQuery, filter) {
        firewallApps.filter { app ->
            val matchesQuery = searchQuery.isBlank() ||
                app.appName.contains(searchQuery, ignoreCase = true) ||
                app.packageName.contains(searchQuery, ignoreCase = true)
            val matchesFilter = when (filter) {
                FirewallFilter.ALL -> true
                FirewallFilter.BLOCKED -> app.isBlocked
                FirewallFilter.RISKY -> app.riskLevel != RiskLevel.SAFE
            }
            matchesQuery && matchesFilter
        }
    }

    val totalPackets = settings.totalBlockedPackets + liveState.sessionBlockedPackets
    val totalBytes = settings.totalBlockedBytes + liveState.sessionBlockedBytes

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
                Surface(
                    modifier = Modifier.fillMaxWidth(),
                    shape = RoundedCornerShape(26.dp),
                    shadowElevation = 3.dp,
                ) {
                    Box(modifier = Modifier.fillMaxWidth().height(254.dp)) {
                        Image(
                            painter = painterResource(id = R.drawable.img_bg_firewall),
                            contentDescription = s.firewallTitle,
                            contentScale = ContentScale.Crop,
                            modifier = Modifier.fillMaxSize(),
                        )
                        Box(
                            modifier = Modifier
                                .fillMaxSize()
                                .background(
                                    Brush.verticalGradient(
                                        colors = listOf(
                                            Color(0xFF041411).copy(alpha = 0.60f),
                                            Color(0xFF041411).copy(alpha = 0.90f),
                                        )
                                    )
                                )
                        )
                        Column(
                            modifier = Modifier
                                .fillMaxSize()
                                .padding(20.dp),
                            verticalArrangement = Arrangement.SpaceBetween,
                        ) {
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.SpaceBetween,
                                verticalAlignment = Alignment.CenterVertically,
                            ) {
                                Row(
                                    verticalAlignment = Alignment.CenterVertically,
                                    horizontalArrangement = Arrangement.spacedBy(12.dp),
                                ) {
                                    FeatureIconArt(
                                        iconResId = R.drawable.img_icon_firewall,
                                        contentDescription = s.firewallTitle,
                                        size = 50.dp,
                                    )
                                    Column {
                                        Text(
                                            text = if (s.isArabic) "جدار حظر التطبيقات المحلي" else "Local App-Blocking VPN",
                                            style = MaterialTheme.typography.titleMedium,
                                            fontWeight = FontWeight.Bold,
                                            color = Color.White,
                                        )
                                        val errorText = FirewallStateBus.describeError(liveState.lastErrorCode, s.isArabic)
                                        Text(
                                            text = when {
                                                errorText != null -> errorText
                                                liveState.isRunning && liveState.isLockdownActive -> if (s.isArabic) "نشط: يسقط حركة التطبيقات عدا تطبيق الحماية" else "Active: discarding app traffic except this app"
                                                liveState.isRunning && blockedCount > 0 -> if (s.isArabic) "نشط: يحجب اتصالات التطبيقات المحددة فقط" else "Active: blocking selected apps only"
                                                liveState.isRunning -> if (s.isArabic) "النفق نشط؛ لا توجد تطبيقات محظورة حاليًا" else "Tunnel active; no apps are blocked"
                                                else -> if (s.isArabic) "متوقف — ابدأ الخدمة ووافق على إذن VPN" else "Stopped — start and approve VPN permission"
                                            },
                                            style = MaterialTheme.typography.bodySmall,
                                            color = if (errorText != null) Color(0xFFFFB4AB) else Color.White.copy(alpha = 0.85f),
                                        )
                                    }
                                }
                            }

                            FeatureEnableDisableRow(
                                enabled = liveState.isRunning,
                                isArabic = s.isArabic,
                                testTagPrefix = "firewall_master",
                                onEnable = { toggleVpnMaster(true) },
                                onDisable = { toggleVpnMaster(false) },
                            )

                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.spacedBy(8.dp),
                            ) {
                                MetricPillBox(
                                    label = if (s.isArabic) "تطبيقات محظورة" else "Blocked Apps",
                                    value = "$blockedCount",
                                    valueColor = if (blockedCount > 0) statusColorFor(RiskLevel.WARNING) else MaterialTheme.colorScheme.onSurface,
                                    modifier = Modifier.weight(1f),
                                )
                                MetricPillBox(
                                    label = if (s.isArabic) "حزم محجوبة" else "Dropped Packets",
                                    value = "$totalPackets",
                                    modifier = Modifier.weight(1f),
                                )
                                MetricPillBox(
                                    label = if (s.isArabic) "بيانات موقوفة" else "Blocked Data",
                                    value = formatBytesArabic(totalBytes),
                                    modifier = Modifier.weight(1f),
                                )
                            }
                        }
                    }
                }
            }

            val vpnErrorDesc = FirewallStateBus.describeError(liveState.lastErrorCode, s.isArabic)
            if (vpnErrorDesc != null) {
                item {
                    Surface(
                        modifier = Modifier
                            .fillMaxWidth()
                            .testTag("firewall_error_banner"),
                        shape = RoundedCornerShape(16.dp),
                        color = MaterialTheme.colorScheme.errorContainer,
                        border = BorderStroke(1.dp, MaterialTheme.colorScheme.error.copy(alpha = 0.5f)),
                    ) {
                        Column(
                            modifier = Modifier.padding(14.dp),
                            verticalArrangement = Arrangement.spacedBy(4.dp),
                        ) {
                            Text(
                                text = if (s.isArabic) "سبب تعذر تشغيل جدار الحماية" else "Firewall Activation Issue",
                                style = MaterialTheme.typography.labelLarge,
                                fontWeight = FontWeight.Bold,
                                color = MaterialTheme.colorScheme.onErrorContainer,
                            )
                            Text(
                                text = vpnErrorDesc,
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onErrorContainer,
                            )
                        }
                    }
                }
            }

            // Recovery preference, DNS capability notice, lockdown and Android VPN settings.
            item {
                val thermal = remember { com.example.security.engine.ThermalGuard.snapshot(context) }
                Surface(
                    modifier = Modifier.fillMaxWidth().testTag("firewall_thermal_card"),
                    shape = RoundedCornerShape(16.dp),
                    color = MaterialTheme.colorScheme.surface,
                    border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
                ) {
                    Row(
                        modifier = Modifier.padding(12.dp),
                        verticalAlignment = androidx.compose.ui.Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.SpaceBetween,
                    ) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text(
                                text = if (s.isArabic) "حرارة الجهاز الآن" else "Device heat now",
                                style = MaterialTheme.typography.labelLarge,
                                fontWeight = FontWeight.Bold,
                            )
                            Text(
                                text = thermal.hintAr,
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                        }
                        Text(
                            text = thermal.level.labelAr,
                            style = MaterialTheme.typography.titleSmall,
                            fontWeight = FontWeight.Bold,
                        )
                    }
                }
            }

            // Recovery preference, DNS capability notice, lockdown and Android VPN settings.
            item {
                Surface(
                    modifier = Modifier.fillMaxWidth(),
                    shape = RoundedCornerShape(20.dp),
                    color = MaterialTheme.colorScheme.surface,
                    border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
                ) {
                    Column(
                        modifier = Modifier.padding(14.dp),
                        verticalArrangement = Arrangement.spacedBy(12.dp),
                    ) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(12.dp),
                        ) {
                            Icon(Icons.Rounded.AllInclusive, null, tint = MaterialTheme.colorScheme.primary)
                            Column(modifier = Modifier.weight(1f)) {
                                Text(s.firewallAlwaysOn, style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.Bold)
                                Text(s.firewallAlwaysOnDesc, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                            }
                            Switch(
                                checked = settings.persistentFirewallEnabled,
                                onCheckedChange = onTogglePersistent,
                                modifier = Modifier.testTag("firewall_persistent_switch"),
                            )
                        }
                        HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                        Surface(
                            shape = RoundedCornerShape(12.dp),
                            color = MaterialTheme.colorScheme.errorContainer.copy(alpha = 0.35f),
                        ) {
                            Column(Modifier.fillMaxWidth().padding(12.dp)) {
                                Text(s.dnsGuard, style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.Bold)
                                Text(s.dnsGuardDesc, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                            }
                        }
                        HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(12.dp),
                        ) {
                            Icon(Icons.Rounded.Lock, null, tint = MaterialTheme.colorScheme.error)
                            Column(modifier = Modifier.weight(1f)) {
                                Text("وضع الإغلاق الكامل للشبكة", style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.Bold)
                                Text("يسقط حركة التطبيقات عدا تطبيق الحماية؛ لا يمررها إلى الإنترنت.", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                            }
                            Switch(
                                checked = settings.firewallLockdownMode,
                                onCheckedChange = onToggleLockdown,
                                modifier = Modifier.testTag("firewall_lockdown_switch"),
                            )
                        }
                        OutlinedButton(
                            onClick = {
                                try {
                                    context.startActivity(Intent(Settings.ACTION_VPN_SETTINGS))
                                } catch (_: Exception) {
                                }
                            },
                            modifier = Modifier.fillMaxWidth().height(46.dp),
                            shape = RoundedCornerShape(12.dp),
                        ) {
                            Icon(Icons.Rounded.Settings, null, Modifier.size(18.dp))
                            Spacer(Modifier.size(6.dp))
                            Text(s.systemVpnSettings)
                        }
                    }
                }
            }

            item {
                OutlinedTextField(
                    value = searchQuery,
                    onValueChange = { searchQuery = it },
                    modifier = Modifier.fillMaxWidth().testTag("firewall_search_input"),
                    placeholder = { Text("ابحث عن تطبيق للتحكم بوصوله للإنترنت...") },
                    leadingIcon = { Icon(Icons.Rounded.Search, contentDescription = null) },
                    singleLine = true,
                    shape = RoundedCornerShape(16.dp),
                )
                Spacer(modifier = Modifier.height(10.dp))
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    FirewallFilter.entries.forEach { f ->
                        FilterChip(
                            selected = filter == f,
                            onClick = { filter = f },
                            label = { Text(f.labelAr, style = MaterialTheme.typography.labelMedium) },
                        )
                    }
                }
                val unblockedRiskyCount = remember(firewallApps) {
                    firewallApps.count { !it.isSystemApp && it.hasInternetPermission && !it.isBlocked && it.riskLevel != RiskLevel.SAFE }
                }
                if (unblockedRiskyCount > 0) {
                    Spacer(modifier = Modifier.height(8.dp))
                    OutlinedButton(
                        onClick = onBlockAllRisky,
                        modifier = Modifier.fillMaxWidth().height(46.dp).testTag("firewall_block_risky_button"),
                        shape = RoundedCornerShape(14.dp),
                    ) {
                        Icon(Icons.Rounded.Block, null, Modifier.size(18.dp), tint = MaterialTheme.colorScheme.error)
                        Spacer(Modifier.size(6.dp))
                        Text(
                            text = if (s.isArabic) "حظر الإنترنت عن كل التطبيقات المشبوهة ($unblockedRiskyCount)" else "Block All Risky Apps ($unblockedRiskyCount)",
                            color = MaterialTheme.colorScheme.error,
                        )
                    }
                }
            }

            item {
                SectionHeader(title = "قواعد التطبيقات (${filteredApps.size})")
            }

            items(filteredApps, key = { it.packageName }) { appItem ->
                Surface(
                    modifier = Modifier.fillMaxWidth(),
                    shape = RoundedCornerShape(18.dp),
                    color = MaterialTheme.colorScheme.surface,
                    border = BorderStroke(
                        1.dp,
                        if (appItem.isBlocked) MaterialTheme.colorScheme.error.copy(alpha = 0.35f)
                        else MaterialTheme.colorScheme.outlineVariant,
                    ),
                ) {
                    Row(
                        modifier = Modifier.fillMaxWidth().padding(14.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(12.dp),
                    ) {
                        AppIconImage(drawable = appItem.icon, contentDescription = appItem.appName, size = 42.dp)
                        Column(modifier = Modifier.weight(1f)) {
                            Row(
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(6.dp),
                            ) {
                                Text(
                                    text = appItem.appName,
                                    style = MaterialTheme.typography.titleSmall,
                                    fontWeight = FontWeight.Bold,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis,
                                    modifier = Modifier.weight(1f, fill = false),
                                )
                                if (appItem.riskLevel != RiskLevel.SAFE) {
                                    RiskBadge(level = appItem.riskLevel)
                                }
                            }
                            Text(
                                text = when {
                                    appItem.isBlocked -> "محظور من الاتصال بالإنترنت"
                                    !appItem.hasInternetPermission -> "لا يطلب صلاحية إنترنت"
                                    else -> "مسموح له بالاتصال"
                                },
                                style = MaterialTheme.typography.bodySmall,
                                color = if (appItem.isBlocked) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                        }
                        Switch(
                            checked = appItem.isBlocked,
                            onCheckedChange = { blocked -> onToggleAppRule(appItem, blocked) },
                            colors = SwitchDefaults.colors(
                                checkedThumbColor = Color.White,
                                checkedTrackColor = MaterialTheme.colorScheme.error,
                            ),
                        )
                    }
                }
            }

            if (firewallEvents.isNotEmpty()) {
                item {
                    Spacer(modifier = Modifier.height(6.dp))
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Text(
                            text = "سجل أحداث الجدار",
                            style = MaterialTheme.typography.titleMedium,
                            fontWeight = FontWeight.Bold,
                        )
                        IconButton(onClick = onClearEvents) {
                            Icon(Icons.Rounded.DeleteSweep, contentDescription = "مسح سجل الجدار")
                        }
                    }
                }
                items(firewallEvents.take(12), key = { it.id }) { event ->
                    val isBlock = event.action == "BLOCKED_PACKET" || event.action == "RULE_ENABLED"
                    Surface(
                        modifier = Modifier.fillMaxWidth(),
                        shape = RoundedCornerShape(14.dp),
                        color = MaterialTheme.colorScheme.surface,
                        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
                    ) {
                        Row(
                            modifier = Modifier.padding(12.dp),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(10.dp),
                        ) {
                            Icon(
                                imageVector = if (isBlock) Icons.Rounded.Block else Icons.Rounded.CheckCircle,
                                contentDescription = null,
                                tint = if (isBlock) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.primary,
                                modifier = Modifier.size(18.dp),
                            )
                            Column(modifier = Modifier.weight(1f)) {
                                Text(eventLabel(event), style = MaterialTheme.typography.bodySmall, fontWeight = FontWeight.SemiBold)
                                Text(
                                    formatArabicDateTime(event.timestampMillis),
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
}

private fun eventLabel(event: FirewallEventEntity): String = when (event.action) {
    "BLOCKED_PACKET" -> "تم إسقاط اتصال (${formatBytesArabic(event.bytesCount)}) — ${event.appName}"
    "RULE_ENABLED" -> "حظر الاتصال عن ${event.appName}"
    "RULE_DISABLED" -> "السماح بالاتصال لـ ${event.appName}"
    "VPN_STARTED" -> "تم تشغيل نفق حظر التطبيقات المحلي"
    "VPN_STOPPED" -> "تم إيقاف جدار الحماية المحلي"
    else -> event.appName
}
