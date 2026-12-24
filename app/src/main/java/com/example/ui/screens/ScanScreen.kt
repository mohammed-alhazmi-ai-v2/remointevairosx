package com.example.ui.screens

import android.content.Intent
import android.net.Uri
import android.provider.Settings
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.PickVisualMediaRequest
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
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Block
import androidx.compose.material.icons.rounded.Close
import androidx.compose.material.icons.rounded.DeleteForever
import androidx.compose.material.icons.rounded.ExpandLess
import androidx.compose.material.icons.rounded.ExpandMore
import androidx.compose.material.icons.rounded.FileOpen
import androidx.compose.material.icons.rounded.FolderOpen
import androidx.compose.material.icons.rounded.History
import androidx.compose.material.icons.rounded.Info
import androidx.compose.material.icons.rounded.PhotoLibrary
import androidx.compose.material.icons.rounded.PlayArrow
import androidx.compose.material.icons.rounded.Radar
import androidx.compose.material.icons.rounded.Science
import androidx.compose.material.icons.rounded.SdStorage
import androidx.compose.material.icons.rounded.Stop
import androidx.compose.material.icons.rounded.Storage
import androidx.compose.material.icons.rounded.Verified
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.SegmentedButton
import androidx.compose.material3.SegmentedButtonDefaults
import androidx.compose.material3.SingleChoiceSegmentedButtonRow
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
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.example.R
import com.example.data.local.QuarantinedItemEntity
import com.example.data.local.ScanRecordEntity
import com.example.security.engine.FolderScanProgress
import com.example.security.engine.StorageVolumeSummary
import com.example.security.model.AppAuditResult
import com.example.security.model.FileScanResult
import com.example.security.model.RiskLevel
import com.example.security.model.ScanMode
import com.example.security.model.ScanProgressState
import com.example.ui.components.AppIconImage
import com.example.ui.components.FeatureEnableDisableRow
import com.example.ui.components.FeatureHeroBanner
import com.example.ui.components.FeatureIconArt
import com.example.ui.components.MetricPillBox
import com.example.ui.components.RiskBadge
import com.example.ui.components.ScannerRadarRing
import com.example.ui.components.SectionHeader
import com.example.ui.components.formatArabicDateTime
import com.example.ui.components.formatBytesArabic
import com.example.ui.components.statusColorFor
import com.example.ui.components.statusContainerFor
import com.example.ui.i18n.tr

private enum class AppResultFilter(val labelAr: String) {
    FLAGGED("تحتاج مراجعة"),
    ALL("الكل"),
    SIDELOADED("مصادر خارجية"),
}

@Composable
fun ScanScreen(
    scanProgress: ScanProgressState,
    auditedApps: List<AppAuditResult>,
    quarantinedItems: List<QuarantinedItemEntity>,
    scanRecords: List<ScanRecordEntity>,
    lastFileResult: FileScanResult?,
    isScanningFile: Boolean,
    folderScanProgress: FolderScanProgress,
    storageVolumes: List<StorageVolumeSummary>,
    savedStorageUris: Set<String>,
    openFileTabSignal: Int,
    manualFileScanEnabled: Boolean,
    preferFullFileScan: Boolean,
    onSetManualFileScanEnabled: (Boolean) -> Unit,
    onSetPreferFullFileScan: (Boolean) -> Unit,
    onStartScan: (ScanMode) -> Unit,
    onCancelScan: () -> Unit,
    onFileSelected: (Uri) -> Unit,
    onMediaBatchSelected: (List<Uri>) -> Unit,
    onFolderSelected: (Uri) -> Unit,
    onScanAuthorizedStorage: () -> Unit = {},
    onRescanSavedFolder: (Uri) -> Unit,
    onRemoveSavedFolder: (String) -> Unit,
    onRunEicarTest: () -> Unit,
    onQuarantineApp: (AppAuditResult, String) -> Unit,
    onQuarantineFile: (FileScanResult) -> Unit,
    onDeleteThreatFile: (FileScanResult) -> Unit,
    onDeleteAllThreatFiles: (List<FileScanResult>) -> Unit,
    onAppsChangedAfterUninstall: () -> Unit,
    modifier: Modifier = Modifier,
) {
    val context = LocalContext.current
    val s = tr()
    var selectedMode by remember { mutableStateOf(ScanMode.QUICK) }
    var filter by remember { mutableStateOf(AppResultFilter.FLAGGED) }
    var expandedPkg by remember { mutableStateOf<String?>(null) }

    LaunchedEffect(openFileTabSignal) {
        if (openFileTabSignal > 0) {
            selectedMode = ScanMode.FILE
        }
    }

    val filePickerLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.OpenDocument(),
    ) { uri: Uri? ->
        if (uri != null) onFileSelected(uri)
    }

    val folderPickerLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.OpenDocumentTree(),
    ) { uri: Uri? ->
        if (uri != null) onFolderSelected(uri)
    }

    val mediaBatchLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.PickMultipleVisualMedia(maxItems = 50),
    ) { uris: List<Uri> ->
        if (uris.isNotEmpty()) onMediaBatchSelected(uris)
    }

    val uninstallLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.StartActivityForResult(),
    ) {
        onAppsChangedAfterUninstall()
    }

    val qKeys = remember(quarantinedItems) { quarantinedItems.map { it.itemKey }.toSet() }
    val activeApps = remember(auditedApps, qKeys) {
        auditedApps.filterNot { qKeys.contains(it.packageName) }
    }
    val filteredApps = remember(activeApps, filter) {
        when (filter) {
            AppResultFilter.FLAGGED -> activeApps.filter { it.riskLevel != RiskLevel.SAFE }
            AppResultFilter.ALL -> activeApps
            AppResultFilter.SIDELOADED -> activeApps.filter { !it.isOfficialStore && !it.isSystemApp }
        }
    }

    val highCount = activeApps.count { it.riskLevel == RiskLevel.CRITICAL }
    val warnCount = activeApps.count { it.riskLevel == RiskLevel.WARNING }

    val radarAccent = when {
        highCount > 0 && !scanProgress.isScanning -> statusColorFor(RiskLevel.CRITICAL)
        warnCount > 0 && !scanProgress.isScanning -> statusColorFor(RiskLevel.WARNING)
        else -> MaterialTheme.colorScheme.primary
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
                FeatureHeroBanner(
                    backgroundResId = R.drawable.img_bg_scan,
                    iconResId = R.drawable.img_icon_scan,
                    title = s.scanCenterTitle,
                    subtitle = s.scanCenterSubtitle,
                    statusLabel = if (scanProgress.isScanning) {
                        if (s.isArabic) "جارٍ الفحص الآن" else "Scanning"
                    } else if (highCount > 0) {
                        if (s.isArabic) "رُصد $highCount تهديد" else "$highCount threats"
                    } else {
                        if (s.isArabic) "محرك الكشف جاهز" else "Engine Ready"
                    },
                    isActive = highCount == 0,
                )
            }

            item {
                SingleChoiceSegmentedButtonRow(modifier = Modifier.fillMaxWidth()) {
                    ScanMode.entries.forEachIndexed { idx, mode ->
                        val label = when (mode) {
                            ScanMode.QUICK -> s.quickScan
                            ScanMode.FULL -> s.fullScan
                            ScanMode.FILE -> if (s.isArabic) "ملفات و SD" else "Files & SD"
                        }
                        SegmentedButton(
                            selected = selectedMode == mode,
                            onClick = { selectedMode = mode },
                            shape = SegmentedButtonDefaults.itemShape(idx, ScanMode.entries.size),
                            modifier = Modifier.testTag("scan_mode_${mode.code.lowercase()}"),
                        ) {
                            Text(label, style = MaterialTheme.typography.labelMedium, maxLines = 1)
                        }
                    }
                }
            }

            // Main Scanner Hero Card
            item {
                Surface(
                    modifier = Modifier.fillMaxWidth(),
                    shape = RoundedCornerShape(24.dp),
                    color = MaterialTheme.colorScheme.surface,
                    border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
                    tonalElevation = 1.dp,
                ) {
                    Column(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(20.dp),
                        horizontalAlignment = Alignment.CenterHorizontally,
                    ) {
                        if (selectedMode == ScanMode.FILE) {
                            if (isScanningFile) {
                                CircularProgressIndicator(modifier = Modifier.size(54.dp))
                                Spacer(modifier = Modifier.height(10.dp))
                                Text("جارٍ حساب بصمة SHA-256 وتحليل ترويسة الملف...")
                            } else if (folderScanProgress.isScanning) {
                                LinearProgressIndicator(modifier = Modifier.fillMaxWidth())
                                Spacer(modifier = Modifier.height(12.dp))
                                Text(
                                    text = "جارٍ فحص: ${folderScanProgress.currentFileName}",
                                    style = MaterialTheme.typography.titleSmall,
                                    fontWeight = FontWeight.Bold,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis,
                                )
                                Text(
                                    text = "تم فحص ${folderScanProgress.scannedFiles} ملف • تهديدات: ${folderScanProgress.threatsFound}",
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                )
                            } else {
                                Icon(
                                    imageVector = Icons.Rounded.SdStorage,
                                    contentDescription = null,
                                    tint = MaterialTheme.colorScheme.primary,
                                    modifier = Modifier.size(54.dp),
                                )
                                Spacer(modifier = Modifier.height(8.dp))
                                Text(
                                    text = s.storageScanTitle,
                                    style = MaterialTheme.typography.titleMedium,
                                    fontWeight = FontWeight.Bold,
                                )
                                Spacer(modifier = Modifier.height(4.dp))
                                Text(
                                    text = s.storageScanSubtitle,
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                )
                                Spacer(modifier = Modifier.height(10.dp))
                                SingleChoiceSegmentedButtonRow(modifier = Modifier.fillMaxWidth()) {
                                    SegmentedButton(
                                        selected = !preferFullFileScan,
                                        onClick = { onSetPreferFullFileScan(false) },
                                        shape = SegmentedButtonDefaults.itemShape(0, 2),
                                        modifier = Modifier.testTag("file_depth_quick"),
                                    ) {
                                        Text(
                                            if (s.isArabic) "سريع (20 MB / 150 ملف)" else "Quick (20MB / 150)",
                                            style = MaterialTheme.typography.labelSmall,
                                            maxLines = 1,
                                        )
                                    }
                                    SegmentedButton(
                                        selected = preferFullFileScan,
                                        onClick = { onSetPreferFullFileScan(true) },
                                        shape = SegmentedButtonDefaults.itemShape(1, 2),
                                        modifier = Modifier.testTag("file_depth_full"),
                                    ) {
                                        Text(
                                            if (s.isArabic) "عميق (60 MB / 500 ملف)" else "Full (60MB / 500)",
                                            style = MaterialTheme.typography.labelSmall,
                                            maxLines = 1,
                                        )
                                    }
                                }
                                Spacer(modifier = Modifier.height(12.dp))
                                Row(
                                    modifier = Modifier.fillMaxWidth(),
                                    horizontalArrangement = Arrangement.spacedBy(10.dp),
                                ) {
                                    Button(
                                        onClick = { folderPickerLauncher.launch(null) },
                                        enabled = manualFileScanEnabled,
                                        modifier = Modifier
                                            .weight(1f)
                                            .height(48.dp)
                                            .testTag("pick_folder_button"),
                                        shape = RoundedCornerShape(14.dp),
                                    ) {
                                        Icon(Icons.Rounded.FolderOpen, null, Modifier.size(18.dp))
                                        Spacer(Modifier.size(6.dp))
                                        Text(s.pickFolder, maxLines = 1)
                                    }
                                    OutlinedButton(
                                        onClick = onScanAuthorizedStorage,
                                        enabled = manualFileScanEnabled,
                                        modifier = Modifier
                                            .weight(1f)
                                            .height(48.dp)
                                            .testTag("scan_authorized_storage_button"),
                                        shape = RoundedCornerShape(14.dp),
                                    ) {
                                        Icon(Icons.Rounded.Radar, null, Modifier.size(18.dp))
                                        Spacer(Modifier.size(6.dp))
                                        Text(if (s.isArabic) "فحص كل التخزين" else "Scan all storage", maxLines = 1)
                                    }
                                }
                                Spacer(modifier = Modifier.height(8.dp))
                                Button(
                                    onClick = {
                                        mediaBatchLauncher.launch(
                                            PickVisualMediaRequest(ActivityResultContracts.PickVisualMedia.ImageAndVideo)
                                        )
                                    },
                                    enabled = manualFileScanEnabled,
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .height(48.dp)
                                        .testTag("pick_media_batch_button"),
                                    shape = RoundedCornerShape(14.dp),
                                ) {
                                    Icon(Icons.Rounded.PhotoLibrary, null, Modifier.size(18.dp))
                                    Spacer(Modifier.size(6.dp))
                                    Text(
                                        if (s.isArabic) "فحص الصور والفيديوهات الملغومة" else "Deep Media & Polyglot Scan",
                                        maxLines = 1,
                                    )
                                }
                                Spacer(modifier = Modifier.height(8.dp))
                                OutlinedButton(
                                    onClick = onRunEicarTest,
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .height(46.dp)
                                        .testTag("eicar_test_button"),
                                    shape = RoundedCornerShape(14.dp),
                                ) {
                                    Icon(Icons.Rounded.Science, null, Modifier.size(18.dp))
                                    Spacer(Modifier.size(6.dp))
                                    Text("اختبار محرك الكشف القياسي (EICAR)")
                                }
                            }
                        } else {
                            ScannerRadarRing(
                                progress = if (scanProgress.isScanning || scanProgress.scannedCount > 0) {
                                    scanProgress.progress
                                } else 0f,
                                isScanning = scanProgress.isScanning,
                                accentColor = radarAccent,
                            )

                            Spacer(modifier = Modifier.height(10.dp))

                            Text(
                                text = when {
                                    scanProgress.isScanning -> scanProgress.currentTargetName
                                    scanProgress.scannedCount > 0 -> "تم فحص ${scanProgress.scannedCount} من ${scanProgress.totalCount} تطبيق"
                                    else -> selectedMode.descriptionAr
                                },
                                style = MaterialTheme.typography.bodyMedium,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                                maxLines = 2,
                                overflow = TextOverflow.Ellipsis,
                            )

                            Spacer(modifier = Modifier.height(14.dp))

                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.spacedBy(8.dp),
                            ) {
                                MetricPillBox("تم فحصها", "${auditedApps.size}", modifier = Modifier.weight(1f))
                                MetricPillBox(
                                    label = "خطورة عالية",
                                    value = "$highCount",
                                    valueColor = if (highCount > 0) statusColorFor(RiskLevel.CRITICAL) else MaterialTheme.colorScheme.onSurface,
                                    modifier = Modifier.weight(1f),
                                )
                                MetricPillBox(
                                    label = "للمراجعة",
                                    value = "$warnCount",
                                    valueColor = if (warnCount > 0) statusColorFor(RiskLevel.WARNING) else MaterialTheme.colorScheme.onSurface,
                                    modifier = Modifier.weight(1f),
                                )
                            }

                            Spacer(modifier = Modifier.height(16.dp))

                            if (scanProgress.isScanning) {
                                OutlinedButton(
                                    onClick = onCancelScan,
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .height(48.dp)
                                        .testTag("stop_scan_button"),
                                    shape = RoundedCornerShape(14.dp),
                                    colors = ButtonDefaults.outlinedButtonColors(
                                        contentColor = MaterialTheme.colorScheme.error,
                                    ),
                                ) {
                                    Icon(Icons.Rounded.Stop, null, Modifier.size(18.dp))
                                    Spacer(Modifier.size(6.dp))
                                    Text("إيقاف الفحص")
                                }
                            } else {
                                Button(
                                    onClick = { onStartScan(selectedMode) },
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .height(48.dp)
                                        .testTag("start_scan_button"),
                                    shape = RoundedCornerShape(14.dp),
                                ) {
                                    Icon(
                                        if (selectedMode == ScanMode.FULL) Icons.Rounded.Radar else Icons.Rounded.PlayArrow,
                                        null,
                                        Modifier.size(20.dp),
                                    )
                                    Spacer(Modifier.size(6.dp))
                                    Text("بدء ${selectedMode.labelAr}")
                                }
                            }
                        }
                    }
                }
            }

            // Storage Volumes & Saved Folder Quick-Rescan when on FILE tab
            if (selectedMode == ScanMode.FILE) {
                item {
                    Surface(
                        modifier = Modifier.fillMaxWidth(),
                        shape = RoundedCornerShape(18.dp),
                        color = MaterialTheme.colorScheme.surface,
                        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
                    ) {
                        Column(
                            modifier = Modifier.padding(14.dp),
                            verticalArrangement = Arrangement.spacedBy(10.dp),
                        ) {
                            Row(
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(12.dp),
                            ) {
                                FeatureIconArt(
                                    iconResId = R.drawable.img_icon_storage,
                                    contentDescription = "فحص الملفات والذاكرة الخارجية",
                                    size = 44.dp,
                                )
                                Column(modifier = Modifier.weight(1f)) {
                                    Text(
                                        text = if (s.isArabic) "ميزة الفحص اليدوي للملفات والذاكرة (SD)" else "Manual File & SD Scanner",
                                        style = MaterialTheme.typography.titleSmall,
                                        fontWeight = FontWeight.Bold,
                                    )
                                    Text(
                                        text = if (manualFileScanEnabled) {
                                            if (s.isArabic) "مفعّلة لفحص أي ملف أو بطاقة ذاكرة وحذف الفيروسات" else "Active for file & SD scans"
                                        } else {
                                            if (s.isArabic) "متوقفة حالياً — اضغط تفعيل للاستخدام" else "Paused — tap Enable to scan"
                                        },
                                        style = MaterialTheme.typography.bodySmall,
                                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                                    )
                                }
                            }
                            FeatureEnableDisableRow(
                                enabled = manualFileScanEnabled,
                                isArabic = s.isArabic,
                                testTagPrefix = "scan_manual_file",
                                onEnable = { onSetManualFileScanEnabled(true) },
                                onDisable = { onSetManualFileScanEnabled(false) },
                            )
                        }
                    }
                }
                if (storageVolumes.isNotEmpty()) {
                    item {
                        SectionHeader(title = "وحدات التخزين المكتشفة")
                    }
                    items(storageVolumes, key = { it.id }) { vol ->
                        Surface(
                            modifier = Modifier
                                .fillMaxWidth()
                                .clip(RoundedCornerShape(16.dp))
                                .clickable(enabled = manualFileScanEnabled) { folderPickerLauncher.launch(null) },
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
                                    imageVector = if (vol.isRemovable) Icons.Rounded.SdStorage else Icons.Rounded.Storage,
                                    contentDescription = null,
                                    tint = MaterialTheme.colorScheme.primary,
                                    modifier = Modifier.size(26.dp),
                                )
                                Column(modifier = Modifier.weight(1f)) {
                                    Text(
                                        text = vol.label,
                                        style = MaterialTheme.typography.titleSmall,
                                        fontWeight = FontWeight.Bold,
                                    )
                                    val sub = if (vol.totalSpaceBytes > 0L) {
                                        "متاح ${formatBytesArabic(vol.freeSpaceBytes)} من ${formatBytesArabic(vol.totalSpaceBytes)}"
                                    } else {
                                        "اضغط لاختيار المجلد وفحص الذاكرة"
                                    }
                                    Text(
                                        text = sub,
                                        style = MaterialTheme.typography.bodySmall,
                                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                                    )
                                }
                                RiskBadge(
                                    level = RiskLevel.SAFE,
                                    customLabel = if (vol.isRemovable) "خارجية" else "داخلية",
                                )
                            }
                        }
                    }
                }

                if (savedStorageUris.isNotEmpty()) {
                    item {
                        SectionHeader(title = if (s.isArabic) "إعادة فحص سريعة للمجلدات المحفوظة" else "Saved Folders")
                        Spacer(Modifier.height(6.dp))
                        Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                            savedStorageUris.take(5).forEachIndexed { idx, uriStr ->
                                Surface(
                                    shape = RoundedCornerShape(14.dp),
                                    color = MaterialTheme.colorScheme.surface,
                                    border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
                                    modifier = Modifier.fillMaxWidth(),
                                ) {
                                    Row(
                                        modifier = Modifier.padding(start = 12.dp, end = 4.dp, top = 4.dp, bottom = 4.dp),
                                        verticalAlignment = Alignment.CenterVertically,
                                    ) {
                                        OutlinedButton(
                                            onClick = { onRescanSavedFolder(Uri.parse(uriStr)) },
                                            enabled = manualFileScanEnabled,
                                            shape = RoundedCornerShape(10.dp),
                                            modifier = Modifier.weight(1f).height(48.dp),
                                        ) {
                                            Icon(Icons.Rounded.FolderOpen, null, Modifier.size(16.dp))
                                            Spacer(Modifier.size(6.dp))
                                            Text(
                                                if (s.isArabic) "إعادة فحص مجلد #${idx + 1}" else "Rescan Folder #${idx + 1}",
                                                maxLines = 1,
                                            )
                                        }
                                        IconButton(
                                            onClick = { onRemoveSavedFolder(uriStr) },
                                            modifier = Modifier.testTag("remove_saved_folder_$idx"),
                                        ) {
                                            Icon(
                                                imageVector = Icons.Rounded.Close,
                                                contentDescription = if (s.isArabic) "إزالة المجلد المحفوظ" else "Remove saved folder",
                                                tint = MaterialTheme.colorScheme.onSurfaceVariant,
                                            )
                                        }
                                    }
                                }
                            }
                        }
                    }
                }

                if (folderScanProgress.scannedFiles > 0 && !folderScanProgress.isScanning) {
                    item {
                        Surface(
                            modifier = Modifier.fillMaxWidth(),
                            shape = RoundedCornerShape(18.dp),
                            color = statusContainerFor(
                                if (folderScanProgress.threatsFound > 0) RiskLevel.CRITICAL
                                else if (folderScanProgress.warningsFound > 0) RiskLevel.WARNING
                                else RiskLevel.SAFE
                            ).copy(alpha = 0.45f),
                        ) {
                            Column(
                                modifier = Modifier.padding(16.dp),
                                verticalArrangement = Arrangement.spacedBy(6.dp),
                            ) {
                                Text(
                                    text = "نتيجة فحص المجلد (${folderScanProgress.folderLabel})",
                                    style = MaterialTheme.typography.titleSmall,
                                    fontWeight = FontWeight.Bold,
                                )
                                Text(
                                    text = "تم فحص ${folderScanProgress.scannedFiles} ملف • تهديدات: ${folderScanProgress.threatsFound} • تحذيرات: ${folderScanProgress.warningsFound}",
                                    style = MaterialTheme.typography.bodySmall,
                                )
                                if (folderScanProgress.limitReached || folderScanProgress.skippedUnreadableCount > 0 || folderScanProgress.notFullyScannedCount > 0) {
                                    val notes = buildList {
                                        if (folderScanProgress.timedOut) {
                                            add("انتهت مهلة الجلسة المحددة (${folderScanProgress.scanModeLabel})")
                                        } else if (folderScanProgress.limitReached) {
                                            add("تم بلوغ حد الفحص (${folderScanProgress.scanModeLabel}: ${folderScanProgress.scannedFiles} ملف)")
                                        }
                                        if (folderScanProgress.notFullyScannedCount > 0) {
                                            add("${folderScanProgress.notFullyScannedCount} ملف لم يكتمل فحصه الداخلي (حجم كبير/مشفر/أرشيف تالف)")
                                        }
                                        if (folderScanProgress.skippedUnreadableCount > 0) {
                                            add("تعذر قراءة ${folderScanProgress.skippedUnreadableCount} عنصر بسبب قيود النظام")
                                        }
                                    }.joinToString(" • ")
                                    Text(
                                        text = notes,
                                        style = MaterialTheme.typography.labelSmall,
                                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                                    )
                                }
                                val removableFlagged = folderScanProgress.flaggedResults.filter { !it.sourceUri.isNullOrBlank() }
                                if (removableFlagged.isNotEmpty()) {
                                    var confirmBatchDelete by remember { mutableStateOf(false) }
                                    if (confirmBatchDelete) {
                                        AlertDialog(
                                            onDismissRequest = { confirmBatchDelete = false },
                                            title = { Text("حذف جميع الملفات المصابة؟", fontWeight = FontWeight.Bold) },
                                            text = {
                                                Text("سيتم حذف ${removableFlagged.size} ملف مصاب أو مشبوه نهائياً من التخزين.")
                                            },
                                            confirmButton = {
                                                Button(
                                                    onClick = {
                                                        confirmBatchDelete = false
                                                        onDeleteAllThreatFiles(removableFlagged)
                                                    },
                                                    colors = ButtonDefaults.buttonColors(
                                                        containerColor = statusColorFor(RiskLevel.CRITICAL),
                                                    ),
                                                ) {
                                                    Text("حذف الكل")
                                                }
                                            },
                                            dismissButton = {
                                                TextButton(onClick = { confirmBatchDelete = false }) {
                                                    Text("إلغاء")
                                                }
                                            },
                                        )
                                    }
                                    Spacer(modifier = Modifier.height(4.dp))
                                    Button(
                                        onClick = { confirmBatchDelete = true },
                                        modifier = Modifier
                                            .fillMaxWidth()
                                            .height(48.dp)
                                            .testTag("delete_all_threats_button"),
                                        shape = RoundedCornerShape(12.dp),
                                        colors = ButtonDefaults.buttonColors(
                                            containerColor = statusColorFor(RiskLevel.CRITICAL),
                                        ),
                                    ) {
                                        Icon(Icons.Rounded.DeleteForever, null, Modifier.size(18.dp))
                                        Spacer(Modifier.size(6.dp))
                                        Text(
                                            if (s.isArabic) "إزالة جميع التهديدات (${removableFlagged.size})"
                                            else "Clean All Threats (${removableFlagged.size})",
                                        )
                                    }
                                }
                            }
                        }
                    }
                    items(folderScanProgress.flaggedResults, key = { it.sha256 + it.fileName }) { fileRes ->
                        FileScanResultCard(
                            result = fileRes,
                            onQuarantine = { onQuarantineFile(fileRes) },
                            onDeleteFile = { onDeleteThreatFile(fileRes) },
                        )
                    }
                }

                if (lastFileResult != null) {
                    item {
                        FileScanResultCard(
                            result = lastFileResult,
                            onQuarantine = { onQuarantineFile(lastFileResult) },
                            onDeleteFile = { onDeleteThreatFile(lastFileResult) },
                        )
                    }
                }
            }

            // App Findings Section
            item {
                SectionHeader(title = "نتائج تحليل التطبيقات (${filteredApps.size})")
                Spacer(modifier = Modifier.height(8.dp))
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    AppResultFilter.entries.forEach { f ->
                        FilterChip(
                            selected = filter == f,
                            onClick = { filter = f },
                            label = { Text(f.labelAr, style = MaterialTheme.typography.labelMedium) },
                        )
                    }
                }
            }

            if (filteredApps.isEmpty()) {
                item {
                    Surface(
                        modifier = Modifier.fillMaxWidth(),
                        shape = RoundedCornerShape(18.dp),
                        color = statusContainerFor(RiskLevel.SAFE).copy(alpha = 0.55f),
                    ) {
                        Row(
                            modifier = Modifier.padding(18.dp),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(12.dp),
                        ) {
                            Icon(
                                imageVector = Icons.Rounded.Verified,
                                contentDescription = null,
                                tint = statusColorFor(RiskLevel.SAFE),
                                modifier = Modifier.size(30.dp),
                            )
                            Column {
                                Text(
                                    text = "لا توجد عناصر ضمن هذا التصنيف",
                                    style = MaterialTheme.typography.titleSmall,
                                    fontWeight = FontWeight.Bold,
                                )
                                Text(
                                    text = "لم يرصد محرك ريمو تطبيقات تحتاج إلى إجراء فوري هنا.",
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                )
                            }
                        }
                    }
                }
            } else {
                items(filteredApps, key = { it.packageName }) { appItem ->
                    AppAuditCard(
                        item = appItem,
                        expanded = expandedPkg == appItem.packageName,
                        onToggleExpand = {
                            expandedPkg = if (expandedPkg == appItem.packageName) null else appItem.packageName
                        },
                        onUninstall = {
                            val intent = Intent(Intent.ACTION_DELETE).apply {
                                data = Uri.parse("package:${appItem.packageName}")
                            }
                            uninstallLauncher.launch(intent)
                        },
                        onOpenAppInfo = {
                            val intent = Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS).apply {
                                data = Uri.parse("package:${appItem.packageName}")
                            }
                            context.startActivity(intent)
                        },
                        onQuarantine = { onQuarantineApp(appItem, "ISOLATED") },
                        onIgnore = { onQuarantineApp(appItem, "IGNORED") },
                    )
                }
            }

            if (scanRecords.isNotEmpty()) {
                item {
                    Spacer(modifier = Modifier.height(6.dp))
                    SectionHeader(title = "سجل الفحوصات السابقة")
                }
                items(scanRecords.take(8), key = { it.id }) { rec ->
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
                                imageVector = Icons.Rounded.History,
                                contentDescription = null,
                                tint = MaterialTheme.colorScheme.primary,
                                modifier = Modifier.size(22.dp),
                            )
                            Column(modifier = Modifier.weight(1f)) {
                                Text(
                                    text = "${scanTypeLabel(rec.scanType)} • ${formatArabicDateTime(rec.timestampMillis)}",
                                    style = MaterialTheme.typography.titleSmall,
                                    fontWeight = FontWeight.Bold,
                                )
                                Text(
                                    text = rec.summary,
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                    maxLines = 2,
                                )
                            }
                            Text(
                                text = "${rec.totalScanned}",
                                style = MaterialTheme.typography.labelLarge,
                                color = MaterialTheme.colorScheme.primary,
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
private fun AppAuditCard(
    item: AppAuditResult,
    expanded: Boolean,
    onToggleExpand: () -> Unit,
    onUninstall: () -> Unit,
    onOpenAppInfo: () -> Unit,
    onQuarantine: () -> Unit,
    onIgnore: () -> Unit,
) {
    Surface(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(18.dp))
            .clickable(onClick = onToggleExpand),
        shape = RoundedCornerShape(18.dp),
        color = MaterialTheme.colorScheme.surface,
        border = BorderStroke(
            1.dp,
            if (item.riskLevel == RiskLevel.SAFE) {
                MaterialTheme.colorScheme.outlineVariant
            } else {
                statusColorFor(item.riskLevel).copy(alpha = 0.35f)
            },
        ),
    ) {
        Column(modifier = Modifier.padding(14.dp)) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(12.dp),
            ) {
                AppIconImage(drawable = item.icon, contentDescription = item.appName, size = 44.dp)
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = item.appName,
                        style = MaterialTheme.typography.titleSmall,
                        fontWeight = FontWeight.Bold,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                    )
                    Text(
                        text = "${item.dangerousPermissions.size} صلاحية حساسة • درجة الخطر ${item.riskScore}/100",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        maxLines = 1,
                    )
                }
                    RiskBadge(level = item.riskLevel, customLabel = item.confidence.labelAr)
                    Icon(
                        imageVector = if (expanded) Icons.Rounded.ExpandLess else Icons.Rounded.ExpandMore,
                        contentDescription = "توسيع التفاصيل",
                        tint = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }

            AnimatedVisibility(visible = expanded) {
                Column(
                    modifier = Modifier.padding(top = 12.dp),
                    verticalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    Text(
                        text = buildString {
                            append("الحزمة: ${item.packageName} • الإصدار ${item.versionName}")
                            if (item.targetSdkVersion > 0) {
                                append(" • targetSDK ${item.targetSdkVersion}")
                            }
                            if (item.minSdkVersion > 0) {
                                append(" • minSDK ${item.minSdkVersion}")
                            }
                            if (item.exportedRiskCount > 0) {
                                append(" • مكونات مكشوفة: ${item.exportedRiskCount}")
                            }
                            if (item.nativeLibCount > 0) {
                                append(" • مكتبات .so: ${item.nativeLibCount}")
                            }
                        },
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                    Text(
                        text = "حالة الفحص: ${item.completionStatus.labelAr} • ${item.confidence.labelAr}",
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.primary,
                    )
                    if (item.scanScopeNoteAr.isNotBlank()) {
                        Text(
                            text = item.scanScopeNoteAr,
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                    if (item.signingCertSha256Prefix.isNotEmpty()) {
                        Text(
                            text = if (item.isDebugSigned) {
                                "شهادة التوقيع (تحذير Debug): ${item.signingCertSha256Prefix}…"
                            } else {
                                "شهادة التوقيع SHA-256: ${item.signingCertSha256Prefix}…"
                            },
                            style = MaterialTheme.typography.labelSmall,
                            color = if (item.isDebugSigned) statusColorFor(RiskLevel.CRITICAL) else MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                    if (item.sha256Prefix.isNotEmpty()) {
                        Text(
                            text = "SHA-256: ${item.sha256Prefix}…",
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.primary,
                        )
                    }
                    if (item.findings.isEmpty()) {
                        Text(
                            text = "لم يُرصد تهديد أو مؤشر شاذ وفق القواعد المحلية المتاحة.",
                            style = MaterialTheme.typography.bodySmall,
                            color = statusColorFor(RiskLevel.SAFE),
                        )
                    } else {
                        item.findings.forEach { f ->
                            Surface(
                                color = statusContainerFor(f.severity).copy(alpha = 0.55f),
                                shape = RoundedCornerShape(12.dp),
                                modifier = Modifier.fillMaxWidth(),
                            ) {
                                Column(
                                    modifier = Modifier.padding(10.dp),
                                    verticalArrangement = Arrangement.spacedBy(3.dp),
                                ) {
                                    Text(
                                        text = buildString {
                                            append(f.titleAr)
                                            if (!f.ruleId.isNullOrBlank()) append(" [${f.ruleId}]")
                                        },
                                        style = MaterialTheme.typography.labelLarge,
                                        color = statusColorFor(f.severity),
                                        fontWeight = FontWeight.Bold,
                                    )
                                    Text(
                                        text = f.detailAr,
                                        style = MaterialTheme.typography.bodySmall,
                                        color = MaterialTheme.colorScheme.onSurface,
                                    )
                                    if (f.remediationAr.isNotBlank()) {
                                        Text(
                                            text = "التوصية: ${f.remediationAr}",
                                            style = MaterialTheme.typography.labelSmall,
                                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                                        )
                                    }
                                }
                            }
                        }
                    }

                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        if (!item.isSystemApp) {
                            Button(
                                onClick = onUninstall,
                                modifier = Modifier.weight(1f).height(44.dp),
                                shape = RoundedCornerShape(12.dp),
                                colors = ButtonDefaults.buttonColors(
                                    containerColor = statusColorFor(RiskLevel.CRITICAL),
                                ),
                            ) {
                                Icon(Icons.Rounded.DeleteForever, null, Modifier.size(16.dp))
                                Spacer(Modifier.size(4.dp))
                                Text("إزالة", style = MaterialTheme.typography.labelMedium)
                            }
                            OutlinedButton(
                                onClick = onQuarantine,
                                modifier = Modifier.weight(1f).height(44.dp),
                                shape = RoundedCornerShape(12.dp),
                            ) {
                                Icon(Icons.Rounded.Block, null, Modifier.size(16.dp))
                                Spacer(Modifier.size(4.dp))
                                Text("عزل وحظر", style = MaterialTheme.typography.labelMedium)
                            }
                        }
                        OutlinedButton(
                            onClick = onOpenAppInfo,
                            modifier = Modifier.weight(1f).height(44.dp),
                            shape = RoundedCornerShape(12.dp),
                        ) {
                            Icon(Icons.Rounded.Info, null, Modifier.size(16.dp))
                            Spacer(Modifier.size(4.dp))
                            Text("الإعدادات", style = MaterialTheme.typography.labelMedium)
                        }
                    }
                    if (item.riskLevel != RiskLevel.SAFE) {
                        TextButton(onClick = onIgnore, modifier = Modifier.align(Alignment.End)) {
                            Text("تجاهل هذا التنبيه")
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun FileScanResultCard(
    result: FileScanResult,
    onQuarantine: () -> Unit,
    onDeleteFile: () -> Unit,
) {
    var showDeleteConfirm by remember { mutableStateOf(false) }

    if (showDeleteConfirm) {
        AlertDialog(
            onDismissRequest = { showDeleteConfirm = false },
            title = { Text("حذف الملف نهائياً؟", fontWeight = FontWeight.Bold) },
            text = {
                Text("سيتم حذف «${result.fileName}» نهائياً من ذاكرة الهاتف أو البطاقة الخارجية ولا يمكن التراجع.")
            },
            confirmButton = {
                Button(
                    onClick = {
                        showDeleteConfirm = false
                        onDeleteFile()
                    },
                    colors = ButtonDefaults.buttonColors(
                        containerColor = statusColorFor(RiskLevel.CRITICAL),
                    ),
                ) {
                    Text("حذف نهائي")
                }
            },
            dismissButton = {
                TextButton(onClick = { showDeleteConfirm = false }) {
                    Text("إلغاء")
                }
            },
        )
    }

    Surface(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(20.dp),
        color = statusContainerFor(result.riskLevel).copy(alpha = 0.45f),
        border = BorderStroke(1.dp, statusColorFor(result.riskLevel).copy(alpha = 0.4f)),
    ) {
        Column(
            modifier = Modifier.padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Text(
                    text = result.verdictTitleAr,
                    style = MaterialTheme.typography.titleMedium,
                    fontWeight = FontWeight.Bold,
                    color = statusColorFor(result.riskLevel),
                    modifier = Modifier.weight(1f),
                )
                RiskBadge(level = result.riskLevel, customLabel = result.confidence.labelAr)
            }
            Text(text = result.verdictDetailAr, style = MaterialTheme.typography.bodySmall)
            Surface(
                shape = RoundedCornerShape(12.dp),
                color = MaterialTheme.colorScheme.surface.copy(alpha = 0.85f),
                modifier = Modifier.fillMaxWidth(),
            ) {
                Column(
                    modifier = Modifier.padding(12.dp),
                    verticalArrangement = Arrangement.spacedBy(4.dp),
                ) {
                    Text("الملف: ${result.fileName}", style = MaterialTheme.typography.labelLarge)
                    Text("النوع الحقيقي: ${result.detectedFileType} • الوضع: ${result.scanModeLabel}", style = MaterialTheme.typography.bodySmall)
                    Text("نطاق الفحص: ${result.completionStatus.labelAr}", style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.primary)
                    Text(
                        "الحجم: ${formatBytesArabic(result.sizeBytes)} • العشوائية: ${"%.2f".format(result.entropy)}",
                        style = MaterialTheme.typography.bodySmall,
                    )
                    Text(
                        "SHA-256: ${result.sha256.take(32)}…",
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.primary,
                    )
                    Text(
                        "MD5: ${result.md5}",
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                    if (result.matchedRuleIds.isNotEmpty()) {
                        Text(
                            "القواعد المطابقة: ${result.matchedRuleIds.joinToString("، ")}",
                            style = MaterialTheme.typography.labelSmall,
                            color = statusColorFor(result.riskLevel),
                        )
                    }
                    if (!result.scanLimitsNoteAr.isNullOrBlank()) {
                        Text(
                            result.scanLimitsNoteAr,
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                }
            }
            result.findings.forEach { f ->
                Surface(
                    color = MaterialTheme.colorScheme.surface.copy(alpha = 0.8f),
                    shape = RoundedCornerShape(10.dp),
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Column(modifier = Modifier.padding(10.dp), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                        Text(
                            buildString {
                                append(f.titleAr)
                                if (!f.ruleId.isNullOrBlank()) append(" [${f.ruleId}]")
                            },
                            style = MaterialTheme.typography.labelLarge,
                            color = statusColorFor(f.severity),
                            fontWeight = FontWeight.Bold,
                        )
                        Text(f.detailAr, style = MaterialTheme.typography.bodySmall)
                        if (f.remediationAr.isNotBlank()) {
                            Text(
                                "التوصية: ${f.remediationAr}",
                                style = MaterialTheme.typography.labelSmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                        }
                    }
                }
            }
            if (result.riskLevel != RiskLevel.SAFE) {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    if (!result.sourceUri.isNullOrBlank()) {
                        Button(
                            onClick = { showDeleteConfirm = true },
                            modifier = Modifier
                                .fillMaxWidth()
                                .height(48.dp)
                                .testTag("delete_threat_file_button"),
                            shape = RoundedCornerShape(12.dp),
                            colors = ButtonDefaults.buttonColors(
                                containerColor = statusColorFor(RiskLevel.CRITICAL),
                            ),
                        ) {
                            Icon(Icons.Rounded.DeleteForever, contentDescription = null, modifier = Modifier.size(18.dp))
                            Spacer(Modifier.size(6.dp))
                            Text("حذف الملف الضار نهائياً")
                        }
                    }
                    OutlinedButton(
                        onClick = onQuarantine,
                        modifier = Modifier
                            .fillMaxWidth()
                            .height(48.dp)
                            .testTag("quarantine_file_button"),
                        shape = RoundedCornerShape(12.dp),
                    ) {
                        Icon(Icons.Rounded.Block, contentDescription = null, modifier = Modifier.size(18.dp))
                        Spacer(Modifier.size(6.dp))
                        Text("إضافة بصمة الملف للحجر الصحي")
                    }
                }
            }
        }
    }
}

private fun scanTypeLabel(code: String): String = when (code) {
    "QUICK" -> "فحص سريع"
    "FULL" -> "فحص شامل"
    "FILE" -> "فحص ملف"
    "FOLDER" -> "فحص مجلد / SD"
    "INSTALL" -> "فحص عند التثبيت"
    "AUTO" -> "فحص تلقائي"
    else -> "فحص أمني"
}
