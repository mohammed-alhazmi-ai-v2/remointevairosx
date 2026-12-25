package com.example.ui.viewmodel

import android.app.Application
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.content.Intent
import android.net.VpnService
import android.net.Uri
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import com.example.SecurityShieldApp
import com.example.data.local.AppLanguage
import com.example.data.local.AutoScanInterval
import com.example.data.local.BehavioralEventEntity
import com.example.data.local.FirewallEventEntity
import com.example.data.local.FirewallRuleEntity
import com.example.data.local.QuarantinedItemEntity
import com.example.data.local.ScanRecordEntity
import com.example.data.local.SecuritySettings
import com.example.data.local.ThemeMode
import com.example.security.behavior.BehavioralMonitor
import com.example.security.engine.AppIntegrityMonitor
import com.example.security.engine.AppSecurityScanner
import com.example.security.engine.AttackSurfaceReport
import com.example.security.engine.CanaryTrapReport
import com.example.security.engine.CanaryTrapStatus
import com.example.security.engine.ClipboardAuditResult
import com.example.security.engine.ClipboardThreatInspector
import com.example.security.engine.DevicePostureAuditor
import com.example.security.engine.FileSecurityScanner
import com.example.security.engine.FolderScanProgress
import com.example.security.engine.HomographAnalysisResult
import com.example.security.engine.HomographTyposquatAnalyzer
import com.example.security.engine.IntegritySnapshotSummary
import com.example.security.engine.PasswordHealthResult
import com.example.security.engine.PasswordLeakChecker
import com.example.security.engine.PasteLinkInspector
import com.example.security.engine.PasteLinkReport
import com.example.security.engine.RansomwareCanaryEngine
import com.example.security.engine.SecurityRadarEngine
import com.example.security.engine.StorageVolumeScanner
import com.example.security.engine.StorageVolumeSummary
import com.example.security.engine.ThermalGuard
import com.example.security.engine.ThermalSnapshot
import com.example.security.engine.UrlPhishingAnalyzer
import com.example.security.engine.WifiSecurityAuditor
import com.example.security.engine.WifiSecurityReport
import com.example.security.firewall.FirewallLiveState
import com.example.security.firewall.FirewallStateBus
import com.example.security.firewall.SecurityFirewallVpnService
import com.example.security.model.AppAuditResult
import com.example.security.model.DeviceAuditItem
import com.example.security.model.FileScanResult
import com.example.security.model.FirewallAppItem
import com.example.security.model.PermissionCategoryAudit
import com.example.security.model.RiskLevel
import com.example.security.model.ScanCompletionStatus
import com.example.security.model.ScanConfidence
import com.example.security.model.ScanLimitConfig
import com.example.security.model.ScanMode
import com.example.security.model.ScanProgressState
import com.example.security.model.UrlCheckResult
import com.example.security.notification.ThreatAlertNotifier
import com.example.security.quarantine.VaultQuarantineOutcome
import com.example.security.quarantine.VaultRestoreOutcome
import com.example.security.rules.RuleBundleStatus
import com.example.security.rules.RuleUpdateOutcome
import com.example.security.scheduler.AutoScanScheduler
import kotlinx.coroutines.Job
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.launch

class SecurityViewModel(application: Application) : AndroidViewModel(application) {

    private val app = application as SecurityShieldApp
    private val repository = app.repository
    private val ruleRepository = app.ruleRepository
    private val quarantineVault = app.quarantineVault
    private val behavioralMonitor = BehavioralMonitor(repository)
    private val appScanner = AppSecurityScanner(application)
    private val fileScanner = FileSecurityScanner(application)
    private val storageScanner = StorageVolumeScanner(application)
    private val postureAuditor = DevicePostureAuditor(application)
    private val wifiAuditor = WifiSecurityAuditor(application)
    private val integrityMonitor = AppIntegrityMonitor(application)
    private val canaryEngine = RansomwareCanaryEngine(application)

    val ruleBundleStatus: StateFlow<RuleBundleStatus> = ruleRepository.status

    private val _isUpdatingRules = MutableStateFlow(false)
    val isUpdatingRules: StateFlow<Boolean> = _isUpdatingRules.asStateFlow()

    private val _pendingRestoreItem = MutableStateFlow<QuarantinedItemEntity?>(null)
    val pendingRestoreItem: StateFlow<QuarantinedItemEntity?> = _pendingRestoreItem.asStateFlow()

    private val _integritySummary = MutableStateFlow(IntegritySnapshotSummary(0L, 0, emptyList()))
    val integritySummary: StateFlow<IntegritySnapshotSummary> = _integritySummary.asStateFlow()

    private val _clipboardResult = MutableStateFlow<ClipboardAuditResult?>(null)
    val clipboardResult: StateFlow<ClipboardAuditResult?> = _clipboardResult.asStateFlow()

    private val _canaryReport = MutableStateFlow(
        CanaryTrapReport(CanaryTrapStatus.UNARMED, 0L, 0L, emptyList())
    )
    val canaryReport: StateFlow<CanaryTrapReport> = _canaryReport.asStateFlow()

    private val _homographResult = MutableStateFlow<HomographAnalysisResult?>(null)
    val homographResult: StateFlow<HomographAnalysisResult?> = _homographResult.asStateFlow()

    private val _pasteLinkReport = MutableStateFlow<PasteLinkReport?>(null)
    val pasteLinkReport: StateFlow<PasteLinkReport?> = _pasteLinkReport.asStateFlow()

    private val _thermalSnapshot = MutableStateFlow<ThermalSnapshot?>(null)
    val thermalSnapshot: StateFlow<ThermalSnapshot?> = _thermalSnapshot.asStateFlow()

    private val _isRefreshingThermal = MutableStateFlow(false)
    val isRefreshingThermal: StateFlow<Boolean> = _isRefreshingThermal.asStateFlow()

    private val _performanceReport = MutableStateFlow<com.example.security.engine.PerformanceReport?>(null)
    val performanceReport: StateFlow<com.example.security.engine.PerformanceReport?> = _performanceReport.asStateFlow()

    private val _isScanningPerformance = MutableStateFlow(false)
    val isScanningPerformance: StateFlow<Boolean> = _isScanningPerformance.asStateFlow()

    private val _cleanupResult = MutableStateFlow<com.example.security.engine.PerformanceBooster.CleanupResult?>(null)
    val cleanupResult: StateFlow<com.example.security.engine.PerformanceBooster.CleanupResult?> = _cleanupResult.asStateFlow()

    private val _isBoosting = MutableStateFlow(false)
    val isBoosting: StateFlow<Boolean> = _isBoosting.asStateFlow()

    private val _wifiSecurityReport = MutableStateFlow(wifiAuditor.inspect())
    val wifiSecurityReport: StateFlow<WifiSecurityReport> = _wifiSecurityReport.asStateFlow()

    private val _passwordHealthResult = MutableStateFlow<PasswordHealthResult?>(null)
    val passwordHealthResult: StateFlow<PasswordHealthResult?> = _passwordHealthResult.asStateFlow()

    private val _isCheckingPasswordBreach = MutableStateFlow(false)
    val isCheckingPasswordBreach: StateFlow<Boolean> = _isCheckingPasswordBreach.asStateFlow()

    val settings: StateFlow<SecuritySettings> = repository.settingsFlow.stateIn(
        scope = viewModelScope,
        started = SharingStarted.WhileSubscribed(5000),
        initialValue = SecuritySettings(),
    )

    val hasSeenOnboarding: StateFlow<Boolean?> = repository.settingsFlow
        .map<SecuritySettings, Boolean?> { it.hasSeenOnboarding }
        .stateIn(
            scope = viewModelScope,
            started = SharingStarted.WhileSubscribed(5000),
            initialValue = null,
        )

    val scanRecords: StateFlow<List<ScanRecordEntity>> = repository.scanRecordsFlow.stateIn(
        scope = viewModelScope,
        started = SharingStarted.WhileSubscribed(5000),
        initialValue = emptyList(),
    )

    val quarantinedItems: StateFlow<List<QuarantinedItemEntity>> =
        repository.quarantinedItemsFlow.stateIn(
            scope = viewModelScope,
            started = SharingStarted.WhileSubscribed(5000),
            initialValue = emptyList(),
        )

    val firewallRules: StateFlow<List<FirewallRuleEntity>> = repository.firewallRulesFlow.stateIn(
        scope = viewModelScope,
        started = SharingStarted.WhileSubscribed(5000),
        initialValue = emptyList(),
    )

    val firewallEvents: StateFlow<List<FirewallEventEntity>> =
        repository.firewallEventsFlow.stateIn(
            scope = viewModelScope,
            started = SharingStarted.WhileSubscribed(5000),
            initialValue = emptyList(),
        )

    val behavioralEvents: StateFlow<List<BehavioralEventEntity>> =
        repository.behavioralEventsFlow.stateIn(
            scope = viewModelScope,
            started = SharingStarted.WhileSubscribed(5000),
            initialValue = emptyList(),
        )

    val firewallLiveState: StateFlow<FirewallLiveState> = FirewallStateBus.state

    private val _auditedApps = MutableStateFlow<List<AppAuditResult>>(emptyList())
    val auditedApps: StateFlow<List<AppAuditResult>> = _auditedApps.asStateFlow()

    private val _scanProgress = MutableStateFlow(ScanProgressState())
    val scanProgress: StateFlow<ScanProgressState> = _scanProgress.asStateFlow()

    private val _lastFileResult = MutableStateFlow<FileScanResult?>(null)
    val lastFileResult: StateFlow<FileScanResult?> = _lastFileResult.asStateFlow()

    private val _isScanningFile = MutableStateFlow(false)
    val isScanningFile: StateFlow<Boolean> = _isScanningFile.asStateFlow()

    private val _folderScanProgress = MutableStateFlow(FolderScanProgress())
    val folderScanProgress: StateFlow<FolderScanProgress> = _folderScanProgress.asStateFlow()

    private val _storageVolumes = MutableStateFlow<List<StorageVolumeSummary>>(emptyList())
    val storageVolumes: StateFlow<List<StorageVolumeSummary>> = _storageVolumes.asStateFlow()

    private val _deviceAuditItems = MutableStateFlow<List<DeviceAuditItem>>(emptyList())
    val deviceAuditItems: StateFlow<List<DeviceAuditItem>> = _deviceAuditItems.asStateFlow()

    private val _urlCheckResult = MutableStateFlow<UrlCheckResult?>(null)
    val urlCheckResult: StateFlow<UrlCheckResult?> = _urlCheckResult.asStateFlow()

    private val _isCheckingUrl = MutableStateFlow(false)
    val isCheckingUrl: StateFlow<Boolean> = _isCheckingUrl.asStateFlow()

    private val _statusMessage = MutableStateFlow<String?>(null)
    val statusMessage: StateFlow<String?> = _statusMessage.asStateFlow()

    private val _autoScanScheduled = MutableStateFlow(false)
    val autoScanScheduled: StateFlow<Boolean> = _autoScanScheduled.asStateFlow()

    private var scanJob: Job? = null

    val firewallApps: StateFlow<List<FirewallAppItem>> = combine(
        _auditedApps,
        firewallRules,
    ) { apps, rules ->
        val blockedMap = rules.associateBy { it.packageName }
        apps.filter { it.packageName != app.packageName }
            .map { a ->
                FirewallAppItem(
                    packageName = a.packageName,
                    appName = a.appName,
                    isSystemApp = a.isSystemApp,
                    hasInternetPermission = a.requestedPermissions.contains("android.permission.INTERNET"),
                    isBlocked = blockedMap[a.packageName]?.isBlocked == true,
                    riskLevel = a.riskLevel,
                    icon = a.icon,
                )
            }
            .sortedWith(
                compareByDescending<FirewallAppItem> { it.isBlocked }
                    .thenByDescending { it.riskLevel.weight }
                    .thenBy { it.appName }
            )
    }.stateIn(viewModelScope, SharingStarted.WhileSubscribed(5000), emptyList())

    val permissionCategories: StateFlow<List<PermissionCategoryAudit>> = _auditedApps.combine(
        quarantinedItems
    ) { apps, _ ->
        listOf(
            PermissionCategoryAudit(
                id = "camera",
                titleAr = "الوصول إلى الكاميرا",
                permissionNames = listOf("android.permission.CAMERA"),
                appsHoldingPermission = apps.filter {
                    it.requestedPermissions.contains("android.permission.CAMERA")
                },
            ),
            PermissionCategoryAudit(
                id = "mic",
                titleAr = "الميكروفون وتسجيل الصوت",
                permissionNames = listOf("android.permission.RECORD_AUDIO"),
                appsHoldingPermission = apps.filter {
                    it.requestedPermissions.contains("android.permission.RECORD_AUDIO")
                },
            ),
            PermissionCategoryAudit(
                id = "location",
                titleAr = "الموقع الجغرافي الدقيق",
                permissionNames = listOf(
                    "android.permission.ACCESS_FINE_LOCATION",
                    "android.permission.ACCESS_COARSE_LOCATION",
                ),
                appsHoldingPermission = apps.filter {
                    it.requestedPermissions.contains("android.permission.ACCESS_FINE_LOCATION")
                },
            ),
            PermissionCategoryAudit(
                id = "sms",
                titleAr = "الرسائل النصية (SMS)",
                permissionNames = listOf(
                    "android.permission.READ_SMS",
                    "android.permission.SEND_SMS",
                    "android.permission.RECEIVE_SMS",
                ),
                appsHoldingPermission = apps.filter { a ->
                    a.requestedPermissions.any {
                        it == "android.permission.READ_SMS" ||
                            it == "android.permission.SEND_SMS" ||
                            it == "android.permission.RECEIVE_SMS"
                    }
                },
            ),
            PermissionCategoryAudit(
                id = "contacts",
                titleAr = "جهات الاتصال",
                permissionNames = listOf("android.permission.READ_CONTACTS"),
                appsHoldingPermission = apps.filter {
                    it.requestedPermissions.contains("android.permission.READ_CONTACTS")
                },
            ),
            PermissionCategoryAudit(
                id = "overlay",
                titleAr = "الظهور فوق التطبيقات الأخرى",
                permissionNames = listOf("android.permission.SYSTEM_ALERT_WINDOW"),
                appsHoldingPermission = apps.filter {
                    it.requestedPermissions.contains("android.permission.SYSTEM_ALERT_WINDOW")
                },
            ),
            PermissionCategoryAudit(
                id = "install",
                titleAr = "تثبيت تطبيقات خارجية",
                permissionNames = listOf("android.permission.REQUEST_INSTALL_PACKAGES"),
                appsHoldingPermission = apps.filter {
                    it.requestedPermissions.contains("android.permission.REQUEST_INSTALL_PACKAGES")
                },
            ),
        )
    }.stateIn(viewModelScope, SharingStarted.WhileSubscribed(5000), emptyList())

    val securityScore: StateFlow<Int> = combine(
        _auditedApps,
        quarantinedItems,
        _deviceAuditItems,
        settings,
        ruleBundleStatus,
    ) { apps, quarantined, posture, prefs, rulesStatus ->
        val pWarn = posture.count { it.riskLevel == RiskLevel.WARNING }
        val pCrit = posture.count { it.riskLevel == RiskLevel.CRITICAL }
        if (!prefs.masterProtectionEnabled) {
            minOf(45, prefs.lastSecurityScore)
        } else if (apps.isEmpty()) {
            appScanner.calculateOverallScore(
                apps = emptyList(),
                quarantinedKeys = emptySet(),
                postureWarnings = pWarn,
                postureCritical = pCrit,
                lastScanMillis = prefs.lastScanMillis,
                wasPartialScan = true,
                rulesOutdated = rulesStatus.isOutdated,
            )
        } else {
            val qKeys = quarantined.map { it.itemKey }.toSet()
            val hasPartial = apps.any { it.completionStatus != ScanCompletionStatus.COMPLETE }
            appScanner.calculateOverallScore(
                apps = apps,
                quarantinedKeys = qKeys,
                postureWarnings = pWarn,
                postureCritical = pCrit,
                lastScanMillis = if (prefs.lastScanMillis > 0L) prefs.lastScanMillis else System.currentTimeMillis(),
                wasPartialScan = hasPartial,
                rulesOutdated = rulesStatus.isOutdated,
            )
        }
    }.stateIn(viewModelScope, SharingStarted.WhileSubscribed(5000), 70)

    val attackSurfaceReport: StateFlow<AttackSurfaceReport> = combine(
        _auditedApps,
        _deviceAuditItems,
        settings,
        firewallLiveState,
        _canaryReport,
    ) { apps, posture, prefs, fw, canary ->
        SecurityRadarEngine.evaluate(
            apps = apps,
            deviceAudit = posture,
            settings = prefs,
            firewallState = fw,
            canaryReport = canary,
            integrityCaptured = _integritySummary.value.capturedAtMillis > 0L,
        )
    }.stateIn(
        viewModelScope,
        SharingStarted.WhileSubscribed(5000),
        AttackSurfaceReport(emptyList(), 100, emptyList(), emptyList()),
    )

    init {
        refreshDeviceAudit()
        refreshStorageVolumes()
        checkCanaryTraps(silent = true)
        refreshRulesQuietly()
        syncAutoScanScheduleOnLaunch()
        syncProtectionStatusNotification()
        preloadInstalledAppsQuietly()
    }

    private fun syncProtectionStatusNotification() {
        viewModelScope.launch {
            ThreatAlertNotifier.notifyProtectionStatus(
                app,
                repository.settingsFlow.first().masterProtectionEnabled,
            )
        }
    }

    private fun refreshRulesQuietly() {
        viewModelScope.launch {
            val connectivity = app.getSystemService(ConnectivityManager::class.java)
            val network = connectivity?.activeNetwork
            val capabilities = connectivity?.getNetworkCapabilities(network)
            val hasInternet = capabilities?.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET) == true
            if (hasInternet) {
                runCatching { ruleRepository.refreshDefaultSignedBundle() }
            }
        }
    }

    private fun syncAutoScanScheduleOnLaunch() {
        viewModelScope.launch {
            val prefs = repository.settingsFlow.first()
            val shouldRun = prefs.masterProtectionEnabled && prefs.autoScanEnabled
            val ok = AutoScanScheduler.schedule(
                context = app,
                enabled = shouldRun,
                interval = prefs.autoScanInterval,
                chargingOnly = prefs.scanOnlyWhileCharging,
            )
            _autoScanScheduled.value = shouldRun && ok
        }
    }

    private fun preloadInstalledAppsQuietly() {
        viewModelScope.launch {
            try {
                val packages = appScanner.listLaunchablePackages()
                val loaded = packages.map { pkg ->
                    appScanner.inspectPackage(pkg, computeApkHash = false, includeIcons = true)
                }.sortedByDescending { it.riskScore }
                _auditedApps.value = loaded
            } catch (_: Exception) {
            }
        }
    }

    fun refreshDeviceAudit() {
        viewModelScope.launch {
            _deviceAuditItems.value = postureAuditor.runAudit()
            _wifiSecurityReport.value = wifiAuditor.inspect()
        }
    }

    fun refreshWifiInspection() {
        viewModelScope.launch {
            _wifiSecurityReport.value = wifiAuditor.inspect()
        }
    }

    fun auditPassword(password: String, checkOnline: Boolean) {
        if (password.isEmpty()) {
            _passwordHealthResult.value = PasswordLeakChecker.evaluateOffline("")
            return
        }
        if (!checkOnline) {
            _passwordHealthResult.value = PasswordLeakChecker.evaluateOffline(password)
            return
        }
        viewModelScope.launch {
            _isCheckingPasswordBreach.value = true
            try {
                _passwordHealthResult.value = PasswordLeakChecker.checkBreachKAnonymity(password)
            } finally {
                _isCheckingPasswordBreach.value = false
            }
        }
    }

    fun refreshStorageVolumes() {
        viewModelScope.launch {
            _storageVolumes.value = storageScanner.getDeviceStorageVolumes()
        }
    }

    fun refreshInstalledAppsAfterUninstall() {
        viewModelScope.launch {
            val packages = appScanner.listLaunchablePackages()
            val loaded = packages.map { pkg ->
                appScanner.inspectPackage(pkg, computeApkHash = false, includeIcons = true)
            }.sortedByDescending { it.riskScore }
            _auditedApps.value = loaded
            _deviceAuditItems.value = postureAuditor.runAudit()
        }
    }

    fun startScan(mode: ScanMode) {
        if (mode == ScanMode.FILE) return
        scanJob?.cancel()
        scanJob = viewModelScope.launch {
            val startTime = System.currentTimeMillis()
            val packages = appScanner.listLaunchablePackages()
            val total = packages.size.coerceAtLeast(1)
            val collected = mutableListOf<AppAuditResult>()
            val quarantinedKeys = quarantinedItems.value.map { it.itemKey }.toSet()
            var criticalCount = 0
            var warningCount = 0

            _scanProgress.value = ScanProgressState(
                isScanning = true,
                activeMode = mode,
                progress = 0.02f,
                currentTargetName = "تهيئة محرك ريمو انتيفيروس...",
                scannedCount = 0,
                totalCount = total,
            )

            packages.forEachIndexed { index, pkg ->
                val result = appScanner.inspectPackage(
                    packageInfo = pkg,
                    computeApkHash = (mode == ScanMode.FULL),
                    includeIcons = true,
                )
                collected.add(result)
                if (!quarantinedKeys.contains(result.packageName)) {
                    when (result.riskLevel) {
                        RiskLevel.CRITICAL -> criticalCount++
                        RiskLevel.WARNING -> warningCount++
                        RiskLevel.SAFE -> Unit
                    }
                }
                _scanProgress.value = ScanProgressState(
                    isScanning = true,
                    activeMode = mode,
                    progress = (index + 1).toFloat() / total.toFloat(),
                    currentTargetName = result.appName,
                    scannedCount = index + 1,
                    totalCount = total,
                    highRiskFound = criticalCount,
                    warningFound = warningCount,
                )
                delay(if (mode == ScanMode.FULL) 50L else 28L)
            }

            val posture = postureAuditor.runAudit()
            _deviceAuditItems.value = posture
            _auditedApps.value = collected.sortedByDescending { it.riskScore }

            val pWarn = posture.count { it.riskLevel == RiskLevel.WARNING }
            val pCrit = posture.count { it.riskLevel == RiskLevel.CRITICAL }
            val now = System.currentTimeMillis()
            val hasIncomplete = collected.any { it.completionStatus != ScanCompletionStatus.COMPLETE }
            val score = appScanner.calculateOverallScore(
                apps = collected,
                quarantinedKeys = quarantinedKeys,
                postureWarnings = pWarn,
                postureCritical = pCrit,
                lastScanMillis = now,
                wasPartialScan = hasIncomplete,
                rulesOutdated = ruleBundleStatus.value.isOutdated,
            )
            val duration = now - startTime

            behavioralMonitor.recordMultiIndicatorSpikes(
                apps = collected.filterNot { quarantinedKeys.contains(it.packageName) },
                existingEvents = behavioralEvents.value,
            )

            repository.insertScanRecord(
                ScanRecordEntity(
                    scanType = mode.code,
                    timestampMillis = now,
                    totalScanned = collected.size,
                    highRiskCount = criticalCount,
                    warningCount = warningCount,
                    durationMillis = duration,
                    summary = if (criticalCount + warningCount == 0) {
                        "فحص ${mode.labelAr} — لم يُرصد تهديد وفق القواعد المحلية المتاحة"
                    } else {
                        "رُصد $criticalCount خطورة عالية و$warningCount ملاحظة للمراجعة"
                    },
                )
            )
            repository.recordScanSummary(now, score, criticalCount + warningCount)

            _scanProgress.value = ScanProgressState(
                isScanning = false,
                activeMode = mode,
                progress = 1f,
                currentTargetName = "اكتمل الفحص",
                scannedCount = collected.size,
                totalCount = collected.size,
                highRiskFound = criticalCount,
                warningFound = warningCount,
                isPartialScope = true,
                scopeSummaryAr = "تم فحص التطبيقات الظاهرة للمشغّل وبيانات الحزمة المتاحة محلياً.",
            )
            _statusMessage.value = if (criticalCount + warningCount == 0) {
                "اكتمل الفحص — لم يُرصد تهديد وفق القواعد المحلية المتاحة."
            } else {
                val topThreat = collected
                    .filterNot { quarantinedKeys.contains(it.packageName) }
                    .sortedByDescending { it.riskScore }
                    .firstOrNull { it.riskLevel != RiskLevel.SAFE }
                    ?.appName
                if (criticalCount > 0 && repository.settingsFlow.first().notificationsEnabled) {
                    ThreatAlertNotifier.notifyManualScanThreats(
                        context = app,
                        totalScanned = collected.size,
                        criticalCount = criticalCount,
                        warningCount = warningCount,
                        topThreatName = topThreat,
                    )
                }
                if (criticalCount > 0) {
                    "اكتمل الفحص — رُصد $criticalCount تهديد مؤكد محليًا، مع $warningCount ملاحظة للمراجعة."
                } else {
                    "اكتمل الفحص — توجد $warningCount ملاحظة إعداد/سلوك للمراجعة، ولم يُرصد تهديد مؤكد."
                }
            }
        }
    }

    fun cancelScan() {
        scanJob?.cancel()
        _scanProgress.value = _scanProgress.value.copy(
            isScanning = false,
            currentTargetName = "تم إيقاف الفحص",
        )
    }

    fun scanFileUri(uri: Uri) {
        viewModelScope.launch {
            val prefs = repository.settingsFlow.first()
            if (!prefs.manualFileScanEnabled) {
                _statusMessage.value = "ميزة الفحص اليدوي للملفات متوقفة حالياً — قم بتفعيلها أولاً."
                return@launch
            }
            val scanCfg = if (prefs.preferFullFileScan) ScanLimitConfig.FULL_PRESET else ScanLimitConfig.QUICK_PRESET
            _isScanningFile.value = true
            val start = System.currentTimeMillis()
            try {
                val res = fileScanner.scanUri(uri, config = scanCfg)
                _lastFileResult.value = res
                repository.insertScanRecord(
                    ScanRecordEntity(
                        scanType = "FILE",
                        timestampMillis = System.currentTimeMillis(),
                        totalScanned = 1,
                        highRiskCount = if (res.riskLevel == RiskLevel.CRITICAL) 1 else 0,
                        warningCount = if (res.riskLevel == RiskLevel.WARNING) 1 else 0,
                        durationMillis = System.currentTimeMillis() - start,
                        summary = "فحص ملف يدوي (${scanCfg.modeName}): ${res.fileName} — ${res.confidence.labelAr}",
                    )
                )
                if (res.riskLevel != RiskLevel.SAFE && prefs.notificationsEnabled) {
                    ThreatAlertNotifier.notifyFileOrFolderThreat(
                        context = app,
                        targetName = res.fileName,
                        riskLevel = res.riskLevel,
                        reason = res.findings.firstOrNull()?.titleAr ?: res.verdictTitleAr,
                        isFolder = false,
                    )
                }
            } catch (e: Exception) {
                _statusMessage.value = e.message ?: "تعذر قراءة الملف المحدد"
            } finally {
                _isScanningFile.value = false
            }
        }
    }

    fun scanFolderTreeUri(treeUri: Uri, persistPermission: Boolean = true) {
        viewModelScope.launch {
            val prefs = repository.settingsFlow.first()
            if (!prefs.manualFileScanEnabled) {
                _statusMessage.value = "ميزة الفحص اليدوي للملفات والمجلدات متوقفة حالياً — قم بتفعيلها أولاً."
                return@launch
            }
            if (persistPermission) {
                try {
                    app.contentResolver.takePersistableUriPermission(
                        treeUri,
                        Intent.FLAG_GRANT_READ_URI_PERMISSION,
                    )
                    repository.addSavedStorageUri(treeUri.toString())
                } catch (_: Exception) {
                }
            }
            val scanCfg = if (prefs.preferFullFileScan) ScanLimitConfig.FULL_PRESET else ScanLimitConfig.QUICK_PRESET
            val start = System.currentTimeMillis()
            val finalProgress = storageScanner.scanDocumentTree(
                treeUri = treeUri,
                scanLimitConfig = scanCfg,
            ) { prog ->
                _folderScanProgress.value = prog
            }
            repository.insertScanRecord(
                ScanRecordEntity(
                    scanType = "FOLDER",
                    timestampMillis = System.currentTimeMillis(),
                    totalScanned = finalProgress.scannedFiles,
                    highRiskCount = finalProgress.threatsFound,
                    warningCount = finalProgress.warningsFound,
                    durationMillis = System.currentTimeMillis() - start,
                    summary = "فحص مجلد (${finalProgress.folderLabel} • ${scanCfg.modeName}): ${finalProgress.scannedFiles} ملف — ${finalProgress.threatsFound} تهديد",
                )
            )
            _statusMessage.value = when {
                finalProgress.threatsFound > 0 || finalProgress.warningsFound > 0 -> {
                    val highestRisk = if (finalProgress.threatsFound > 0) RiskLevel.CRITICAL else RiskLevel.WARNING
                    val topReason = finalProgress.flaggedResults.firstOrNull()?.findings?.firstOrNull()?.titleAr
                        ?: "تم اكتشاف ملفات ضارة أو مشبوهة"
                    if (prefs.notificationsEnabled) {
                        ThreatAlertNotifier.notifyFileOrFolderThreat(
                            context = app,
                            targetName = finalProgress.folderLabel.ifBlank { "الذاكرة" },
                            riskLevel = highestRisk,
                            reason = topReason,
                            isFolder = true,
                            flaggedCount = finalProgress.threatsFound + finalProgress.warningsFound,
                        )
                    }
                    "اكتمل فحص ${finalProgress.scannedFiles} ملف — رُصد ${finalProgress.threatsFound} تهديد و${finalProgress.warningsFound} تحذير."
                }
                finalProgress.limitReached || finalProgress.notFullyScannedCount > 0 || finalProgress.skippedUnreadableCount > 0 ->
                    "فحص جزئي لـ ${finalProgress.scannedFiles} ملف (${finalProgress.notFullyScannedCount + finalProgress.skippedUnreadableCount} عنصر لم يكتمل) — لم يُرصد تهديد بالجزء المفحوص."
                else ->
                    "اكتمل فحص ${finalProgress.scannedFiles} ملف — لم يُرصد تهديد وفق القواعد المحلية المتاحة."
            }
        }
    }

    /**
     * Scans every folder previously authorized through Android's system picker.
     * No file upload or per-file selection is required; Android still requires
     * a one-time folder grant before an app can read user storage.
     */
    fun scanAllAuthorizedStorage() {
        viewModelScope.launch {
            val prefs = repository.settingsFlow.first()
            if (!prefs.manualFileScanEnabled) {
                _statusMessage.value = "ميزة فحص التخزين متوقفة حالياً — قم بتفعيلها أولاً."
                return@launch
            }
            val savedUris = prefs.savedStorageUris.toList()
            if (savedUris.isEmpty()) {
                _statusMessage.value = "للفحص الكامل، امنح التطبيق صلاحية مجلد الذاكرة مرة واحدة عبر زر (اختيار مجلد). بعدها سيُفحص تلقائياً دون رفع ملفات فردية."
                return@launch
            }
            savedUris.forEach { uriString ->
                scanFolderTreeUri(Uri.parse(uriString), persistPermission = false)
            }
        }
    }

    fun scanMediaUris(uris: List<Uri>) {
        if (uris.isEmpty()) return
        viewModelScope.launch {
            val prefs = repository.settingsFlow.first()
            if (!prefs.manualFileScanEnabled) {
                _statusMessage.value = "ميزة الفحص اليدوي للملفات والوسائط متوقفة حالياً — قم بتفعيلها أولاً."
                return@launch
            }
            val scanCfg = if (prefs.preferFullFileScan) ScanLimitConfig.FULL_PRESET else ScanLimitConfig.QUICK_PRESET
            val start = System.currentTimeMillis()
            val label = "الصور والفيديوهات (${uris.size} ملف)"
            var scanned = 0
            var threats = 0
            var warnings = 0
            var partialCount = 0
            var skipped = 0
            val flagged = mutableListOf<FileScanResult>()

            _folderScanProgress.value = FolderScanProgress(
                isScanning = true,
                folderLabel = label,
                currentFileName = "تحليل الصور والفيديوهات بحثاً عن حمولات ملغومة...",
                scanModeLabel = scanCfg.modeName,
            )

            uris.forEach { uri ->
                scanned++
                try {
                    val res = fileScanner.scanUri(uri, config = scanCfg)
                    if (res.confidence == ScanConfidence.NOT_FULLY_SCANNED) {
                        partialCount++
                    }
                    when (res.riskLevel) {
                        RiskLevel.CRITICAL -> {
                            threats++
                            flagged.add(res)
                        }
                        RiskLevel.WARNING -> {
                            warnings++
                            flagged.add(res)
                        }
                        RiskLevel.SAFE -> {
                            if (res.confidence == ScanConfidence.NOT_FULLY_SCANNED) {
                                flagged.add(res)
                            }
                        }
                    }
                    _folderScanProgress.value = FolderScanProgress(
                        isScanning = true,
                        scannedFiles = scanned,
                        currentFileName = res.fileName,
                        threatsFound = threats,
                        warningsFound = warnings,
                        notFullyScannedCount = partialCount,
                        folderLabel = label,
                        flaggedResults = flagged.toList(),
                        skippedUnreadableCount = skipped,
                        scanModeLabel = scanCfg.modeName,
                    )
                } catch (_: Exception) {
                    skipped++
                }
            }

            _folderScanProgress.value = FolderScanProgress(
                isScanning = false,
                scannedFiles = scanned,
                currentFileName = "اكتمل فحص $scanned ملف وسائط",
                threatsFound = threats,
                warningsFound = warnings,
                notFullyScannedCount = partialCount,
                folderLabel = label,
                flaggedResults = flagged.toList(),
                skippedUnreadableCount = skipped,
                scanModeLabel = scanCfg.modeName,
            )

            repository.insertScanRecord(
                ScanRecordEntity(
                    scanType = "FILE",
                    timestampMillis = System.currentTimeMillis(),
                    totalScanned = scanned,
                    highRiskCount = threats,
                    warningCount = warnings,
                    durationMillis = System.currentTimeMillis() - start,
                    summary = if (threats + warnings == 0) {
                        "فحص وسائط ($scanned ملف): لم يُرصد تهديد وفق القواعد المحلية"
                    } else {
                        "فحص وسائط: رُصد $threats ملف مشبوه و$warnings تحذير"
                    },
                )
            )

            _statusMessage.value = when {
                threats + warnings > 0 -> {
                    if (prefs.notificationsEnabled) {
                        ThreatAlertNotifier.notifyFileOrFolderThreat(
                            context = app,
                            targetName = "الوسائط المحددة",
                            riskLevel = if (threats > 0) RiskLevel.CRITICAL else RiskLevel.WARNING,
                            reason = flagged.firstOrNull()?.findings?.firstOrNull()?.titleAr ?: "رُصدت وسائط مشبوهة",
                            isFolder = true,
                            flaggedCount = threats + warnings,
                        )
                    }
                    "تحذير: تم رصد $threats عنصر عالي الخطورة و$warnings تحذير داخل الوسائط."
                }
                partialCount + skipped > 0 ->
                    "فحص وسائط جزئي ($scanned ملف؛ تعذر إكمال ${partialCount + skipped} عنصر) — لم يُرصد تهديد بالجزء المفحوص."
                else ->
                    "اكتمل فحص $scanned صورة/فيديو — لم يُرصد تهديد وفق القواعد المحلية المتاحة."
            }
        }
    }

    fun removeSavedStorageUri(uriString: String) {
        viewModelScope.launch {
            repository.removeSavedStorageUri(uriString)
        }
    }

    fun runEicarSelfTest() {
        viewModelScope.launch {
            _isScanningFile.value = true
            delay(320L)
            val res = fileScanner.runEicarSelfTest()
            _lastFileResult.value = res
            repository.insertScanRecord(
                ScanRecordEntity(
                    scanType = "FILE",
                    timestampMillis = System.currentTimeMillis(),
                    totalScanned = 1,
                    highRiskCount = 1,
                    warningCount = 0,
                    durationMillis = 320L,
                    summary = "اختبار محرك الكشف القياسي EICAR — تم الالتقاط بنجاح",
                )
            )
            _isScanningFile.value = false
            if (repository.settingsFlow.first().notificationsEnabled) {
                ThreatAlertNotifier.notifyFileOrFolderThreat(
                    context = app,
                    targetName = res.fileName,
                    riskLevel = res.riskLevel,
                    reason = "نجح اختبار إشعارات الخلفية وقفل الشاشة بالتقاط توقيع EICAR القياسي.",
                    isFolder = false,
                )
            }
            _statusMessage.value = "نجح الاختبار: محرك ريمو التقط توقيع EICAR القياسي وأرسل تنبيهاً."
        }
    }

    fun quarantineApp(item: AppAuditResult, status: String = "ISOLATED") {
        viewModelScope.launch {
            val topReason = item.findings.firstOrNull()?.titleAr ?: "صلاحيات مرتفعة الحساسية"
            repository.upsertQuarantinedItem(
                QuarantinedItemEntity(
                    itemKey = item.packageName,
                    title = item.appName,
                    subtitle = item.packageName,
                    itemType = "APP",
                    riskLevel = item.riskLevel.name,
                    reason = topReason,
                    quarantinedAtMillis = System.currentTimeMillis(),
                    sha256Hash = item.sha256Prefix,
                    status = status,
                )
            )
            if (status == "ISOLATED") {
                repository.setFirewallRule(item.packageName, item.appName, isBlocked = true)
                SecurityFirewallVpnService.reload(app)
                _statusMessage.value = "تم نقل ${item.appName} إلى قائمة العزل وحظر اتصاله."
            } else {
                _statusMessage.value = "تم تجاهل تنبيه ${item.appName}."
            }
        }
    }

    fun quarantineFile(file: FileScanResult) {
        viewModelScope.launch {
            val sourceUriStr = file.sourceUri
            if (!sourceUriStr.isNullOrBlank()) {
                val parsedUri = runCatching { Uri.parse(sourceUriStr) }.getOrNull()
                if (parsedUri != null) {
                    when (val outcome = quarantineVault.quarantineSafDocument(parsedUri, file.fileName, file.sha256)) {
                        is VaultQuarantineOutcome.Isolated -> {
                            repository.upsertQuarantinedItem(
                                QuarantinedItemEntity(
                                    itemKey = "file:${outcome.sha256}",
                                    title = file.fileName,
                                    subtitle = file.detectedFileType,
                                    itemType = "FILE",
                                    riskLevel = file.riskLevel.name,
                                    reason = file.findings.firstOrNull()?.titleAr ?: file.verdictTitleAr,
                                    quarantinedAtMillis = System.currentTimeMillis(),
                                    sha256Hash = outcome.sha256,
                                    status = "ISOLATED",
                                    vaultFileName = outcome.vaultFileName,
                                    originalUri = sourceUriStr,
                                    originalSizeBytes = outcome.sizeBytes,
                                    detectedRuleIds = file.matchedRuleIds.joinToString(","),
                                )
                            )
                            behavioralMonitor.recordQuarantineAction(
                                restored = false,
                                itemKey = "file:${outcome.sha256}",
                                title = file.fileName,
                                detail = if (outcome.sourceDeleted) {
                                    "عُزل الملف مشفراً بـ AES-256-GCM وحُذف المصدر الأصلي بعد التحقق من SHA-256."
                                } else {
                                    "حُفظت نسخة مشفرة بالخزينة؛ تعذر حذف المصدر الأصلي من مزود التخزين."
                                },
                            )
                            if (outcome.sourceDeleted) {
                                removeFileResultFromActiveUi(sourceUriStr)
                            }
                            _statusMessage.value = if (outcome.sourceDeleted) {
                                "تم عزل «${file.fileName}» داخل الخزينة المشفرة وإزالة الأصل بنجاح."
                            } else {
                                "حُفظت نسخة مشفرة من «${file.fileName}» بالخزينة؛ يُنصح بحذف الأصل يدوياً بسبب قيود المزود."
                            }
                            return@launch
                        }
                        is VaultQuarantineOutcome.Failed -> {
                            _statusMessage.value = outcome.reasonAr
                            return@launch
                        }
                    }
                }
            }

            // Internal self-test or virtual item with no physical SAF URI
            repository.upsertQuarantinedItem(
                QuarantinedItemEntity(
                    itemKey = "file:${file.sha256}",
                    title = file.fileName,
                    subtitle = file.detectedFileType,
                    itemType = "FILE",
                    riskLevel = file.riskLevel.name,
                    reason = file.findings.firstOrNull()?.titleAr ?: file.verdictTitleAr,
                    quarantinedAtMillis = System.currentTimeMillis(),
                    sha256Hash = file.sha256,
                    status = "ISOLATED",
                    detectedRuleIds = file.matchedRuleIds.joinToString(","),
                )
            )
            _statusMessage.value = "تم تسجيل بصمة ${file.fileName} في سجل الحجر الصحي."
        }
    }

    private fun removeFileResultFromActiveUi(uriStr: String) {
        if (_lastFileResult.value?.sourceUri == uriStr) {
            _lastFileResult.value = null
        }
        val currentFolder = _folderScanProgress.value
        if (currentFolder.flaggedResults.any { it.sourceUri == uriStr }) {
            val remaining = currentFolder.flaggedResults.filterNot { it.sourceUri == uriStr }
            _folderScanProgress.value = currentFolder.copy(
                flaggedResults = remaining,
                threatsFound = remaining.count { it.riskLevel == RiskLevel.CRITICAL },
                warningsFound = remaining.count { it.riskLevel == RiskLevel.WARNING },
            )
        }
    }

    fun deleteThreatFile(file: FileScanResult) {
        val uriStr = file.sourceUri
        if (uriStr.isNullOrBlank()) {
            _statusMessage.value = "هذا الملف اختبار داخلي ولا يوجد ملف فعلي على الذاكرة لحذفه."
            return
        }
        viewModelScope.launch {
            val deleted = fileScanner.deleteThreatFile(uriStr)
            if (deleted) {
                removeFileResultFromActiveUi(uriStr)
                val existing = repository.getQuarantinedItemByKey("file:${file.sha256}")
                if (existing != null && existing.vaultFileName.isNotBlank()) {
                    quarantineVault.deleteVaultFile(existing.vaultFileName)
                }
                repository.deleteQuarantinedItem("file:${file.sha256}")
                repository.insertScanRecord(
                    ScanRecordEntity(
                        scanType = "FILE",
                        timestampMillis = System.currentTimeMillis(),
                        totalScanned = 1,
                        highRiskCount = 0,
                        warningCount = 0,
                        durationMillis = 0L,
                        summary = "تم حذف الملف المهدد نهائياً: ${file.fileName}",
                    )
                )
                _statusMessage.value = "تم حذف الملف «${file.fileName}» نهائياً بنجاح."
            } else {
                _statusMessage.value = "تعذر حذف الملف من النظام — قد يكون محمياً أو تمت إزالته مسبقاً."
            }
        }
    }

    fun deleteAllFlaggedFiles(files: List<FileScanResult>) {
        val removable = files.filter { !it.sourceUri.isNullOrBlank() }
        if (removable.isEmpty()) {
            _statusMessage.value = "لا توجد ملفات فعلية قابلة للحذف في القائمة الحالية."
            return
        }
        viewModelScope.launch {
            val uris = removable.mapNotNull { it.sourceUri }
            val (deletedCount, failedCount) = fileScanner.deleteThreatFiles(uris)
            if (deletedCount > 0) {
                val removedSet = uris.toSet()
                if (removedSet.contains(_lastFileResult.value?.sourceUri)) {
                    _lastFileResult.value = null
                }
                val currentFolder = _folderScanProgress.value
                val remaining = currentFolder.flaggedResults.filterNot {
                    it.sourceUri != null && removedSet.contains(it.sourceUri) && failedCount == 0
                }
                _folderScanProgress.value = currentFolder.copy(
                    flaggedResults = if (failedCount == 0) emptyList() else remaining,
                    threatsFound = if (failedCount == 0) 0 else remaining.count { it.riskLevel == RiskLevel.CRITICAL },
                    warningsFound = if (failedCount == 0) 0 else remaining.count { it.riskLevel == RiskLevel.WARNING },
                )
                removable.forEach {
                    val existing = repository.getQuarantinedItemByKey("file:${it.sha256}")
                    if (existing != null && existing.vaultFileName.isNotBlank()) {
                        quarantineVault.deleteVaultFile(existing.vaultFileName)
                    }
                    repository.deleteQuarantinedItem("file:${it.sha256}")
                }
                repository.insertScanRecord(
                    ScanRecordEntity(
                        scanType = "FILE",
                        timestampMillis = System.currentTimeMillis(),
                        totalScanned = deletedCount,
                        highRiskCount = 0,
                        warningCount = 0,
                        durationMillis = 0L,
                        summary = "تنظيف جماعي: تم حذف $deletedCount ملف نهائياً",
                    )
                )
                _statusMessage.value = if (failedCount == 0) {
                    "تم حذف جميع الملفات المحددة ($deletedCount ملف) نهائياً بنجاح."
                } else {
                    "تم حذف $deletedCount ملف، وتعذر حذف $failedCount ملف بسبب قيود الحماية."
                }
            } else {
                _statusMessage.value = "تعذر حذف الملفات من المزود الحالي — تحقق من أذونات المجلد."
            }
        }
    }

    fun restoreQuarantinedItem(itemKey: String) {
        confirmRestoreQuarantinedItem(itemKey)
    }

    fun confirmRestoreQuarantinedItem(itemKey: String) {
        viewModelScope.launch {
            val item = repository.getQuarantinedItemByKey(itemKey)
                ?: quarantinedItems.value.firstOrNull { it.itemKey == itemKey }
            if (item == null) {
                repository.deleteQuarantinedItem(itemKey)
                return@launch
            }
            if (item.itemType != "FILE") {
                repository.deleteQuarantinedItem(itemKey)
                repository.setFirewallRule(itemKey, item.title, isBlocked = false)
                SecurityFirewallVpnService.reload(app)
                behavioralMonitor.recordQuarantineAction(
                    restored = true,
                    itemKey = itemKey,
                    title = item.title,
                    detail = "أُزيل التطبيق من قائمة العزل ورُفع حظر الشبكة المحلي عنه.",
                )
                _statusMessage.value = "تمت استعادة التطبيق من الحجر الصحي ورفع حظر الشبكة عنه."
                return@launch
            }

            if (item.vaultFileName.isBlank()) {
                repository.deleteQuarantinedItem(itemKey)
                behavioralMonitor.recordQuarantineAction(
                    restored = true,
                    itemKey = itemKey,
                    title = item.title,
                    detail = "أُزيل سجل البصمة من الحجر الصحي.",
                )
                _statusMessage.value = "تمت إزالة سجل الملف من الحجر الصحي."
                return@launch
            }

            when (val outcome = quarantineVault.tryRestoreToOriginal(item)) {
                is VaultRestoreOutcome.Restored -> {
                    quarantineVault.deleteVaultFile(item.vaultFileName)
                    repository.deleteQuarantinedItem(itemKey)
                    behavioralMonitor.recordQuarantineAction(
                        restored = true,
                        itemKey = itemKey,
                        title = item.title,
                        detail = "فُك التشفير وتحققت SHA-256 واستُعيد الملف (${outcome.bytesWritten} بايت).",
                    )
                    _statusMessage.value = "تمت استعادة «${item.title}» من الخزينة المشفرة بعد التحقق من سلامته."
                }
                is VaultRestoreOutcome.NeedsDestinationPicker -> {
                    _pendingRestoreItem.value = item
                }
                is VaultRestoreOutcome.Failed -> {
                    _statusMessage.value = outcome.reasonAr
                }
            }
        }
    }

    fun completeRestoreToDestination(destinationUri: Uri) {
        val item = _pendingRestoreItem.value ?: return
        _pendingRestoreItem.value = null
        viewModelScope.launch {
            when (val outcome = quarantineVault.restoreToUri(item.vaultFileName, item.sha256Hash, destinationUri)) {
                is VaultRestoreOutcome.Restored -> {
                    quarantineVault.deleteVaultFile(item.vaultFileName)
                    repository.deleteQuarantinedItem(item.itemKey)
                    behavioralMonitor.recordQuarantineAction(
                        restored = true,
                        itemKey = item.itemKey,
                        title = item.title,
                        detail = "استُعيد الملف لوجهة مختارة عبر SAF بعد التحقق من SHA-256.",
                    )
                    _statusMessage.value = "تم فك تشفير «${item.title}» واستعادته للوجهة المحددة."
                }
                is VaultRestoreOutcome.NeedsDestinationPicker -> {
                    _pendingRestoreItem.value = item
                }
                is VaultRestoreOutcome.Failed -> {
                    _statusMessage.value = outcome.reasonAr
                }
            }
        }
    }

    fun clearPendingRestoreItem() {
        _pendingRestoreItem.value = null
    }

    fun permanentlyDeleteQuarantinedItem(itemKey: String) {
        viewModelScope.launch {
            val item = repository.getQuarantinedItemByKey(itemKey)
                ?: quarantinedItems.value.firstOrNull { it.itemKey == itemKey }
            if (item != null && item.vaultFileName.isNotBlank()) {
                quarantineVault.deleteVaultFile(item.vaultFileName)
            }
            repository.deleteQuarantinedItem(itemKey)
            if (item != null && item.itemType == "APP") {
                repository.setFirewallRule(itemKey, item.title, isBlocked = false)
                SecurityFirewallVpnService.reload(app)
            }
            _statusMessage.value = "تم حذف العنصر نهائياً من خزينة الحجر الصحي."
        }
    }

    fun toggleFirewallRule(appItem: FirewallAppItem, blocked: Boolean) {
        viewModelScope.launch {
            repository.setFirewallRule(appItem.packageName, appItem.appName, blocked)
            SecurityFirewallVpnService.reload(app)
        }
    }

    fun blockAllRiskyAppsInFirewall() {
        viewModelScope.launch {
            val candidates = firewallApps.value.filter {
                !it.isSystemApp &&
                    it.hasInternetPermission &&
                    !it.isBlocked &&
                    it.riskLevel != RiskLevel.SAFE
            }
            if (candidates.isEmpty()) {
                _statusMessage.value = "جميع التطبيقات عالية الخطورة والمشبوهة محظورة مسبقاً أو لا توجد تطبيقات مشبوهة."
                return@launch
            }
            candidates.forEach { item ->
                repository.setFirewallRule(item.packageName, item.appName, isBlocked = true)
            }
            SecurityFirewallVpnService.reload(app)
            _statusMessage.value = "تم حظر الإنترنت عن ${candidates.size} تطبيق مشبوه / عالي الخطورة."
        }
    }

    fun toggleFirewallLockdown(enabled: Boolean) {
        viewModelScope.launch {
            repository.setFirewallLockdownMode(enabled)
            SecurityFirewallVpnService.reload(app)
            _statusMessage.value = if (enabled) {
                "تم تفعيل وضع الإغلاق الكامل للشبكة."
            } else {
                "تم العودة لوضع التصفية حسب التطبيقات."
            }
        }
    }

    fun setPersistentFirewallEnabled(enabled: Boolean) {
        viewModelScope.launch {
            repository.setPersistentFirewallEnabled(enabled)
            _statusMessage.value = if (enabled) {
                "حُفظ طلب استعادة الجدار بعد إعادة التشغيل؛ شغّل VPN من شاشة الجدار أولاً واسمح به من Android."
            } else {
                "تعطلت استعادة الجدار تلقائياً؛ الجدار الجاري يستمر حتى توقفه من مفتاح التشغيل الرئيسي."
            }
        }
    }

    fun setDnsThreatGuardEnabled(enabled: Boolean) {
        viewModelScope.launch {
            repository.setDnsThreatGuardEnabled(enabled)
            SecurityFirewallVpnService.reload(app)
        }
    }

    fun clearFirewallEvents() {
        viewModelScope.launch {
            repository.clearFirewallEvents()
            repository.resetTrafficCounters()
            _statusMessage.value = "تم مسح سجل جدار الحماية."
        }
    }

    fun checkUrl(rawUrl: String) {
        if (rawUrl.isBlank()) return
        if (!settings.value.webLinkProtectionEnabled) {
            _statusMessage.value = "حماية روابط الويب متوقفة حالياً — قم بتفعيلها أولاً."
            return
        }
        _urlCheckResult.value = UrlPhishingAnalyzer.analyze(rawUrl)
        viewModelScope.launch {
            _isCheckingUrl.value = true
            try {
                _urlCheckResult.value = UrlPhishingAnalyzer.analyzeLive(rawUrl)
            } finally {
                _isCheckingUrl.value = false
            }
        }
    }

    fun captureIntegrityBaseline() {
        viewModelScope.launch {
            if (!repository.settingsFlow.first().integrityMonitorEnabled) {
                _statusMessage.value = "مراقبة بصمة التطبيقات متوقفة حالياً — قم بتفعيلها أولاً."
                return@launch
            }
            val apps = _auditedApps.value.ifEmpty {
                val pkgs = appScanner.listLaunchablePackages()
                pkgs.map { appScanner.inspectPackage(it, computeApkHash = false, includeIcons = true) }
                    .also { _auditedApps.value = it }
            }
            integrityMonitor.captureBaseline(apps)
            _integritySummary.value = integrityMonitor.compareWithBaseline(apps)
            _statusMessage.value = "تم حفظ بصمة الأمان المرجعية لـ ${apps.size} تطبيق."
        }
    }

    fun refreshIntegrityComparison() {
        viewModelScope.launch {
            if (!repository.settingsFlow.first().integrityMonitorEnabled) {
                _statusMessage.value = "مراقبة بصمة التطبيقات متوقفة حالياً — قم بتفعيلها أولاً."
                return@launch
            }
            val apps = _auditedApps.value.ifEmpty {
                val pkgs = appScanner.listLaunchablePackages()
                pkgs.map { appScanner.inspectPackage(it, computeApkHash = false, includeIcons = true) }
                    .also { _auditedApps.value = it }
            }
            val summary = integrityMonitor.compareWithBaseline(apps)
            _integritySummary.value = summary
            behavioralMonitor.evaluateIntegrityDrift(summary, behavioralEvents.value)
            _statusMessage.value = if (summary.capturedAtMillis == 0L) {
                "لم يتم حفظ بصمة مرجعية بعد — اضغط «حفظ البصمة» أولاً."
            } else if (summary.alerts.isEmpty()) {
                "تم التحقق من ${summary.appCount} تطبيق — لا يوجد أي تعديل أو صلاحيات مضافة."
            } else {
                "تم رصد ${summary.alerts.size} تنبيه تغيّر في صلاحيات أو مصدر التطبيقات!"
            }
        }
    }

    fun inspectClipboardText(text: String) {
        if (!settings.value.clipboardGuardEnabled) {
            _statusMessage.value = "فاحص الحافظة الذكي متوقف حالياً — قم بتفعيله أولاً."
            return
        }
        _clipboardResult.value = ClipboardThreatInspector.inspect(text)
    }

    fun armCanaryTraps() {
        viewModelScope.launch {
            repository.setRansomwareCanaryEnabled(true)
            _canaryReport.value = canaryEngine.armCanaryTraps()
            _statusMessage.value = "تم نشر وتفعيل 3 فخاخ فدية (Canary) بنجاح."
        }
    }

    fun armCanaryInSharedFolder(treeUri: Uri) {
        viewModelScope.launch {
            repository.setRansomwareCanaryEnabled(true)
            val (ok, report) = canaryEngine.armSharedFolderCanary(treeUri)
            _canaryReport.value = report
            _statusMessage.value = if (ok) {
                "تم زرع فخ فدية حقيقي داخل المجلد المشترك لحماية ملفاتك من التشفير."
            } else {
                "تعذر إنشاء فخ الفدية في هذا المجلد — تأكد من منح صلاحية الكتابة عبر منتقي النظام."
            }
        }
    }

    fun checkCanaryTraps(silent: Boolean = false) {
        viewModelScope.launch {
            val report = canaryEngine.checkIntegrity()
            _canaryReport.value = report
            if (report.overallStatus == CanaryTrapStatus.BREACHED) {
                val reason = report.breachReasonAr ?: "تم رصد عبث بأحد ملفات فخاخ الفدية!"
                behavioralMonitor.recordCanaryBreach(reason)
                if (repository.settingsFlow.first().notificationsEnabled) {
                    ThreatAlertNotifier.notifyCanaryBreach(
                        context = app,
                        reason = reason,
                    )
                }
            }
            if (!silent) {
                _statusMessage.value = when (report.overallStatus) {
                    CanaryTrapStatus.INTACT -> "جميع فخاخ الفدية سليمة ولم يتم العبث بها."
                    CanaryTrapStatus.BREACHED -> report.breachReasonAr ?: "تحذير! تم المساس بفخاخ الفدية!"
                    CanaryTrapStatus.UNARMED -> "فخاخ الفدية غير مفعّلة حالياً."
                }
            } else if (report.overallStatus == CanaryTrapStatus.BREACHED) {
                _statusMessage.value = report.breachReasonAr ?: "تحذير أمني! تم المساس بفخاخ الفدية!"
            }
        }
    }

    fun disarmCanaryTraps() {
        viewModelScope.launch {
            _canaryReport.value = canaryEngine.disarmCanaryTraps()
            _statusMessage.value = "تم تعطيل وإزالة فخاخ الفدية."
        }
    }

    fun analyzeHomographUrl(rawUrl: String) {
        if (rawUrl.isBlank()) return
        if (!settings.value.homographDetectorEnabled) {
            _statusMessage.value = "كاشف انتحال الروابط متوقف حالياً — قم بتفعيله أولاً."
            return
        }
        _homographResult.value = HomographTyposquatAnalyzer.analyze(rawUrl)
    }

    fun inspectPasteLink(rawText: String) {
        if (rawText.isBlank()) return
        _pasteLinkReport.value = PasteLinkInspector.inspect(rawText)
    }

    fun refreshThermalSnapshot() {
        viewModelScope.launch {
            _isRefreshingThermal.value = true
            try {
                _thermalSnapshot.value = ThermalGuard.snapshot(app)
            } finally {
                _isRefreshingThermal.value = false
            }
        }
    }

    fun scanPerformance() {
        viewModelScope.launch(Dispatchers.IO) {
            _isScanningPerformance.value = true
            try {
                _performanceReport.value = com.example.security.engine.PerformanceBooster.inspect(app)
            } finally {
                _isScanningPerformance.value = false
            }
        }
    }

    /** One-tap boost from Home: diagnose slowness causes, clean temp/cache
     *  leftovers, then refresh the performance report. Protection state,
     *  firewall and quarantine are never touched. */
    fun boostPhone() {
        viewModelScope.launch(Dispatchers.IO) {
            _isBoosting.value = true
            try {
                _performanceReport.value = com.example.security.engine.PerformanceBooster.inspect(app)
                _cleanupResult.value = com.example.security.engine.PerformanceBooster.cleanOwnCaches(app)
                _performanceReport.value = com.example.security.engine.PerformanceBooster.inspect(app)
                _statusMessage.value = "اكتمل التسريع — الحماية وجدار الحماية ما زالا يعملان كالمعتاد."
            } finally {
                _isBoosting.value = false
            }
        }
    }

    fun activatePanicLockdown() {
        viewModelScope.launch {
            repository.setMasterProtectionEnabled(true)
            repository.setPersistentFirewallEnabled(true)
            repository.setFirewallLockdownMode(true)
            if (VpnService.prepare(app) == null) {
                SecurityFirewallVpnService.start(app)
                _statusMessage.value = "تم طلب تشغيل وضع إغلاق الشبكة المحلي؛ تحقق من حالة VPN في شاشة الجدار."
            } else {
                _statusMessage.value = "حُفظ الإغلاق الكامل، لكن Android لم يمنح إذن VPN بعد؛ افتح شاشة الجدار ووافق على الطلب."
            }
            repository.logFirewallEvent(
                packageName = "PANIC_MODE",
                appName = "وضع الطوارئ الأقصى (الدرع الكامل)",
                action = "RULE_ENABLED",
            )
        }
    }

    fun setMasterProtectionEnabled(enabled: Boolean) {
        viewModelScope.launch {
            repository.setMasterProtectionEnabled(enabled)
            ThreatAlertNotifier.notifyProtectionStatus(app, enabled)
            val current = repository.settingsFlow.first()
            val scheduleActive = enabled && current.autoScanEnabled
            val ok = AutoScanScheduler.schedule(
                context = app,
                enabled = scheduleActive,
                interval = current.autoScanInterval,
                chargingOnly = current.scanOnlyWhileCharging,
            )
            _autoScanScheduled.value = scheduleActive && ok
            if (!enabled && FirewallStateBus.state.value.isRunning) {
                SecurityFirewallVpnService.stop(app)
            }
            _statusMessage.value = if (enabled) {
                "تم تفعيل الحماية الكاملة في ريمو انتيفيروس."
            } else {
                "تم إيقاف الحماية مؤقتاً — يمكنك إعادة تفعيلها في أي وقت."
            }
        }
    }

    fun setRealTimeInstallScanEnabled(enabled: Boolean) {
        viewModelScope.launch {
            repository.setRealTimeInstallScanEnabled(enabled)
        }
    }

    fun setExternalStorageAlertEnabled(enabled: Boolean) {
        viewModelScope.launch {
            repository.setExternalStorageAlertEnabled(enabled)
        }
    }

    fun setAutoScanEnabled(enabled: Boolean) {
        viewModelScope.launch {
            repository.setAutoScanEnabled(enabled)
            val current = repository.settingsFlow.first()
            val shouldRun = current.masterProtectionEnabled && enabled
            val ok = AutoScanScheduler.schedule(
                context = app,
                enabled = shouldRun,
                interval = current.autoScanInterval,
                chargingOnly = current.scanOnlyWhileCharging,
            )
            _autoScanScheduled.value = shouldRun && ok
        }
    }

    fun setAutoScanInterval(interval: AutoScanInterval) {
        viewModelScope.launch {
            repository.setAutoScanInterval(interval)
            val current = repository.settingsFlow.first()
            val shouldRun = current.masterProtectionEnabled && current.autoScanEnabled
            val ok = AutoScanScheduler.schedule(
                context = app,
                enabled = shouldRun,
                interval = interval,
                chargingOnly = current.scanOnlyWhileCharging,
            )
            _autoScanScheduled.value = shouldRun && ok
        }
    }

    fun setScanOnlyWhileCharging(chargingOnly: Boolean) {
        viewModelScope.launch {
            repository.setScanOnlyWhileCharging(chargingOnly)
            val current = repository.settingsFlow.first()
            AutoScanScheduler.schedule(
                context = app,
                enabled = current.masterProtectionEnabled && current.autoScanEnabled,
                interval = current.autoScanInterval,
                chargingOnly = chargingOnly,
            )
        }
    }

    fun setNotificationsEnabled(enabled: Boolean) {
        viewModelScope.launch {
            repository.setNotificationsEnabled(enabled)
        }
    }

    fun setThemeMode(mode: ThemeMode) {
        viewModelScope.launch {
            repository.setThemeMode(mode)
        }
    }

    fun setAppLanguage(language: AppLanguage) {
        viewModelScope.launch {
            repository.setAppLanguage(language)
        }
    }

    fun verifySignaturesFresh() {
        viewModelScope.launch {
            _isUpdatingRules.value = true
            try {
                val status = ruleRepository.verifyLocalIntegrity()
                repository.setLastDbUpdateMillis(System.currentTimeMillis())
                _statusMessage.value = "${status.verificationStatus.labelAr} (${status.rulesCount} قاعدة • v${status.versionName})."
            } finally {
                _isUpdatingRules.value = false
            }
        }
    }

    fun importRuleBundleUri(uri: Uri) {
        viewModelScope.launch {
            _isUpdatingRules.value = true
            try {
                val outcome = ruleRepository.importSignedBundleFromUri(uri, requireSignature = true)
                applyRuleUpdateOutcomeMessage(outcome)
            } finally {
                _isUpdatingRules.value = false
            }
        }
    }

    fun downloadRuleBundleFromUrl(url: String) {
        viewModelScope.launch {
            _isUpdatingRules.value = true
            try {
                val outcome = ruleRepository.downloadAndApplySignedBundle(url, requireSignature = true)
                applyRuleUpdateOutcomeMessage(outcome)
            } finally {
                _isUpdatingRules.value = false
            }
        }
    }

    private suspend fun applyRuleUpdateOutcomeMessage(outcome: RuleUpdateOutcome) {
        when (outcome) {
            is RuleUpdateOutcome.Success -> {
                repository.setLastDbUpdateMillis(outcome.status.updatedAtMillis)
                _statusMessage.value = "تم تطبيق حزمة القواعد الموقعة v${outcome.status.versionName} (+${outcome.addedCount} قاعدة)."
            }
            is RuleUpdateOutcome.AlreadyUpToDate -> {
                _statusMessage.value = "القواعد محدثة مسبقاً على الإصدار v${outcome.versionName} (#${outcome.versionCode})."
            }
            is RuleUpdateOutcome.RejectedDowngrade -> {
                _statusMessage.value = "رُفض التحديث لحماية النظام: الإصدار الوارد (#${outcome.incomingVersionCode}) أقدم من الحالي (#${outcome.currentVersionCode})."
            }
            is RuleUpdateOutcome.RejectedInvalidSignature -> {
                _statusMessage.value = outcome.reason
            }
            is RuleUpdateOutcome.RejectedCorruptOrSchema -> {
                _statusMessage.value = outcome.reason
            }
            is RuleUpdateOutcome.NetworkError -> {
                _statusMessage.value = outcome.reason
            }
        }
    }

    fun clearBehavioralEvents() {
        viewModelScope.launch {
            repository.clearBehavioralEvents()
            _statusMessage.value = "تم مسح سجل المؤشرات السلوكية المحلي."
        }
    }

    fun setPreferFullFileScan(preferFull: Boolean) {
        viewModelScope.launch {
            repository.setPreferFullFileScan(preferFull)
        }
    }

    fun clearScanHistory() {
        viewModelScope.launch {
            repository.clearScanRecords()
            _statusMessage.value = "تم مسح سجل الفحوصات السابقة."
        }
    }

    fun setWebLinkProtectionEnabled(enabled: Boolean) {
        viewModelScope.launch {
            repository.setWebLinkProtectionEnabled(enabled)
            _statusMessage.value = if (enabled) "تم تفعيل حماية روابط الويب." else "تم إيقاف حماية روابط الويب."
        }
    }

    fun setRansomwareCanaryEnabled(enabled: Boolean) {
        viewModelScope.launch {
            repository.setRansomwareCanaryEnabled(enabled)
            _canaryReport.value = if (enabled) canaryEngine.armCanaryTraps() else canaryEngine.disarmCanaryTraps()
            _statusMessage.value = if (enabled) "تم تفعيل ونشر مصائد الفدية (Canary)." else "تم إيقاف وإزالة مصائد الفدية."
        }
    }

    fun setHomographDetectorEnabled(enabled: Boolean) {
        viewModelScope.launch {
            repository.setHomographDetectorEnabled(enabled)
            _statusMessage.value = if (enabled) "تم تفعيل كاشف انتحال الروابط." else "تم إيقاف كاشف انتحال الروابط."
        }
    }

    fun setClipboardGuardEnabled(enabled: Boolean) {
        viewModelScope.launch {
            repository.setClipboardGuardEnabled(enabled)
            _statusMessage.value = if (enabled) "تم تفعيل فاحص الحافظة الذكي." else "تم إيقاف فاحص الحافظة الذكي."
        }
    }

    fun setIntegrityMonitorEnabled(enabled: Boolean) {
        viewModelScope.launch {
            repository.setIntegrityMonitorEnabled(enabled)
            _statusMessage.value = if (enabled) "تم تفعيل مراقبة بصمة التطبيقات." else "تم إيقاف مراقبة بصمة التطبيقات."
        }
    }

    fun setManualFileScanEnabled(enabled: Boolean) {
        viewModelScope.launch {
            repository.setManualFileScanEnabled(enabled)
            _statusMessage.value = if (enabled) "تم تفعيل الفحص اليدوي للملفات والمجلدات." else "تم إيقاف الفحص اليدوي للملفات والمجلدات."
        }
    }

    fun completeOnboarding() {
        viewModelScope.launch {
            repository.setHasSeenOnboarding(true)
        }
    }

    fun clearStatusMessage() {
        _statusMessage.value = null
    }
}
