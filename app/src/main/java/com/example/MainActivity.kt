package com.example

import android.Manifest
import android.content.Intent
import android.os.Build
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.BackHandler
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawing
import androidx.compose.foundation.layout.windowInsetsPadding
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.NavigationRail
import androidx.compose.material3.NavigationRailItem
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.key
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalResources
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.delay
import androidx.credentials.CredentialManager
import androidx.lifecycle.ViewModelProvider.AndroidViewModelFactory.Companion.APPLICATION_KEY
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.viewmodel.compose.viewModel
import androidx.lifecycle.viewmodel.initializer
import androidx.lifecycle.viewmodel.viewModelFactory
import com.example.data.cloud.CloudScanReport
import com.example.data.cloud.CloudSecurityRepository
import com.example.data.cloud.CloudUiState
import com.example.data.cloud.UserSecurityProfile
import com.example.data.local.AppLanguage
import com.example.data.local.ThemeMode
import com.example.security.notification.ThreatAlertNotifier
import com.example.security.util.NetworkStatusMonitor
import com.example.ui.auth.getFirebaseAuthOrNull
import com.example.ui.auth.signOutWithCredentialClear
import com.example.ui.components.UpdateNoticeHost
import com.example.ui.i18n.tr
import com.example.ui.navigation.SecurityTab
import com.example.ui.navigation.ToolSection
import com.example.ui.screens.AuthScreen
import com.example.ui.screens.DeveloperCreditNotice
import com.example.ui.screens.FirewallScreen
import com.example.ui.screens.FirstLaunchOnboardingOverlay
import com.example.ui.screens.HomeScreen
import com.example.ui.screens.ScanScreen
import com.example.ui.screens.SettingsScreen
import com.example.ui.screens.SplashScreen
import com.example.ui.screens.ToolsScreen
import com.example.ui.theme.SecurityShieldTheme
import com.example.ui.viewmodel.CloudSyncViewModel
import com.example.ui.viewmodel.SecurityViewModel
import com.google.firebase.Firebase
import com.google.firebase.auth.FirebaseAuth
import com.google.firebase.auth.auth
import com.google.firebase.firestore.FirebaseFirestore

class MainActivity : ComponentActivity() {

    private var openScanEvent by mutableIntStateOf(0)
    private var openStorageEvent by mutableIntStateOf(0)

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        consumeIntentSignals(intent)

        setContent {
            val securityViewModel: SecurityViewModel = viewModel()
            val settings by securityViewModel.settings.collectAsStateWithLifecycle()
            val darkTheme = when (settings.themeMode) {
                ThemeMode.SYSTEM -> isSystemInDarkTheme()
                ThemeMode.LIGHT -> false
                ThemeMode.DARK -> true
            }
            val isArabic = settings.appLanguage == AppLanguage.AR

            val firebaseAuth = remember(this@MainActivity) { getFirebaseAuthOrNull(this@MainActivity) }
            var showSplash by rememberSaveable { mutableStateOf(true) }
            var offlineLocalMode by rememberSaveable { mutableStateOf(false) }
            var isEmailAuthBusy by remember { mutableStateOf(false) }
            var postAuthNotice by rememberSaveable { mutableStateOf<String?>(null) }
            var currentUser by remember { mutableStateOf(firebaseAuth?.currentUser) }

            DisposableEffect(firebaseAuth) {
                if (firebaseAuth == null) {
                    onDispose { }
                } else {
                    val listener = FirebaseAuth.AuthStateListener { authInstance ->
                        val user = authInstance.currentUser
                        currentUser = user
                        if (user != null) {
                            offlineLocalMode = false
                        }
                    }
                    firebaseAuth.addAuthStateListener(listener)
                    onDispose { firebaseAuth.removeAuthStateListener(listener) }
                }
            }

            SecurityShieldTheme(
                darkTheme = darkTheme,
                appLanguage = settings.appLanguage,
            ) {
                if (showSplash) {
                    SplashScreen(
                        isArabic = isArabic,
                        durationMillis = 3500,
                        onFinished = { showSplash = false },
                    )
                } else if ((currentUser == null && !offlineLocalMode) || isEmailAuthBusy) {
                    AuthScreen(
                        isArabic = isArabic,
                        onAuthSuccess = { notice ->
                            offlineLocalMode = false
                            isEmailAuthBusy = false
                            postAuthNotice = notice
                            currentUser = firebaseAuth?.currentUser
                        },
                        onEmailAuthBusyChange = { busy -> isEmailAuthBusy = busy },
                        onContinueOffline = {
                            isEmailAuthBusy = false
                            offlineLocalMode = true
                        },
                    )
                } else if (currentUser == null) {
                    SecurityShieldRoot(
                        viewModel = securityViewModel,
                        cloudViewModel = null,
                        isOfflineLocalMode = true,
                        onRequestSignIn = { offlineLocalMode = false },
                        userDisplayName = if (isArabic) "وضع الحماية المحلية" else "Local Protection",
                        userEmail = "",
                        postAuthNotice = postAuthNotice,
                        onClearPostAuthNotice = { postAuthNotice = null },
                        openScanEvent = openScanEvent,
                        openStorageEvent = openStorageEvent,
                    )
                } else {
                    val user = currentUser!!
                    val uid = user.uid
                    val displayName = user.displayName
                        ?.takeIf { it.isNotBlank() }
                        ?: user.email?.substringBefore("@")
                        ?: "Remo User"

                    key(uid) {
                        val db = remember(uid) {
                            try {
                                val databaseId = getString(R.string.firestore_database_id)
                                FirebaseFirestore.getInstance(databaseId)
                            } catch (_: Exception) {
                                null
                            }
                        }
                        val cloudViewModel: CloudSyncViewModel? = if (db != null) {
                            viewModel(
                                key = uid,
                                factory = viewModelFactory {
                                    initializer {
                                        CloudSyncViewModel(
                                            repository = CloudSecurityRepository(db),
                                            currentUserId = uid,
                                            displayName = displayName,
                                        )
                                    }
                                },
                            )
                        } else {
                            null
                        }

                        SecurityShieldRoot(
                            viewModel = securityViewModel,
                            cloudViewModel = cloudViewModel,
                            isOfflineLocalMode = false,
                            onRequestSignIn = { offlineLocalMode = false },
                            userDisplayName = displayName,
                            userEmail = user.email.orEmpty(),
                            postAuthNotice = postAuthNotice,
                            onClearPostAuthNotice = { postAuthNotice = null },
                            openScanEvent = openScanEvent,
                            openStorageEvent = openStorageEvent,
                        )
                    }
                }
            }
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        consumeIntentSignals(intent)
    }

    private fun consumeIntentSignals(intent: Intent?) {
        if (intent == null) return
        if (intent.getStringExtra("open_tab") == "scan") {
            openScanEvent++
        }
        if (intent.getBooleanExtra("open_storage_scan", false)) {
            openScanEvent++
            openStorageEvent++
        }
    }
}

@Composable
private fun SecurityShieldRoot(
    viewModel: SecurityViewModel,
    cloudViewModel: CloudSyncViewModel?,
    isOfflineLocalMode: Boolean,
    onRequestSignIn: () -> Unit,
    userDisplayName: String,
    userEmail: String,
    postAuthNotice: String?,
    onClearPostAuthNotice: () -> Unit,
    openScanEvent: Int,
    openStorageEvent: Int,
) {
    val s = tr()
    val context = LocalContext.current
    val resources = LocalResources.current
    val updateDatabase = remember(resources) {
        try {
            FirebaseFirestore.getInstance(resources.getString(R.string.firestore_database_id))
        } catch (_: Exception) {
            null
        }
    }
    val scope = rememberCoroutineScope()
    val credentialManager = remember(context) { CredentialManager.create(context) }
    val networkFlow = remember(context) { NetworkStatusMonitor.observe(context.applicationContext) }
    val isOnline by networkFlow.collectAsStateWithLifecycle(
        initialValue = NetworkStatusMonitor.isOnline(context.applicationContext),
    )

    val settings by viewModel.settings.collectAsStateWithLifecycle()
    val hasSeenOnboarding by viewModel.hasSeenOnboarding.collectAsStateWithLifecycle()
    val scanRecords by viewModel.scanRecords.collectAsStateWithLifecycle()
    val quarantinedItems by viewModel.quarantinedItems.collectAsStateWithLifecycle()
    val firewallApps by viewModel.firewallApps.collectAsStateWithLifecycle()
    val firewallEvents by viewModel.firewallEvents.collectAsStateWithLifecycle()
    val firewallLiveState by viewModel.firewallLiveState.collectAsStateWithLifecycle()
    val auditedApps by viewModel.auditedApps.collectAsStateWithLifecycle()
    val scanProgress by viewModel.scanProgress.collectAsStateWithLifecycle()
    val lastFileResult by viewModel.lastFileResult.collectAsStateWithLifecycle()
    val isScanningFile by viewModel.isScanningFile.collectAsStateWithLifecycle()
    val folderScanProgress by viewModel.folderScanProgress.collectAsStateWithLifecycle()
    val storageVolumes by viewModel.storageVolumes.collectAsStateWithLifecycle()
    val deviceAuditItems by viewModel.deviceAuditItems.collectAsStateWithLifecycle()
    val permissionCategories by viewModel.permissionCategories.collectAsStateWithLifecycle()
    val urlCheckResult by viewModel.urlCheckResult.collectAsStateWithLifecycle()
    val isCheckingUrl by viewModel.isCheckingUrl.collectAsStateWithLifecycle()
    val integritySummary by viewModel.integritySummary.collectAsStateWithLifecycle()
    val clipboardResult by viewModel.clipboardResult.collectAsStateWithLifecycle()
    val attackSurfaceReport by viewModel.attackSurfaceReport.collectAsStateWithLifecycle()
    val canaryReport by viewModel.canaryReport.collectAsStateWithLifecycle()
    val homographResult by viewModel.homographResult.collectAsStateWithLifecycle()
    val pasteLinkReport by viewModel.pasteLinkReport.collectAsStateWithLifecycle()
    val thermalSnapshot by viewModel.thermalSnapshot.collectAsStateWithLifecycle()
    val isRefreshingThermal by viewModel.isRefreshingThermal.collectAsStateWithLifecycle()
    val performanceReport by viewModel.performanceReport.collectAsStateWithLifecycle()
    val isScanningPerformance by viewModel.isScanningPerformance.collectAsStateWithLifecycle()
    val cleanupResult by viewModel.cleanupResult.collectAsStateWithLifecycle()
    val isBoosting by viewModel.isBoosting.collectAsStateWithLifecycle()
    val wifiSecurityReport by viewModel.wifiSecurityReport.collectAsStateWithLifecycle()
    val passwordHealthResult by viewModel.passwordHealthResult.collectAsStateWithLifecycle()
    val isCheckingPasswordBreach by viewModel.isCheckingPasswordBreach.collectAsStateWithLifecycle()
    val securityScore by viewModel.securityScore.collectAsStateWithLifecycle()
    val autoScanScheduled by viewModel.autoScanScheduled.collectAsStateWithLifecycle()
    val statusMessage by viewModel.statusMessage.collectAsStateWithLifecycle()
    val ruleBundleStatus by viewModel.ruleBundleStatus.collectAsStateWithLifecycle()
    val isUpdatingRules by viewModel.isUpdatingRules.collectAsStateWithLifecycle()
    val behavioralEvents by viewModel.behavioralEvents.collectAsStateWithLifecycle()
    val pendingRestoreItem by viewModel.pendingRestoreItem.collectAsStateWithLifecycle()

    val cloudProfileState: CloudUiState<UserSecurityProfile?> = if (cloudViewModel != null) {
        cloudViewModel.profileState.collectAsStateWithLifecycle().value
    } else {
        CloudUiState.Success(null)
    }
    val cloudReportsState: CloudUiState<List<CloudScanReport>> = if (cloudViewModel != null) {
        cloudViewModel.reportsState.collectAsStateWithLifecycle().value
    } else {
        CloudUiState.Success(emptyList())
    }
    val isCloudSyncing = if (cloudViewModel != null) {
        cloudViewModel.isSyncing.collectAsStateWithLifecycle().value
    } else {
        false
    }
    val cloudSyncMessage = if (cloudViewModel != null) {
        cloudViewModel.syncMessage.collectAsStateWithLifecycle().value
    } else {
        null
    }

    var currentTab by rememberSaveable {
        mutableStateOf(if (openScanEvent > 0) SecurityTab.SCAN else SecurityTab.HOME)
    }
    var activeToolSection by rememberSaveable { mutableStateOf(ToolSection.OVERVIEW) }
    var openFileTabSignal by rememberSaveable { mutableIntStateOf(openStorageEvent) }
    var hasShownDeveloperNotice by rememberSaveable { mutableStateOf(false) }
    var hasRequestedNotifPermission by rememberSaveable { mutableStateOf(false) }
    var showDeveloperNotice by remember { mutableStateOf(false) }
    val snackbarHostState = remember { SnackbarHostState() }

    BackHandler(enabled = currentTab != SecurityTab.HOME || activeToolSection != ToolSection.OVERVIEW) {
        if (currentTab == SecurityTab.TOOLS && activeToolSection != ToolSection.OVERVIEW) {
            activeToolSection = ToolSection.OVERVIEW
        } else {
            currentTab = SecurityTab.HOME
            activeToolSection = ToolSection.OVERVIEW
        }
    }

    val notificationPermissionLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.RequestPermission(),
    ) { granted ->
        if (!granted) {
            viewModel.setNotificationsEnabled(false)
        }
    }

    LaunchedEffect(hasSeenOnboarding, settings.notificationsEnabled) {
        if (hasSeenOnboarding == true &&
            settings.notificationsEnabled &&
            !hasRequestedNotifPermission &&
            Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
            !ThreatAlertNotifier.isPermissionGranted(context)
        ) {
            hasRequestedNotifPermission = true
            notificationPermissionLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
        }
    }

    LaunchedEffect(hasSeenOnboarding) {
        if (hasSeenOnboarding == true && !hasShownDeveloperNotice) {
            hasShownDeveloperNotice = true
            showDeveloperNotice = true
            delay(4500L)
            showDeveloperNotice = false
        }
    }

    LaunchedEffect(openScanEvent) {
        if (openScanEvent > 0) {
            currentTab = SecurityTab.SCAN
        }
    }

    LaunchedEffect(openStorageEvent) {
        if (openStorageEvent > 0) {
            openFileTabSignal = openStorageEvent
            currentTab = SecurityTab.SCAN
        }
    }

    LaunchedEffect(statusMessage) {
        val msg = statusMessage
        if (msg != null) {
            snackbarHostState.showSnackbar(msg)
            viewModel.clearStatusMessage()
        }
    }

    LaunchedEffect(cloudSyncMessage) {
        val msg = cloudSyncMessage
        if (msg != null) {
            snackbarHostState.showSnackbar(msg)
            cloudViewModel?.clearSyncMessage()
        }
    }

    LaunchedEffect(postAuthNotice) {
        val msg = postAuthNotice
        if (msg != null) {
            snackbarHostState.showSnackbar(msg)
            onClearPostAuthNotice()
        }
    }

    val navLabel: (SecurityTab) -> String = { tab ->
        when (tab) {
            SecurityTab.HOME -> s.navHome
            SecurityTab.SCAN -> s.navScan
            SecurityTab.FIREWALL -> s.navFirewall
            SecurityTab.TOOLS -> s.navTools
            SecurityTab.SETTINGS -> s.navSettings
        }
    }

    Box(modifier = Modifier.fillMaxSize()) {
        BoxWithConstraints(modifier = Modifier.fillMaxSize()) {
            val useRail = maxWidth >= 600.dp

        Scaffold(
            modifier = Modifier.fillMaxSize(),
            containerColor = MaterialTheme.colorScheme.background,
            contentWindowInsets = WindowInsets.safeDrawing,
            snackbarHost = { SnackbarHost(hostState = snackbarHostState) },
            bottomBar = {
                if (!useRail) {
                    NavigationBar(
                        containerColor = MaterialTheme.colorScheme.surface,
                        tonalElevation = 2.dp,
                    ) {
                        SecurityTab.entries.forEach { tab ->
                            val selected = currentTab == tab
                            val label = navLabel(tab)
                            NavigationBarItem(
                                selected = selected,
                                onClick = {
                                    currentTab = tab
                                    if (tab != SecurityTab.TOOLS) {
                                        activeToolSection = ToolSection.OVERVIEW
                                    }
                                },
                                icon = {
                                    Icon(
                                        imageVector = if (selected) tab.selectedIcon else tab.unselectedIcon,
                                        contentDescription = label,
                                    )
                                },
                                label = {
                                    Text(
                                        text = label,
                                        style = MaterialTheme.typography.labelSmall,
                                        maxLines = 1,
                                        overflow = TextOverflow.Ellipsis,
                                    )
                                },
                            )
                        }
                    }
                }
            },
        ) { innerPadding ->
            Row(
                modifier = Modifier
                    .fillMaxSize()
                    .padding(innerPadding),
            ) {
                if (useRail) {
                    NavigationRail(
                        modifier = Modifier.windowInsetsPadding(WindowInsets(0, 0, 0, 0)),
                        containerColor = MaterialTheme.colorScheme.surface,
                    ) {
                        SecurityTab.entries.forEach { tab ->
                            val selected = currentTab == tab
                            val label = navLabel(tab)
                            NavigationRailItem(
                                selected = selected,
                                onClick = {
                                    currentTab = tab
                                    if (tab != SecurityTab.TOOLS) {
                                        activeToolSection = ToolSection.OVERVIEW
                                    }
                                },
                                icon = {
                                    Icon(
                                        imageVector = if (selected) tab.selectedIcon else tab.unselectedIcon,
                                        contentDescription = label,
                                    )
                                },
                                label = {
                                    Text(
                                        text = label,
                                        style = MaterialTheme.typography.labelSmall,
                                        maxLines = 1,
                                    )
                                },
                            )
                        }
                    }
                }

                when (currentTab) {
                    SecurityTab.HOME -> HomeScreen(
                        securityScore = securityScore,
                        settings = settings,
                        scanProgress = scanProgress,
                        auditedApps = auditedApps,
                        quarantinedItems = quarantinedItems,
                        deviceAuditItems = deviceAuditItems,
                        firewallLiveState = firewallLiveState,
                        blockedAppsCount = firewallApps.count { it.isBlocked },
                        isOnline = isOnline,
                        performanceReport = performanceReport,
                        cleanupResult = cleanupResult,
                        isBoosting = isBoosting,
                        onStartScan = { viewModel.startScan(it) },
                        onBoostPhone = { viewModel.boostPhone() },
                        onNavigateTab = { currentTab = it },
                        onOpenStorageScan = {
                            openFileTabSignal++
                            currentTab = SecurityTab.SCAN
                        },
                        onOpenTool = { section ->
                            activeToolSection = section
                            currentTab = SecurityTab.TOOLS
                        },
                        modifier = Modifier.weight(1f),
                    )
                    SecurityTab.SCAN -> ScanScreen(
                        scanProgress = scanProgress,
                        auditedApps = auditedApps,
                        quarantinedItems = quarantinedItems,
                        scanRecords = scanRecords,
                        lastFileResult = lastFileResult,
                        isScanningFile = isScanningFile,
                        folderScanProgress = folderScanProgress,
                        storageVolumes = storageVolumes,
                        savedStorageUris = settings.savedStorageUris,
                        openFileTabSignal = openFileTabSignal,
                        manualFileScanEnabled = settings.manualFileScanEnabled,
                        preferFullFileScan = settings.preferFullFileScan,
                        onSetManualFileScanEnabled = { viewModel.setManualFileScanEnabled(it) },
                        onSetPreferFullFileScan = { viewModel.setPreferFullFileScan(it) },
                        onStartScan = { viewModel.startScan(it) },
                        onCancelScan = { viewModel.cancelScan() },
                        onFileSelected = { viewModel.scanFileUri(it) },
                        onMediaBatchSelected = { viewModel.scanMediaUris(it) },
                        onFolderSelected = { viewModel.scanFolderTreeUri(it, persistPermission = true) },
                        onScanAuthorizedStorage = { viewModel.scanAllAuthorizedStorage() },
                        onRescanSavedFolder = { viewModel.scanFolderTreeUri(it, persistPermission = false) },
                        onRemoveSavedFolder = { viewModel.removeSavedStorageUri(it) },
                        onRunEicarTest = { viewModel.runEicarSelfTest() },
                        onQuarantineApp = { app, status -> viewModel.quarantineApp(app, status) },
                        onQuarantineFile = { viewModel.quarantineFile(it) },
                        onDeleteThreatFile = { viewModel.deleteThreatFile(it) },
                        onDeleteAllThreatFiles = { viewModel.deleteAllFlaggedFiles(it) },
                        onAppsChangedAfterUninstall = { viewModel.refreshInstalledAppsAfterUninstall() },
                        modifier = Modifier.weight(1f),
                    )
                    SecurityTab.FIREWALL -> FirewallScreen(
                        settings = settings,
                        liveState = firewallLiveState,
                        firewallApps = firewallApps,
                        firewallEvents = firewallEvents,
                        onToggleAppRule = { app, blocked -> viewModel.toggleFirewallRule(app, blocked) },
                        onBlockAllRisky = { viewModel.blockAllRiskyAppsInFirewall() },
                        onToggleLockdown = { viewModel.toggleFirewallLockdown(it) },
                        onTogglePersistent = { viewModel.setPersistentFirewallEnabled(it) },
                        onClearEvents = { viewModel.clearFirewallEvents() },
                        modifier = Modifier.weight(1f),
                    )
                    SecurityTab.TOOLS -> ToolsScreen(
                        activeSection = activeToolSection,
                        onSelectSection = { activeToolSection = it },
                        settings = settings,
                        securityScore = securityScore,
                        firewallActive = firewallLiveState.isRunning,
                        totalAppsCount = auditedApps.size,
                        deviceAuditItems = deviceAuditItems,
                        permissionCategories = permissionCategories,
                        quarantinedItems = quarantinedItems,
                        urlCheckResult = urlCheckResult,
                        isCheckingUrl = isCheckingUrl,
                        integritySummary = integritySummary,
                        clipboardResult = clipboardResult,
                        attackSurfaceReport = attackSurfaceReport,
                        canaryReport = canaryReport,
                        homographResult = homographResult,
                        pasteLinkReport = pasteLinkReport,
                        thermalSnapshot = thermalSnapshot,
                        isRefreshingThermal = isRefreshingThermal,
                        performanceReport = performanceReport,
                        isScanningPerformance = isScanningPerformance,
                        cleanupResult = cleanupResult,
                        isBoosting = isBoosting,
                        wifiReport = wifiSecurityReport,
                        passwordResult = passwordHealthResult,
                        isCheckingPasswordBreach = isCheckingPasswordBreach,
                        onSetWebLinkProtection = { viewModel.setWebLinkProtectionEnabled(it) },
                        onSetRansomwareCanary = { viewModel.setRansomwareCanaryEnabled(it) },
                        onSetHomographDetector = { viewModel.setHomographDetectorEnabled(it) },
                        onSetClipboardGuard = { viewModel.setClipboardGuardEnabled(it) },
                        onSetIntegrityMonitor = { viewModel.setIntegrityMonitorEnabled(it) },
                        onEnableDnsGuard = {
                            viewModel.setDnsThreatGuardEnabled(true)
                            activeToolSection = ToolSection.OVERVIEW
                            currentTab = SecurityTab.FIREWALL
                        },
                        onRefreshDeviceAudit = { viewModel.refreshDeviceAudit() },
                        onRefreshWifiInspection = { viewModel.refreshWifiInspection() },
                        onAuditPassword = { pwd, online -> viewModel.auditPassword(pwd, online) },
                        onCheckUrl = { viewModel.checkUrl(it) },
                        onCaptureBaseline = { viewModel.captureIntegrityBaseline() },
                        onRefreshIntegrity = { viewModel.refreshIntegrityComparison() },
                        onInspectClipboard = { viewModel.inspectClipboardText(it) },
                        onArmCanary = { viewModel.armCanaryTraps() },
                        onArmSharedCanary = { viewModel.armCanaryInSharedFolder(it) },
                        onCheckCanary = { viewModel.checkCanaryTraps(silent = false) },
                        onDisarmCanary = { viewModel.disarmCanaryTraps() },
                        onAnalyzeHomograph = { viewModel.analyzeHomographUrl(it) },
                        onInspectPasteLink = { viewModel.inspectPasteLink(it) },
                        onRefreshThermal = { viewModel.refreshThermalSnapshot() },
                        onScanPerformance = { viewModel.scanPerformance() },
                        onBoostPhone = { viewModel.boostPhone() },
                        onActivatePanicLockdown = { viewModel.activatePanicLockdown() },
                        behavioralEvents = behavioralEvents,
                        pendingRestoreItem = pendingRestoreItem,
                        onConfirmRestoreQuarantined = { viewModel.restoreQuarantinedItem(it) },
                        onCompleteRestoreDestination = { viewModel.completeRestoreToDestination(it) },
                        onCancelPendingRestore = { viewModel.clearPendingRestoreItem() },
                        onPermanentDeleteQuarantined = { viewModel.permanentlyDeleteQuarantinedItem(it) },
                        onClearBehavioralEvents = { viewModel.clearBehavioralEvents() },
                        modifier = Modifier.weight(1f),
                    )
                    SecurityTab.SETTINGS -> SettingsScreen(
                        settings = settings,
                        autoScanScheduled = autoScanScheduled,
                        isOnline = isOnline,
                        userDisplayName = userDisplayName,
                        userEmail = userEmail,
                        isOfflineLocalMode = isOfflineLocalMode,
                        onRequestSignIn = onRequestSignIn,
                        cloudProfileState = cloudProfileState,
                        cloudReportsState = cloudReportsState,
                        isCloudSyncing = isCloudSyncing,
                        onSyncNow = {
                            cloudViewModel?.syncNow(
                                settings = settings,
                                securityScore = securityScore,
                                latestRecord = scanRecords.firstOrNull(),
                                isOnline = isOnline,
                            )
                        },
                        onDeleteCloudReport = { cloudViewModel?.deleteReport(it) },
                        onSignOut = {
                            signOutWithCredentialClear(
                                credentialManager = credentialManager,
                                scope = scope,
                            )
                        },
                        onSetMasterProtection = { viewModel.setMasterProtectionEnabled(it) },
                        onSetRealTimeInstallScan = { viewModel.setRealTimeInstallScanEnabled(it) },
                        onSetExternalStorageAlert = { viewModel.setExternalStorageAlertEnabled(it) },
                        onSetAutoScanEnabled = { viewModel.setAutoScanEnabled(it) },
                        onSetAutoScanInterval = { viewModel.setAutoScanInterval(it) },
                        onSetChargingOnly = { viewModel.setScanOnlyWhileCharging(it) },
                        onSetNotificationsEnabled = { viewModel.setNotificationsEnabled(it) },
                        onSetManualFileScan = { viewModel.setManualFileScanEnabled(it) },
                        onSetPersistentFirewall = { viewModel.setPersistentFirewallEnabled(it) },
                        onSetWebLinkProtection = { viewModel.setWebLinkProtectionEnabled(it) },
                        onSetRansomwareCanary = { viewModel.setRansomwareCanaryEnabled(it) },
                        onSetHomographDetector = { viewModel.setHomographDetectorEnabled(it) },
                        onSetClipboardGuard = { viewModel.setClipboardGuardEnabled(it) },
                        onSetIntegrityMonitor = { viewModel.setIntegrityMonitorEnabled(it) },
                        onSetThemeMode = { viewModel.setThemeMode(it) },
                        onSetLanguage = { viewModel.setAppLanguage(it) },
                        ruleBundleStatus = ruleBundleStatus,
                        isUpdatingRules = isUpdatingRules,
                        onRefreshSignatures = { viewModel.verifySignaturesFresh() },
                        onImportSignedBundleUri = { viewModel.importRuleBundleUri(it) },
                        onDownloadBundleUrl = { viewModel.downloadRuleBundleFromUrl(it) },
                        onRunEicarTest = { viewModel.runEicarSelfTest() },
                        onClearHistory = { viewModel.clearScanHistory() },
                        modifier = Modifier.weight(1f),
                    )
                }
            }
        }
        }

        DeveloperCreditNotice(
            visible = showDeveloperNotice,
            onDismiss = { showDeveloperNotice = false },
            modifier = Modifier
                .align(Alignment.BottomCenter)
                .navigationBarsPadding()
                .padding(start = 16.dp, end = 16.dp, bottom = 92.dp),
        )

        if (hasSeenOnboarding == false) {
            FirstLaunchOnboardingOverlay(
                isArabic = settings.appLanguage == AppLanguage.AR,
                onDismiss = { viewModel.completeOnboarding() },
            )
        }

        Box(
            modifier = Modifier
                .align(Alignment.TopCenter)
                .fillMaxWidth(),
        ) {
            UpdateNoticeHost(updateDatabase)
        }
    }
}
