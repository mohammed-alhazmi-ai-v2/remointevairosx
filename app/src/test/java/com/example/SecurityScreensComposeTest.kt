package com.example

import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import com.example.data.local.AppLanguage
import com.example.data.local.QuarantinedItemEntity
import com.example.data.local.SecuritySettings
import com.example.security.engine.FolderScanProgress
import com.example.security.firewall.FirewallLiveState
import com.example.security.model.RiskLevel
import com.example.security.model.ScanProgressState
import com.example.security.rules.BundleVerificationStatus
import com.example.security.rules.RuleBundleStatus
import com.example.security.rules.RuleCategory
import com.example.ui.screens.EncryptedQuarantineVaultView
import com.example.ui.screens.FirewallScreen
import com.example.ui.screens.HomeScreen
import com.example.ui.screens.RuleBundleManagementCard
import com.example.ui.screens.ScanScreen
import com.example.ui.theme.SecurityShieldTheme
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class SecurityScreensComposeTest {

    @get:Rule
    val composeRule = createComposeRule()

    @Test
    fun `HomeScreen shows active local protection message before first scan`() {
        val lastScan = 0L
        composeRule.setContent {
            SecurityShieldTheme(appLanguage = AppLanguage.AR) {
                HomeScreen(
                    securityScore = 70,
                    settings = SecuritySettings(appLanguage = AppLanguage.AR, lastScanMillis = lastScan),
                    scanProgress = ScanProgressState(),
                    auditedApps = emptyList(),
                    quarantinedItems = emptyList(),
                    deviceAuditItems = emptyList(),
                    firewallLiveState = FirewallLiveState(),
                    blockedAppsCount = 0,
                    isOnline = false,
                    onStartScan = {},
                    onNavigateTab = {},
                    onOpenStorageScan = {},
                    onOpenTool = {},
                )
            }
        }
        composeRule.waitForIdle()
        composeRule.onNodeWithText("الحماية مفعّلة وقوية", substring = true).assertIsDisplayed()
        composeRule.onNodeWithText(
            "الحماية الفورية تعمل محلياً — شغّل الفحص الأول للتحقق التفصيلي",
            substring = true,
        ).assertIsDisplayed()
    }

    @Test
    fun `HomeScreen shows honest local protected wording after completed scan`() {
        composeRule.setContent {
            SecurityShieldTheme(appLanguage = AppLanguage.AR) {
                HomeScreen(
                    securityScore = 95,
                    settings = SecuritySettings(
                        appLanguage = AppLanguage.AR,
                        lastScanMillis = 1760000000000L,
                    ),
                    scanProgress = ScanProgressState(),
                    auditedApps = emptyList(),
                    quarantinedItems = emptyList(),
                    deviceAuditItems = emptyList(),
                    firewallLiveState = FirewallLiveState(),
                    blockedAppsCount = 0,
                    isOnline = false,
                    onStartScan = {},
                    onNavigateTab = {},
                    onOpenStorageScan = {},
                    onOpenTool = {},
                )
            }
        }
        composeRule.waitForIdle()
        composeRule.onNodeWithText("لم يُرصد تهديد وفق القواعد المحلية المتاحة", substring = true).assertIsDisplayed()
    }

    @Test
    fun `FirewallScreen displays explicit error banner when VPN fails`() {
        composeRule.setContent {
            SecurityShieldTheme(appLanguage = AppLanguage.AR) {
                FirewallScreen(
                    settings = SecuritySettings(appLanguage = AppLanguage.AR),
                    liveState = FirewallLiveState(
                        isRunning = false,
                        lastErrorCode = "TUNNEL_ESTABLISH_FAILED",
                    ),
                    firewallApps = emptyList(),
                    firewallEvents = emptyList(),
                    onToggleAppRule = { _, _ -> },
                    onBlockAllRisky = {},
                    onToggleLockdown = {},
                    onTogglePersistent = {},
                    onClearEvents = {},
                )
            }
        }
        composeRule.waitForIdle()
        composeRule.onNodeWithTag("firewall_error_banner").assertIsDisplayed()
    }

    @Test
    fun `ScanScreen file depth toggle switches between QUICK and FULL`() {
        var selectedFull = false
        composeRule.setContent {
            SecurityShieldTheme(appLanguage = AppLanguage.AR) {
                ScanScreen(
                    scanProgress = ScanProgressState(),
                    auditedApps = emptyList(),
                    quarantinedItems = emptyList(),
                    scanRecords = emptyList(),
                    lastFileResult = null,
                    isScanningFile = false,
                    folderScanProgress = FolderScanProgress(),
                    storageVolumes = emptyList(),
                    savedStorageUris = emptySet(),
                    openFileTabSignal = 1,
                    manualFileScanEnabled = true,
                    preferFullFileScan = selectedFull,
                    onSetManualFileScanEnabled = {},
                    onSetPreferFullFileScan = { selectedFull = it },
                    onStartScan = {},
                    onCancelScan = {},
                    onFileSelected = {},
                    onMediaBatchSelected = {},
                    onFolderSelected = {},
                    onRescanSavedFolder = {},
                    onRemoveSavedFolder = {},
                    onRunEicarTest = {},
                    onQuarantineApp = { _, _ -> },
                    onQuarantineFile = {},
                    onDeleteThreatFile = {},
                    onDeleteAllThreatFiles = {},
                    onAppsChangedAfterUninstall = {},
                )
            }
        }
        composeRule.waitForIdle()
        composeRule.onNodeWithTag("file_depth_full").assertIsDisplayed().performClick()
        composeRule.waitForIdle()
        assertTrue(selectedFull)
    }

    @Test
    fun `RuleBundleManagementCard renders signed rule stats and triggers integrity verification`() {
        var verifyClicked = false
        val status = RuleBundleStatus(
            bundleId = "remo-core",
            versionName = "2026.12.2",
            versionCode = 20261202,
            createdAtIso = "2026-12-22T00:00:00Z",
            rulesCount = 164,
            updatedAtMillis = 1766361600000L,
            sizeBytes = 64000L,
            verificationStatus = BundleVerificationStatus.VERIFIED_SIGNED,
            signatureVerified = true,
            sourceLabel = "Local Signed Vault",
            isOutdated = false,
            categoryCounts = RuleCategory.entries.associateWith { 15 },
            history = emptyList(),
        )
        composeRule.setContent {
            SecurityShieldTheme(appLanguage = AppLanguage.EN) {
                RuleBundleManagementCard(
                    status = status,
                    isUpdating = false,
                    lastCheckMillis = 1766361600000L,
                    isOnline = false,
                    isArabic = false,
                    onVerifyLocalRules = { verifyClicked = true },
                    onImportSignedBundleUri = {},
                    onDownloadBundleUrl = {},
                    onRunEicarTest = {},
                    onClearHistory = {},
                )
            }
        }
        composeRule.waitForIdle()
        composeRule.onNodeWithText("v2026.12.2 (#20261202) • 164 rules").assertIsDisplayed()
        composeRule.onNodeWithTag("settings_verify_rules_button").performClick()
        composeRule.waitForIdle()
        assertTrue(verifyClicked)
    }

    @Test
    fun `EncryptedQuarantineVaultView asks confirmation before permanent purge`() {
        var purgedKey: String? = null
        val item = QuarantinedItemEntity(
            itemKey = "FILE_1234",
            itemType = "FILE",
            title = "dropper.apk",
            subtitle = "File Isolation",
            reason = "Suspicious DEX payload",
            riskLevel = RiskLevel.CRITICAL.name,
            quarantinedAtMillis = 1766361600000L,
            status = "ISOLATED",
            vaultFileName = "vault_dropper.qvault",
            sha256Hash = "a".repeat(64),
            originalSizeBytes = 1024L,
        )
        composeRule.setContent {
            SecurityShieldTheme(appLanguage = AppLanguage.EN) {
                EncryptedQuarantineVaultView(
                    items = listOf(item),
                    pendingRestoreItem = null,
                    isArabic = false,
                    onBack = {},
                    onConfirmRestore = {},
                    onCompleteRestoreDestination = {},
                    onCancelPendingRestore = {},
                    onPermanentDelete = { purgedKey = it },
                )
            }
        }
        composeRule.waitForIdle()
        composeRule.onNodeWithText("Encrypted in Vault (AES-256-GCM)", substring = true).assertIsDisplayed()
        composeRule.onNodeWithTag("quarantine_delete_FILE_1234").performClick()
        composeRule.waitForIdle()
        // Confirmation dialog should appear before purging
        assertEquals(null, purgedKey)
        composeRule.onNodeWithText("Delete Permanently?").assertIsDisplayed()
        composeRule.onNodeWithText("Delete").performClick()
        composeRule.waitForIdle()
        assertEquals("FILE_1234", purgedKey)
    }
}
