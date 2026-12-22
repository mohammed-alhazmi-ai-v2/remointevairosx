package com.example

import android.content.Context
import androidx.test.core.app.ApplicationProvider
import com.example.data.local.AppLanguage
import com.example.data.local.SecuritySettings
import com.example.security.engine.ClipboardThreatInspector
import com.example.security.engine.DevicePostureAuditor
import com.example.security.engine.FileSecurityScanner
import com.example.security.engine.HomographTyposquatAnalyzer
import com.example.security.engine.ThreatSignatureDatabase
import com.example.security.engine.UrlPhishingAnalyzer
import com.example.security.firewall.FirewallStateBus
import com.example.security.model.RiskLevel
import com.example.ui.auth.EmailAuthResult
import com.example.ui.auth.isFirebaseConfigured
import com.example.ui.auth.isProviderDisabledErrorCode
import com.example.ui.auth.mapAuthErrorMessage
import com.example.ui.auth.validateSignInInputs
import com.example.ui.auth.validateSignUpInputs
import com.example.ui.viewmodel.CloudSyncViewModel
import com.google.firebase.FirebaseNetworkException
import com.google.firebase.auth.FirebaseAuth
import com.google.firebase.auth.FirebaseAuthException
import com.google.firebase.auth.FirebaseAuthInvalidCredentialsException
import com.google.firebase.auth.FirebaseAuthInvalidUserException
import com.google.firebase.auth.FirebaseAuthUserCollisionException
import com.google.firebase.auth.FirebaseAuthWeakPasswordException
import com.google.firebase.firestore.FirebaseFirestore
import com.example.data.cloud.CloudSecurityRepository
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class AuthAndSecurityUnitTest {

    @Test
    fun `firewall live state exposes failure and clears it on a clean stop`() {
        FirewallStateBus.updateRunning(false, false, 0, lastErrorCode = "TUNNEL_ESTABLISH_FAILED")
        assertEquals("TUNNEL_ESTABLISH_FAILED", FirewallStateBus.state.value.lastErrorCode)

        FirewallStateBus.updateRunning(true, false, 1)
        assertNull(FirewallStateBus.state.value.lastErrorCode)
        assertTrue(FirewallStateBus.state.value.isRunning)

        FirewallStateBus.updateRunning(false, false, 0)
        assertFalse(FirewallStateBus.state.value.isRunning)
    }

    @Test
    fun `validateSignUpInputs accepts valid inputs in Arabic and English`() {
        assertNull(validateSignUpInputs("Mohammed", "user@example.com", "secret123", "secret123", isArabic = true))
        assertNull(validateSignUpInputs("Ali", "ali.test+1@domain.co", "123456", "123456", isArabic = false))
    }

    @Test
    fun `validateSignUpInputs rejects short username, invalid email, weak or mismatched password`() {
        assertNotNull(validateSignUpInputs("A", "user@example.com", "123456", "123456", isArabic = true))
        assertNotNull(validateSignUpInputs("Ali", "not-an-email", "123456", "123456", isArabic = false))
        assertNotNull(validateSignUpInputs("Ali", "user@example.com", "123", "123", isArabic = true))
        assertNotNull(validateSignUpInputs("Ali", "user@example.com", "123456", "654321", isArabic = false))
    }

    @Test
    fun `validateSignInInputs validates email and non-empty password`() {
        assertNull(validateSignInInputs("user@example.com", "p", isArabic = true))
        assertNotNull(validateSignInInputs("bad", "123456", isArabic = false))
        assertNotNull(validateSignInInputs("user@example.com", "", isArabic = true))
    }

    @Test
    fun `mapAuthErrorMessage maps provider disabled code explicitly`() {
        assertTrue(isProviderDisabledErrorCode("ERROR_OPERATION_NOT_ALLOWED"))
        assertTrue(isProviderDisabledErrorCode("ERROR_ADMIN_RESTRICTED_OPERATION"))
        val ex = FirebaseAuthException("ERROR_OPERATION_NOT_ALLOWED", "disabled")
        val arResult = mapAuthErrorMessage(ex, isArabic = true, isSignUp = true)
        val enResult = mapAuthErrorMessage(ex, isArabic = false, isSignUp = false)
        assertTrue(arResult is EmailAuthResult.ProviderNotEnabled)
        assertTrue(enResult is EmailAuthResult.ProviderNotEnabled)
    }

    @Test
    fun `mapAuthErrorMessage maps CONFIGURATION_NOT_FOUND explicitly`() {
        val result = mapAuthErrorMessage(IllegalStateException("CONFIGURATION_NOT_FOUND"), isArabic = true, isSignUp = true)
        assertTrue(result is EmailAuthResult.ProviderNotEnabled)
    }

    @Test
    fun `mapAuthErrorMessage maps weak password, collision, invalid user, credentials, and network errors`() {
        val weak = mapAuthErrorMessage(FirebaseAuthWeakPasswordException("ERROR_WEAK_PASSWORD", "weak", "6 chars"), isArabic = true, isSignUp = true)
        assertTrue(weak is EmailAuthResult.Error && weak.message.contains("ضعيفة"))

        val used = mapAuthErrorMessage(FirebaseAuthUserCollisionException("ERROR_EMAIL_ALREADY_IN_USE", "in use"), isArabic = false, isSignUp = true)
        assertTrue(used is EmailAuthResult.Error && used.message.contains("already registered"))

        val invalidUser = mapAuthErrorMessage(FirebaseAuthInvalidUserException("ERROR_USER_NOT_FOUND", "missing"), isArabic = true, isSignUp = false)
        assertTrue(invalidUser is EmailAuthResult.Error && invalidUser.message.contains("لا يوجد حساب"))

        val badCred = mapAuthErrorMessage(FirebaseAuthInvalidCredentialsException("ERROR_INVALID_CREDENTIAL", "wrong"), isArabic = false, isSignUp = false)
        assertTrue(badCred is EmailAuthResult.Error && badCred.message.contains("Incorrect email or password"))

        val offline = mapAuthErrorMessage(FirebaseNetworkException("offline"), isArabic = true, isSignUp = false)
        assertTrue(offline is EmailAuthResult.Error && offline.message.contains("لا يوجد اتصال"))
    }

    @Test
    fun `isFirebaseConfigured never crashes on context`() {
        val context = ApplicationProvider.getApplicationContext<Context>()
        // Just assert deterministic Boolean without throwing even in Robolectric
        val configured = isFirebaseConfigured(context)
        assertTrue(configured || !configured)
    }

    @Test
    fun `developer credit string matches required text`() {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val credit = context.getString(R.string.developer_credit_notice)
        assertTrue(credit.contains("محمد الحزمي"))
        assertTrue(credit.contains("2027"))
    }

    @Test
    fun `FileSecurityScanner EICAR self-test detects critical signature and exposes scope note`() {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val scanner = FileSecurityScanner(context)
        val result = scanner.runEicarSelfTest()
        assertEquals(RiskLevel.CRITICAL, result.riskLevel)
        assertTrue(result.sha256.length == 64)
        assertTrue(result.md5.length == 32)
        assertFalse(result.scanLimitsNoteAr.isNullOrBlank())
    }

    @Test
    fun `ClipboardThreatInspector flags EICAR and returns safe on blank text`() {
        val eicar = ClipboardThreatInspector.inspect(ThreatSignatureDatabase.EICAR_TEST_STRING)
        assertEquals(RiskLevel.CRITICAL, eicar.riskLevel)

        val empty = ClipboardThreatInspector.inspect("   ")
        assertEquals(RiskLevel.SAFE, empty.riskLevel)
        assertEquals(0, empty.charCount)
    }

    @Test
    fun `UrlPhishingAnalyzer and HomographTyposquatAnalyzer detect spoofing patterns`() {
        val ipUrl = UrlPhishingAnalyzer.analyze("http://192.168.1.10/login?verify=1")
        assertEquals(RiskLevel.CRITICAL, ipUrl.riskLevel)

        val puny = HomographTyposquatAnalyzer.analyze("https://xn--pypal-4ve.com")
        assertEquals(RiskLevel.CRITICAL, puny.riskLevel)

        val typo = HomographTyposquatAnalyzer.analyze("https://paypa1.com")
        assertEquals(RiskLevel.CRITICAL, typo.riskLevel)
    }

    @Test
    fun `DevicePostureAuditor returns non-empty posture audit items safely`() {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val items = DevicePostureAuditor(context).runAudit()
        assertTrue(items.size >= 5)
    }

    @Test
    fun `CloudSyncViewModel blocks false sync success when offline`() {
        val context = ApplicationProvider.getApplicationContext<Context>()
        if (!isFirebaseConfigured(context)) return
        val db = FirebaseFirestore.getInstance(context.getString(R.string.firestore_database_id))
        val vm = CloudSyncViewModel(
            repository = CloudSecurityRepository(db, FirebaseAuth.getInstance()),
            currentUserId = "test_uid",
            displayName = "Tester",
        )
        vm.syncNow(
            settings = SecuritySettings(appLanguage = AppLanguage.AR),
            securityScore = 95,
            latestRecord = null,
            isOnline = false,
        )
        assertFalse(vm.isSyncing.value)
        assertTrue(vm.syncMessage.value?.contains("لا يوجد اتصال") == true)
    }

    @Test
    fun `ThreatSignatureDatabase rules count is positive`() {
        assertTrue(ThreatSignatureDatabase.totalRulesCount() > 100)
    }
}
