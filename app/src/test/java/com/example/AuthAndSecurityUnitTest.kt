package com.example

import android.content.Context
import androidx.test.core.app.ApplicationProvider
import com.example.security.engine.ClipboardThreatInspector
import com.example.security.engine.FileSecurityScanner
import com.example.security.engine.HomographTyposquatAnalyzer
import com.example.security.engine.ThreatSignatureDatabase
import com.example.security.engine.UrlPhishingAnalyzer
import com.example.security.model.RiskLevel
import com.example.ui.auth.EmailAuthResult
import com.example.ui.auth.isProviderDisabledErrorCode
import com.example.ui.auth.mapAuthErrorMessage
import com.example.ui.auth.validateSignInInputs
import com.example.ui.auth.validateSignUpInputs
import com.google.firebase.auth.FirebaseAuthException
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36])
class AuthAndSecurityUnitTest {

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
    fun `developer credit string matches required text`() {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val credit = context.getString(R.string.developer_credit_notice)
        assertTrue(credit.contains("محمد الحزمي"))
        assertTrue(credit.contains("2027"))
    }

    @Test
    fun `FileSecurityScanner EICAR self-test detects critical signature`() {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val scanner = FileSecurityScanner(context)
        val result = scanner.runEicarSelfTest()
        assertEquals(RiskLevel.CRITICAL, result.riskLevel)
        assertTrue(result.sha256.length == 64)
        assertTrue(result.md5.length == 32)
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
    fun `ThreatSignatureDatabase rules count is positive`() {
        assertTrue(ThreatSignatureDatabase.totalRulesCount() > 100)
    }
}
