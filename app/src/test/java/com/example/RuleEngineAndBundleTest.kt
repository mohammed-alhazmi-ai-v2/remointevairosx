package com.example

import android.content.Context
import android.util.Base64
import androidx.test.core.app.ApplicationProvider
import com.example.security.engine.ThreatSignatureDatabase
import com.example.security.rules.BundleVerificationStatus
import com.example.security.rules.RuleBundle
import com.example.security.rules.RuleCategory
import com.example.security.rules.RuleUpdateOutcome
import com.example.security.rules.SignedRuleRepository
import kotlinx.coroutines.test.runTest
import org.json.JSONObject
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import java.io.File
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.Signature
import java.security.spec.ECGenParameterSpec

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class RuleEngineAndBundleTest {

    private val context: Context = ApplicationProvider.getApplicationContext()

    @After
    fun resetRulesVaultAndDatabase() {
        File(context.filesDir, "rules_vault").deleteRecursively()
        ThreatSignatureDatabase.updateActiveBundle(ThreatSignatureDatabase.defaultFallbackBundle())
    }

    private fun generateEcKeyPair(): KeyPair {
        val gen = KeyPairGenerator.getInstance("EC")
        gen.initialize(ECGenParameterSpec("secp256r1"))
        return gen.generateKeyPair()
    }

    private fun signBundle(baseBundle: RuleBundle, keyPair: KeyPair, overrideVersionCode: Int? = null): String {
        val versionCode = overrideVersionCode ?: (baseBundle.versionCode + 10)
        val unsigned = baseBundle.copy(
            versionName = "2026.99.$versionCode",
            versionCode = versionCode,
            createdAtIso = "2026-12-22T12:00:00Z",
            createdAtMillis = System.currentTimeMillis(),
            signatureAlg = "SHA256withECDSA",
            signatureBase64 = "",
            payloadSha256 = "",
        )
        val canonical = SignedRuleRepository.canonicalPayloadBytes(unsigned)
        val sha = MessageDigest.getInstance("SHA-256").digest(canonical).joinToString("") { "%02x".format(it) }
        val sig = Signature.getInstance("SHA256withECDSA").apply {
            initSign(keyPair.private)
            update(canonical)
        }.sign()
        val sigB64 = Base64.encodeToString(sig, Base64.NO_WRAP)
        val signedBundle = unsigned.copy(
            signatureBase64 = sigB64,
            payloadSha256 = sha,
        )
        return SignedRuleRepository.serializeBundleToJson(signedBundle)
    }

    @Test
    fun `bundled rules asset loads validly and covers all 11 threat categories`() {
        val repo = SignedRuleRepository(context)
        val status = repo.status.value
        assertTrue("Expected >= 150 active rules, got ${status.rulesCount}", status.rulesCount >= 150)
        assertTrue(status.verificationStatus != BundleVerificationStatus.UNVERIFIED_OR_INVALID)
        RuleCategory.entries.forEach { category ->
            val count = status.categoryCounts[category] ?: 0
            assertTrue("Category $category should have at least 1 rule", count > 0)
        }
    }

    @Test
    fun `signed bundle with valid ECDSA signature applies atomically and records history`() {
        val kp = generateEcKeyPair()
        val repo = SignedRuleRepository(context, trustedPublicKey = kp.public)
        val initialVersion = repo.status.value.versionCode
        val signedJson = signBundle(ThreatSignatureDatabase.currentBundle(), kp, overrideVersionCode = initialVersion + 5)

        val outcome = repo.applyIncomingBundleJson(signedJson, sourceLabel = "Test Feed", requireEcdsaSignature = true)
        assertTrue("Expected Success, got $outcome", outcome is RuleUpdateOutcome.Success)
        val success = outcome as RuleUpdateOutcome.Success
        assertTrue(success.status.signatureVerified)
        assertEquals(BundleVerificationStatus.VERIFIED_SIGNED, success.status.verificationStatus)
        assertEquals(initialVersion + 5, repo.status.value.versionCode)
        assertTrue(repo.status.value.history.isNotEmpty())
        assertTrue(File(context.filesDir, "rules_vault/active_bundle.json").exists())
    }

    @Test
    fun `tampered payload or signature is rejected and preserves previous active bundle`() {
        val kp = generateEcKeyPair()
        val repo = SignedRuleRepository(context, trustedPublicKey = kp.public)
        val validJson = signBundle(ThreatSignatureDatabase.currentBundle(), kp, overrideVersionCode = 500)
        assertTrue(repo.applyIncomingBundleJson(validJson, "Valid", requireEcdsaSignature = true) is RuleUpdateOutcome.Success)

        // Tamper payload versionName after signing
        val tamperedPayload = JSONObject(
            signBundle(ThreatSignatureDatabase.currentBundle(), kp, overrideVersionCode = 501)
        ).apply {
            put("versionName", "tampered-version")
        }.toString()

        val tamperedOutcome = repo.applyIncomingBundleJson(tamperedPayload, "Tampered", requireEcdsaSignature = true)
        assertTrue(tamperedOutcome is RuleUpdateOutcome.RejectedInvalidSignature)
        assertEquals(500, repo.status.value.versionCode)

        // Unsigned bundle rejected when requireEcdsaSignature = true
        val unsignedObj = JSONObject(
            signBundle(ThreatSignatureDatabase.currentBundle(), kp, overrideVersionCode = 502)
        ).apply {
            put("signatureBase64", "")
        }.toString()
        val unsignedOutcome = repo.applyIncomingBundleJson(unsignedObj, "Unsigned", requireEcdsaSignature = true)
        assertTrue(unsignedOutcome is RuleUpdateOutcome.RejectedInvalidSignature)
        assertEquals(500, repo.status.value.versionCode)
    }

    @Test
    fun `downgrade, duplicate version, and corrupt json are safely rejected`() {
        val kp = generateEcKeyPair()
        val repo = SignedRuleRepository(context, trustedPublicKey = kp.public)
        val v600 = signBundle(ThreatSignatureDatabase.currentBundle(), kp, overrideVersionCode = 600)
        assertTrue(repo.applyIncomingBundleJson(v600, "v600", requireEcdsaSignature = true) is RuleUpdateOutcome.Success)

        val duplicate = repo.applyIncomingBundleJson(v600, "dup", requireEcdsaSignature = true)
        assertTrue(duplicate is RuleUpdateOutcome.AlreadyUpToDate)

        val v550 = signBundle(ThreatSignatureDatabase.currentBundle(), kp, overrideVersionCode = 550)
        val downgrade = repo.applyIncomingBundleJson(v550, "downgrade", requireEcdsaSignature = true)
        assertTrue(downgrade is RuleUpdateOutcome.RejectedDowngrade)
        assertEquals(600, repo.status.value.versionCode)

        val corrupt = repo.applyIncomingBundleJson("{not-valid-json", "corrupt", requireEcdsaSignature = true)
        assertTrue(corrupt is RuleUpdateOutcome.RejectedCorruptOrSchema)
        assertEquals(600, repo.status.value.versionCode)
    }

    @Test
    fun `https feed updater rejects non-https URLs without network call`() = runTest {
        val repo = SignedRuleRepository(context)
        val outcome = repo.downloadAndApplySignedBundle("http://example.com/rules.json", requireSignature = true)
        assertTrue(outcome is RuleUpdateOutcome.NetworkError)
        assertFalse((outcome as RuleUpdateOutcome.NetworkError).reason.isBlank())
    }
}
