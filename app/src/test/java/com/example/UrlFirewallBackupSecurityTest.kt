package com.example

import android.content.Context
import androidx.test.core.app.ApplicationProvider
import com.example.security.engine.UrlPhishingAnalyzer
import com.example.security.firewall.FirewallStateBus
import com.example.security.model.RiskLevel
import com.example.security.model.ScanConfidence
import kotlinx.coroutines.test.runTest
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
class UrlFirewallBackupSecurityTest {

    private val context: Context = ApplicationProvider.getApplicationContext()

    @Test
    fun `UrlPhishingAnalyzer flags suspicious ports, credential HTTP, and invalid hosts`() {
        val evilPort = UrlPhishingAnalyzer.analyze("http://example.com:4444/login")
        assertEquals(RiskLevel.CRITICAL, evilPort.riskLevel)
        assertEquals(4444, evilPort.port)
        assertTrue(evilPort.findings.any { it.titleAr.contains("4444") })

        val blankHost = UrlPhishingAnalyzer.analyze("https://")
        assertEquals(ScanConfidence.NOT_FULLY_SCANNED, blankHost.confidence)
        assertFalse(blankHost.verificationComplete)

        val jsUri = UrlPhishingAnalyzer.analyze("javascript:alert(1)")
        assertEquals(RiskLevel.CRITICAL, jsUri.riskLevel)
        assertEquals(ScanConfidence.DETECTED, jsUri.confidence)
    }

    @Test
    fun `UrlPhishingAnalyzer analyzeLive marks unverified when host or DNS is unreachable`() = runTest {
        val res = UrlPhishingAnalyzer.analyzeLive(
            input = "https://nonexistent.example.invalid/check",
            dohEndpoint = "https://127.0.0.1:1/dns-query",
        )
        assertFalse(res.verificationComplete)
        assertFalse(res.dnsChecked)
        assertEquals(ScanConfidence.NOT_FULLY_SCANNED, res.confidence)
    }

    @Test
    fun `FirewallStateBus describeError maps all error codes in Arabic and English`() {
        assertNull(FirewallStateBus.describeError(null, isArabic = true))
        val codes = listOf(
            "VPN_PERMISSION_REQUIRED",
            "TUNNEL_ESTABLISH_FAILED",
            "TUNNEL_IO_FAILED",
            "FOREGROUND_START_FAILED",
            "CONFIGURATION_FAILED",
            "OTHER_ERROR",
        )
        codes.forEach { code ->
            val ar = FirewallStateBus.describeError(code, isArabic = true)
            val en = FirewallStateBus.describeError(code, isArabic = false)
            assertNotNull(ar)
            assertNotNull(en)
            assertTrue(ar!!.isNotBlank())
            assertTrue(en!!.isNotBlank())
        }
    }

    @Test
    fun `backup_rules and data_extraction_rules exclude sensitive local security vaults`() {
        val parserBackup = context.resources.getXml(R.xml.backup_rules)
        val backupPaths = mutableListOf<String>()
        var event = parserBackup.eventType
        while (event != org.xmlpull.v1.XmlPullParser.END_DOCUMENT) {
            if (event == org.xmlpull.v1.XmlPullParser.START_TAG && parserBackup.name == "exclude") {
                parserBackup.getAttributeValue(null, "path")?.let { backupPaths.add(it) }
            }
            event = parserBackup.next()
        }

        val parserExtraction = context.resources.getXml(R.xml.data_extraction_rules)
        val extractionPaths = mutableListOf<String>()
        var extEvent = parserExtraction.eventType
        while (extEvent != org.xmlpull.v1.XmlPullParser.END_DOCUMENT) {
            if (extEvent == org.xmlpull.v1.XmlPullParser.START_TAG && parserExtraction.name == "exclude") {
                parserExtraction.getAttributeValue(null, "path")?.let { extractionPaths.add(it) }
            }
            extEvent = parserExtraction.next()
        }

        val requiredExclusions = listOf(
            "security_shield_db",
            "quarantine_vault/",
            "rules_vault/",
            "datastore/security_shield_prefs.preferences_pb",
        )
        requiredExclusions.forEach { path ->
            assertTrue("Missing $path in backup_rules.xml", backupPaths.contains(path))
            assertTrue("Missing $path in data_extraction_rules.xml", extractionPaths.contains(path))
        }
    }
}
