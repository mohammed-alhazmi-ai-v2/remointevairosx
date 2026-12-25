package com.example

import com.example.security.engine.MemoryPressure
import com.example.security.engine.PerformanceBooster
import com.example.security.engine.PasteLinkInspector
import com.example.security.engine.PasteLinkVerdict
import com.example.security.engine.RamSnapshot
import com.example.security.engine.ThermalGuard
import com.example.security.engine.ThermalLevel
import com.example.security.engine.ThermalSnapshot
import com.example.security.model.RiskLevel
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class ThermalPasteAndPerformanceTest {

    // ---- ThermalGuard (Android status values: 0 none .. 6 shutdown) ----

    @Test
    fun thermalLevelsMapCorrectly() {
        assertEquals(ThermalLevel.COOL, ThermalGuard.levelFor(0))
        assertEquals(ThermalLevel.COOL, ThermalGuard.levelFor(1))
        assertEquals(ThermalLevel.WARM, ThermalGuard.levelFor(2))
        assertEquals(ThermalLevel.HOT, ThermalGuard.levelFor(3))
        assertEquals(ThermalLevel.CRITICAL, ThermalGuard.levelFor(4))
        assertEquals(ThermalLevel.CRITICAL, ThermalGuard.levelFor(5))
        assertEquals(ThermalLevel.CRITICAL, ThermalGuard.levelFor(6))
    }

    @Test
    fun heavyWorkSkippedOnlyWhenSevereOrWorse() {
        assertFalse(ThermalGuard.shouldSkipHeavyWork(0))
        assertFalse(ThermalGuard.shouldSkipHeavyWork(2))
        assertTrue(ThermalGuard.shouldSkipHeavyWork(3))
        assertTrue(ThermalGuard.shouldSkipHeavyWork(6))
    }

    @Test
    fun thermalRiskLevels() {
        assertEquals(RiskLevel.SAFE, ThermalGuard.riskLevelFor(ThermalLevel.COOL))
        assertEquals(RiskLevel.WARNING, ThermalGuard.riskLevelFor(ThermalLevel.WARM))
        assertEquals(RiskLevel.CRITICAL, ThermalGuard.riskLevelFor(ThermalLevel.HOT))
        assertEquals(RiskLevel.CRITICAL, ThermalGuard.riskLevelFor(ThermalLevel.CRITICAL))
    }

    // ---- PasteLinkInspector ----

    @Test
    fun cleanHttpsLinkIsSafe() {
        val report = PasteLinkInspector.inspect("https://www.google.com/search?q=test")
        assertEquals(PasteLinkVerdict.SAFE, report.verdict)
        assertEquals("www.google.com", report.host)
    }

    @Test
    fun httpLinkIsFlaggedForReview() {
        val report = PasteLinkInspector.inspect("http://example.com/page")
        assertEquals(PasteLinkVerdict.REVIEW, report.verdict)
    }

    @Test
    fun shortLinkIsFlaggedForReview() {
        val report = PasteLinkInspector.inspect("https://bit.ly/3abcXYZ")
        assertEquals(PasteLinkVerdict.REVIEW, report.verdict)
        assertTrue(report.findings.any { it.titleAr.contains("قصير") })
    }

    @Test
    fun credentialHintsInQueryAreDangerous() {
        val report = PasteLinkInspector.inspect("https://example.com/login?next=/home&password=hunter2")
        assertEquals(PasteLinkVerdict.DANGER, report.verdict)
    }

    @Test
    fun base64HiddenDestinationIsExposed() {
        // Base64 of: https://paypal-verify.example-test.com/login?password=x
        val encoded = "aHR0cHM6Ly9wYXlwYWwtdmVyaWZ5LmV4YW1wbGUtdGVzdC5jb20vbG9naW4/cGFzc3dvcmQ9eA=="
        val report = PasteLinkInspector.inspect(encoded)
        assertEquals(PasteLinkVerdict.DANGER, report.verdict)
        assertTrue(report.decodedText?.contains("paypal-verify") == true)
    }

    @Test
    fun dangerousSchemeIsDangerous() {
        val report = PasteLinkInspector.inspect("javascript:alert(document.cookie)")
        assertEquals(PasteLinkVerdict.DANGER, report.verdict)
    }

    // ---- PerformanceBooster ----

    @Test
    fun memoryPressureThresholds() {
        assertEquals(MemoryPressure.HEALTHY, PerformanceBooster.pressureFor(50, false))
        assertEquals(MemoryPressure.TIGHT, PerformanceBooster.pressureFor(80, false))
        assertEquals(MemoryPressure.CRITICAL, PerformanceBooster.pressureFor(95, false))
        assertEquals(MemoryPressure.CRITICAL, PerformanceBooster.pressureFor(50, true))
    }

    @Test
    fun byteFormatting() {
        assertEquals("0 B", PerformanceBooster.formatBytes(0))
        assertEquals("512 B", PerformanceBooster.formatBytes(512))
        assertEquals("1.0 KB", PerformanceBooster.formatBytes(1024))
        assertEquals("1.5 MB", PerformanceBooster.formatBytes(1572864))
    }

    @Test
    fun healthScorePenalizesPressureHeatAndCandidates() {
        val healthy = fakeReport(usedPercent = 40, lowMemory = false, candidates = 0, thermal = ThermalLevel.COOL)
        val stressed = fakeReport(usedPercent = 95, lowMemory = true, candidates = 10, thermal = ThermalLevel.CRITICAL)
        assertTrue(PerformanceBooster.healthScore(healthy) > PerformanceBooster.healthScore(stressed))
        assertEquals(RiskLevel.SAFE, PerformanceBooster.riskLevelFor(healthy))
        assertEquals(RiskLevel.CRITICAL, PerformanceBooster.riskLevelFor(stressed))
    }

    private fun fakeReport(
        usedPercent: Int,
        lowMemory: Boolean,
        candidates: Int,
        thermal: ThermalLevel,
    ) = com.example.security.engine.PerformanceReport(
        ram = RamSnapshot(
            totalBytes = 8L * 1024 * 1024 * 1024,
            availableBytes = 8L * 1024 * 1024 * 1024 * (100 - usedPercent) / 100,
            usedPercent = usedPercent,
            pressure = PerformanceBooster.pressureFor(usedPercent, lowMemory),
            lowMemoryFlag = lowMemory,
            thresholdBytes = 0L,
        ),
        runningApps = emptyList(),
        boostCandidates = List(candidates) {
            com.example.security.engine.BackgroundAppUsage(
                packageName = "com.example.app$it",
                label = "App $it",
                isSystemApp = false,
                importance = 400,
                importanceLabelAr = "خلفية",
                pssBytes = 50L * 1024 * 1024,
                canForceStop = true,
                isRunning = true,
            )
        },
        ownProcessPssBytes = 30L * 1024 * 1024,
        thermal = ThermalSnapshot(
            level = thermal,
            batteryPercent = 80,
            isCharging = false,
            chargingTextAr = "البطارية 80٪",
            hintAr = "",
        ),
        suggestionsAr = emptyList(),
        scannedAtMillis = 0L,
    )
}
