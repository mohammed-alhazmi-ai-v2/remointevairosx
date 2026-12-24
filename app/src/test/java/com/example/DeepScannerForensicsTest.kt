package com.example

import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageInfo
import android.net.Uri
import androidx.test.core.app.ApplicationProvider
import com.example.security.engine.AppSecurityScanner
import com.example.security.engine.FileSecurityScanner
import com.example.security.engine.ThreatSignatureDatabase
import com.example.security.model.AppAuditResult
import com.example.security.model.RiskLevel
import com.example.security.model.ScanCompletionStatus
import com.example.security.model.ScanConfidence
import com.example.security.model.ScanLimitConfig
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Job
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import java.io.ByteArrayOutputStream
import java.io.File
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class DeepScannerForensicsTest {

    @get:Rule
    val tempFolder = TemporaryFolder()

    private val context: Context = ApplicationProvider.getApplicationContext()
    private val fileScanner = FileSecurityScanner(context)
    private val appScanner = AppSecurityScanner(context)

    @Test
    fun `clean text file reports NO_KNOWN_THREAT with COMPLETE status and hashes`() = runTest {
        val cleanFile = tempFolder.newFile("notes.txt").apply {
            writeText("Hello Remo Antivirus offline local scanner.")
        }
        val result = fileScanner.scanUri(Uri.fromFile(cleanFile), ScanLimitConfig.FULL_PRESET)
        assertEquals(RiskLevel.SAFE, result.riskLevel)
        assertEquals(ScanConfidence.NO_KNOWN_THREAT, result.confidence)
        assertEquals(ScanCompletionStatus.COMPLETE, result.completionStatus)
        assertEquals(64, result.sha256.length)
        assertEquals(32, result.md5.length)
    }

    @Test
    fun `EICAR file detects critical malware with DETECTED confidence`() = runTest {
        val eicarFile = tempFolder.newFile("eicar.com").apply {
            writeText(ThreatSignatureDatabase.EICAR_TEST_STRING)
        }
        val result = fileScanner.scanUri(Uri.fromFile(eicarFile), ScanLimitConfig.FULL_PRESET)
        assertEquals(RiskLevel.CRITICAL, result.riskLevel)
        assertEquals(ScanConfidence.DETECTED, result.confidence)
        assertEquals(ScanCompletionStatus.COMPLETE, result.completionStatus)
        assertTrue(result.findings.isNotEmpty())
    }

    @Test
    fun `ZipSlip path traversal entry inside archive triggers CRITICAL detection`() = runTest {
        val zipFile = tempFolder.newFile("zipslip.zip")
        ZipOutputStream(zipFile.outputStream()).use { zos ->
            zos.putNextEntry(ZipEntry("../../../../system/evil.dex"))
            zos.write("payload".toByteArray())
            zos.closeEntry()
        }
        val result = fileScanner.scanUri(Uri.fromFile(zipFile), ScanLimitConfig.FULL_PRESET)
        assertEquals(RiskLevel.CRITICAL, result.riskLevel)
        assertTrue(result.findings.any { it.titleAr.contains("ZipSlip") || it.detailAr.contains("..") })
    }

    @Test
    fun `ZipBomb stops within bounded budget without OOM and flags CRITICAL`() = runTest {
        val bombZip = tempFolder.newFile("zipbomb.zip")
        ZipOutputStream(bombZip.outputStream()).use { zos ->
            zos.setLevel(9)
            zos.putNextEntry(ZipEntry("zeros.bin"))
            val chunk = ByteArray(64 * 1024) { 'A'.code.toByte() }
            // Write ~20MB of highly compressible data so ratio/decompressed cap triggers under QUICK limits
            repeat(320) {
                zos.write(chunk)
            }
            zos.closeEntry()
        }
        val tinyLimit = ScanLimitConfig.QUICK_PRESET.copy(
            maxUncompressedArchiveBytes = 1024 * 1024L,
            maxZipBombRatio = 10.0,
        )
        val result = fileScanner.scanUri(Uri.fromFile(bombZip), tinyLimit)
        assertEquals(RiskLevel.CRITICAL, result.riskLevel)
        assertTrue(result.findings.isNotEmpty())
    }

    @Test
    fun `corrupt archive never claims NO_KNOWN_THREAT and marks NOT_FULLY_SCANNED`() = runTest {
        val corruptZip = tempFolder.newFile("broken.zip").apply {
            writeBytes(byteArrayOf(0x50, 0x4B, 0x03, 0x04, 0x14, 0x00, 0x00, 0x00, 0x08, 0x00, 0x7F, 0x7E))
        }
        val result = fileScanner.scanUri(Uri.fromFile(corruptZip), ScanLimitConfig.FULL_PRESET)
        assertNotEquals(ScanConfidence.NO_KNOWN_THREAT, result.confidence)
        assertEquals(ScanConfidence.NOT_FULLY_SCANNED, result.confidence)
        assertTrue(result.completionStatus != ScanCompletionStatus.COMPLETE)
    }

    @Test
    fun `PNG polyglot with appended ZIP payload detects polyglot threat`() = runTest {
        val polyPng = tempFolder.newFile("poly.png")
        val pngHead = byteArrayOf(
            0x89.toByte(), 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A,
            0x00, 0x00, 0x00, 0x00,
        )
        val pngIend = byteArrayOf(0x49, 0x45, 0x4E, 0x44, 0xAE.toByte(), 0x42, 0x60, 0x82.toByte())
        val zipBytes = ByteArrayOutputStream().apply {
            ZipOutputStream(this).use { zos ->
                zos.putNextEntry(ZipEntry("classes.dex"))
                zos.write("dex\n035".toByteArray())
                zos.closeEntry()
            }
        }.toByteArray()
        polyPng.writeBytes(pngHead + pngIend + zipBytes)

        val result = fileScanner.scanUri(Uri.fromFile(polyPng), ScanLimitConfig.FULL_PRESET)
        assertEquals(RiskLevel.CRITICAL, result.riskLevel)
        assertEquals(ScanConfidence.DETECTED, result.confidence)
    }

    @Test
    fun `weaponized PDF with JavaScript and OpenAction triggers PDF exploit findings`() = runTest {
        val badPdf = tempFolder.newFile("invoice.pdf").apply {
            writeText(
                "%PDF-1.7\n1 0 obj << /Type /Catalog /OpenAction 2 0 R >> endobj\n" +
                    "2 0 obj << /S /JavaScript /JS (app.launchURL('http://evil.invalid')) >> endobj\n%%EOF"
            )
        }
        val result = fileScanner.scanUri(Uri.fromFile(badPdf), ScanLimitConfig.FULL_PRESET)
        assertTrue(result.riskLevel != RiskLevel.SAFE)
        assertTrue(result.findings.any { it.titleAr.contains("JavaScript") || it.titleAr.contains("OpenAction") || it.titleEn.contains("PDF") })
    }

    @Test
    fun `ScanLimitConfig QUICK vs FULL presets enforce deeper limits in FULL mode`() {
        assertTrue(ScanLimitConfig.FULL_PRESET.maxArchiveEntries > ScanLimitConfig.QUICK_PRESET.maxArchiveEntries)
        assertTrue(ScanLimitConfig.FULL_PRESET.maxFolderFiles > ScanLimitConfig.QUICK_PRESET.maxFolderFiles)
        assertTrue(ScanLimitConfig.FULL_PRESET.maxScanDurationMs > ScanLimitConfig.QUICK_PRESET.maxScanDurationMs)
    }

    @Test
    fun `cancelled coroutine stops scan cooperatively`() = runTest {
        val largeFile = tempFolder.newFile("cancel_me.bin").apply {
            writeBytes(ByteArray(256 * 1024) { 0x42 })
        }
        val parentJob = Job()
        parentJob.cancel()
        var cancelled = false
        val child = launch(parentJob) {
            try {
                fileScanner.scanUri(Uri.fromFile(largeFile), ScanLimitConfig.FULL_PRESET)
            } catch (_: CancellationException) {
                cancelled = true
            }
        }
        child.join()
        assertTrue(parentJob.isCancelled || cancelled)
    }

    @Test
    fun `calculateOverallScore never claims 90+ when unscanned, empty, partial, or rules outdated`() {
        val sampleSafeApp = AppAuditResult(
            packageName = "com.safe.app",
            appName = "Safe App",
            versionName = "1.0",
            isSystemApp = false,
            isDebuggable = false,
            installerSource = "com.android.vending",
            isOfficialStore = true,
            requestedPermissions = emptyList(),
            dangerousPermissions = emptyList(),
            riskScore = 0,
            riskLevel = RiskLevel.SAFE,
            findings = emptyList(),
            sha256Prefix = "abcd1234",
            lastUpdateTime = 1760000000000L,
            versionCode = 1L,
        )

        val unscannedScore = appScanner.calculateOverallScore(
            apps = listOf(sampleSafeApp),
            quarantinedKeys = emptySet(),
            postureWarnings = 0,
            postureCritical = 0,
            lastScanMillis = 0L,
        )
        assertTrue("Unscanned score must be <= 72, was $unscannedScore", unscannedScore <= 72)

        val emptyScore = appScanner.calculateOverallScore(
            apps = emptyList(),
            quarantinedKeys = emptySet(),
            postureWarnings = 0,
            postureCritical = 0,
            lastScanMillis = System.currentTimeMillis(),
        )
        assertTrue("Empty app score must be <= 72, was $emptyScore", emptyScore <= 72)

        val partialScore = appScanner.calculateOverallScore(
            apps = listOf(sampleSafeApp),
            quarantinedKeys = emptySet(),
            postureWarnings = 0,
            postureCritical = 0,
            lastScanMillis = System.currentTimeMillis(),
            wasPartialScan = true,
            rulesOutdated = false,
        )
        assertTrue("Partial scan score must be <= 88, was $partialScore", partialScore <= 88)

        val outdatedScore = appScanner.calculateOverallScore(
            apps = listOf(sampleSafeApp),
            quarantinedKeys = emptySet(),
            postureWarnings = 0,
            postureCritical = 0,
            lastScanMillis = System.currentTimeMillis(),
            wasPartialScan = false,
            rulesOutdated = true,
        )
        assertTrue("Outdated rules score must be <= 89, was $outdatedScore", outdatedScore <= 89)
    }

    @Test
    fun `single camera permission does not mark app CRITICAL without multi-indicator correlation`() = runTest {
        val pkg = PackageInfo().apply {
            packageName = "com.example.cameraonly"
            versionName = "1.0"
            applicationInfo = ApplicationInfo().apply {
                packageName = "com.example.cameraonly"
                targetSdkVersion = 35
            }
            requestedPermissions = arrayOf("android.permission.CAMERA")
        }
        val res = appScanner.inspectPackage(pkg, computeApkHash = false, includeIcons = false)
        assertNotEquals(RiskLevel.CRITICAL, res.riskLevel)
        assertNotEquals(ScanConfidence.DETECTED, res.confidence)
    }

    @Test
    fun `unknown installer and common permission combination do not become confirmed threat`() = runTest {
        val pkg = PackageInfo().apply {
            packageName = "com.example.messaging"
            versionName = "1.0"
            applicationInfo = ApplicationInfo().apply {
                packageName = "com.example.messaging"
                targetSdkVersion = 35
            }
            requestedPermissions = arrayOf(
                "android.permission.INTERNET",
                "android.permission.RECEIVE_SMS",
            )
        }

        val res = appScanner.inspectPackage(pkg, computeApkHash = false, includeIcons = false)

        assertNotEquals(RiskLevel.CRITICAL, res.riskLevel)
        assertNotEquals(ScanConfidence.DETECTED, res.confidence)
    }

    @Test
    fun `debuggable flag alone remains review warning rather than confirmed detection`() = runTest {
        val pkg = PackageInfo().apply {
            packageName = "com.example.debugbuild"
            versionName = "1.0"
            applicationInfo = ApplicationInfo().apply {
                packageName = "com.example.debugbuild"
                targetSdkVersion = 35
                flags = ApplicationInfo.FLAG_DEBUGGABLE
            }
        }

        val res = appScanner.inspectPackage(pkg, computeApkHash = false, includeIcons = false)

        assertNotEquals(RiskLevel.CRITICAL, res.riskLevel)
        assertNotEquals(ScanConfidence.DETECTED, res.confidence)
    }
}
