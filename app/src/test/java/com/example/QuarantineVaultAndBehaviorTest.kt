package com.example

import android.content.Context
import android.net.Uri
import androidx.room.Room
import androidx.test.core.app.ApplicationProvider
import com.example.data.local.BehavioralEventEntity
import com.example.data.local.QuarantinedItemEntity
import com.example.data.local.SecurityDatabase
import com.example.data.local.SecurityPreferences
import com.example.data.repository.SecurityRepository
import com.example.security.behavior.BehavioralMonitor
import com.example.security.engine.IntegrityDriftAlert
import com.example.security.engine.IntegritySnapshotSummary
import com.example.security.model.AppAuditResult
import com.example.security.model.RiskFinding
import com.example.security.model.RiskLevel
import com.example.security.model.ScanConfidence
import com.example.security.quarantine.QuarantineVaultManager
import com.example.security.quarantine.VaultCipher
import com.example.security.quarantine.VaultQuarantineOutcome
import com.example.security.quarantine.VaultRestoreOutcome
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.test.runTest
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import java.io.File
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36])
class QuarantineVaultAndBehaviorTest {

    @get:Rule
    val tempFolder = TemporaryFolder()

    private lateinit var context: Context
    private lateinit var db: SecurityDatabase
    private lateinit var vaultManager: QuarantineVaultManager

    private class TestInMemoryAesGcmCipher : VaultCipher {
        private val secretKey: SecretKey = KeyGenerator.getInstance("AES").apply { init(256) }.generateKey()
        private val random = SecureRandom()

        override fun newEncryptCipher(): Pair<Cipher, ByteArray> {
            val iv = ByteArray(12).also { random.nextBytes(it) }
            val c = Cipher.getInstance("AES/GCM/NoPadding")
            c.init(Cipher.ENCRYPT_MODE, secretKey, GCMParameterSpec(128, iv))
            return c to iv
        }

        override fun newDecryptCipher(iv: ByteArray): Cipher {
            val c = Cipher.getInstance("AES/GCM/NoPadding")
            c.init(Cipher.DECRYPT_MODE, secretKey, GCMParameterSpec(128, iv))
            return c
        }
    }

    @Before
    fun setUp() {
        context = ApplicationProvider.getApplicationContext()
        db = Room.inMemoryDatabaseBuilder(context, SecurityDatabase::class.java)
            .allowMainThreadQueries()
            .build()
        vaultManager = QuarantineVaultManager(context, TestInMemoryAesGcmCipher())
    }

    @After
    fun tearDown() {
        db.close()
        File(context.filesDir, QuarantineVaultManager.VAULT_DIR_NAME).deleteRecursively()
    }

    @Test
    fun `quarantine encrypts file into qvault and restores byte-for-byte with SHA-256 check`() = runTest {
        val originalBytes = "Suspicious payload bytes 1234567890!".repeat(10).toByteArray()
        val srcFile = tempFolder.newFile("malware_sample.bin").apply { writeBytes(originalBytes) }

        val iso = vaultManager.quarantineSafDocument(
            sourceUri = Uri.fromFile(srcFile),
            suggestedName = "malware_sample.bin",
        )
        assertTrue("Expected Isolated outcome, got $iso", iso is VaultQuarantineOutcome.Isolated)
        val isolated = iso as VaultQuarantineOutcome.Isolated
        assertEquals(originalBytes.size.toLong(), isolated.sizeBytes)
        assertEquals(64, isolated.sha256.length)
        assertTrue(vaultManager.vaultFileExists(isolated.vaultFileName))

        val vaultRaw = File(vaultManager.vaultDir, isolated.vaultFileName).readBytes()
        assertEquals('R'.code.toByte(), vaultRaw[0])
        assertEquals('Q'.code.toByte(), vaultRaw[1])
        assertFalse(vaultRaw.decodeToString().contains("Suspicious payload"))

        val restoredFile = tempFolder.newFile("restored.bin")
        val entity = QuarantinedItemEntity(
            itemKey = "FILE_${isolated.sha256}",
            itemType = "FILE",
            title = "malware_sample.bin",
            subtitle = "File Isolation",
            reason = "Test isolation",
            riskLevel = RiskLevel.CRITICAL.name,
            quarantinedAtMillis = System.currentTimeMillis(),
            status = "ISOLATED",
            originalUri = Uri.fromFile(restoredFile).toString(),
            vaultFileName = isolated.vaultFileName,
            sha256Hash = isolated.sha256,
            originalSizeBytes = isolated.sizeBytes,
        )
        val restoreOutcome = vaultManager.tryRestoreToOriginal(entity)
        assertTrue("Expected Restored, got $restoreOutcome", restoreOutcome is VaultRestoreOutcome.Restored)
        assertArrayEquals(originalBytes, restoredFile.readBytes())

        assertTrue(vaultManager.deleteVaultFile(isolated.vaultFileName))
        assertFalse(vaultManager.vaultFileExists(isolated.vaultFileName))
    }

    @Test
    fun `tampered vault ciphertext or mismatched expected hash aborts restore cleanly`() = runTest {
        val srcFile = tempFolder.newFile("tamper_test.bin").apply {
            writeBytes("Important test payload data".toByteArray())
        }
        val iso = vaultManager.quarantineSafDocument(Uri.fromFile(srcFile), "tamper_test.bin") as VaultQuarantineOutcome.Isolated

        val destFile = tempFolder.newFile("should_stay_empty.bin")
        // Wrong SHA-256 hash should fail
        val wrongHashOutcome = vaultManager.restoreToUri(
            vaultFileName = iso.vaultFileName,
            expectedSha256 = "0".repeat(64),
            destinationUri = Uri.fromFile(destFile),
        )
        assertTrue(wrongHashOutcome is VaultRestoreOutcome.Failed)
        assertEquals(0L, destFile.length())

        // Corrupt last ciphertext/GCM tag byte
        val vaultFile = File(vaultManager.vaultDir, iso.vaultFileName)
        val bytes = vaultFile.readBytes()
        bytes[bytes.lastIndex] = (bytes[bytes.lastIndex].toInt() xor 0xFF).toByte()
        vaultFile.writeBytes(bytes)

        val tamperedOutcome = vaultManager.restoreToUri(
            vaultFileName = iso.vaultFileName,
            expectedSha256 = iso.sha256,
            destinationUri = Uri.fromFile(destFile),
        )
        assertTrue(tamperedOutcome is VaultRestoreOutcome.Failed)
    }

    @Test
    fun `behavioral monitor logs Room v2 events with deduplication and clear support`() = runTest {
        val dao = db.securityDao()
        dao.insertBehavioralEvent(
            BehavioralEventEntity(
                eventType = "PERM_CREEP",
                packageName = "com.example.creep",
                targetTitle = "CreepApp",
                severity = "WARNING",
                confidence = ScanConfidence.SUSPICIOUS.name,
                detail = "Manual seed",
            )
        )
        val initial = dao.observeBehavioralEvents().first()
        assertEquals(1, initial.size)

        val repo = SecurityRepository(dao, SecurityPreferences(context))
        val monitor = BehavioralMonitor(repo)

        val summary = IntegritySnapshotSummary(
            capturedAtMillis = System.currentTimeMillis(),
            appCount = 2,
            alerts = listOf(
                IntegrityDriftAlert(
                    packageName = "com.example.hijacked",
                    appName = "Hijacked App",
                    addedPermissions = listOf("READ_SMS"),
                    installerChanged = true,
                    oldInstaller = "com.android.vending",
                    newInstaller = "com.unknown.sideload",
                    versionChanged = true,
                    oldVersion = "1.0",
                    newVersion = "1.1",
                    certChanged = true,
                )
            ),
        )
        val firstLogged = monitor.evaluateIntegrityDrift(summary, emptyList())
        assertEquals(1, firstLogged)

        val afterDrift = dao.observeBehavioralEvents().first()
        val deduped = monitor.evaluateIntegrityDrift(summary, afterDrift)
        assertEquals(0, deduped)

        val highRiskApp = AppAuditResult(
            packageName = "com.evil.spike",
            appName = "Evil Spike",
            versionName = "1.0",
            isSystemApp = false,
            isDebuggable = true,
            installerSource = "unknown",
            isOfficialStore = false,
            requestedPermissions = emptyList(),
            dangerousPermissions = emptyList(),
            riskScore = 90,
            riskLevel = RiskLevel.CRITICAL,
            findings = listOf(
                RiskFinding("F1", detailAr = "D1", severity = RiskLevel.CRITICAL, points = 30),
                RiskFinding("F2", detailAr = "D2", severity = RiskLevel.CRITICAL, points = 30),
                RiskFinding("F3", detailAr = "D3", severity = RiskLevel.CRITICAL, points = 30),
            ),
            sha256Prefix = "deadbeef",
            lastUpdateTime = 1760000000000L,
            versionCode = 1L,
        )
        assertEquals(1, monitor.recordMultiIndicatorSpikes(listOf(highRiskApp), afterDrift))
        monitor.recordCanaryBreach("Canary modified")

        assertEquals(4, dao.observeBehavioralEvents().first().size)
        dao.clearBehavioralEvents()
        assertTrue(dao.observeBehavioralEvents().first().isEmpty())
    }
}
