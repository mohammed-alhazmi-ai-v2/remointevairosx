package com.example.security.quarantine

import android.content.Context
import android.net.Uri
import android.provider.DocumentsContract
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import com.example.data.local.QuarantinedItemEntity
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.security.KeyStore
import java.security.MessageDigest
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.CipherInputStream
import javax.crypto.CipherOutputStream
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

interface VaultCipher {
    fun newEncryptCipher(): Pair<Cipher, ByteArray>
    fun newDecryptCipher(iv: ByteArray): Cipher
}

class AndroidKeystoreVaultCipher(
    private val keyAlias: String = DEFAULT_KEY_ALIAS,
) : VaultCipher {

    private val secureRandom = SecureRandom()

    private fun getOrCreateKey(): SecretKey {
        val ks = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        val existing = ks.getEntry(keyAlias, null) as? KeyStore.SecretKeyEntry
        if (existing != null) return existing.secretKey

        val keyGenerator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
        val spec = KeyGenParameterSpec.Builder(
            keyAlias,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .setRandomizedEncryptionRequired(false)
            .build()
        keyGenerator.init(spec)
        return keyGenerator.generateKey()
    }

    override fun newEncryptCipher(): Pair<Cipher, ByteArray> {
        val iv = ByteArray(12)
        secureRandom.nextBytes(iv)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, getOrCreateKey(), GCMParameterSpec(128, iv))
        return cipher to iv
    }

    override fun newDecryptCipher(iv: ByteArray): Cipher {
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, getOrCreateKey(), GCMParameterSpec(128, iv))
        return cipher
    }

    companion object {
        const val DEFAULT_KEY_ALIAS = "RemoQuarantineVaultKeyV1"
    }
}

sealed class VaultQuarantineOutcome {
    data class Isolated(
        val vaultFileName: String,
        val sha256: String,
        val sizeBytes: Long,
        val sourceDeleted: Boolean,
    ) : VaultQuarantineOutcome()

    data class Failed(val reasonAr: String, val reasonEn: String) : VaultQuarantineOutcome()
}

sealed class VaultRestoreOutcome {
    data class Restored(val sha256: String, val bytesWritten: Long) : VaultRestoreOutcome()
    data class NeedsDestinationPicker(val suggestedFileName: String) : VaultRestoreOutcome()
    data class Failed(val reasonAr: String, val reasonEn: String) : VaultRestoreOutcome()
}

/**
 * Hardware/Keystore-backed AES-256-GCM encrypted Quarantine Vault.
 *
 * Isolation guarantee:
 * 1. Streams source document into a temporary `.qvault.tmp` encrypted file while hashing plaintext SHA-256.
 * 2. Re-opens and decrypt-verifies GCM auth tag + SHA-256 BEFORE deleting the original source document.
 * 3. Only moves to final `.qvault` after full cryptographic verification succeeds.
 * 4. On restore, verifies decrypted payload SHA-256 + GCM tag in a staging cache file before writing to SAF target.
 */
class QuarantineVaultManager(
    private val context: Context,
    private val vaultCipher: VaultCipher = AndroidKeystoreVaultCipher(),
) {

    val vaultDir: File
        get() = File(context.filesDir, VAULT_DIR_NAME).apply {
            if (!exists()) mkdirs()
        }

    suspend fun quarantineSafDocument(
        sourceUri: Uri,
        suggestedName: String,
        expectedSha256: String? = null,
    ): VaultQuarantineOutcome = withContext(Dispatchers.IO) {
        val safeBase = suggestedName
            .replace(Regex("[^a-zA-Z0-9._-]"), "_")
            .take(40)
            .ifBlank { "item" }
        val vaultFileName = "${System.currentTimeMillis()}_${safeBase}.qvault"
        val finalFile = File(vaultDir, vaultFileName)
        val tmpFile = File(vaultDir, "$vaultFileName.tmp")

        try {
            val (cipher, iv) = vaultCipher.newEncryptCipher()
            val plainDigest = MessageDigest.getInstance("SHA-256")
            var totalBytes = 0L

            context.contentResolver.openInputStream(sourceUri)?.use { input ->
                FileOutputStream(tmpFile).use { rawOut ->
                    rawOut.write(MAGIC)
                    rawOut.write(VERSION.toInt())
                    rawOut.write(iv.size)
                    rawOut.write(iv)
                    CipherOutputStream(rawOut, cipher).use { cos ->
                        val buf = ByteArray(16 * 1024)
                        var read = input.read(buf)
                        while (read > 0) {
                            totalBytes += read.toLong()
                            if (totalBytes > MAX_VAULT_FILE_BYTES) {
                                throw IllegalStateException("FILE_TOO_LARGE")
                            }
                            plainDigest.update(buf, 0, read)
                            cos.write(buf, 0, read)
                            read = input.read(buf)
                        }
                        cos.flush()
                    }
                }
            } ?: return@withContext VaultQuarantineOutcome.Failed(
                reasonAr = "تعذر فتح الملف المصدر لقراءته وتشفيره.",
                reasonEn = "Could not open source document for vault encryption.",
            )

            val computedSha = plainDigest.digest().joinToString("") { "%02x".format(it) }
            if (!expectedSha256.isNullOrBlank() &&
                expectedSha256.length == 64 &&
                !computedSha.equals(expectedSha256, ignoreCase = true)
            ) {
                tmpFile.delete()
                return@withContext VaultQuarantineOutcome.Failed(
                    reasonAr = "تغيّرت بصمة SHA-256 للملف أثناء النقل؛ أُلغي العزل احترازياً.",
                    reasonEn = "Source file hash mismatch during quarantine copy.",
                )
            }

            // Re-verify encrypted container & GCM tag & SHA-256 before deleting original
            val verifiedSha = verifyVaultFileAndHash(tmpFile)
            if (!verifiedSha.equals(computedSha, ignoreCase = true)) {
                tmpFile.delete()
                return@withContext VaultQuarantineOutcome.Failed(
                    reasonAr = "فشل التحقق التشفيري من النسخة المعزولة — تم الاحتفاظ بالأصل.",
                    reasonEn = "Cryptographic verification of quarantined vault file failed.",
                )
            }

            if (finalFile.exists()) finalFile.delete()
            if (!tmpFile.renameTo(finalFile)) {
                tmpFile.copyTo(finalFile, overwrite = true)
                tmpFile.delete()
            }

            val sourceDeleted = tryDeleteSafUri(sourceUri)
            VaultQuarantineOutcome.Isolated(
                vaultFileName = vaultFileName,
                sha256 = computedSha,
                sizeBytes = totalBytes,
                sourceDeleted = sourceDeleted,
            )
        } catch (e: Exception) {
            tmpFile.delete()
            if (finalFile.exists() && finalFile.length() == 0L) finalFile.delete()
            if (e.message == "FILE_TOO_LARGE") {
                VaultQuarantineOutcome.Failed(
                    reasonAr = "حجم الملف يتجاوز حد خزينة العزل الآمن (50 MB) — يمكنك حذفه مباشرة.",
                    reasonEn = "File exceeds the 50 MB quarantine vault limit.",
                )
            } else {
                VaultQuarantineOutcome.Failed(
                    reasonAr = "تعذر تشفير وعزل الملف: ${e.message ?: "خطأ غير متوقع"}",
                    reasonEn = "Failed to encrypt and isolate file: ${e.message ?: "unknown error"}",
                )
            }
        }
    }

    suspend fun tryRestoreToOriginal(entity: QuarantinedItemEntity): VaultRestoreOutcome {
        if (entity.vaultFileName.isBlank()) {
            return VaultRestoreOutcome.Failed(
                reasonAr = "لا توجد نسخة مشفرة محفوظة في الخزينة (سجل بصمة مرجعي فقط).",
                reasonEn = "No encrypted payload stored in vault (hash metadata record only).",
            )
        }
        val origUriStr = entity.originalUri
        if (origUriStr.isBlank()) {
            return VaultRestoreOutcome.NeedsDestinationPicker(suggestedFileName = entity.title)
        }
        val parsed = runCatching { Uri.parse(origUriStr) }.getOrNull()
            ?: return VaultRestoreOutcome.NeedsDestinationPicker(suggestedFileName = entity.title)

        val directAttempt = restoreToUri(entity.vaultFileName, entity.sha256Hash, parsed)
        return when (directAttempt) {
            is VaultRestoreOutcome.Restored -> directAttempt
            is VaultRestoreOutcome.Failed -> {
                // If original URI is no longer writable (provider deleted or read-only), ask SAF CreateDocument picker
                if (directAttempt.reasonEn.contains("DESTINATION_UNWRITABLE")) {
                    VaultRestoreOutcome.NeedsDestinationPicker(suggestedFileName = entity.title)
                } else {
                    directAttempt
                }
            }
            is VaultRestoreOutcome.NeedsDestinationPicker -> directAttempt
        }
    }

    suspend fun restoreToUri(
        vaultFileName: String,
        expectedSha256: String,
        destinationUri: Uri,
    ): VaultRestoreOutcome = withContext(Dispatchers.IO) {
        if (vaultFileName.isBlank()) {
            return@withContext VaultRestoreOutcome.Failed(
                reasonAr = "اسم ملف الخزينة مفقود.",
                reasonEn = "Missing vault filename.",
            )
        }
        val vaultFile = File(vaultDir, File(vaultFileName).name)
        if (!vaultFile.exists()) {
            return@withContext VaultRestoreOutcome.Failed(
                reasonAr = "الملف المشفر غير موجود داخل الخزينة.",
                reasonEn = "Encrypted vault file not found.",
            )
        }

        val stagingPlain = File.createTempFile("restore_", ".tmp", context.cacheDir)
        try {
            val (actualSha, totalWritten) = decryptVaultFileTo(vaultFile, stagingPlain)
            if (expectedSha256.length == 64 && !actualSha.equals(expectedSha256, ignoreCase = true)) {
                return@withContext VaultRestoreOutcome.Failed(
                    reasonAr = "بصمة SHA-256 للملف المفكوك لا تطابق السجل الأصلي — تم إيقاف الاستعادة.",
                    reasonEn = "Restored payload SHA-256 mismatch; restoration aborted.",
                )
            }

            try {
                context.contentResolver.openOutputStream(destinationUri, "w")?.use { out ->
                    FileInputStream(stagingPlain).use { src ->
                        src.copyTo(out, 16 * 1024)
                    }
                    out.flush()
                } ?: return@withContext VaultRestoreOutcome.Failed(
                    reasonAr = "المسار الأصلي غير متاح للكتابة — اختر وجهة جديدة.",
                    reasonEn = "DESTINATION_UNWRITABLE",
                )
            } catch (_: Exception) {
                return@withContext VaultRestoreOutcome.Failed(
                    reasonAr = "تعذر الكتابة إلى المسار المحدد — اختر مكان استعادة جديداً.",
                    reasonEn = "DESTINATION_UNWRITABLE",
                )
            }

            VaultRestoreOutcome.Restored(sha256 = actualSha, bytesWritten = totalWritten)
        } catch (e: Exception) {
            VaultRestoreOutcome.Failed(
                reasonAr = "فشل فك التشفير أو التحقق من سلامة البيانات (AEAD/GCM): ${e.message ?: "خطأ"}",
                reasonEn = "Decryption or GCM authentication failed: ${e.message ?: "error"}",
            )
        } finally {
            stagingPlain.delete()
        }
    }

    fun deleteVaultFile(vaultFileName: String): Boolean {
        if (vaultFileName.isBlank()) return true
        val file = File(vaultDir, File(vaultFileName).name)
        return !file.exists() || file.delete()
    }

    fun vaultFileExists(vaultFileName: String): Boolean {
        if (vaultFileName.isBlank()) return false
        return File(vaultDir, File(vaultFileName).name).exists()
    }

    private fun verifyVaultFileAndHash(vaultFile: File): String {
        val digest = MessageDigest.getInstance("SHA-256")
        FileInputStream(vaultFile).use { rawIn ->
            val iv = readHeaderAndIv(rawIn)
            val cipher = vaultCipher.newDecryptCipher(iv)
            CipherInputStream(rawIn, cipher).use { cis ->
                val buf = ByteArray(16 * 1024)
                var read = cis.read(buf)
                while (read > 0) {
                    digest.update(buf, 0, read)
                    read = cis.read(buf)
                }
            }
        }
        return digest.digest().joinToString("") { "%02x".format(it) }
    }

    private fun decryptVaultFileTo(vaultFile: File, destFile: File): Pair<String, Long> {
        val digest = MessageDigest.getInstance("SHA-256")
        var total = 0L
        FileInputStream(vaultFile).use { rawIn ->
            val iv = readHeaderAndIv(rawIn)
            val cipher = vaultCipher.newDecryptCipher(iv)
            CipherInputStream(rawIn, cipher).use { cis ->
                FileOutputStream(destFile).use { out ->
                    val buf = ByteArray(16 * 1024)
                    var read = cis.read(buf)
                    while (read > 0) {
                        digest.update(buf, 0, read)
                        out.write(buf, 0, read)
                        total += read.toLong()
                        read = cis.read(buf)
                    }
                    out.flush()
                }
            }
        }
        return digest.digest().joinToString("") { "%02x".format(it) } to total
    }

    private fun readHeaderAndIv(rawIn: FileInputStream): ByteArray {
        val magicBuf = ByteArray(4)
        if (rawIn.read(magicBuf) != 4 || !magicBuf.contentEquals(MAGIC)) {
            throw IllegalStateException("INVALID_VAULT_MAGIC")
        }
        val ver = rawIn.read()
        if (ver != VERSION.toInt()) {
            throw IllegalStateException("UNSUPPORTED_VAULT_VERSION")
        }
        val ivLen = rawIn.read()
        if (ivLen !in 12..16) {
            throw IllegalStateException("INVALID_IV_LEN")
        }
        val iv = ByteArray(ivLen)
        if (rawIn.read(iv) != ivLen) {
            throw IllegalStateException("TRUNCATED_IV")
        }
        return iv
    }

    private fun tryDeleteSafUri(uri: Uri): Boolean {
        val resolver = context.contentResolver
        try {
            if (DocumentsContract.isDocumentUri(context, uri)) {
                if (DocumentsContract.deleteDocument(resolver, uri)) {
                    return true
                }
            }
        } catch (_: Exception) {
        }
        return try {
            resolver.delete(uri, null, null) > 0
        } catch (_: Exception) {
            false
        }
    }

    companion object {
        const val VAULT_DIR_NAME = "quarantine_vault"
        private const val MAX_VAULT_FILE_BYTES = 50L * 1024L * 1024L
        private val MAGIC = byteArrayOf('R'.code.toByte(), 'Q'.code.toByte(), 'V'.code.toByte(), 'T'.code.toByte())
        private const val VERSION: Byte = 1
    }
}
