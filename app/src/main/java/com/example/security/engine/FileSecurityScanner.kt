package com.example.security.engine

import android.content.Context
import android.net.Uri
import android.provider.DocumentsContract
import android.provider.OpenableColumns
import com.example.security.model.FileScanResult
import com.example.security.model.RiskFinding
import com.example.security.model.RiskLevel
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.ByteArrayOutputStream
import java.security.MessageDigest
import java.util.zip.ZipInputStream
import kotlin.math.ln

class FileSecurityScanner(private val context: Context) {

    /**
     * Zero-permission Storage Access Framework file scanner.
     * Computes real SHA-256 & MD5, checks up to 64 KB of content for malicious scripts,
     * ransomware notes, cryptominers, rootkits, OLE2 macros, magic-header spoofing, and entropy.
     */
    suspend fun scanUri(uri: Uri): FileScanResult = withContext(Dispatchers.IO) {
        val resolver = context.contentResolver
        var fileName = "ملف غير معروف"
        var sizeBytes = 0L

        resolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME, OpenableColumns.SIZE), null, null, null)
            ?.use { cursor ->
                if (cursor.moveToFirst()) {
                    val nameIdx = cursor.getColumnIndex(OpenableColumns.DISPLAY_NAME)
                    val sizeIdx = cursor.getColumnIndex(OpenableColumns.SIZE)
                    if (nameIdx >= 0) fileName = cursor.getString(nameIdx) ?: fileName
                    if (sizeIdx >= 0) sizeBytes = cursor.getLong(sizeIdx)
                }
            }

        val mimeType = resolver.getType(uri) ?: "application/octet-stream"
        val sha256Digest = MessageDigest.getInstance("SHA-256")
        val md5Digest = MessageDigest.getInstance("MD5")
        val sampleBytes = ByteArrayOutputStream()
        val sampleFreq = IntArray(256)
        var totalRead = 0L
        val maxSampleBytes = 64 * 1024

        resolver.openInputStream(uri)?.use { stream ->
            val buffer = ByteArray(16 * 1024)
            var bytesRead = stream.read(buffer)
            while (bytesRead > 0) {
                sha256Digest.update(buffer, 0, bytesRead)
                md5Digest.update(buffer, 0, bytesRead)
                if (sampleBytes.size() < maxSampleBytes) {
                    val take = minOf(bytesRead, maxSampleBytes - sampleBytes.size())
                    sampleBytes.write(buffer, 0, take)
                }
                if (totalRead < 512L * 1024L) {
                    for (i in 0 until bytesRead) {
                        sampleFreq[buffer[i].toInt() and 0xFF]++
                    }
                }
                totalRead += bytesRead
                bytesRead = stream.read(buffer)
            }
        } ?: throw IllegalStateException("تعذر قراءة الملف المحدد")

        if (sizeBytes <= 0L) sizeBytes = totalRead
        val sha256 = sha256Digest.digest().joinToString("") { "%02x".format(it) }
        val md5 = md5Digest.digest().joinToString("") { "%02x".format(it) }
        val sample = sampleBytes.toByteArray()
        val entropy = calculateShannonEntropy(sampleFreq)
        val fileType = detectMagicType(sample, fileName)
        val isZipLike = sample.size >= 4 &&
            sample[0] == 0x50.toByte() && sample[1] == 0x4B.toByte() &&
            sample[2] == 0x03.toByte() && sample[3] == 0x04.toByte()
        val archiveAudit = when {
            !isZipLike -> ArchiveAuditOutcome(emptyList(), null)
            sizeBytes > MAX_ARCHIVE_INSPECT_BYTES -> ArchiveAuditOutcome(
                payloads = emptyList(),
                limitNote = "تم حساب SHA-256 وMD5 للملف كاملاً، وتُستثنى الأرشيفات الأكبر من 40 MB من فك الفحص الداخلي للمحتويات.",
            )
            else -> inspectEmbeddedArchivePayloads(uri, fileName)
        }

        evaluateAnalysis(
            fileName = fileName,
            mimeType = mimeType,
            sizeBytes = sizeBytes,
            sha256 = sha256,
            md5 = md5,
            header = sample,
            detectedType = fileType,
            entropy = entropy,
            sourceUri = uri.toString(),
            embeddedPayloads = archiveAudit.payloads,
            archiveLimitNote = archiveAudit.limitNote,
        )
    }

    private data class ArchiveAuditOutcome(
        val payloads: List<String>,
        val limitNote: String?,
    )

    private fun inspectEmbeddedArchivePayloads(uri: Uri, fileName: String): ArchiveAuditOutcome {
        val found = mutableListOf<String>()
        val isApk = fileName.lowercase().endsWith(".apk")
        var entryCapReached = false
        var readFailed = false
        try {
            context.contentResolver.openInputStream(uri)?.use { raw ->
                ZipInputStream(raw.buffered(16 * 1024)).use { zip ->
                    var entry = zip.nextEntry
                    var checked = 0
                    while (entry != null && checked < MAX_ARCHIVE_ENTRIES) {
                        val name = entry.name.lowercase()
                        checked++
                        if (!entry.isDirectory) {
                            val suspiciousExt = name.endsWith(".apk") || name.endsWith(".dex") ||
                                name.endsWith(".sh") || name.endsWith(".exe") ||
                                name.endsWith(".bat") || name.endsWith(".ps1") ||
                                name.endsWith(".jar") || name.endsWith(".scr")
                            val inDropperPath = !isApk ||
                                name.startsWith("assets/") ||
                                name.startsWith("res/raw/")
                            if (suspiciousExt && inDropperPath) {
                                found.add(name.substringAfterLast("/"))
                            }
                        }
                        zip.closeEntry()
                        entry = zip.nextEntry
                    }
                    if (entry != null && checked >= MAX_ARCHIVE_ENTRIES) {
                        entryCapReached = true
                    }
                }
            }
        } catch (_: Exception) {
            readFailed = true
        }
        val note = when {
            readFailed -> "تم فحص البصمات الرقمية الكاملة SHA-256/MD5، لكن تعذر إكمال فك الأرشيف الداخلي (قد يكون محمياً أو تالفاً)."
            entryCapReached -> "تم فحص أول $MAX_ARCHIVE_ENTRIES مدخل داخل الأرشيف فقط إلى جانب SHA-256/MD5 الكامل."
            else -> "يشمل الفحص: بصمة SHA-256/MD5 كاملة + فحص المحتوى (أول 64 KB) + العشوائية (512 KB) + أول $MAX_ARCHIVE_ENTRIES مدخل داخل الأرشيف."
        }
        return ArchiveAuditOutcome(found.distinct(), note)
    }

    private companion object {
        const val MAX_ARCHIVE_INSPECT_BYTES = 40L * 1024L * 1024L
        const val MAX_ARCHIVE_ENTRIES = 600
    }

    /**
     * Play-policy compliant deletion of a user-picked or folder-scanned SAF document.
     * Returns true only when the underlying storage provider confirms removal.
     */
    suspend fun deleteThreatFile(sourceUri: String): Boolean = withContext(Dispatchers.IO) {
        val uri = try {
            Uri.parse(sourceUri)
        } catch (_: Exception) {
            return@withContext false
        }
        val resolver = context.contentResolver
        try {
            if (DocumentsContract.isDocumentUri(context, uri)) {
                if (DocumentsContract.deleteDocument(resolver, uri)) {
                    return@withContext true
                }
            }
        } catch (_: Exception) {
        }
        try {
            resolver.delete(uri, null, null) > 0
        } catch (_: Exception) {
            false
        }
    }

    /** Executes a real engine self-test against the industry-standard EICAR verification string. */
    fun runEicarSelfTest(): FileScanResult {
        val payload = ThreatSignatureDatabase.EICAR_TEST_STRING.toByteArray(Charsets.US_ASCII)
        val sha256 = MessageDigest.getInstance("SHA-256").digest(payload)
            .joinToString("") { "%02x".format(it) }
        val md5 = MessageDigest.getInstance("MD5").digest(payload)
            .joinToString("") { "%02x".format(it) }
        val freq = IntArray(256)
        payload.forEach { freq[it.toInt() and 0xFF]++ }

        return evaluateAnalysis(
            fileName = "eicar_test.com",
            mimeType = "text/plain",
            sizeBytes = payload.size.toLong(),
            sha256 = sha256,
            md5 = md5,
            header = payload,
            detectedType = "ملف اختبار قياسي (EICAR)",
            entropy = calculateShannonEntropy(freq),
            sourceUri = null,
        )
    }

    private fun evaluateAnalysis(
        fileName: String,
        mimeType: String,
        sizeBytes: Long,
        sha256: String,
        md5: String,
        header: ByteArray,
        detectedType: String,
        entropy: Double,
        sourceUri: String?,
        embeddedPayloads: List<String> = emptyList(),
        archiveLimitNote: String? = null,
    ): FileScanResult {
        val findings = mutableListOf<RiskFinding>()
        var level = RiskLevel.SAFE

        // 1. Check real SHA-256 signature match
        val sigMatch = ThreatSignatureDatabase.knownSignatureHashes[sha256.lowercase()]
        if (sigMatch != null) {
            level = RiskLevel.CRITICAL
            findings.add(
                RiskFinding(
                    titleAr = "تطابق بصمة تهديد في القاعدة المحلية",
                    detailAr = sigMatch.first,
                    severity = sigMatch.second,
                    points = 100,
                )
            )
        }

        // 2. Check embedded suspicious scripts, cryptominers, rootkits, macros & ransomware text
        val sampleAsciiLower = String(header, Charsets.ISO_8859_1).lowercase()
        val lowerName = fileName.lowercase()
        val isTextOrScript = lowerName.endsWith(".sh") || lowerName.endsWith(".bat") ||
            lowerName.endsWith(".cmd") || lowerName.endsWith(".ps1") ||
            lowerName.endsWith(".js") || lowerName.endsWith(".vbs") ||
            lowerName.endsWith(".txt") || lowerName.endsWith(".html") ||
            lowerName.endsWith(".htm") || lowerName.endsWith(".php") ||
            lowerName.endsWith(".py") || mimeType.startsWith("text/")

        ThreatSignatureDatabase.suspiciousScriptPatterns.forEach { (pattern, label) ->
            val skipBenignDownloader = (pattern == "curl " || pattern == "wget ") &&
                !(isTextOrScript && (sampleAsciiLower.contains("| sh") || sampleAsciiLower.contains("| bash") || sampleAsciiLower.contains("chmod")))
            if (!skipBenignDownloader &&
                sampleAsciiLower.contains(pattern) &&
                !(pattern.contains("eicar") && sigMatch != null)
            ) {
                val isCriticalPattern = pattern.contains("eicar") ||
                    pattern.contains("vssadmin") ||
                    pattern.contains("bcdedit") ||
                    pattern.contains("decrypt") ||
                    pattern.contains("encrypted") ||
                    pattern.contains("stratum+") ||
                    pattern.contains("xmrig") ||
                    pattern.contains("coinhive") ||
                    pattern.contains("pm install") ||
                    pattern.contains("exec(\"su")
                if (isCriticalPattern) {
                    level = RiskLevel.CRITICAL
                } else if (level == RiskLevel.SAFE) {
                    level = RiskLevel.WARNING
                }
                findings.add(
                    RiskFinding(
                        titleAr = label,
                        detailAr = "تم رصد نمط مطابق لقواعد كشف البرمجيات الخبيثة داخل محتوى الملف.",
                        severity = if (isCriticalPattern) RiskLevel.CRITICAL else RiskLevel.WARNING,
                        points = if (isCriticalPattern) 95 else 45,
                    )
                )
            }
        }

        // 2b. Ransomware file extensions
        val matchedRansomExt = ThreatSignatureDatabase.ransomwareFileExtensions.firstOrNull {
            lowerName.endsWith(it)
        }
        if (matchedRansomExt != null) {
            level = RiskLevel.CRITICAL
            findings.add(
                RiskFinding(
                    titleAr = "امتداد مرتبط ببرامج الفدية ($matchedRansomExt)",
                    detailAr = "يشير هذا الامتداد غالباً إلى ملف تم تشفيره بواسطة برمجية فدية (Ransomware).",
                    severity = RiskLevel.CRITICAL,
                    points = 90,
                )
            )
        }

        // 2c. Ransomware note filename match
        val matchedNote = ThreatSignatureDatabase.ransomwareNoteFilenames.firstOrNull {
            lowerName.contains(it)
        }
        if (matchedNote != null) {
            level = RiskLevel.CRITICAL
            findings.add(
                RiskFinding(
                    titleAr = "ملف مذكرة فدية محتمل",
                    detailAr = "اسم الملف يطابق أنماط مذكرات الفدية المعروفة ($matchedNote).",
                    severity = RiskLevel.CRITICAL,
                    points = 88,
                )
            )
        }

        // 3. Executable / script binary spoofing check
        val isExecutableHeader = header.size >= 4 && (
            (header[0] == 0x7F.toByte() && header[1] == 'E'.code.toByte() && header[2] == 'L'.code.toByte() && header[3] == 'F'.code.toByte()) ||
                (header[0] == 'M'.code.toByte() && header[1] == 'Z'.code.toByte()) ||
                (header[0] == 'd'.code.toByte() && header[1] == 'e'.code.toByte() && header[2] == 'x'.code.toByte()) ||
                (header[0] == '#'.code.toByte() && header[1] == '!'.code.toByte()) ||
                (header[0] == 0xFE.toByte() && header[1] == 0xED.toByte() && header[2] == 0xFA.toByte())
            )
        val looksLikeSafeDoc = lowerName.endsWith(".pdf") || lowerName.endsWith(".jpg") ||
            lowerName.endsWith(".jpeg") || lowerName.endsWith(".png") ||
            lowerName.endsWith(".txt") || lowerName.endsWith(".mp3") || lowerName.endsWith(".mp4")

        if (isExecutableHeader && looksLikeSafeDoc) {
            level = RiskLevel.CRITICAL
            findings.add(
                RiskFinding(
                    titleAr = "انتحال امتداد ملف تنفيذي",
                    detailAr = "الملف يحمل امتداد مستند أو وسائط لكنه يحتوي على ترويسة تنفيذية خطرة ($detectedType).",
                    severity = RiskLevel.CRITICAL,
                    points = 92,
                )
            )
        }

        // 3b. Legacy Office OLE2 Macro check
        val isOle2 = header.size >= 4 &&
            header[0] == 0xD0.toByte() && header[1] == 0xCF.toByte() &&
            header[2] == 0x11.toByte() && header[3] == 0xE0.toByte()
        if (isOle2 && (lowerName.endsWith(".doc") || lowerName.endsWith(".xls") || lowerName.endsWith(".ppt"))) {
            if (level == RiskLevel.SAFE) level = RiskLevel.WARNING
            findings.add(
                RiskFinding(
                    titleAr = "مستند Office قديم قد يدعم وحدات الماكرو",
                    detailAr = "افتح المستند بحذر وتأكد من تعطيل وحدات الماكرو التلقائية إن لم يكن المصدر موثوقاً.",
                    severity = RiskLevel.WARNING,
                    points = 35,
                )
            )
        }

        // 4. Double extension warning
        val dotCount = lowerName.count { it == '.' }
        if (dotCount >= 2 && (
                lowerName.endsWith(".apk") || lowerName.endsWith(".exe") ||
                    lowerName.endsWith(".sh") || lowerName.endsWith(".bat") ||
                    lowerName.endsWith(".scr") || lowerName.endsWith(".js")
                )
        ) {
            if (level == RiskLevel.SAFE) level = RiskLevel.WARNING
            findings.add(
                RiskFinding(
                    titleAr = "امتداد مزدوج مريب",
                    detailAr = "تسمية الملف بامتدادين قد تهدف لخداع المستخدم وإخفاء نوعه التنفيذي الحقيقي.",
                    severity = RiskLevel.WARNING,
                    points = 45,
                )
            )
        }

        // 5. High entropy check for binaries/packed payloads
        if (entropy > 7.82 && (
                lowerName.endsWith(".dex") || lowerName.endsWith(".so") ||
                    lowerName.endsWith(".bin") || lowerName.endsWith(".exe")
                )
        ) {
            if (level == RiskLevel.SAFE) level = RiskLevel.WARNING
            findings.add(
                RiskFinding(
                    titleAr = "تشفير أو تشويش مرتفع للمحتوى",
                    detailAr = "درجة العشوائية (Entropy) مرتفعة (${"%.2f".format(entropy)}) مما قد يشير لحزم أو تعمية الشفرة.",
                    severity = RiskLevel.WARNING,
                    points = 28,
                )
            )
        }

        // 6. Deep archive inspection for hidden executable/APK/DEX droppers
        if (embeddedPayloads.isNotEmpty()) {
            val hasNestedApkOrExe = embeddedPayloads.any {
                it.endsWith(".apk") || it.endsWith(".exe") || it.endsWith(".scr") || it.endsWith(".dex")
            }
            if (hasNestedApkOrExe) {
                level = RiskLevel.CRITICAL
            } else if (level == RiskLevel.SAFE) {
                level = RiskLevel.WARNING
            }
            findings.add(
                RiskFinding(
                    titleAr = "ملفات تنفيذية أو حزم مخفية داخل الأرشيف/APK",
                    detailAr = "تم اكتشاف حمولات داخلية مريبة: ${embeddedPayloads.take(4).joinToString("، ")}",
                    severity = if (hasNestedApkOrExe) RiskLevel.CRITICAL else RiskLevel.WARNING,
                    points = if (hasNestedApkOrExe) 82 else 45,
                )
            )
        }

        val (verdictTitle, verdictDetail) = when (level) {
            RiskLevel.CRITICAL -> "تم اكتشاف تهديد أو توقيع خطر!" to
                "لا تقم بفتح أو تثبيت هذا الملف. يمكنك حذفه نهائياً من جهازك الآن أو تسجيل بصمته في الحجر الصحي."
            RiskLevel.WARNING -> "الملف يتطلب حذراً قبل الفتح" to
                "تم رصد مؤشرات تستدعي التحقق من مصدر الملف قبل التعامل معه، ويمكنك حذفه إن لم تثق به."
            RiskLevel.SAFE -> "الملف سليم وفق الفحص المحلي" to
                "لم يتم العثور على بصمات تهديد أو ترويسات تنفيذية مموهة."
        }

        val scopeNote = archiveLimitNote ?: "نطاق الفحص: SHA-256 وMD5 كاملان + فحص الأنماط النصية (64 KB) + العشوائية (512 KB)."

        return FileScanResult(
            fileName = fileName,
            mimeType = mimeType,
            sizeBytes = sizeBytes,
            sha256 = sha256,
            md5 = md5,
            detectedFileType = detectedType,
            entropy = entropy,
            riskLevel = level,
            verdictTitleAr = verdictTitle,
            verdictDetailAr = verdictDetail,
            findings = findings.distinctBy { it.titleAr },
            sourceUri = sourceUri,
            scanLimitsNoteAr = scopeNote,
        )
    }

    private fun detectMagicType(header: ByteArray, fileName: String): String {
        if (header.size >= 4) {
            if (header[0] == 0x50.toByte() && header[1] == 0x4B.toByte() &&
                header[2] == 0x03.toByte() && header[3] == 0x04.toByte()
            ) {
                val lower = fileName.lowercase()
                return when {
                    lower.endsWith(".apk") -> "حزمة أندرويد (APK)"
                    lower.endsWith(".jar") -> "أرشيف جافا (JAR)"
                    lower.endsWith(".docx") || lower.endsWith(".xlsx") -> "مستند Office مضغوط"
                    else -> "أرشيف مضغوط (ZIP/APK)"
                }
            }
            if (header[0] == 0x25.toByte() && header[1] == 0x50.toByte() &&
                header[2] == 0x44.toByte() && header[3] == 0x46.toByte()
            ) return "مستند PDF"
            if (header[0] == 0x7F.toByte() && header[1] == 'E'.code.toByte() &&
                header[2] == 'L'.code.toByte() && header[3] == 'F'.code.toByte()
            ) return "ملف ثنائي تنفيذي (ELF)"
            if (header[0] == 'M'.code.toByte() && header[1] == 'Z'.code.toByte()) {
                return "برنامج تنفيذي ويندوز (PE/EXE)"
            }
            if (header[0] == 'd'.code.toByte() && header[1] == 'e'.code.toByte() &&
                header[2] == 'x'.code.toByte()
            ) return "شفرة أندرويد (DEX)"
            if (header[0] == 0xD0.toByte() && header[1] == 0xCF.toByte() &&
                header[2] == 0x11.toByte() && header[3] == 0xE0.toByte()
            ) return "مستند Office قديم (OLE2)"
            if (header[0] == '#'.code.toByte() && header[1] == '!'.code.toByte()) {
                return "سكربت تنفيذي (Shell Script)"
            }
            if (header[0] == 0x89.toByte() && header[1] == 0x50.toByte() &&
                header[2] == 0x4E.toByte() && header[3] == 0x47.toByte()
            ) return "صورة PNG"
            if (header[0] == 0xFF.toByte() && header[1] == 0xD8.toByte()) return "صورة JPEG"
            if (header[0] == 'G'.code.toByte() && header[1] == 'I'.code.toByte() &&
                header[2] == 'F'.code.toByte()
            ) return "صورة GIF"
        }
        return if (fileName.lowercase().endsWith(".txt")) "ملف نصي" else "بيانات ثنائية عامة"
    }

    private fun calculateShannonEntropy(freq: IntArray): Double {
        val total = freq.sum().toDouble()
        if (total <= 0.0) return 0.0
        var entropy = 0.0
        for (count in freq) {
            if (count > 0) {
                val p = count / total
                entropy -= p * (ln(p) / ln(2.0))
            }
        }
        return entropy
    }
}
