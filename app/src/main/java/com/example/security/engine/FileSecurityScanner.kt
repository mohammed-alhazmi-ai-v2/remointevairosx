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
        var fileName = uri.lastPathSegment?.substringAfterLast('/')?.takeIf { it.isNotBlank() }
            ?: "ملف غير معروف"
        var sizeBytes = 0L

        resolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME, OpenableColumns.SIZE), null, null, null)
            ?.use { cursor ->
                if (cursor.moveToFirst()) {
                    val nameIdx = cursor.getColumnIndex(OpenableColumns.DISPLAY_NAME)
                    val sizeIdx = cursor.getColumnIndex(OpenableColumns.SIZE)
                    if (nameIdx >= 0) fileName = cursor.getString(nameIdx)?.takeIf { it.isNotBlank() } ?: fileName
                    if (sizeIdx >= 0) sizeBytes = cursor.getLong(sizeIdx)
                }
            }

        val mimeType = resolver.getType(uri) ?: "application/octet-stream"
        val sha256Digest = MessageDigest.getInstance("SHA-256")
        val md5Digest = MessageDigest.getInstance("MD5")
        val sampleBytes = ByteArrayOutputStream()
        val boundedWindow = ByteArrayOutputStream()
        val tailRing = MediaDocumentForensics.TailRingBuffer(TAIL_RING_BYTES)
        val sampleFreq = IntArray(256)
        var totalRead = 0L

        resolver.openInputStream(uri)?.use { stream ->
            val buffer = ByteArray(16 * 1024)
            var bytesRead = stream.read(buffer)
            while (bytesRead > 0) {
                sha256Digest.update(buffer, 0, bytesRead)
                md5Digest.update(buffer, 0, bytesRead)
                if (sampleBytes.size() < MAX_HEAD_SAMPLE_BYTES) {
                    val take = minOf(bytesRead, MAX_HEAD_SAMPLE_BYTES - sampleBytes.size())
                    sampleBytes.write(buffer, 0, take)
                }
                if (boundedWindow.size() < MAX_FORENSICS_WINDOW_BYTES) {
                    val takeWin = minOf(bytesRead, MAX_FORENSICS_WINDOW_BYTES - boundedWindow.size())
                    boundedWindow.write(buffer, 0, takeWin)
                }
                tailRing.append(buffer, 0, bytesRead)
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
        val tailBytes = tailRing.toByteArray()
        val windowBytes = boundedWindow.toByteArray()
        val entropy = calculateShannonEntropy(sampleFreq)
        val fileType = detectMagicType(sample, fileName)
        val isZipLike = sample.size >= 4 &&
            sample[0] == 0x50.toByte() && sample[1] == 0x4B.toByte() &&
            sample[2] == 0x03.toByte() && sample[3] == 0x04.toByte()
        val archiveAudit = when {
            !isZipLike -> ArchiveAuditOutcome(emptyList(), emptyList(), emptyList(), null)
            sizeBytes > MAX_ARCHIVE_INSPECT_BYTES -> ArchiveAuditOutcome(
                payloads = emptyList(),
                apkIndicators = emptyList(),
                archiveSecurityFindings = emptyList(),
                limitNote = "تم حساب SHA-256 وMD5 للملف كاملاً، وتُستثنى الأرشيفات الأكبر من 40 MB من فك الفحص الداخلي للمحتويات.",
            )
            else -> inspectEmbeddedArchivePayloads(uri, fileName)
        }

        val mediaAndPdfOutcome = MediaDocumentForensics.inspectMediaAndPdf(
            fileName = fileName,
            mimeType = mimeType,
            totalBytes = sizeBytes,
            head = sample,
            tail = tailBytes,
            boundedWindow = windowBytes,
        )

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
            apkIndicators = archiveAudit.apkIndicators,
            archiveSecurityFindings = archiveAudit.archiveSecurityFindings,
            mediaPdfFindings = mediaAndPdfOutcome.findings,
            archiveLimitNote = archiveAudit.limitNote,
        )
    }

    private data class ArchiveAuditOutcome(
        val payloads: List<String>,
        val apkIndicators: List<RiskFinding>,
        val archiveSecurityFindings: List<RiskFinding>,
        val limitNote: String?,
    )

    private fun inspectEmbeddedArchivePayloads(uri: Uri, fileName: String): ArchiveAuditOutcome {
        val found = mutableListOf<String>()
        val apkIndicators = mutableListOf<RiskFinding>()
        val archiveFindings = mutableListOf<RiskFinding>()
        val lowerFileName = fileName.lowercase()
        val isApk = lowerFileName.endsWith(".apk")
        val isOoxml = lowerFileName.endsWith(".docx") || lowerFileName.endsWith(".xlsx") ||
            lowerFileName.endsWith(".pptx") || lowerFileName.endsWith(".docm") || lowerFileName.endsWith(".xlsm")
        var entryCapReached = false
        var readFailed = false
        var hasZipSlip = false
        val matchedTitles = mutableSetOf<String>()
        try {
            context.contentResolver.openInputStream(uri)?.use { raw ->
                ZipInputStream(raw.buffered(16 * 1024)).use { zip ->
                    var entry = zip.nextEntry
                    var checked = 0
                    while (entry != null && checked < MAX_ARCHIVE_ENTRIES) {
                        val rawName = entry.name
                        val name = rawName.lowercase()
                        checked++

                        // ZipSlip Path Traversal check
                        if (!hasZipSlip && (rawName.contains("../") || rawName.contains("..\\") || rawName.startsWith("/"))) {
                            hasZipSlip = true
                            archiveFindings.add(
                                RiskFinding(
                                    titleAr = "ثغرة اختراق مسارات داخل الأرشيف (ZipSlip)",
                                    detailAr = "يحتوي الأرشيف على مسار خطر ($rawName) قد يحاول استبدال ملفات النظام عند فك الضغط.",
                                    severity = RiskLevel.CRITICAL,
                                    points = 92,
                                )
                            )
                        }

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

                            // OOXML Macro / ActiveX inspection (.docx/.xlsx/.pptx)
                            if (isOoxml && ThreatSignatureDatabase.ooxmlExploitEntries.any { name.contains(it) }) {
                                if (matchedTitles.add("ooxml_macro")) {
                                    archiveFindings.add(
                                        RiskFinding(
                                            titleAr = "وحدات ماكرو أو كائنات نشطة داخل مستند Office",
                                            detailAr = "يحتوي المستند على ($rawName)؛ قد تُستغل لتنفيذ أوامر عند تفعيل التحرير.",
                                            severity = RiskLevel.CRITICAL,
                                            points = 76,
                                        )
                                    )
                                }
                            }

                            // Pre-install APK capability & DEX trojan inspection
                            val inspectBinaryStrings = isApk && (
                                name == "androidmanifest.xml" ||
                                    (name.startsWith("classes") && name.endsWith(".dex"))
                                )
                            if (inspectBinaryStrings) {
                                val text = readEntryAsAsciiLowerStripNulls(zip, MAX_APK_ENTRY_INSPECT_BYTES)
                                ThreatSignatureDatabase.apkBinaryIndicators.forEach { (needle, title, sev) ->
                                    if (text.contains(needle) && matchedTitles.add(title)) {
                                        apkIndicators.add(
                                            RiskFinding(
                                                titleAr = title,
                                                detailAr = "تم رصد هذا المؤشر داخل ملف ($name) قبل التثبيت.",
                                                severity = sev,
                                                points = if (sev == RiskLevel.CRITICAL) 75 else 40,
                                            )
                                        )
                                    }
                                }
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
            isApk -> "يشمل فحص APK: SHA-256/MD5 الكامل + فحص AndroidManifest.xml وclasses.dex + كشف ZipSlip والحمولات المخفية."
            else -> "يشمل الفحص: بصمة SHA-256/MD5 كاملة + فحص الماكرو وZipSlip + فحص الترويسات والأحشاء."
        }
        return ArchiveAuditOutcome(found.distinct(), apkIndicators, archiveFindings, note)
    }

    private fun readEntryAsAsciiLowerStripNulls(zip: ZipInputStream, maxBytes: Int): String {
        val out = ByteArrayOutputStream(minOf(maxBytes, 64 * 1024))
        val buf = ByteArray(8 * 1024)
        var total = 0
        while (total < maxBytes) {
            val toRead = minOf(buf.size, maxBytes - total)
            val n = zip.read(buf, 0, toRead)
            if (n <= 0) break
            for (i in 0 until n) {
                val b = buf[i].toInt() and 0xFF
                if (b != 0) {
                    out.write(b)
                }
            }
            total += n
        }
        return String(out.toByteArray(), Charsets.ISO_8859_1).lowercase()
    }

    private companion object {
        const val MAX_ARCHIVE_INSPECT_BYTES = 40L * 1024L * 1024L
        const val MAX_ARCHIVE_ENTRIES = 600
        const val MAX_APK_ENTRY_INSPECT_BYTES = 2 * 1024 * 1024
        const val MAX_HEAD_SAMPLE_BYTES = 64 * 1024
        const val MAX_FORENSICS_WINDOW_BYTES = 2 * 1024 * 1024
        const val TAIL_RING_BYTES = 256 * 1024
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

    suspend fun deleteThreatFiles(sourceUris: List<String>): Pair<Int, Int> {
        var deleted = 0
        var failed = 0
        sourceUris.distinct().forEach { uriStr ->
            if (deleteThreatFile(uriStr)) deleted++ else failed++
        }
        return deleted to failed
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
        apkIndicators: List<RiskFinding> = emptyList(),
        archiveSecurityFindings: List<RiskFinding> = emptyList(),
        mediaPdfFindings: List<RiskFinding> = emptyList(),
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

        // 7. Deep pre-install APK capability & DEX indicators
        if (apkIndicators.isNotEmpty()) {
            val criticalCount = apkIndicators.count { it.severity == RiskLevel.CRITICAL }
            if (criticalCount >= 2 || (criticalCount >= 1 && apkIndicators.size >= 3)) {
                level = RiskLevel.CRITICAL
            } else if (level == RiskLevel.SAFE) {
                level = RiskLevel.WARNING
            }
            findings.addAll(apkIndicators)
        }

        // 8. ZipSlip / OOXML Macro findings
        if (archiveSecurityFindings.isNotEmpty()) {
            archiveSecurityFindings.forEach { f ->
                if (f.severity == RiskLevel.CRITICAL) level = RiskLevel.CRITICAL
                else if (level == RiskLevel.SAFE) level = RiskLevel.WARNING
            }
            findings.addAll(archiveSecurityFindings)
        }

        // 9. Polyglot Media (Images/Videos/SVG) & Weaponized PDF Forensics
        if (mediaPdfFindings.isNotEmpty()) {
            mediaPdfFindings.forEach { f ->
                if (f.severity == RiskLevel.CRITICAL) level = RiskLevel.CRITICAL
                else if (level == RiskLevel.SAFE) level = RiskLevel.WARNING
            }
            findings.addAll(mediaPdfFindings)
        }

        val (verdictTitle, verdictDetail) = when (level) {
            RiskLevel.CRITICAL -> "تم اكتشاف تهديد أو توقيع خطر!" to
                "لا تقم بفتح أو تثبيت هذا الملف. يمكنك حذفه نهائياً من جهازك الآن أو تسجيل بصمته في الحجر الصحي."
            RiskLevel.WARNING -> "الملف يتطلب حذراً قبل الفتح" to
                "تم رصد مؤشرات تستدعي التحقق من مصدر الملف قبل التعامل معه، ويمكنك حذفه إن لم تثق به."
            RiskLevel.SAFE -> "الملف سليم وفق الفحص المحلي العميق" to
                "تم فحص البصمات الرقمية، الترويسات، وبنية الوسائط/المستندات ولم تُرصد حمولات خبيثة."
        }

        val scopeNote = archiveLimitNote ?: "نطاق الفحص: SHA-256 وMD5 كاملان + فحص الذيل والمغلفات (Polyglot) + الوسائط والوثائق (2 MB)."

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
            if (header.size >= 8 && header[4] == 'f'.code.toByte() && header[5] == 't'.code.toByte() &&
                header[6] == 'y'.code.toByte() && header[7] == 'p'.code.toByte()
            ) return "فيديو / وسائط MP4/MOV"
            if (header[0] == 0x1A.toByte() && header[1] == 0x45.toByte() &&
                header[2] == 0xDF.toByte() && header[3] == 0xA3.toByte()
            ) return "فيديو MKV/WebM"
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
