package com.example.security.engine

import android.content.Context
import android.net.Uri
import android.provider.DocumentsContract
import android.provider.OpenableColumns
import com.example.security.model.FileScanResult
import com.example.security.model.RiskFinding
import com.example.security.model.RiskLevel
import com.example.security.model.ScanCompletionStatus
import com.example.security.model.ScanConfidence
import com.example.security.model.ScanLimitConfig
import com.example.security.rules.RuleMatchType
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.withContext
import java.io.ByteArrayOutputStream
import java.security.MessageDigest
import java.util.zip.ZipInputStream
import kotlin.math.ln

class FileSecurityScanner(private val context: Context) {

    /**
     * Zero-permission Storage Access Framework file scanner.
     * Computes real SHA-256 & MD5, checks head/window/tail forensics, ZIP/APK payloads,
     * ZipSlip traversal, ZipBomb compression-ratio exhaustion, and rule bundle matches.
     */
    suspend fun scanUri(
        uri: Uri,
        config: ScanLimitConfig = ScanLimitConfig.FULL_PRESET,
    ): FileScanResult = withContext(Dispatchers.IO) {
        val resolver = context.contentResolver
        val deadlineMs = System.currentTimeMillis() + config.maxScanDurationMs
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
        var timedOut = false

        resolver.openInputStream(uri)?.use { stream ->
            val buffer = ByteArray(16 * 1024)
            var bytesRead = stream.read(buffer)
            while (bytesRead > 0) {
                currentCoroutineContext().ensureActive()
                if (System.currentTimeMillis() > deadlineMs) {
                    timedOut = true
                    break
                }
                sha256Digest.update(buffer, 0, bytesRead)
                md5Digest.update(buffer, 0, bytesRead)
                if (sampleBytes.size() < MAX_HEAD_SAMPLE_BYTES) {
                    val take = minOf(bytesRead, MAX_HEAD_SAMPLE_BYTES - sampleBytes.size())
                    sampleBytes.write(buffer, 0, take)
                }
                if (boundedWindow.size() < config.maxForensicsWindowBytes) {
                    val takeWin = minOf(bytesRead, config.maxForensicsWindowBytes - boundedWindow.size())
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
            timedOut -> ArchiveAuditOutcome(
                payloads = emptyList(),
                apkIndicators = emptyList(),
                archiveSecurityFindings = emptyList(),
                limitNote = "انتهت مهلة القراءة المحددة قبل اكتمال فحص الملف بالكامل.",
                isIncomplete = true,
            )
            !isZipLike -> ArchiveAuditOutcome(emptyList(), emptyList(), emptyList(), null, false)
            sizeBytes > config.maxArchiveInspectBytes -> ArchiveAuditOutcome(
                payloads = emptyList(),
                apkIndicators = emptyList(),
                archiveSecurityFindings = emptyList(),
                limitNote = "تم حساب SHA-256 وMD5 للملف، وتُستثنى الأرشيفات الأكبر من ${config.maxArchiveInspectBytes / (1024 * 1024)} MB من فك الفحص الداخلي في وضع ${config.modeName}.",
                isIncomplete = true,
            )
            else -> inspectEmbeddedArchivePayloads(uri, fileName, sizeBytes, config, deadlineMs)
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
            isIncomplete = timedOut || archiveAudit.isIncomplete,
            scanModeLabel = config.modeName,
        )
    }

    private data class ArchiveAuditOutcome(
        val payloads: List<String>,
        val apkIndicators: List<RiskFinding>,
        val archiveSecurityFindings: List<RiskFinding>,
        val limitNote: String?,
        val isIncomplete: Boolean = false,
    )

    private suspend fun inspectEmbeddedArchivePayloads(
        uri: Uri,
        fileName: String,
        compressedSizeBytes: Long,
        config: ScanLimitConfig,
        deadlineMs: Long,
    ): ArchiveAuditOutcome {
        val found = mutableListOf<String>()
        val apkIndicators = mutableListOf<RiskFinding>()
        val archiveFindings = mutableListOf<RiskFinding>()
        val lowerFileName = fileName.lowercase()
        val isApk = lowerFileName.endsWith(".apk")
        val isOoxml = lowerFileName.endsWith(".docx") || lowerFileName.endsWith(".xlsx") ||
            lowerFileName.endsWith(".pptx") || lowerFileName.endsWith(".docm") || lowerFileName.endsWith(".xlsm")

        var entryCapReached = false
        var readFailed = false
        var zipBombDetected = false
        var hasZipSlip = false
        var timedOut = false
        var totalUncompressedBytes = 0L
        val matchedTitles = mutableSetOf<String>()

        val apkRules = ThreatSignatureDatabase.rulesFor(RuleMatchType.APK_BINARY_INDICATOR)
        val ooxmlRules = ThreatSignatureDatabase.rulesFor(RuleMatchType.OOXML_ENTRY)

        try {
            context.contentResolver.openInputStream(uri)?.use { raw ->
                ZipInputStream(raw.buffered(16 * 1024)).use { zip ->
                    var entry = zip.nextEntry
                    var checked = 0
                    val drainBuf = ByteArray(8 * 1024)

                    while (entry != null && checked < config.maxArchiveEntries) {
                        currentCoroutineContext().ensureActive()
                        if (System.currentTimeMillis() > deadlineMs) {
                            timedOut = true
                            break
                        }

                        val rawName = entry.name
                        val name = rawName.lowercase()
                        checked++

                        // 1. ZipSlip Path Traversal check
                        if (!hasZipSlip && (rawName.contains("../") || rawName.contains("..\\") || rawName.startsWith("/"))) {
                            hasZipSlip = true
                            archiveFindings.add(
                                RiskFinding(
                                    titleAr = "ثغرة اختراق مسارات داخل الأرشيف (ZipSlip)",
                                    titleEn = "Archive path traversal (ZipSlip)",
                                    detailAr = "يحتوي الأرشيف على مسار خطر ($rawName) قد يحاول استبدال ملفات خارج مجلد الاستخراج.",
                                    severity = RiskLevel.CRITICAL,
                                    points = 92,
                                    confidence = ScanConfidence.DETECTED,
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

                            // 2. OOXML Macro / ActiveX inspection (.docx/.xlsx/.pptx)
                            if (isOoxml) {
                                ooxmlRules.firstOrNull { name.contains(it.pattern.lowercase()) }?.let { rule ->
                                    if (matchedTitles.add("ooxml_macro_${rule.id}")) {
                                        archiveFindings.add(
                                            RiskFinding(
                                                titleAr = rule.titleAr,
                                                titleEn = rule.titleEn,
                                                detailAr = "يحتوي المستند على ($rawName)؛ قد تُستغل لتنفيذ أوامر عند تفعيل التحرير.",
                                                severity = rule.severity,
                                                points = rule.points,
                                                ruleId = rule.id,
                                                categoryId = rule.category.id,
                                                confidence = ScanConfidence.SUSPICIOUS,
                                                remediationAr = rule.remediationAr,
                                            )
                                        )
                                    }
                                }
                            }

                            // 3. Stream entry with ZipBomb ceiling check (while optionally capturing manifest/DEX strings)
                            val inspectBinaryStrings = isApk && (
                                name == "androidmanifest.xml" ||
                                    (name.startsWith("classes") && name.endsWith(".dex"))
                                )
                            val captureOut = if (inspectBinaryStrings) {
                                ByteArrayOutputStream(minOf(config.maxApkEntryBytes, 64 * 1024))
                            } else {
                                null
                            }

                            var entryBytes = 0L
                            while (true) {
                                val n = zip.read(drainBuf)
                                if (n <= 0) break
                                entryBytes += n.toLong()
                                totalUncompressedBytes += n.toLong()

                                if (captureOut != null && captureOut.size() < config.maxApkEntryBytes) {
                                    for (i in 0 until n) {
                                        val b = drainBuf[i].toInt() and 0xFF
                                        if (b != 0 && captureOut.size() < config.maxApkEntryBytes) {
                                            captureOut.write(b)
                                        }
                                    }
                                }

                                val exceedsTotalCeiling = totalUncompressedBytes > config.maxUncompressedArchiveBytes
                                val exceedsRatio = compressedSizeBytes > 0L &&
                                    totalUncompressedBytes > 8L * 1024L * 1024L &&
                                    (totalUncompressedBytes.toDouble() / compressedSizeBytes.toDouble()) > config.maxZipBombRatio
                                if (exceedsTotalCeiling || exceedsRatio) {
                                    zipBombDetected = true
                                    break
                                }
                            }

                            if (zipBombDetected) {
                                val ratioLabel = if (compressedSizeBytes > 0L) {
                                    "%.1fx".format(totalUncompressedBytes.toDouble() / compressedSizeBytes.toDouble())
                                } else ">100x"
                                archiveFindings.add(
                                    RiskFinding(
                                        titleAr = "خطر قنبلة فك ضغط داخل الأرشيف (Zip Bomb)",
                                        titleEn = "Excessive compression ratio / Zip Bomb detected",
                                        detailAr = "تمدّد الأرشيف بمعدل ($ratioLabel) متجاوزاً سقف الأمان (${config.maxUncompressedArchiveBytes / (1024 * 1024)} MB) أثناء الفحص المتدفق وتوقف لحماية الذاكرة.",
                                        severity = RiskLevel.CRITICAL,
                                        points = 90,
                                        confidence = ScanConfidence.DETECTED,
                                        remediationAr = "لا تقم بفك ضغط هذا الأرشيف على جهازك واحذفه إذا كان مجهول المصدر.",
                                    )
                                )
                                break
                            }

                            if (inspectBinaryStrings && captureOut != null) {
                                val text = String(captureOut.toByteArray(), Charsets.ISO_8859_1).lowercase()
                                apkRules.forEach { rule ->
                                    if (text.contains(rule.pattern.lowercase()) && matchedTitles.add(rule.id)) {
                                        apkIndicators.add(
                                            RiskFinding(
                                                titleAr = rule.titleAr,
                                                titleEn = rule.titleEn,
                                                detailAr = "تم رصد هذا المؤشر داخل ملف ($name) قبل التثبيت.",
                                                detailEn = rule.detailEn,
                                                severity = rule.severity,
                                                points = rule.points,
                                                ruleId = rule.id,
                                                categoryId = rule.category.id,
                                                confidence = if (rule.severity == RiskLevel.CRITICAL) ScanConfidence.DETECTED else ScanConfidence.SUSPICIOUS,
                                                remediationAr = rule.remediationAr,
                                            )
                                        )
                                    }
                                }
                            }
                        }
                        zip.closeEntry()
                        entry = zip.nextEntry
                    }
                    if (checked == 0 && !zipBombDetected && !timedOut) {
                        readFailed = true
                    }
                    if (!zipBombDetected && !timedOut && entry != null && checked >= config.maxArchiveEntries) {
                        entryCapReached = true
                    }
                }
            }
        } catch (_: Exception) {
            readFailed = true
        }

        val isIncomplete = readFailed || entryCapReached || zipBombDetected || timedOut
        val note = when {
            zipBombDetected -> "توقف فك الضغط عند اكتشاف تمدد خطير (Zip Bomb) وتم فحص البصمات الرقمية الكاملة للملف."
            timedOut -> "انتهت مهلة فحص الأرشيف قبل فحص كل المدخلات — تم احتساب SHA-256/MD5 فقط."
            readFailed -> "تعذر إكمال فك الأرشيف الداخلي (قد يكون مشفراً بكلمة مرور أو تالفاً) — البصمة الرقمية محسوبة."
            entryCapReached -> "تم فحص أول ${config.maxArchiveEntries} مدخل داخل الأرشيف فقط إلى جانب SHA-256/MD5 الكامل."
            isApk -> "يشمل فحص APK (${config.modeName}): SHA-256/MD5 الكامل + Manifest/DEX + ZipSlip وZipBomb والحمولات."
            else -> "يشمل الفحص (${config.modeName}): بصمة SHA-256/MD5 كاملة + ZipSlip وZipBomb + الماكرو والأحشاء."
        }
        return ArchiveAuditOutcome(
            payloads = found.distinct(),
            apkIndicators = apkIndicators,
            archiveSecurityFindings = archiveFindings,
            limitNote = note,
            isIncomplete = isIncomplete,
        )
    }

    /**
     * Play-policy compliant deletion of a user-picked or folder-scanned SAF document.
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
        isIncomplete: Boolean = false,
        scanModeLabel: String = "FULL",
    ): FileScanResult {
        val findings = mutableListOf<RiskFinding>()
        var level = RiskLevel.SAFE
        var hasDetectedRule = false
        var suspiciousSignals = 0

        // 1. Check real SHA-256 signature match from active RuleBundle
        val sigRule = ThreatSignatureDatabase.findSha256Rule(sha256)
        if (sigRule != null) {
            level = RiskLevel.CRITICAL
            hasDetectedRule = true
            findings.add(
                RiskFinding(
                    titleAr = "تطابق بصمة تهديد في القاعدة المحلية",
                    titleEn = sigRule.titleEn,
                    detailAr = sigRule.titleAr,
                    detailEn = sigRule.detailEn,
                    severity = sigRule.severity,
                    points = sigRule.points,
                    ruleId = sigRule.id,
                    categoryId = sigRule.category.id,
                    confidence = ScanConfidence.DETECTED,
                    remediationAr = sigRule.remediationAr,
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

        ThreatSignatureDatabase.rulesFor(RuleMatchType.CONTENT_ASCII).forEach { rule ->
            val pattern = rule.pattern.lowercase()
            val skipBenignDownloader = (pattern == "curl " || pattern == "wget ") &&
                !(isTextOrScript && (sampleAsciiLower.contains("| sh") || sampleAsciiLower.contains("| bash") || sampleAsciiLower.contains("chmod")))
            if (!skipBenignDownloader &&
                sampleAsciiLower.contains(pattern) &&
                !(pattern.contains("eicar") && sigRule != null)
            ) {
                if (rule.severity == RiskLevel.CRITICAL) {
                    level = RiskLevel.CRITICAL
                    hasDetectedRule = true
                } else {
                    if (level == RiskLevel.SAFE) level = RiskLevel.WARNING
                    suspiciousSignals++
                }
                findings.add(
                    RiskFinding(
                        titleAr = rule.titleAr,
                        titleEn = rule.titleEn,
                        detailAr = rule.detailAr,
                        detailEn = rule.detailEn,
                        severity = rule.severity,
                        points = rule.points,
                        ruleId = rule.id,
                        categoryId = rule.category.id,
                        confidence = if (rule.severity == RiskLevel.CRITICAL) ScanConfidence.DETECTED else ScanConfidence.SUSPICIOUS,
                        remediationAr = rule.remediationAr,
                    )
                )
            }
        }

        // 2b. Ransomware file extensions
        val matchedExtRule = ThreatSignatureDatabase.rulesFor(RuleMatchType.EXTENSION).firstOrNull {
            lowerName.endsWith(it.pattern.lowercase())
        }
        if (matchedExtRule != null) {
            level = RiskLevel.CRITICAL
            hasDetectedRule = true
            findings.add(
                RiskFinding(
                    titleAr = matchedExtRule.titleAr,
                    titleEn = matchedExtRule.titleEn,
                    detailAr = matchedExtRule.detailAr,
                    severity = RiskLevel.CRITICAL,
                    points = matchedExtRule.points,
                    ruleId = matchedExtRule.id,
                    categoryId = matchedExtRule.category.id,
                    confidence = ScanConfidence.DETECTED,
                    remediationAr = matchedExtRule.remediationAr,
                )
            )
        }

        // 2c. Ransomware note filename match
        val matchedNoteRule = ThreatSignatureDatabase.rulesFor(RuleMatchType.FILENAME_CONTAINS).firstOrNull {
            lowerName.contains(it.pattern.lowercase())
        }
        if (matchedNoteRule != null) {
            level = RiskLevel.CRITICAL
            hasDetectedRule = true
            findings.add(
                RiskFinding(
                    titleAr = matchedNoteRule.titleAr,
                    titleEn = matchedNoteRule.titleEn,
                    detailAr = matchedNoteRule.detailAr,
                    severity = RiskLevel.CRITICAL,
                    points = matchedNoteRule.points,
                    ruleId = matchedNoteRule.id,
                    categoryId = matchedNoteRule.category.id,
                    confidence = ScanConfidence.DETECTED,
                    remediationAr = matchedNoteRule.remediationAr,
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
            hasDetectedRule = true
            findings.add(
                RiskFinding(
                    titleAr = "انتحال امتداد ملف تنفيذي",
                    titleEn = "Executable masquerading with safe file extension",
                    detailAr = "الملف يحمل امتداد مستند أو وسائط لكنه يحتوي على ترويسة تنفيذية خطرة ($detectedType).",
                    severity = RiskLevel.CRITICAL,
                    points = 92,
                    confidence = ScanConfidence.DETECTED,
                )
            )
        }

        // 3b. Legacy Office OLE2 Macro check
        val isOle2 = header.size >= 4 &&
            header[0] == 0xD0.toByte() && header[1] == 0xCF.toByte() &&
            header[2] == 0x11.toByte() && header[3] == 0xE0.toByte()
        if (isOle2 && (lowerName.endsWith(".doc") || lowerName.endsWith(".xls") || lowerName.endsWith(".ppt"))) {
            if (level == RiskLevel.SAFE) level = RiskLevel.WARNING
            suspiciousSignals++
            findings.add(
                RiskFinding(
                    titleAr = "مستند Office قديم قد يدعم وحدات الماكرو",
                    detailAr = "افتح المستند بحذر وتأكد من تعطيل وحدات الماكرو التلقائية إن لم يكن المصدر موثوقاً.",
                    severity = RiskLevel.WARNING,
                    points = 35,
                    confidence = ScanConfidence.WARNING,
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
            suspiciousSignals++
            findings.add(
                RiskFinding(
                    titleAr = "امتداد مزدوج مريب",
                    detailAr = "تسمية الملف بامتدادين قد تهدف لخداع المستخدم وإخفاء نوعه التنفيذي الحقيقي.",
                    severity = RiskLevel.WARNING,
                    points = 45,
                    confidence = ScanConfidence.SUSPICIOUS,
                )
            )
        }

        // 5. High entropy indicator (non-conclusive alone: never raises beyond WARNING by itself)
        if (entropy > 7.82 && (
                lowerName.endsWith(".dex") || lowerName.endsWith(".so") ||
                    lowerName.endsWith(".bin") || lowerName.endsWith(".exe")
                )
        ) {
            if (level == RiskLevel.SAFE) level = RiskLevel.WARNING
            findings.add(
                RiskFinding(
                    titleAr = "تشفير أو ضغط مرتفع للمحتوى (مؤشر غير حاسم بمفرده)",
                    detailAr = "درجة العشوائية (Entropy) مرتفعة (${"%.2f".format(entropy)})؛ قد تدل على تعمية أو ضغط مشروع.",
                    severity = RiskLevel.WARNING,
                    points = 22,
                    confidence = ScanConfidence.WARNING,
                    falsePositiveRisk = "HIGH",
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
                suspiciousSignals += 2
            } else {
                if (level == RiskLevel.SAFE) level = RiskLevel.WARNING
                suspiciousSignals++
            }
            findings.add(
                RiskFinding(
                    titleAr = "ملفات تنفيذية أو حزم مخفية داخل الأرشيف/APK",
                    detailAr = "تم اكتشاف حمولات داخلية مريبة: ${embeddedPayloads.take(4).joinToString("، ")}",
                    severity = if (hasNestedApkOrExe) RiskLevel.CRITICAL else RiskLevel.WARNING,
                    points = if (hasNestedApkOrExe) 82 else 45,
                    confidence = if (hasNestedApkOrExe) ScanConfidence.SUSPICIOUS else ScanConfidence.WARNING,
                )
            )
        }

        // 7. Deep pre-install APK capability & DEX indicators
        if (apkIndicators.isNotEmpty()) {
            val criticalCount = apkIndicators.count { it.severity == RiskLevel.CRITICAL }
            if (criticalCount >= 2 || (criticalCount >= 1 && apkIndicators.size >= 3)) {
                level = RiskLevel.CRITICAL
                suspiciousSignals += 2
            } else if (level == RiskLevel.SAFE) {
                level = RiskLevel.WARNING
                suspiciousSignals++
            }
            findings.addAll(apkIndicators)
        }

        // 8. ZipSlip / ZipBomb / OOXML Macro findings
        if (archiveSecurityFindings.isNotEmpty()) {
            archiveSecurityFindings.forEach { f ->
                if (f.severity == RiskLevel.CRITICAL) {
                    level = RiskLevel.CRITICAL
                    if (f.confidence == ScanConfidence.DETECTED) hasDetectedRule = true else suspiciousSignals += 2
                } else if (level == RiskLevel.SAFE) {
                    level = RiskLevel.WARNING
                    suspiciousSignals++
                }
            }
            findings.addAll(archiveSecurityFindings)
        }

        // 9. Polyglot Media (Images/Videos/SVG) & Weaponized PDF Forensics
        if (mediaPdfFindings.isNotEmpty()) {
            mediaPdfFindings.forEach { f ->
                if (f.severity == RiskLevel.CRITICAL) {
                    level = RiskLevel.CRITICAL
                    if (f.confidence == ScanConfidence.DETECTED) hasDetectedRule = true else suspiciousSignals += 2
                } else if (level == RiskLevel.SAFE) {
                    level = RiskLevel.WARNING
                    suspiciousSignals++
                }
            }
            findings.addAll(mediaPdfFindings)
        }

        // Never claim "No threat" if archive inspection could not finish (corrupt/encrypted/oversized/timed-out)
        val completion = if (isIncomplete) ScanCompletionStatus.PARTIAL else ScanCompletionStatus.COMPLETE
        val confidence = when {
            hasDetectedRule -> ScanConfidence.DETECTED
            level == RiskLevel.CRITICAL || suspiciousSignals >= 2 -> ScanConfidence.SUSPICIOUS
            isIncomplete && level == RiskLevel.SAFE -> ScanConfidence.NOT_FULLY_SCANNED
            level == RiskLevel.WARNING -> ScanConfidence.WARNING
            else -> ScanConfidence.NO_KNOWN_THREAT
        }

        val effectiveLevel = if (isIncomplete && level == RiskLevel.SAFE) {
            RiskLevel.WARNING
        } else {
            level
        }

        val (verdictTitle, verdictDetail) = when (confidence) {
            ScanConfidence.DETECTED -> "تم رصد تهديد مؤكد مطابق للقواعد!" to
                "لا تقم بفتح أو تثبيت هذا الملف. يمكنك نقله إلى الحجر الصحي المشفر أو حذفه نهائياً."
            ScanConfidence.SUSPICIOUS -> "ملف مشتبه به (مؤشرات متعددة)" to
                "توافرت عدة مؤشرات خطر تتطلب عزله أو التحقق الدقيق من مصدره قبل التعامل معه."
            ScanConfidence.WARNING -> "تنبيه يتطلب حذراً قبل الفتح" to
                "تم رصد مؤشر أو إعداد غير معتاد؛ راجع التفاصيل قبل الفتح."
            ScanConfidence.NOT_FULLY_SCANNED -> "لم يكتمل الفحص الداخلي لهذا الملف" to
                "تم حساب البصمة الرقمية SHA-256، لكن الأرشيف محمي/تالف أو يتجاوز الحد المسموح؛ لا يمكن الجزم بخلوّه من التهديدات."
            ScanConfidence.NO_KNOWN_THREAT -> "لم يُرصد تهديد وفق القواعد المحلية المتاحة" to
                "تم فحص البصمات الرقمية، الترويسات، وبنية الوسائط/المستندات وفق القواعد المحلية الحالية."
        }

        val scopeNote = archiveLimitNote
            ?: "نطاق الفحص ($scanModeLabel): SHA-256 وMD5 كاملان + فحص الذيل والمغلفات (Polyglot) + الوسائط والوثائق."

        val distinctFindings = findings.distinctBy { it.titleAr }
        val matchedRuleIds = distinctFindings.mapNotNull { it.ruleId }.distinct()

        return FileScanResult(
            fileName = fileName,
            mimeType = mimeType,
            sizeBytes = sizeBytes,
            sha256 = sha256,
            md5 = md5,
            detectedFileType = detectedType,
            entropy = entropy,
            riskLevel = effectiveLevel,
            verdictTitleAr = verdictTitle,
            verdictDetailAr = verdictDetail,
            findings = distinctFindings,
            sourceUri = sourceUri,
            scanLimitsNoteAr = scopeNote,
            confidence = confidence,
            completionStatus = completion,
            matchedRuleIds = matchedRuleIds,
            scanModeLabel = scanModeLabel,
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
                header[2] == 'L'.code.toByte() && header[3] == 'F'.toByte()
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

    private companion object {
        const val MAX_HEAD_SAMPLE_BYTES = 64 * 1024
        const val TAIL_RING_BYTES = 256 * 1024
    }
}
