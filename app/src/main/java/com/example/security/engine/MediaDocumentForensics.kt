package com.example.security.engine

import com.example.security.model.RiskFinding
import com.example.security.model.RiskLevel
import com.example.security.model.ScanConfidence
import com.example.security.rules.RuleMatchType
import java.io.ByteArrayOutputStream

/**
 * Deep forensics inspector for weaponized / polyglot images, videos, SVGs, and PDFs.
 * Runs cleanly on streamed head, tail, and bounded payload windows without loading huge videos into RAM.
 */
object MediaDocumentForensics {

    data class ForensicsOutcome(
        val findings: List<RiskFinding>,
        val maxSeverity: RiskLevel,
    )

    fun inspectMediaAndPdf(
        fileName: String,
        mimeType: String,
        totalBytes: Long,
        head: ByteArray,
        tail: ByteArray,
        boundedWindow: ByteArray,
    ): ForensicsOutcome {
        val lowerName = fileName.lowercase()
        val lowerMime = mimeType.lowercase()
        val findings = mutableListOf<RiskFinding>()

        val isClaimedImage = lowerMime.startsWith("image/") ||
            IMAGE_EXTENSIONS.any { lowerName.endsWith(it) }
        val isClaimedVideo = lowerMime.startsWith("video/") ||
            VIDEO_EXTENSIONS.any { lowerName.endsWith(it) }
        val isSvg = lowerName.endsWith(".svg") || lowerMime.contains("svg")
        val isPdf = lowerName.endsWith(".pdf") || lowerMime == "application/pdf" ||
            startsWithAscii(head, "%PDF")

        // 1. Check media container vs disguised executable / HTML redirector / ZIP
        if (isClaimedImage || isClaimedVideo) {
            val headAsciiLower = asciiLower(head, 4096)
            val isRealMediaMagic = hasValidMediaMagic(head) ||
                (isSvg && (headAsciiLower.contains("<svg") || headAsciiLower.contains("<?xml")))

            if (!isRealMediaMagic && head.size >= 4) {
                val disguisedHtmlOrScript = headAsciiLower.contains("<html") ||
                    headAsciiLower.contains("<!doctype") ||
                    headAsciiLower.contains("<script") ||
                    headAsciiLower.startsWith("#!")
                val disguisedArchiveOrApk = head[0] == 0x50.toByte() && head[1] == 0x4B.toByte()
                val disguisedBinary = isExecutableMagic(head)

                if (disguisedHtmlOrScript || disguisedArchiveOrApk || disguisedBinary) {
                    findings.add(
                        RiskFinding(
                            titleAr = "ملف وسائط مزيف يخفي محتوى خطراً!",
                            titleEn = "Disguised media file hiding dangerous content",
                            detailAr = when {
                                disguisedArchiveOrApk -> "الملف يحمل اسم صورة/فيديو لكنه في الحقيقة حزمة مضغوطة أو APK مموهة."
                                disguisedBinary -> "الملف يحمل امتداد صورة/فيديو لكنه ملف ثنائي تنفيذي خبيث."
                                else -> "الملف يحمل امتداد وسائط لكنه يحتوي على صفحة HTML أو سكربت تصيد."
                            },
                            severity = RiskLevel.CRITICAL,
                            points = 94,
                            confidence = ScanConfidence.DETECTED,
                        )
                    )
                }
            }
        }

        // 2. JPEG Polyglot / Appended Payload after last EOI (0xFF 0xD9)
        if (head.size >= 2 && head[0] == 0xFF.toByte() && head[1] == 0xD8.toByte()) {
            inspectTrailingOverlay(
                tail = tail,
                marker = JPEG_EOI,
                formatLabel = "JPEG",
                ignoreTrailerIfContains = listOf("motionphoto", "ftypmp4", "ftypisom", "xpacket"),
                suspiciousMinTrailingBytes = 4096,
                findings = findings,
            )
        }

        // 3. PNG Polyglot / Appended Payload after IEND chunk (49 45 4E 44 AE 42 60 82)
        if (head.size >= 8 &&
            head[0] == 0x89.toByte() && head[1] == 0x50.toByte() &&
            head[2] == 0x4E.toByte() && head[3] == 0x47.toByte()
        ) {
            inspectTrailingOverlay(
                tail = tail,
                marker = PNG_IEND,
                formatLabel = "PNG",
                ignoreTrailerIfContains = emptyList(),
                suspiciousMinTrailingBytes = 128,
                findings = findings,
            )
        }

        // 4. Polyglot embedded signatures anywhere in scanned media windows (EXIF/XMP/MP4 atoms/tail)
        if (isClaimedImage || isClaimedVideo || hasValidMediaMagic(head)) {
            val scanBuf = if (boundedWindow.isNotEmpty()) boundedWindow else tail
            checkEmbeddedPayloadsInMedia(scanBuf, isSvg, findings)
            if (totalBytes > scanBuf.size && tail.isNotEmpty()) {
                checkEmbeddedPayloadsInMedia(tail, isSvg, findings)
            }
        }

        // 5. Deep PDF weaponization audit (/JavaScript, /OpenAction, /Launch, /EmbeddedFile)
        if (isPdf) {
            val pdfBuf = if (boundedWindow.isNotEmpty()) boundedWindow else head
            val pdfText = asciiLower(pdfBuf, pdfBuf.size) + "\n" + asciiLower(tail, tail.size)
            ThreatSignatureDatabase.rulesFor(RuleMatchType.PDF_EXPLOIT).forEach { rule ->
                val token = rule.pattern.lowercase()
                if (pdfText.contains(token)) {
                    findings.add(
                        RiskFinding(
                            titleAr = rule.titleAr,
                            titleEn = rule.titleEn,
                            detailAr = "تم اكتشاف الكائن ($token) داخل بنية مستند PDF مما قد يستغل ثغرات قارئات المستندات.",
                            detailEn = rule.detailEn,
                            severity = rule.severity,
                            points = rule.points,
                            ruleId = rule.id,
                            categoryId = rule.category.id,
                            confidence = if (rule.severity == RiskLevel.CRITICAL) ScanConfidence.SUSPICIOUS else ScanConfidence.WARNING,
                            remediationAr = rule.remediationAr,
                        )
                    )
                }
            }
        }

        val distinct = findings.distinctBy { it.titleAr }
        val maxSev = when {
            distinct.any { it.severity == RiskLevel.CRITICAL } -> RiskLevel.CRITICAL
            distinct.any { it.severity == RiskLevel.WARNING } -> RiskLevel.WARNING
            else -> RiskLevel.SAFE
        }
        return ForensicsOutcome(distinct, maxSev)
    }

    private fun inspectTrailingOverlay(
        tail: ByteArray,
        marker: ByteArray,
        formatLabel: String,
        ignoreTrailerIfContains: List<String>,
        suspiciousMinTrailingBytes: Int,
        findings: MutableList<RiskFinding>,
    ) {
        val markerIdx = lastIndexOfBytes(tail, marker)
        if (markerIdx < 0) return
        val afterStart = markerIdx + marker.size
        if (afterStart >= tail.size) return

        val trailingLen = tail.size - afterStart
        val trailingSlice = tail.copyOfRange(afterStart, tail.size)
        val trailingAsciiLower = asciiLower(trailingSlice, trailingSlice.size)

        if (ignoreTrailerIfContains.any { trailingAsciiLower.contains(it) }) {
            return
        }

        val hasZipPolyglot = indexOfBytes(trailingSlice, ZIP_LOCAL_HEADER) >= 0
        val hasElfPolyglot = indexOfBytes(trailingSlice, ELF_HEADER) >= 0
        val hasDexPolyglot = indexOfBytes(trailingSlice, DEX_HEADER) >= 0
        val mediaRules = ThreatSignatureDatabase.rulesFor(RuleMatchType.MEDIA_EXPLOIT)
        val hasScriptPayload = mediaRules.any { trailingAsciiLower.contains(it.pattern.lowercase()) }

        when {
            hasZipPolyglot || hasElfPolyglot || hasDexPolyglot -> {
                val payloadType = when {
                    hasDexPolyglot -> "شفرة أندرويد DEX"
                    hasElfPolyglot -> "ملف ثنائي تنفيذي ELF"
                    else -> "أرشيف ZIP / APK مخفي"
                }
                findings.add(
                    RiskFinding(
                        titleAr = "صورة ملغومة (Polyglot $formatLabel) تخفي $payloadType!",
                        titleEn = "Polyglot $formatLabel hiding $payloadType",
                        detailAr = "تم حقن حمولة ($payloadType) بعد نهاية الصورة الحقيقية ($trailingLen بايت مخفية).",
                        severity = RiskLevel.CRITICAL,
                        points = 96,
                        confidence = ScanConfidence.DETECTED,
                    )
                )
            }
            hasScriptPayload -> {
                findings.add(
                    RiskFinding(
                        titleAr = "سكربت خبيث مدمج بعد نهاية صورة $formatLabel!",
                        titleEn = "Malicious script appended after $formatLabel EOF",
                        detailAr = "رُصدت أوامر برمجية/سكربت مخبأة بعد علامة نهاية الصورة ($trailingLen بايت).",
                        severity = RiskLevel.CRITICAL,
                        points = 92,
                        confidence = ScanConfidence.DETECTED,
                    )
                )
            }
            trailingLen >= suspiciousMinTrailingBytes -> {
                val nonZero = trailingSlice.count { it != 0.toByte() }
                if (nonZero > 512) {
                    findings.add(
                        RiskFinding(
                            titleAr = "بيانات مخفية زائدة بعد نهاية صورة $formatLabel",
                            titleEn = "Excess trailing data after $formatLabel EOF",
                            detailAr = "توجد $trailingLen بايت مرفقة بعد نهاية الصورة الرسمية، وهو مؤشر محتمل على إخفاء بيانات.",
                            severity = RiskLevel.WARNING,
                            points = 48,
                            confidence = ScanConfidence.WARNING,
                        )
                    )
                }
            }
        }
    }

    private fun checkEmbeddedPayloadsInMedia(
        buf: ByteArray,
        isSvg: Boolean,
        findings: MutableList<RiskFinding>,
    ) {
        if (buf.isEmpty()) return

        if (!isSvg && buf.size > 64) {
            if (indexOfBytes(buf, ELF_HEADER, fromIndex = 16) >= 0) {
                findings.add(
                    RiskFinding(
                        titleAr = "شفرة تنفيذية ELF مدمجة داخل ملف الوسائط!",
                        detailAr = "عُثر على ترويسة تنفيذية لنظام لينكس/أندرويد مخبأة داخل ملف الصورة أو الفيديو.",
                        severity = RiskLevel.CRITICAL,
                        points = 95,
                        confidence = ScanConfidence.DETECTED,
                    )
                )
            }
            if (indexOfBytes(buf, DEX_HEADER, fromIndex = 16) >= 0) {
                findings.add(
                    RiskFinding(
                        titleAr = "شفرة أندرويد DEX مدمجة داخل ملف الوسائط!",
                        detailAr = "عُثر على توقيع Dalvik Executable مخفي داخل محتوى الوسائط.",
                        severity = RiskLevel.CRITICAL,
                        points = 95,
                        confidence = ScanConfidence.DETECTED,
                    )
                )
            }
            if (indexOfBytes(buf, ZIP_LOCAL_HEADER, fromIndex = 32) >= 0) {
                findings.add(
                    RiskFinding(
                        titleAr = "أرشيف مضغوط أو APK مخفي داخل ملف الوسائط (Polyglot)!",
                        detailAr = "تم اكتشاف ترويسة ZIP/APK مدمجة داخل الصورة أو الفيديو.",
                        severity = RiskLevel.CRITICAL,
                        points = 90,
                        confidence = ScanConfidence.DETECTED,
                    )
                )
            }
        }

        val lowerText = asciiLower(buf, buf.size)
        ThreatSignatureDatabase.rulesFor(RuleMatchType.MEDIA_EXPLOIT).forEach { rule ->
            val needle = rule.pattern.lowercase()
            if (lowerText.contains(needle)) {
                findings.add(
                    RiskFinding(
                        titleAr = rule.titleAr,
                        titleEn = rule.titleEn,
                        detailAr = "تم رصد النمط الخبيث ($needle) داخل بيانات الوسائط أو الوسوم الوصفية.",
                        detailEn = rule.detailEn,
                        severity = rule.severity,
                        points = rule.points,
                        ruleId = rule.id,
                        categoryId = rule.category.id,
                        confidence = ScanConfidence.DETECTED,
                        remediationAr = rule.remediationAr,
                    )
                )
            }
        }
    }

    fun hasValidMediaMagic(header: ByteArray): Boolean {
        if (header.size < 4) return false
        if (header[0] == 0xFF.toByte() && header[1] == 0xD8.toByte() && header[2] == 0xFF.toByte()) return true
        if (header[0] == 0x89.toByte() && header[1] == 0x50.toByte() && header[2] == 0x4E.toByte() && header[3] == 0x47.toByte()) return true
        if (startsWithAscii(header, "GIF8")) return true
        if (header[0] == 'B'.code.toByte() && header[1] == 'M'.code.toByte()) return true
        if (startsWithAscii(header, "RIFF")) return true
        if (header.size >= 8 &&
            header[4] == 'f'.code.toByte() && header[5] == 't'.code.toByte() &&
            header[6] == 'y'.code.toByte() && header[7] == 'p'.code.toByte()
        ) return true
        if (header[0] == 0x1A.toByte() && header[1] == 0x45.toByte() &&
            header[2] == 0xDF.toByte() && header[3] == 0xA3.toByte()
        ) return true
        if (startsWithAscii(header, "FLV")) return true
        if (startsWithAscii(header, "OggS") || startsWithAscii(header, "ID3")) return true
        return false
    }

    private fun isExecutableMagic(header: ByteArray): Boolean {
        if (header.size < 4) return false
        return (header[0] == 0x7F.toByte() && header[1] == 'E'.code.toByte() && header[2] == 'L'.code.toByte() && header[3] == 'F'.toByte()) ||
            (header[0] == 'M'.code.toByte() && header[1] == 'Z'.code.toByte()) ||
            (header[0] == 'd'.code.toByte() && header[1] == 'e'.code.toByte() && header[2] == 'x'.code.toByte())
    }

    private fun startsWithAscii(bytes: ByteArray, prefix: String): Boolean {
        if (bytes.size < prefix.length) return false
        for (i in prefix.indices) {
            if ((bytes[i].toInt() and 0xFF) != prefix[i].code) return false
        }
        return true
    }

    private fun asciiLower(bytes: ByteArray, limit: Int): String {
        val len = minOf(bytes.size, limit)
        return String(bytes, 0, len, Charsets.ISO_8859_1).lowercase()
    }

    private fun indexOfBytes(haystack: ByteArray, needle: ByteArray, fromIndex: Int = 0): Int {
        if (needle.isEmpty() || haystack.size < needle.size) return -1
        val maxStart = haystack.size - needle.size
        var i = fromIndex.coerceAtLeast(0)
        while (i <= maxStart) {
            var matched = true
            for (j in needle.indices) {
                if (haystack[i + j] != needle[j]) {
                    matched = false
                    break
                }
            }
            if (matched) return i
            i++
        }
        return -1
    }

    private fun lastIndexOfBytes(haystack: ByteArray, needle: ByteArray): Int {
        if (needle.isEmpty() || haystack.size < needle.size) return -1
        for (i in (haystack.size - needle.size) downTo 0) {
            var matched = true
            for (j in needle.indices) {
                if (haystack[i + j] != needle[j]) {
                    matched = false
                    break
                }
            }
            if (matched) return i
        }
        return -1
    }

    class TailRingBuffer(private val capacity: Int) {
        private val buffer = ByteArray(capacity)
        private var writePos = 0
        private var count = 0

        fun append(src: ByteArray, offset: Int, length: Int) {
            if (length <= 0) return
            if (length >= capacity) {
                System.arraycopy(src, offset + length - capacity, buffer, 0, capacity)
                writePos = 0
                count = capacity
                return
            }
            val firstPart = minOf(length, capacity - writePos)
            System.arraycopy(src, offset, buffer, writePos, firstPart)
            val remaining = length - firstPart
            if (remaining > 0) {
                System.arraycopy(src, offset + firstPart, buffer, 0, remaining)
            }
            writePos = (writePos + length) % capacity
            count = minOf(capacity, count + length)
        }

        fun toByteArray(): ByteArray {
            if (count == 0) return ByteArray(0)
            val out = ByteArrayOutputStream(count)
            if (count < capacity) {
                out.write(buffer, 0, count)
            } else {
                out.write(buffer, writePos, capacity - writePos)
                if (writePos > 0) out.write(buffer, 0, writePos)
            }
            return out.toByteArray()
        }
    }

    private val IMAGE_EXTENSIONS = setOf(".jpg", ".jpeg", ".png", ".gif", ".webp", ".bmp", ".svg", ".heic")
    private val VIDEO_EXTENSIONS = setOf(".mp4", ".mkv", ".avi", ".mov", ".webm", ".3gp", ".flv", ".m4v")
    private val JPEG_EOI = byteArrayOf(0xFF.toByte(), 0xD9.toByte())
    private val PNG_IEND = byteArrayOf(0x49, 0x45, 0x4E, 0x44, 0xAE.toByte(), 0x42, 0x60, 0x82.toByte())
    private val ZIP_LOCAL_HEADER = byteArrayOf(0x50, 0x4B, 0x03, 0x04)
    private val ELF_HEADER = byteArrayOf(0x7F, 0x45, 0x4C, 0x46)
    private val DEX_HEADER = byteArrayOf(0x64, 0x65, 0x78, 0x0A, 0x30, 0x33)
}
