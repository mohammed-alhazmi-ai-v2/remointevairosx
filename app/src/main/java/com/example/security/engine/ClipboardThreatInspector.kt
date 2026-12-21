package com.example.security.engine

import com.example.security.model.RiskFinding
import com.example.security.model.RiskLevel

data class ClipboardAuditResult(
    val charCount: Int,
    val detectedUrls: List<String>,
    val riskLevel: RiskLevel,
    val verdictAr: String,
    val findings: List<RiskFinding>,
)

/**
 * Exclusive feature: User-triggered Clipboard Privacy & Threat Guard.
 * Never reads clipboard silently in background—runs only when the user taps Inspect.
 * Detects phishing URLs, crypto address patterns, potential card/OTP exposure, and encoded commands.
 */
object ClipboardThreatInspector {

    private val urlRegex = Regex("(https?://[^\\s]+|www\\.[^\\s]+)", RegexOption.IGNORE_CASE)
    private val btcRegex = Regex("\\b(bc1|[13])[a-zA-HJ-NP-Z0-9]{25,39}\\b")
    private val ethRegex = Regex("\\b0x[a-fA-F0-9]{40}\\b")
    private val cardRegex = Regex("\\b(?:\\d[ -]*?){13,16}\\b")
    private val otpRegex = Regex("\\b(?:otp|code|رمز|تحقق)[:\\s-]{0,6}(\\d{4,8})\\b", RegexOption.IGNORE_CASE)

    fun inspect(text: String): ClipboardAuditResult {
        val trimmed = text.trim()
        if (trimmed.isEmpty()) {
            return ClipboardAuditResult(
                charCount = 0,
                detectedUrls = emptyList(),
                riskLevel = RiskLevel.SAFE,
                verdictAr = "الحافظة فارغة حالياً — لا يوجد نص لفحصه.",
                findings = emptyList(),
            )
        }

        val findings = mutableListOf<RiskFinding>()
        var level = RiskLevel.SAFE

        // 1. Inspect embedded URLs
        val urls = urlRegex.findAll(trimmed).map { it.value }.distinct().toList()
        urls.forEach { u ->
            val urlResult = UrlPhishingAnalyzer.analyze(u)
            if (urlResult.riskLevel == RiskLevel.CRITICAL) {
                level = RiskLevel.CRITICAL
                findings.add(
                    RiskFinding(
                        titleAr = "رابط تصيد خطر داخل الحافظة",
                        detailAr = "${urlResult.host} — ${urlResult.verdictAr}",
                        severity = RiskLevel.CRITICAL,
                        points = 90,
                    )
                )
            } else if (urlResult.riskLevel == RiskLevel.WARNING) {
                if (level == RiskLevel.SAFE) level = RiskLevel.WARNING
                findings.add(
                    RiskFinding(
                        titleAr = "رابط مشبوه داخل الحافظة",
                        detailAr = "${urlResult.host} — درجة الخطورة ${urlResult.riskScore}/100",
                        severity = RiskLevel.WARNING,
                        points = 45,
                    )
                )
            }
        }

        // 2. Crypto wallet hijack awareness
        if (btcRegex.containsMatchIn(trimmed) || ethRegex.containsMatchIn(trimmed)) {
            if (level == RiskLevel.SAFE) level = RiskLevel.WARNING
            findings.add(
                RiskFinding(
                    titleAr = "عنوان محفظة عملات رقمية في الحافظة",
                    detailAr = "تحقق دائماً من أول وآخر 6 أحرف قبل أي تحويل لأن برمجيات Clipper قد تستبدل العنوان.",
                    severity = RiskLevel.WARNING,
                    points = 40,
                )
            )
        }

        // 3. Exposed bank card pattern (Luhn check)
        val hasValidCard = cardRegex.findAll(trimmed).any { match ->
            val digits = match.value.filter { it.isDigit() }
            digits.length in 13..16 && passesLuhn(digits)
        }
        if (hasValidCard) {
            if (level == RiskLevel.SAFE) level = RiskLevel.WARNING
            findings.add(
                RiskFinding(
                    titleAr = "تنبيه خصوصية: رقم بطاقة دفع محتمل",
                    detailAr = "يُوصى بمسح الحافظة بعد الاستخدام حتى لا تقرأه تطبيقات أخرى.",
                    severity = RiskLevel.WARNING,
                    points = 50,
                )
            )
        }

        // 4. OTP exposure
        if (otpRegex.containsMatchIn(trimmed)) {
            if (level == RiskLevel.SAFE) level = RiskLevel.WARNING
            findings.add(
                RiskFinding(
                    titleAr = "رمز تحقق مؤقت (OTP) موجود بالحافظة",
                    detailAr = "لا تشارك هذا الرمز مع أي موقع أو شخص، وامسح الحافظة بعد نسخه.",
                    severity = RiskLevel.WARNING,
                    points = 35,
                )
            )
        }

        // 5. Suspicious script/command strings
        val lower = trimmed.lowercase()
        if (lower.contains("powershell -enc") ||
            lower.contains("curl ") && lower.contains("| sh") ||
            lower.contains("stratum+tcp://") ||
            lower.contains("eicar-standard-antivirus-test-file")
        ) {
            level = RiskLevel.CRITICAL
            findings.add(
                RiskFinding(
                    titleAr = "أمر تنفيذي أو نص برمجي مشبوه",
                    detailAr = "تم رصد نمط مرتبط ببرمجيات خبيثة أو سكربتات ضارة داخل النص المنسوخ.",
                    severity = RiskLevel.CRITICAL,
                    points = 95,
                )
            )
        }

        val verdict = when (level) {
            RiskLevel.CRITICAL -> "خطر! تم العثور على رابط أو محتوى مشبوه داخل الحافظة."
            RiskLevel.WARNING -> "تنبيه خصوصية وأمان — يُنصح بمراجعة المحتوى أو مسح الحافظة."
            RiskLevel.SAFE -> "محتوى الحافظة آمن ولا يحتوي على روابط تصيد أو بيانات حساسة مكشوفة."
        }

        return ClipboardAuditResult(
            charCount = trimmed.length,
            detectedUrls = urls,
            riskLevel = level,
            verdictAr = verdict,
            findings = findings,
        )
    }

    private fun passesLuhn(digits: String): Boolean {
        var sum = 0
        var alternate = false
        for (i in digits.length - 1 downTo 0) {
            var n = digits[i] - '0'
            if (alternate) {
                n *= 2
                if (n > 9) n -= 9
            }
            sum += n
            alternate = !alternate
        }
        return sum % 10 == 0
    }
}
