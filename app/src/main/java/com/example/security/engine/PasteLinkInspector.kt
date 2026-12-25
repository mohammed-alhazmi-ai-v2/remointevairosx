package com.example.security.engine

import com.example.security.model.RiskLevel
import java.net.URI

enum class PasteLinkVerdict(val labelAr: String, val level: RiskLevel) {
    SAFE("آمن ظاهريًا", RiskLevel.SAFE),
    REVIEW("يحتاج مراجعة", RiskLevel.WARNING),
    DANGER("خطر — لا تلصقه في المتصفح", RiskLevel.CRITICAL),
}

data class PasteLinkFinding(
    val titleAr: String,
    val detailAr: String,
    val level: RiskLevel,
)

data class PasteLinkReport(
    val rawInput: String,
    val host: String,
    val scheme: String,
    val verdict: PasteLinkVerdict,
    val findings: List<PasteLinkFinding>,
    val decodedText: String? = null,
    val redirectTarget: String? = null,
)

object PasteLinkInspector {

    private val urlRegex = Regex("""https?://[^\s"'<>\]]+""", RegexOption.IGNORE_CASE)
    private val shorteners = setOf(
        "bit.ly", "tinyurl.com", "t.co", "rb.gy", "cutt.ly",
        "is.gd", "shorturl.at", "ow.ly", "goo.su", "tiny.cc", "rebrand.ly", "s.id",
    )
    private val dangerousSchemes = setOf("javascript", "data", "intent", "file", "vbscript", "blob")
    private val passwordHints = listOf(
        "password=", "passwd=", "pass=", "pwd=", "otp=", "code=", "token=", "api_key=", "apikey=",
        "login?next=", "redirect=", "returnurl=", "verify=", "confirm=",
    )

    fun inspect(rawInput: String): PasteLinkReport {
        val text = rawInput.trim()
        val findings = mutableListOf<PasteLinkFinding>()

        // 1) Obfuscations that try to hide the real destination from the user.
        var decoded: String? = null
        if (text.length >= 12 && text.none { it.isWhitespace() }) {
            runCatching {
                val cleaned = text.replace('-', '+').replace('_', '/')
                val bytes = decodeBase64(cleaned)
                val asText = String(bytes, Charsets.UTF_8)
                if (asText.length >= 8 && urlRegex.containsMatchIn(asText)) {
                    decoded = asText
                    findings += PasteLinkFinding(
                        titleAr = "نص مشفّر Base64 يخفي وجهة",
                        detailAr = "فككنا النص فوجدنا رابطًا مخفيًا داخله: ${asText.take(120)}",
                        level = RiskLevel.CRITICAL,
                    )
                }
            }
        }
        val hexDecoded = decodeHexText(text)
        if (hexDecoded != null && urlRegex.containsMatchIn(hexDecoded)) {
            decoded = hexDecoded
            findings += PasteLinkFinding(
                titleAr = "ترميز Hex يخفي وجهة",
                detailAr = "النص مكتوب بأكواد Hex ويخفي رابطًا: ${hexDecoded.take(120)}",
                level = RiskLevel.CRITICAL,
            )
        }

        val effective = decoded ?: text
        val match = urlRegex.find(effective)
        val targetText = match?.value?.trimEnd('.', ',', ')', ']', '"', '\'') ?: effective

        // 2) Dangerous pseudo-schemes.
        val rawScheme = targetText.substringBefore(":").lowercase().trim()
        if (rawScheme in dangerousSchemes && targetText.contains(":")) {
            findings += PasteLinkFinding(
                titleAr = "بروتوكول خطير ($rawScheme:)",
                detailAr = "هذا النوع ينفّذ شفرة أو يفتح ملفات محلية، وليس رابط ويب عاديًا.",
                level = RiskLevel.CRITICAL,
            )
            return PasteLinkReport(
                rawInput = rawInput,
                host = rawScheme,
                scheme = rawScheme,
                verdict = PasteLinkVerdict.DANGER,
                findings = findings,
                decodedText = decoded,
            )
        }

        val uri = runCatching { URI(targetText) }.getOrNull()
        val host = uri?.host?.lowercase().orEmpty()
        val scheme = uri?.scheme?.lowercase().orEmpty()
        val query = (uri?.rawQuery ?: "").lowercase()

        if (host.isBlank() && match == null) {
            findings += PasteLinkFinding(
                titleAr = "لا يوجد رابط واضح",
                detailAr = "النص لا يحتوي رابط http/https كاملًا. الصقه كما هو من المصدر الأصلي.",
                level = RiskLevel.WARNING,
            )
        }

        if (scheme == "http" && host.isNotBlank()) {
            findings += PasteLinkFinding(
                titleAr = "اتصال غير مشفّر (http)",
                detailAr = "أي بيانات تُرسل عبر هذا الرابط قد تُقرأ أو تُعدّل أثناء الطريق.",
                level = RiskLevel.WARNING,
            )
        }

        if (host in shorteners) {
            findings += PasteLinkFinding(
                titleAr = "رابط قصير يخفي الوجهة",
                detailAr = "الخدمة $host تعيد توجيهك إلى مكان لا تراه الآن. لا تدخل بياناتك قبله.",
                level = RiskLevel.WARNING,
            )
        }

        // 3) Credential-phishing query markers.
        val hitHints = passwordHints.filter { query.contains(it) }
        if (hitHints.isNotEmpty()) {
            findings += PasteLinkFinding(
                titleAr = "معاملات تسجيل دخول في الرابط",
                detailAr = "يحمل الرابط وسومًا مثل ${hitHints.joinToString("، ")} وهي شائعة في صفحات التصيّد.",
                level = RiskLevel.CRITICAL,
            )
        }

        // 4) Look-alike hostnames (reuse the homograph engine).
        if (host.isNotBlank()) {
            val homo = HomographTyposquatAnalyzer.analyze(targetText)
            if (homo.riskLevel != RiskLevel.SAFE) {
                findings += PasteLinkFinding(
                    titleAr = "انتحال بصري محتمل للنطاق",
                    detailAr = homo.explanationAr,
                    level = homo.riskLevel,
                )
            }
        }

        // 5) Double encoding inside the path/query.
        if (targetText.contains("%25") || targetText.contains("%252")) {
            findings += PasteLinkFinding(
                titleAr = "ترميز مزدوج في الرابط",
                detailAr = "الرابط مُرمّز مرتين لإخفاء الوجهة الحقيقية عن أدوات الفحص العادية.",
                level = RiskLevel.WARNING,
            )
        }

        val verdict = when {
            findings.any { it.level == RiskLevel.CRITICAL } -> PasteLinkVerdict.DANGER
            findings.any { it.level == RiskLevel.WARNING } -> PasteLinkVerdict.REVIEW
            else -> PasteLinkVerdict.SAFE
        }
        if (findings.isEmpty()) {
            findings += PasteLinkFinding(
                titleAr = "لا مؤشرات خداع ظاهرة",
                detailAr = "لم نجد وجهة مخفية أو انتحالًا بصريًا. ما زال يُنصح بعدم إدخال كلمة المرور إلا بعد التأكد من النطاق.",
                level = RiskLevel.SAFE,
            )
        }

        return PasteLinkReport(
            rawInput = rawInput,
            host = host.ifBlank { "—" },
            scheme = scheme.ifBlank { "—" },
            verdict = verdict,
            findings = findings,
            decodedText = decoded,
            redirectTarget = match?.value,
        )
    }

    /**
     * Hand-rolled Base64 decoder so the inspector works from API 24
     * (java.util.Base64 requires API 26). Throws on invalid input;
     * callers wrap it in runCatching.
     */
    private fun decodeBase64(input: String): ByteArray {
        val alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
        val clean = input.trim().trimEnd('=')
        require(clean.length % 4 != 1) { "Invalid Base64 length" }
        val out = mutableListOf<Byte>()
        var buffer = 0
        var bits = 0
        for (ch in clean) {
            val value = alphabet.indexOf(ch)
            require(value >= 0) { "Invalid Base64 character: $ch" }
            buffer = (buffer shl 6) or value
            bits += 6
            if (bits >= 8) {
                bits -= 8
                out += ((buffer shr bits) and 0xFF).toByte()
            }
        }
        return out.toByteArray()
    }

    private fun decodeHexText(text: String): String? {
        val cleaned = text.replace(Regex("[^0-9a-fA-F]"), "")
        if (cleaned.length < 16 || cleaned.length % 2 != 0) return null
        // Only treat it as hex text if the input mostly consists of hex digits.
        if (cleaned.length < text.length * 0.8) return null
        return runCatching {
            val bytes = ByteArray(cleaned.length / 2) { i ->
                cleaned.substring(i * 2, i * 2 + 2).toInt(16).toByte()
            }
            String(bytes, Charsets.UTF_8)
        }.getOrNull()
    }
}
