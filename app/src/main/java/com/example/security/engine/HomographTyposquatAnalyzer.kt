package com.example.security.engine

import android.net.Uri
import com.example.security.model.RiskLevel
import kotlin.math.min

data class HomographCharAlert(
    val char: Char,
    val unicodeHex: String,
    val scriptLabelAr: String,
)

data class HomographAnalysisResult(
    val rawInput: String,
    val host: String,
    val suspectedBrandMatch: String?,
    val editDistance: Int?,
    val hasMixedScripts: Boolean,
    val homographChars: List<HomographCharAlert>,
    val riskLevel: RiskLevel,
    val verdictAr: String,
    val explanationAr: String,
)

/**
 * Exclusive Deep Homograph & Brand Typosquatting Lab.
 * Detects mixed Unicode scripts (Cyrillic/Greek lookalikes in Latin domains)
 * and Levenshtein edit-distance impersonation of popular global & Arab brands.
 */
object HomographTyposquatAnalyzer {

    private val protectedBrands = listOf(
        "google", "whatsapp", "paypal", "apple", "microsoft", "facebook",
        "instagram", "telegram", "binance", "amazon", "twitter", "netflix",
        "alrajhibank", "alrajhi", "alahli", "stcpay", "stc", "mubasher",
        "urpay", "mobily", "zain", "etisalat", "gmail", "outlook",
    )

    fun analyze(input: String): HomographAnalysisResult {
        val raw = input.trim()
        val normalized = if (raw.startsWith("http://", true) || raw.startsWith("https://", true)) {
            raw
        } else {
            "https://$raw"
        }

        val host = try {
            Uri.parse(normalized).host?.lowercase().orEmpty()
        } catch (_: Exception) {
            raw.lowercase().substringBefore("/")
        }.removePrefix("www.")

        val sld = host.split(".").let { parts ->
            when {
                parts.size >= 2 -> parts[parts.size - 2]
                else -> host
            }
        }

        // 1. Detect Unicode script mixing (real IDN homograph trick)
        var hasLatin = false
        var hasCyrillic = false
        var hasGreek = false
        val charAlerts = mutableListOf<HomographCharAlert>()

        host.forEach { ch ->
            val block = Character.UnicodeBlock.of(ch) ?: return@forEach
            when (block) {
                Character.UnicodeBlock.BASIC_LATIN -> if (ch.isLetter()) hasLatin = true
                Character.UnicodeBlock.CYRILLIC -> {
                    hasCyrillic = true
                    charAlerts.add(
                        HomographCharAlert(
                            char = ch,
                            unicodeHex = "U+%04X".format(ch.code),
                            scriptLabelAr = "سيريلي (Cyrillic) مموّه",
                        )
                    )
                }
                Character.UnicodeBlock.GREEK -> {
                    hasGreek = true
                    charAlerts.add(
                        HomographCharAlert(
                            char = ch,
                            unicodeHex = "U+%04X".format(ch.code),
                            scriptLabelAr = "يوناني (Greek) مموّه",
                        )
                    )
                }
                else -> Unit
            }
        }
        val mixedScripts = hasLatin && (hasCyrillic || hasGreek)

        // 2. Normalized leet-speak substitution check (e.g., paypa1 -> paypal, g00gle -> google)
        val deLeetSld = sld
            .replace('0', 'o')
            .replace('1', 'l')
            .replace('3', 'e')
            .replace('5', 's')
            .replace("@", "a")

        var bestBrand: String? = null
        var bestDist = Int.MAX_VALUE

        if (sld.length >= 3) {
            protectedBrands.forEach { brand ->
                if (sld == brand) {
                    // Exact match to real brand — only suspicious if mixed Unicode scripts!
                    return@forEach
                }
                val dist = min(
                    levenshtein(sld, brand),
                    levenshtein(deLeetSld, brand),
                )
                if (dist in 0..2 && dist < bestDist) {
                    bestDist = dist
                    bestBrand = brand
                }
            }
        }

        val isPunycode = host.contains("xn--")
        val level = when {
            mixedScripts || isPunycode || bestBrand != null -> RiskLevel.CRITICAL
            charAlerts.isNotEmpty() -> RiskLevel.WARNING
            else -> RiskLevel.SAFE
        }

        val verdict = when {
            mixedScripts -> "خداع بصري خطير (IDN Homograph Attack)!"
            isPunycode -> "نطاق دولي مشفّر (Punycode) قد ينتحل موقعاً رسمياً!"
            bestBrand != null -> "انتحال اسم علامة تجارية محتمل (Typosquatting)!"
            else -> "لم تُرصد أحرف مموّهة أو انتحال أسماء شهيرة."
        }

        val explanation = when {
            mixedScripts -> "يخلط هذا النطاق بين أحرف لاتينية وأحرف سيريلية أو يونانية متشابهة شكلاً لخداع العين."
            isPunycode -> "تم رصد البادئة xn-- التي تُستخدم أحياناً لإخفاء أحرف أجنبية متشابهة في الروابط الاحتيالية."
            bestBrand != null && bestDist == 0 -> "النطاق ($sld) يستخدم استبدال أرقام أو رموز لتقليد العلامة الرسمية ($bestBrand)!"
            bestBrand != null -> "النطاق ($sld) يشبه بشكل مريب العلامة الرسمية ($bestBrand) بفارق $bestDist حرف/أحرف فقط."
            else -> "البنية الحرفية للنطاق نظيفة ولا تطابق أنماط تقليد العلامات التجارية المعروفة."
        }

        return HomographAnalysisResult(
            rawInput = raw,
            host = host,
            suspectedBrandMatch = bestBrand,
            editDistance = if (bestBrand != null) bestDist else null,
            hasMixedScripts = mixedScripts,
            homographChars = charAlerts.distinctBy { it.char },
            riskLevel = level,
            verdictAr = verdict,
            explanationAr = explanation,
        )
    }

    private fun levenshtein(a: String, b: String): Int {
        val m = a.length
        val n = b.length
        val dp = Array(m + 1) { IntArray(n + 1) }
        for (i in 0..m) dp[i][0] = i
        for (j in 0..n) dp[0][j] = j
        for (i in 1..m) {
            for (j in 1..n) {
                val cost = if (a[i - 1] == b[j - 1]) 0 else 1
                dp[i][j] = min(
                    min(dp[i - 1][j] + 1, dp[i][j - 1] + 1),
                    dp[i - 1][j - 1] + cost,
                )
            }
        }
        return dp[m][n]
    }
}
