package com.example.security.engine

import android.net.Uri
import com.example.security.model.RiskFinding
import com.example.security.model.RiskLevel
import com.example.security.model.UrlCheckResult

object UrlPhishingAnalyzer {

    private val ipAddressRegex = Regex("^\\d{1,3}(\\.\\d{1,3}){3}$")

    fun analyze(input: String): UrlCheckResult {
        val raw = input.trim()
        val normalized = if (raw.startsWith("http://", ignoreCase = true) ||
            raw.startsWith("https://", ignoreCase = true)
        ) {
            raw
        } else {
            "https://$raw"
        }

        val uri = try {
            Uri.parse(normalized)
        } catch (_: Exception) {
            return UrlCheckResult(
                rawUrl = raw,
                normalizedUrl = normalized,
                host = "",
                riskLevel = RiskLevel.WARNING,
                riskScore = 40,
                verdictAr = "تعذر تحليل الرابط — تأكد من صحة الصيغة.",
                findings = listOf(
                    RiskFinding(
                        titleAr = "صيغة رابط غير صالحة",
                        detailAr = "تحقق من كتابة النطاق بشكل صحيح مثل example.com.",
                        severity = RiskLevel.WARNING,
                        points = 40,
                    )
                ),
            )
        }

        val scheme = uri.scheme?.lowercase().orEmpty()
        val host = uri.host?.lowercase().orEmpty()
        val pathAndQuery = "${uri.path.orEmpty()} ${uri.query.orEmpty()}".lowercase()
        val findings = mutableListOf<RiskFinding>()
        var score = 0

        if (host.isBlank()) {
            return UrlCheckResult(
                rawUrl = raw,
                normalizedUrl = normalized,
                host = "",
                riskLevel = RiskLevel.WARNING,
                riskScore = 35,
                verdictAr = "الرابط لا يحتوي على اسم نطاق واضح.",
                findings = emptyList(),
            )
        }

        // 1. Unencrypted HTTP
        if (scheme == "http") {
            score += 25
            findings.add(
                RiskFinding(
                    titleAr = "اتصال غير مشفر (HTTP)",
                    detailAr = "الرابط لا يستخدم بروتوكول HTTPS الآمن، مما يتيح اعتراض البيانات.",
                    severity = RiskLevel.WARNING,
                    points = 25,
                )
            )
        }

        // 2. Direct IP address instead of domain
        if (ipAddressRegex.matches(host)) {
            score += 40
            findings.add(
                RiskFinding(
                    titleAr = "استخدام عنوان IP مباشر",
                    detailAr = "الروابط الرسمية تستخدم أسماء نطاقات موثقة، بينما تخفي الصفحات الاحتيالية هويتها بأرقام IP.",
                    severity = RiskLevel.CRITICAL,
                    points = 40,
                )
            )
        }

        // 3. @ symbol URL masking trick
        if (raw.contains("@")) {
            score += 45
            findings.add(
                RiskFinding(
                    titleAr = "حيلة تمويه باستخدام الرمز (@)",
                    detailAr = "يمكن للرمز @ أن يخفي العنوان الحقيقي للموقع ويحولك إلى خادم مختلف.",
                    severity = RiskLevel.CRITICAL,
                    points = 45,
                )
            )
        }

        // 4. Punycode homograph attack
        if (host.contains("xn--")) {
            score += 38
            findings.add(
                RiskFinding(
                    titleAr = "نطاق دولي مموه (Punycode)",
                    detailAr = "تستخدم الروابط المشبوهة أحرفاً متشابهة شكلاً لتقليد أسماء مواقع مشهورة.",
                    severity = RiskLevel.CRITICAL,
                    points = 38,
                )
            )
        }

        // 5. Suspicious TLD
        val tld = host.substringAfterLast(".", "")
        if (ThreatSignatureDatabase.suspiciousTlds.contains(tld)) {
            score += 24
            findings.add(
                RiskFinding(
                    titleAr = "امتداد نطاق عالي الخطورة (.$tld)",
                    detailAr = "يكثر استخدام هذا الامتداد في حملات التصيد والروابط المؤقتة.",
                    severity = RiskLevel.WARNING,
                    points = 24,
                )
            )
        }

        // 6. Excessive subdomains
        val parts = host.split(".")
        if (parts.size >= 4) {
            score += 20
            findings.add(
                RiskFinding(
                    titleAr = "نطاقات فرعية متعددة بشكل مريب",
                    detailAr = "تحتوي سلسلة النطاق على ${parts.size} مقاطع مما قد يهدف لإخفاء النطاق الأصلي.",
                    severity = RiskLevel.WARNING,
                    points = 20,
                )
            )
        }

        // 7. Brand impersonation in subdomain
        if (parts.size >= 3) {
            val subdomain = parts.dropLast(2).joinToString(".")
            val matchedBrand = ThreatSignatureDatabase.impersonationBrands.firstOrNull {
                subdomain.contains(it)
            }
            if (matchedBrand != null) {
                score += 35
                findings.add(
                    RiskFinding(
                        titleAr = "احتمال انتحال علامة تجارية ($matchedBrand)",
                        detailAr = "اسم العلامة ظهر في النطاق الفرعي وليس كاسم الموقع الرئيسي.",
                        severity = RiskLevel.CRITICAL,
                        points = 35,
                    )
                )
            }
        }

        // 8. Phishing keywords in URL path/query
        val matchedKeywords = ThreatSignatureDatabase.phishingKeywords.filter {
            pathAndQuery.contains(it) || host.contains(it)
        }
        if (matchedKeywords.isNotEmpty()) {
            val pts = (matchedKeywords.size * 12).coerceAtMost(30)
            score += pts
            findings.add(
                RiskFinding(
                    titleAr = "كلمات مرتبطة بمحاولات تصيد",
                    detailAr = "تم رصد كلمات حساسة داخل الرابط: ${matchedKeywords.take(3).joinToString("، ")}.",
                    severity = if (pts >= 24) RiskLevel.WARNING else RiskLevel.SAFE,
                    points = pts,
                )
            )
        }

        // 9. Very long obfuscated URL
        if (raw.length > 140) {
            score += 15
            findings.add(
                RiskFinding(
                    titleAr = "رابط طويل بشكل غير معتاد",
                    detailAr = "الروابط الطويلة جداً تُستخدم أحياناً لإخفاء وجهة إعادة التوجيه.",
                    severity = RiskLevel.WARNING,
                    points = 15,
                )
            )
        }

        val cappedScore = score.coerceIn(0, 100)
        val level = when {
            cappedScore >= 50 -> RiskLevel.CRITICAL
            cappedScore >= 20 -> RiskLevel.WARNING
            else -> RiskLevel.SAFE
        }

        val verdict = when (level) {
            RiskLevel.CRITICAL -> "خطر مرتفع — لا يُنصح بفتح هذا الرابط أو إدخال أي بيانات فيه."
            RiskLevel.WARNING -> "رابط يحتاج حذراً — تحقق من هوية المرسل قبل المتابعة."
            RiskLevel.SAFE -> "يبدو الرابط سليماً وفق التحليل المحلي للمؤشرات."
        }

        return UrlCheckResult(
            rawUrl = raw,
            normalizedUrl = normalized,
            host = host,
            riskLevel = level,
            riskScore = cappedScore,
            verdictAr = verdict,
            findings = findings.sortedByDescending { it.points },
        )
    }
}
