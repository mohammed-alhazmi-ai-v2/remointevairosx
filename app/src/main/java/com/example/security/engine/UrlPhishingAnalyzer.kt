package com.example.security.engine

import android.net.Uri
import com.example.security.model.RiskFinding
import com.example.security.model.RiskLevel
import com.example.security.model.ScanConfidence
import com.example.security.model.UrlCheckResult
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.json.JSONObject
import java.net.HttpURLConnection
import java.net.InetAddress
import java.net.URL
import java.security.cert.X509Certificate
import javax.net.ssl.HttpsURLConnection

object UrlPhishingAnalyzer {

    private val ipAddressRegex = Regex("^\\d{1,3}(\\.\\d{1,3}){3}$")
    private val dangerousSchemes = setOf("javascript", "data", "intent", "file", "vbscript")
    private val shortenerDomains = setOf(
        "bit.ly", "tinyurl.com", "t.co", "rb.gy", "cutt.ly",
        "is.gd", "shorturl.at", "ow.ly", "goo.su", "tiny.cc", "rebrand.ly",
    )
    private val dangerousDownloadExts = setOf(".apk", ".exe", ".bat", ".ps1", ".sh", ".scr", ".msi", ".vbs")
    private val suspiciousPorts = setOf(8080, 8443, 8888, 4444, 1337, 31337, 9001, 5555)

    fun analyze(input: String): UrlCheckResult {
        val raw = input.trim()
        val lowerRaw = raw.lowercase()

        // 0. Check dangerous pseudo-schemes (javascript:, data:, intent://, file://)
        val rawScheme = lowerRaw.substringBefore(":", "")
        if (lowerRaw.contains(":") && dangerousSchemes.contains(rawScheme)) {
            return UrlCheckResult(
                rawUrl = raw,
                normalizedUrl = raw,
                host = rawScheme,
                riskLevel = RiskLevel.CRITICAL,
                riskScore = 95,
                verdictAr = "رابط خطير جداً! يستخدم بروتوكول ($rawScheme:) القابل لتنفيذ شفرة أو استغلال النظام.",
                findings = listOf(
                    RiskFinding(
                        titleAr = "بروتوكول رابط تنفيذي خطر ($rawScheme:)",
                        detailAr = "الروابط الآمنة للتصفح تستخدم HTTPS فقط، بينما يُستغل هذا البروتوكول في هجمات XSS أو فتح تطبيقات عنوة.",
                        severity = RiskLevel.CRITICAL,
                        points = 95,
                        confidence = ScanConfidence.DETECTED,
                    )
                ),
                confidence = ScanConfidence.DETECTED,
                dnsChecked = false,
                verificationComplete = true,
            )
        }

        val normalized = if (lowerRaw.startsWith("http://") || lowerRaw.startsWith("https://")) {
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
                verdictAr = "تعذر تحليل الرابط — لم يكتمل الفحص، تأكد من صحة الصيغة.",
                findings = listOf(
                    RiskFinding(
                        titleAr = "صيغة رابط غير صالحة",
                        detailAr = "تحقق من كتابة النطاق بشكل صحيح مثل example.com.",
                        severity = RiskLevel.WARNING,
                        points = 40,
                        confidence = ScanConfidence.NOT_FULLY_SCANNED,
                    )
                ),
                confidence = ScanConfidence.NOT_FULLY_SCANNED,
                dnsChecked = false,
                verificationComplete = false,
            )
        }

        val scheme = uri.scheme?.lowercase().orEmpty()
        val host = uri.host?.lowercase().orEmpty()
        val port = uri.port
        val path = uri.path.orEmpty().lowercase()
        val query = uri.query.orEmpty().lowercase()
        val pathAndQuery = "$path $query"
        val findings = mutableListOf<RiskFinding>()
        var score = 0

        if (host.isBlank()) {
            return UrlCheckResult(
                rawUrl = raw,
                normalizedUrl = normalized,
                host = "",
                riskLevel = RiskLevel.WARNING,
                riskScore = 35,
                verdictAr = "الرابط لا يحتوي على اسم نطاق واضح — تعذر التحقق.",
                findings = emptyList(),
                confidence = ScanConfidence.NOT_FULLY_SCANNED,
                dnsChecked = false,
                verificationComplete = false,
            )
        }

        // 1. Unencrypted HTTP + heightened risk when paired with credential paths
        if (scheme == "http") {
            val isCredentialForm = pathAndQuery.contains("login") ||
                pathAndQuery.contains("password") ||
                pathAndQuery.contains("bank") ||
                pathAndQuery.contains("otp")
            val pts = if (isCredentialForm) 38 else 25
            score += pts
            findings.add(
                RiskFinding(
                    titleAr = if (isCredentialForm) "تسجيل دخول عبر اتصال HTTP غير مشفر!" else "اتصال غير مشفر (HTTP)",
                    detailAr = "الرابط لا يستخدم بروتوكول HTTPS الآمن، مما يتيح اعتراض البيانات أو كلمات المرور على الشبكة.",
                    severity = if (isCredentialForm) RiskLevel.CRITICAL else RiskLevel.WARNING,
                    points = pts,
                    confidence = ScanConfidence.WARNING,
                )
            )
        }

        // 1b. Non-standard / suspicious port check
        if (port > 0 && port != 80 && port != 443) {
            val isHighRiskPort = suspiciousPorts.contains(port)
            val pts = if (isHighRiskPort) 30 else 18
            score += pts
            findings.add(
                RiskFinding(
                    titleAr = "منفذ شبكة غير قياسي في الرابط (:$port)",
                    detailAr = "تستخدم المواقع الرسمية المنفذين 443 و80؛ المنافذ المخصصة شائعة في الخوادم المؤقتة أو التحكم عن بُعد.",
                    severity = if (isHighRiskPort) RiskLevel.CRITICAL else RiskLevel.WARNING,
                    points = pts,
                    confidence = if (isHighRiskPort) ScanConfidence.SUSPICIOUS else ScanConfidence.WARNING,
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
                    confidence = ScanConfidence.SUSPICIOUS,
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
                    confidence = ScanConfidence.DETECTED,
                )
            )
        }

        // 4. Punycode / Homograph mixed-script attack
        val homograph = HomographTyposquatAnalyzer.analyze(host)
        if (host.contains("xn--") || homograph.homographChars.isNotEmpty()) {
            score += 45
            findings.add(
                RiskFinding(
                    titleAr = "نطاق مموه بصرياً (Punycode / Homograph)",
                    detailAr = "يستخدم النطاق أحرفاً غير لاتينية متشابهة شكلاً لتقليد مواقع موثوقة.",
                    severity = RiskLevel.CRITICAL,
                    points = 45,
                    confidence = ScanConfidence.DETECTED,
                )
            )
        }

        // 5. URL Shortener obfuscation
        if (shortenerDomains.any { host == it || host.endsWith(".$it") }) {
            score += 22
            findings.add(
                RiskFinding(
                    titleAr = "رابط مختصر يخفي الوجهة النهائية",
                    detailAr = "تُستخدم خدمات تقصير الروابط أحياناً لإخفاء صفحات تصيد أو تنزيل تطبيقات ضارة.",
                    severity = RiskLevel.WARNING,
                    points = 22,
                    confidence = ScanConfidence.WARNING,
                )
            )
        }

        // 6. Open-redirect parameter trap
        if (query.contains("url=http") || query.contains("redirect=http") ||
            query.contains("next=http") || query.contains("target=http") ||
            query.contains("dest=http")
        ) {
            score += 24
            findings.add(
                RiskFinding(
                    titleAr = "إعادة توجيه مفتوحة مريبة (Open Redirect)",
                    detailAr = "يحتوي الرابط على معامل يحولك لاحقاً إلى موقع خارجي آخر.",
                    severity = RiskLevel.WARNING,
                    points = 24,
                    confidence = ScanConfidence.WARNING,
                )
            )
        }

        // 7. Direct APK / Executable payload download
        val matchedExt = dangerousDownloadExts.firstOrNull { path.endsWith(it) }
        if (matchedExt != null) {
            score += 36
            findings.add(
                RiskFinding(
                    titleAr = "تنزيل ملف تنفيذي مباشر ($matchedExt)",
                    detailAr = "تحميل ملفات $matchedExt من روابط مباشرة خارج المتاجر الرسمية قد يثبت برمجية ضارة.",
                    severity = if (matchedExt == ".apk" || matchedExt == ".exe") RiskLevel.CRITICAL else RiskLevel.WARNING,
                    points = 36,
                    confidence = ScanConfidence.SUSPICIOUS,
                )
            )
        }

        // 8. Suspicious TLD from active rule bundle
        val tld = host.substringAfterLast(".", "")
        if (ThreatSignatureDatabase.suspiciousTlds.contains(tld)) {
            score += 24
            findings.add(
                RiskFinding(
                    titleAr = "امتداد نطاق مرتفع المخاطر (.$tld)",
                    detailAr = "يكثر استخدام هذا الامتداد في حملات التصيد والروابط المؤقتة.",
                    severity = RiskLevel.WARNING,
                    points = 24,
                    confidence = ScanConfidence.WARNING,
                )
            )
        }

        // 9. Excessive subdomains
        val parts = host.split(".")
        if (parts.size >= 4) {
            score += 20
            findings.add(
                RiskFinding(
                    titleAr = "نطاقات فرعية متعددة بشكل مريب",
                    detailAr = "تحتوي سلسلة النطاق على ${parts.size} مقاطع مما قد يهدف لإخفاء النطاق الأصلي.",
                    severity = RiskLevel.WARNING,
                    points = 20,
                    confidence = ScanConfidence.WARNING,
                )
            )
        }

        // 10. Brand impersonation in subdomain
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
                        confidence = ScanConfidence.SUSPICIOUS,
                    )
                )
            }
        }

        // 11. Phishing keywords in URL path/query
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
                    severity = RiskLevel.WARNING,
                    points = pts,
                    confidence = ScanConfidence.WARNING,
                )
            )
        }

        // 12. Very long obfuscated URL
        if (raw.length > 140) {
            score += 15
            findings.add(
                RiskFinding(
                    titleAr = "رابط طويل بشكل غير معتاد",
                    detailAr = "الروابط الطويلة جداً تُستخدم أحياناً لإخفاء وجهة إعادة التوجيه.",
                    severity = RiskLevel.WARNING,
                    points = 15,
                    confidence = ScanConfidence.WARNING,
                )
            )
        }

        val cappedScore = score.coerceIn(0, 100)
        val level = when {
            cappedScore >= 50 -> RiskLevel.CRITICAL
            cappedScore >= 20 -> RiskLevel.WARNING
            else -> RiskLevel.SAFE
        }

        val confidence = when (level) {
            RiskLevel.CRITICAL -> if (cappedScore >= 75) ScanConfidence.DETECTED else ScanConfidence.SUSPICIOUS
            RiskLevel.WARNING -> ScanConfidence.WARNING
            RiskLevel.SAFE -> ScanConfidence.NO_KNOWN_THREAT
        }

        val verdict = when (level) {
            RiskLevel.CRITICAL -> "خطر مرتفع — لا يُنصح بفتح هذا الرابط أو إدخال أي بيانات فيه."
            RiskLevel.WARNING -> "رابط يحتاج حذراً — تحقق من هوية المرسل قبل المتابعة."
            RiskLevel.SAFE -> "لم يُرصد تهديد محلياً في بنية الرابط (لم يُفحص بعد عبر DNS الحي)."
        }

        return UrlCheckResult(
            rawUrl = raw,
            normalizedUrl = normalized,
            host = host,
            riskLevel = level,
            riskScore = cappedScore,
            verdictAr = verdict,
            findings = findings.sortedByDescending { it.points },
            port = port,
            confidence = confidence,
            dnsChecked = false,
            verificationComplete = false,
        )
    }

    /**
     * Live pre-flight URL inspection:
     * 1. Resolves host IP and detects local/private SSRF targets.
     * 2. Queries Cloudflare Security DNS-over-HTTPS (1.1.1.2) for malware/phishing sinkholes.
     * 3. Safely traces HTTP HEAD redirects (max 4 hops) without downloading/executing HTML.
     * 4. Inspects final HTTPS TLS certificate issuer.
     */
    suspend fun analyzeLive(
        input: String,
        dohEndpoint: String = "https://1.1.1.2/dns-query",
    ): UrlCheckResult = withContext(Dispatchers.IO) {
        val localResult = analyze(input)
        val host = localResult.host
        if (host.isBlank() || dangerousSchemes.contains(host)) {
            return@withContext localResult
        }

        val findings = localResult.findings.toMutableList()
        var score = localResult.riskScore
        var resolvedIp: String? = null
        var dnsVerdictAr: String? = null
        var dnsSucceeded = false
        var finalUrl: String? = null
        var tlsSummaryAr: String? = null

        // A. System DNS resolution & private/local IP trap detection
        try {
            val addresses = InetAddress.getAllByName(host)
            val firstAddr = addresses.firstOrNull()
            if (firstAddr != null) {
                resolvedIp = firstAddr.hostAddress
                if (firstAddr.isLoopbackAddress || firstAddr.isSiteLocalAddress || firstAddr.isLinkLocalAddress) {
                    score += 55
                    findings.add(
                        RiskFinding(
                            titleAr = "استهداف عنوان شبكة محلية خاص (SSRF / LAN Trap)",
                            detailAr = "النطاق يشير إلى العنوان الداخلي ($resolvedIp) داخل شبكتك المحلية أو جهازك.",
                            severity = RiskLevel.CRITICAL,
                            points = 55,
                            confidence = ScanConfidence.DETECTED,
                        )
                    )
                }
            }
        } catch (_: Exception) {
        }

        // B. Live Cloudflare Security DoH (1.1.1.2 Malware-Blocking DNS) check
        var dohConn: HttpURLConnection? = null
        try {
            val dohUrl = URL("$dohEndpoint?name=${Uri.encode(host)}&type=A")
            dohConn = (dohUrl.openConnection() as HttpURLConnection).apply {
                connectTimeout = 3000
                readTimeout = 3000
                requestMethod = "GET"
                setRequestProperty("Accept", "application/dns-json")
            }
            if (dohConn.responseCode in 200..299) {
                dnsSucceeded = true
                val jsonText = dohConn.inputStream.bufferedReader().use { it.readText() }
                val json = JSONObject(jsonText)
                val answers = json.optJSONArray("Answer")
                var blockedBySecDns = false
                if (answers != null) {
                    for (i in 0 until answers.length()) {
                        val data = answers.optJSONObject(i)?.optString("data").orEmpty()
                        if (data == "0.0.0.0" || data == "::") {
                            blockedBySecDns = true
                            break
                        }
                    }
                }
                if (blockedBySecDns) {
                    score += 85
                    dnsVerdictAr = "محجوب بواسطة درع DNS الأمني (1.1.1.2) — مصنف كموقع خبيث أو تصيد"
                    findings.add(
                        RiskFinding(
                            titleAr = "النطاق مدرج في قائمة حظر البرمجيات الخبيثة (DNS 1.1.1.2)",
                            detailAr = "خادم الحماية الأمني 1.1.1.2 صنّف هذا النطاق كمصدر برمجيات ضارة أو تصيد وقام بحجبه.",
                            severity = RiskLevel.CRITICAL,
                            points = 85,
                            confidence = ScanConfidence.DETECTED,
                        )
                    )
                } else {
                    dnsVerdictAr = "لم يُحجب في فحص Cloudflare Security DNS (1.1.1.2)"
                }
            } else {
                dnsVerdictAr = "تعذر إتمام فحص DNS السحابي (HTTP ${dohConn.responseCode}) — تم الاعتماد على القواعد المحلية فقط"
            }
        } catch (_: Exception) {
            dnsVerdictAr = "لم يكتمل التحقق الشبكي (تعذر الاتصال بـ DNS السحابي — تحليل محلي فقط)"
        } finally {
            dohConn?.disconnect()
        }

        // C. Safe HEAD redirect chain tracer (unmasks URL shorteners & inspects TLS cert)
        try {
            var currentUrl = localResult.normalizedUrl
            var hops = 0
            while (hops < 4) {
                val urlObj = URL(currentUrl)
                val conn = (urlObj.openConnection() as HttpURLConnection).apply {
                    instanceFollowRedirects = false
                    requestMethod = "HEAD"
                    connectTimeout = 3000
                    readTimeout = 3000
                    setRequestProperty("User-Agent", "RemoShield-PreFlight/1.0")
                }
                val code = try {
                    conn.responseCode
                } catch (_: Exception) {
                    conn.disconnect()
                    break
                }

                if (conn is HttpsURLConnection && tlsSummaryAr == null) {
                    try {
                        val cert = conn.serverCertificates.firstOrNull() as? X509Certificate
                        if (cert != null) {
                            val issuer = cert.issuerX500Principal.name.substringAfter("O=").substringBefore(",")
                            tlsSummaryAr = "شهادة SSL/TLS صالحة (${issuer.ifBlank { "موثوقة" }})"
                        }
                    } catch (_: Exception) {
                    }
                }

                val location = conn.getHeaderField("Location")
                conn.disconnect()
                if (code in 300..399 && !location.isNullOrBlank()) {
                    val resolvedNext = try {
                        URL(urlObj, location).toString()
                    } catch (_: Exception) {
                        location
                    }
                    currentUrl = resolvedNext
                    finalUrl = resolvedNext
                    hops++
                } else {
                    break
                }
            }

            if (finalUrl != null && finalUrl != localResult.normalizedUrl) {
                val destAudit = analyze(finalUrl!!)
                if (destAudit.riskScore > 0) {
                    score = maxOf(score, destAudit.riskScore)
                    findings.addAll(destAudit.findings)
                }
                findings.add(
                    RiskFinding(
                        titleAr = "تم كشف وجهة إعادة التوجيه النهائية",
                        detailAr = "الرابط يحولك فعلياً إلى: $finalUrl",
                        severity = if (destAudit.riskLevel == RiskLevel.CRITICAL) RiskLevel.CRITICAL else RiskLevel.WARNING,
                        points = 15,
                        confidence = ScanConfidence.WARNING,
                    )
                )
            }
        } catch (_: Exception) {
        }

        val cappedScore = score.coerceIn(0, 100)
        val level = when {
            cappedScore >= 50 -> RiskLevel.CRITICAL
            cappedScore >= 20 -> RiskLevel.WARNING
            else -> RiskLevel.SAFE
        }

        val verificationComplete = dnsSucceeded
        val confidence = when {
            level == RiskLevel.CRITICAL -> if (cappedScore >= 75) ScanConfidence.DETECTED else ScanConfidence.SUSPICIOUS
            level == RiskLevel.WARNING -> ScanConfidence.WARNING
            !verificationComplete -> ScanConfidence.NOT_FULLY_SCANNED
            else -> ScanConfidence.NO_KNOWN_THREAT
        }

        val verdict = when {
            level == RiskLevel.CRITICAL -> "خطر مرصود — لا تفتح هذا الرابط أو تُدخل أي بيانات."
            level == RiskLevel.WARNING -> "رابط مشبوه أو يحتاج حذراً — راجع التفاصيل والوجهة قبل المتابعة."
            !verificationComplete -> "لم يكتمل التحقق السحابي (الشبكة غير متاحة) — لم يُرصد تهديد في التحليل المحلي فقط."
            else -> "لم يُرصد تهديد وفق الفحص المحلي وفحص Cloudflare DNS (1.1.1.2)."
        }

        localResult.copy(
            riskLevel = level,
            riskScore = cappedScore,
            verdictAr = verdict,
            findings = findings.distinctBy { it.titleAr }.sortedByDescending { it.points },
            resolvedIp = resolvedIp,
            finalRedirectUrl = finalUrl,
            dnsSecurityVerdictAr = dnsVerdictAr,
            tlsSummaryAr = tlsSummaryAr,
            confidence = confidence,
            dnsChecked = dnsSucceeded,
            verificationComplete = verificationComplete,
        )
    }
}
