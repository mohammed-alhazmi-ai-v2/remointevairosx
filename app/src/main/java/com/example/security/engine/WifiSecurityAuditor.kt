package com.example.security.engine

import android.content.Context
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.os.Build
import com.example.security.model.RiskLevel

data class WifiSecurityCheck(
    val id: String,
    val titleAr: String,
    val titleEn: String,
    val statusAr: String,
    val statusEn: String,
    val detailAr: String,
    val detailEn: String,
    val riskLevel: RiskLevel,
)

data class WifiSecurityReport(
    val networkScore: Int,
    val transportLabelAr: String,
    val transportLabelEn: String,
    val overallLevel: RiskLevel,
    val isConnected: Boolean,
    val hasProxyRisk: Boolean,
    val hasDnsEncryption: Boolean,
    val isCaptivePortal: Boolean,
    val hasVpnActive: Boolean,
    val dnsServers: List<String>,
    val proxyAddress: String?,
    val checks: List<WifiSecurityCheck>,
    val auditedAtMillis: Long,
)

/**
 * Play-policy compliant Wi-Fi & Network Security Inspector.
 * Inspects real ConnectivityManager, NetworkCapabilities, and LinkProperties
 * for MITM HTTP proxies, captive portals, DNS encryption (Private DNS / DoT),
 * trusted security DNS resolvers, and active VPN tunnel protection without
 * requesting invasive location permissions.
 */
class WifiSecurityAuditor(private val context: Context) {

    fun inspect(): WifiSecurityReport {
        val now = System.currentTimeMillis()
        val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
        val network = cm?.activeNetwork
        val caps = if (network != null) cm.getNetworkCapabilities(network) else null
        val linkProps = if (network != null) {
            try {
                cm.getLinkProperties(network)
            } catch (_: Exception) {
                null
            }
        } else null

        if (caps == null) {
            return WifiSecurityReport(
                networkScore = 100,
                transportLabelAr = "غير متصل بالإنترنت",
                transportLabelEn = "Offline",
                overallLevel = RiskLevel.SAFE,
                isConnected = false,
                hasProxyRisk = false,
                hasDnsEncryption = false,
                isCaptivePortal = false,
                hasVpnActive = false,
                dnsServers = emptyList(),
                proxyAddress = null,
                checks = listOf(
                    WifiSecurityCheck(
                        id = "offline",
                        titleAr = "حالة الاتصال",
                        titleEn = "Connectivity",
                        statusAr = "معزول",
                        statusEn = "Offline",
                        detailAr = "الجهاز غير متصل بأي شبكة الآن — لا يوجد سطح هجوم شبكي.",
                        detailEn = "Device is offline — zero active network attack surface.",
                        riskLevel = RiskLevel.SAFE,
                    )
                ),
                auditedAtMillis = now,
            )
        }

        val hasWifi = caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)
        val hasCellular = caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR)
        val hasEthernet = caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET)
        val hasVpn = caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN) ||
            !caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
        val isCaptive = caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_CAPTIVE_PORTAL)
        val isValidated = caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)
        val isMetered = !caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_METERED)

        val proxyInfo = linkProps?.httpProxy
        val proxyHost = proxyInfo?.host?.takeIf { it.isNotBlank() }
        val hasProxy = proxyHost != null
        val proxyLabel = if (proxyHost != null) "$proxyHost:${proxyInfo.port}" else null

        val dnsServers: List<String> = linkProps?.dnsServers
            ?.mapNotNull { addr -> addr.hostAddress?.substringBefore("%") }
            ?.distinct()
            .orEmpty()

        val privateDnsActive = Build.VERSION.SDK_INT >= Build.VERSION_CODES.P &&
            linkProps?.isPrivateDnsActive == true
        val privateDnsHost = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            linkProps?.privateDnsServerName?.takeIf { it.isNotBlank() }
        } else null

        val usesSecurityDns = dnsServers.any { it in TRUSTED_SECURITY_DNS }

        val transportAr = when {
            hasWifi && hasVpn -> "Wi-Fi + نفق حماية VPN"
            hasWifi -> "شبكة Wi-Fi"
            hasCellular && hasVpn -> "بيانات الهاتف + VPN"
            hasCellular -> "بيانات الهاتف الخلوية"
            hasEthernet -> "اتصال سلكي (Ethernet)"
            else -> "شبكة نشطة"
        }
        val transportEn = when {
            hasWifi && hasVpn -> "Wi-Fi + VPN Tunnel"
            hasWifi -> "Wi-Fi Network"
            hasCellular && hasVpn -> "Cellular + VPN"
            hasCellular -> "Cellular Data"
            hasEthernet -> "Ethernet"
            else -> "Active Network"
        }

        val checks = mutableListOf<WifiSecurityCheck>()
        var score = 100

        // 1. MITM HTTP Proxy check
        if (hasProxy) {
            score -= 38
            checks.add(
                WifiSecurityCheck(
                    id = "http_proxy",
                    titleAr = "فحص وكيل الشبكة (HTTP Proxy / MITM)",
                    titleEn = "HTTP Proxy / MITM Check",
                    statusAr = "وكيل مفعّل!",
                    statusEn = "Proxy Active!",
                    detailAr = "تم اكتشاف وكيل شبكة ($proxyLabel). قد يعترض هذا الوكيل حركة HTTP إذا لم تقم بإعداده بنفسك.",
                    detailEn = "Active HTTP proxy ($proxyLabel) detected. Untrusted proxies can intercept unencrypted traffic.",
                    riskLevel = RiskLevel.CRITICAL,
                )
            )
        } else {
            checks.add(
                WifiSecurityCheck(
                    id = "http_proxy",
                    titleAr = "فحص وكيل الشبكة (HTTP Proxy / MITM)",
                    titleEn = "HTTP Proxy / MITM Check",
                    statusAr = "سليم",
                    statusEn = "Clean",
                    detailAr = "لا يوجد وكيل HTTP معترض مُعدّ على الاتصال الحالي.",
                    detailEn = "No HTTP interception proxy configured on the active network.",
                    riskLevel = RiskLevel.SAFE,
                )
            )
        }

        // 2. Captive Portal / Public Open Wi-Fi check
        if (isCaptive) {
            score -= 30
            checks.add(
                WifiSecurityCheck(
                    id = "captive_portal",
                    titleAr = "بوابة تسجيل دخول عامة (Captive Portal)",
                    titleEn = "Public Captive Portal Check",
                    statusAr = "شبكة عامة!",
                    statusEn = "Public Hotspot",
                    detailAr = "هذه الشبكة تعترض التصفح وتطلب بوابة دخول. تجنب الخدمات البنكية وكلمات المرور حتى يتم تأمين الاتصال.",
                    detailEn = "Network intercepts traffic for portal sign-in. Avoid banking or sensitive logins here.",
                    riskLevel = RiskLevel.CRITICAL,
                )
            )
        } else if (!isValidated) {
            score -= 14
            checks.add(
                WifiSecurityCheck(
                    id = "validation",
                    titleAr = "التحقق من سلامة بوابة الإنترنت",
                    titleEn = "Gateway Validation",
                    statusAr = "غير موثّق",
                    statusEn = "Unvalidated",
                    detailAr = "النظام لم يؤكد وصولاً مباشراً وسليماً للإنترنت عبر البوابة الحالية.",
                    detailEn = "Android has not confirmed clean end-to-end internet reachability.",
                    riskLevel = RiskLevel.WARNING,
                )
            )
        }

        // 3. Private DNS / DNS Hijacking Audit
        when {
            privateDnsActive -> {
                checks.add(
                    WifiSecurityCheck(
                        id = "dns_privacy",
                        titleAr = "تشفير استعلامات DNS (Private DNS)",
                        titleEn = "DNS Encryption (DoT)",
                        statusAr = "مشفر ونشط",
                        statusEn = "Encrypted",
                        detailAr = if (privateDnsHost != null) {
                            "استعلامات النطاقات مشفرة عبر ($privateDnsHost) لمنع التجسس وتزوير DNS."
                        } else {
                            "استعلامات النطاقات مشفرة عبر نظام Private DNS."
                        },
                        detailEn = "DNS queries are encrypted via Private DNS to prevent spoofing.",
                        riskLevel = RiskLevel.SAFE,
                    )
                )
            }
            usesSecurityDns -> {
                score -= 6
                checks.add(
                    WifiSecurityCheck(
                        id = "dns_privacy",
                        titleAr = "حماية خوادم DNS",
                        titleEn = "DNS Resolver Check",
                        statusAr = "خادم موثوق",
                        statusEn = "Trusted DNS",
                        detailAr = "تستخدم الشبكة خادم DNS أمنياً موثوقاً (${dnsServers.joinToString(", ")}) مع التوصية بتفعيل Private DNS.",
                        detailEn = "Using trusted DNS (${dnsServers.joinToString(", ")}), consider enabling Private DNS.",
                        riskLevel = RiskLevel.SAFE,
                    )
                )
            }
            else -> {
                score -= 16
                val dnsList = if (dnsServers.isEmpty()) "تلقائي" else dnsServers.take(2).joinToString(", ")
                checks.add(
                    WifiSecurityCheck(
                        id = "dns_privacy",
                        titleAr = "تشفير استعلامات DNS (Private DNS)",
                        titleEn = "DNS Encryption (DoT)",
                        statusAr = "غير مشفّر",
                        statusEn = "Unencrypted",
                        detailAr = "تستخدم الشبكة DNS غير مشفر ($dnsList). يُوصى بتفعيل Private DNS (مثل one.one.one.one) أو درع DNS في ريمو.",
                        detailEn = "Network uses unencrypted DNS ($dnsList). Enable Private DNS or Remo DNS Guard.",
                        riskLevel = RiskLevel.WARNING,
                    )
                )
            }
        }

        // 4. VPN / Firewall Tunnel Status
        if (hasVpn) {
            checks.add(
                WifiSecurityCheck(
                    id = "vpn_shield",
                    titleAr = "نفق الحماية وجدار الحماية (VPN)",
                    titleEn = "VPN / Firewall Shield",
                    statusAr = "نشط",
                    statusEn = "Active",
                    detailAr = "حركة المرور محمية حالياً عبر نفق VPN / جدار الحماية.",
                    detailEn = "Traffic is routed through an active VPN / Firewall shield.",
                    riskLevel = RiskLevel.SAFE,
                )
            )
        } else {
            if (hasWifi) score -= 8
            checks.add(
                WifiSecurityCheck(
                    id = "vpn_shield",
                    titleAr = "نفق الحماية وجدار الحماية (VPN)",
                    titleEn = "VPN / Firewall Shield",
                    statusAr = if (hasWifi) "موصى به" else "متوقف",
                    statusEn = "Inactive",
                    detailAr = if (hasWifi) {
                        "أنت متصل بـ Wi-Fi دون جدار حماية نشط. شغّل جدار ريمو للتحكم بالتطبيقات وتصفية DNS."
                    } else {
                        "جدار الحماية غير مشغّل حالياً."
                    },
                    detailEn = "Firewall tunnel is not active on this network.",
                    riskLevel = if (hasWifi) RiskLevel.WARNING else RiskLevel.SAFE,
                )
            )
        }

        // 5. Network Type Summary
        checks.add(
            WifiSecurityCheck(
                id = "link_meta",
                titleAr = "تفاصيل الواجهة والاتصال",
                titleEn = "Interface Details",
                statusAr = if (isMetered) "محدود" else "مفتوح",
                statusEn = if (isMetered) "Metered" else "Unmetered",
                detailAr = "النوع: $transportAr • خوادم DNS: ${dnsServers.ifEmpty { listOf("غير متاح") }.joinToString(", ")}",
                detailEn = "Type: $transportEn • DNS: ${dnsServers.ifEmpty { listOf("N/A") }.joinToString(", ")}",
                riskLevel = RiskLevel.SAFE,
            )
        )

        val finalScore = score.coerceIn(10, 100)
        val overall = when {
            checks.any { it.riskLevel == RiskLevel.CRITICAL } || finalScore < 60 -> RiskLevel.CRITICAL
            checks.any { it.riskLevel == RiskLevel.WARNING } || finalScore < 85 -> RiskLevel.WARNING
            else -> RiskLevel.SAFE
        }

        return WifiSecurityReport(
            networkScore = finalScore,
            transportLabelAr = transportAr,
            transportLabelEn = transportEn,
            overallLevel = overall,
            isConnected = true,
            hasProxyRisk = hasProxy,
            hasDnsEncryption = privateDnsActive,
            isCaptivePortal = isCaptive,
            hasVpnActive = hasVpn,
            dnsServers = dnsServers,
            proxyAddress = proxyLabel,
            checks = checks,
            auditedAtMillis = now,
        )
    }

    companion object {
        private val TRUSTED_SECURITY_DNS = setOf(
            "1.1.1.2",
            "1.0.0.2",
            "1.1.1.1",
            "1.0.0.1",
            "9.9.9.9",
            "149.112.112.112",
            "8.8.8.8",
            "8.8.4.4",
            "94.140.14.14",
            "94.140.15.15",
        )
    }
}
