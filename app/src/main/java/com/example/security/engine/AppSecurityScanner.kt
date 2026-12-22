package com.example.security.engine

import android.content.Context
import android.content.Intent
import android.content.pm.ApplicationInfo
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.os.Build
import com.example.security.model.AppAuditResult
import com.example.security.model.RiskFinding
import com.example.security.model.RiskLevel
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.File
import java.io.FileInputStream
import java.security.MessageDigest

class AppSecurityScanner(private val context: Context) {

    /**
     * Queries launchable installed packages via <queries> (Play-policy compliant, no QUERY_ALL_PACKAGES).
     */
    suspend fun listLaunchablePackages(): List<PackageInfo> = withContext(Dispatchers.IO) {
        val pm = context.packageManager
        val launcherIntent = Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_LAUNCHER)
        val resolved = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            pm.queryIntentActivities(launcherIntent, PackageManager.ResolveInfoFlags.of(0))
        } else {
            @Suppress("DEPRECATION")
            pm.queryIntentActivities(launcherIntent, 0)
        }
        val pkgNames = resolved.mapNotNull { it.activityInfo?.packageName }.distinct()
        @Suppress("DEPRECATION")
        val legacyFlags = PackageManager.GET_PERMISSIONS or
            PackageManager.GET_SERVICES or
            PackageManager.GET_RECEIVERS or
            PackageManager.GET_PROVIDERS or
            PackageManager.GET_SIGNATURES
        pkgNames.mapNotNull { pkg ->
            try {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                    val flags = PackageManager.GET_PERMISSIONS.toLong() or
                        PackageManager.GET_SIGNING_CERTIFICATES.toLong() or
                        PackageManager.GET_SERVICES.toLong() or
                        PackageManager.GET_RECEIVERS.toLong() or
                        PackageManager.GET_PROVIDERS.toLong()
                    pm.getPackageInfo(pkg, PackageManager.PackageInfoFlags.of(flags))
                } else if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                    @Suppress("DEPRECATION")
                    val flags = PackageManager.GET_PERMISSIONS or
                        PackageManager.GET_SIGNING_CERTIFICATES or
                        PackageManager.GET_SERVICES or
                        PackageManager.GET_RECEIVERS or
                        PackageManager.GET_PROVIDERS
                    @Suppress("DEPRECATION")
                    pm.getPackageInfo(pkg, flags)
                } else {
                    @Suppress("DEPRECATION")
                    pm.getPackageInfo(pkg, legacyFlags)
                }
            } catch (_: Exception) {
                null
            }
        }.sortedBy {
            it.applicationInfo?.loadLabel(pm)?.toString() ?: it.packageName
        }
    }

    suspend fun inspectPackage(
        packageInfo: PackageInfo,
        computeApkHash: Boolean,
        includeIcons: Boolean = true,
    ): AppAuditResult = withContext(Dispatchers.IO) {
        val pm = context.packageManager
        val appInfo = packageInfo.applicationInfo
        val packageName = packageInfo.packageName
        val appName = appInfo?.loadLabel(pm)?.toString() ?: packageName
        val isSystem = appInfo != null && (appInfo.flags and ApplicationInfo.FLAG_SYSTEM) != 0
        val isDebuggable = appInfo != null && (appInfo.flags and ApplicationInfo.FLAG_DEBUGGABLE) != 0
        val allowBackup = appInfo != null && (appInfo.flags and ApplicationInfo.FLAG_ALLOW_BACKUP) != 0
        val cleartextAllowed = appInfo != null &&
            Build.VERSION.SDK_INT >= Build.VERSION_CODES.M &&
            (appInfo.flags and ApplicationInfo.FLAG_USES_CLEARTEXT_TRAFFIC) != 0
        val targetSdk = appInfo?.targetSdkVersion ?: 0
        val isSelf = packageName == context.packageName
        val versionName = packageInfo.versionName ?: "1.0"
        val requestedPermissions = packageInfo.requestedPermissions?.toList().orEmpty()

        val installerSource = getInstallerPackage(pm, packageName)
        val isOfficialStore = isSystem ||
            isSelf ||
            installerSource == null ||
            ThreatSignatureDatabase.trustedInstallers.contains(installerSource)

        val certAudit = inspectSigningCertificate(packageInfo)
        val exportedRisks = countUnprotectedExportedComponents(packageInfo)

        val findings = mutableListOf<RiskFinding>()
        var score = 0

        // 1. Sideloaded check
        if (!isSystem && !isSelf && installerSource != null &&
            !ThreatSignatureDatabase.trustedInstallers.contains(installerSource)
        ) {
            score += 24
            findings.add(
                RiskFinding(
                    titleAr = "مثبت من مصدر خارجي",
                    detailAr = "تم التثبيت عبر ($installerSource) وليس من متجر رسمي معتمد.",
                    severity = RiskLevel.WARNING,
                    points = 24,
                )
            )
        }

        // 2. Debuggable build check (risky for third-party non-self apps)
        if (!isSystem && !isSelf && isDebuggable) {
            score += 28
            findings.add(
                RiskFinding(
                    titleAr = "تطبيق بصيغة تصحيح (Debuggable)",
                    detailAr = "التطبيقات المنشورة لا يجب أن تتيح وضع التصحيح لأنه يسهل التلاعب ببياناتها.",
                    severity = RiskLevel.CRITICAL,
                    points = 28,
                )
            )
        }

        // 2b. Debug-signed certificate check (repackaged / tampered APK indicator)
        if (!isSystem && !isSelf && certAudit.isDebugSigned) {
            score += 34
            findings.add(
                RiskFinding(
                    titleAr = "موقّع بشهادة مطورين غير رسمية (Debug Key)",
                    detailAr = "التطبيق موقّع بمفتاح اختبار (Android Debug) وهو مؤشر قوي على تطبيق معدّل أو غير أصلي.",
                    severity = RiskLevel.CRITICAL,
                    points = 34,
                )
            )
        }

        // 2c. Clone / Typosquatting app label check
        if (!isSystem && !isSelf) {
            val labelHomograph = HomographTyposquatAnalyzer.analyze(appName)
            if (labelHomograph.homographChars.isNotEmpty()) {
                score += 36
                findings.add(
                    RiskFinding(
                        titleAr = "انتحال بصري في اسم التطبيق",
                        detailAr = "اسم التطبيق يحتوي على أحرف مموهة قد تهدف لتقليد تطبيقات رسمية معروفة.",
                        severity = RiskLevel.CRITICAL,
                        points = 36,
                    )
                )
            } else {
                val lowerLabel = appName.lowercase()
                val lowerPkg = packageName.lowercase()
                val spoofedBrand = ThreatSignatureDatabase.officialBrandPackages.entries.firstOrNull { (brand, validPrefixes) ->
                    lowerLabel.contains(brand) && validPrefixes.none { lowerPkg.startsWith(it) }
                }
                if (spoofedBrand != null && !isOfficialStore) {
                    score += 42
                    findings.add(
                        RiskFinding(
                            titleAr = "احتمال تطبيق مزيف ينتحل اسم (${spoofedBrand.key})",
                            detailAr = "يحمل اسم العلامة التجارية لكن معرّف الحزمة ($packageName) لا ينتمي للمصدر الرسمي.",
                            severity = RiskLevel.CRITICAL,
                            points = 42,
                        )
                    )
                }
            }
        }

        // 2d. Exported unprotected IPC components & weak manifest flags
        if (!isSystem && !isSelf && exportedRisks > 0) {
            val pts = (exportedRisks * 6).coerceAtMost(20)
            score += pts
            findings.add(
                RiskFinding(
                    titleAr = "مكونات مكشوفة بدون حماية ($exportedRisks)",
                    detailAr = "يحتوي التطبيق على خدمات أو مزودات بيانات مُصدّرة (Exported) دون صلاحية وصول مما يعرّض بياناته للاستغلال.",
                    severity = if (exportedRisks >= 3) RiskLevel.WARNING else RiskLevel.SAFE,
                    points = pts,
                )
            )
        }

        if (!isSystem && !isSelf && cleartextAllowed) {
            score += 12
            findings.add(
                RiskFinding(
                    titleAr = "يسمح باتصال HTTP غير مشفر",
                    detailAr = "يتيح التطبيق إرسال بيانات بدون تشفير TLS مما يعرضها للاعتراض على شبكات Wi-Fi.",
                    severity = RiskLevel.WARNING,
                    points = 12,
                )
            )
        }

        if (!isSystem && !isSelf && targetSdk in 1..28) {
            score += 16
            findings.add(
                RiskFinding(
                    titleAr = "مستوى استهداف أندرويد قديم (API $targetSdk)",
                    detailAr = "التطبيق يستهدف إصداراً قديماً ويتجاوز قيود حماية التخزين والصلاحيات الحديثة.",
                    severity = RiskLevel.WARNING,
                    points = 16,
                )
            )
        }

        // 3. Individual sensitive permission rules
        val matchedRules = ThreatSignatureDatabase.sensitivePermissionRules.filter {
            requestedPermissions.contains(it.permission)
        }
        val dangerousPerms = matchedRules.map { it.permission }

        if (!isSystem && !isSelf) {
            val highWeightRules = matchedRules.filter { it.riskWeight >= 16 }
            highWeightRules.forEach { rule ->
                score += rule.riskWeight
                findings.add(
                    RiskFinding(
                        titleAr = "صلاحية حساسة: ${rule.labelAr}",
                        detailAr = rule.explanationAr,
                        severity = if (rule.riskWeight >= 25) RiskLevel.CRITICAL else RiskLevel.WARNING,
                        points = rule.riskWeight,
                    )
                )
            }
        }

        // 4. Dangerous permission combinations (Trojan / Spyware behavioral heuristics)
        val hasInternet = requestedPermissions.contains("android.permission.INTERNET")
        val hasSms = requestedPermissions.contains("android.permission.READ_SMS") ||
            requestedPermissions.contains("android.permission.RECEIVE_SMS")
        val hasAccessibility =
            requestedPermissions.contains("android.permission.BIND_ACCESSIBILITY_SERVICE")
        val hasOverlay = requestedPermissions.contains("android.permission.SYSTEM_ALERT_WINDOW")
        val hasAudio = requestedPermissions.contains("android.permission.RECORD_AUDIO")
        val hasLocation = requestedPermissions.contains("android.permission.ACCESS_FINE_LOCATION")
        val hasNotifListener = requestedPermissions.contains("android.permission.BIND_NOTIFICATION_LISTENER_SERVICE")
        val hasDeviceAdmin = requestedPermissions.contains("android.permission.BIND_DEVICE_ADMIN")
        val hasCallLog = requestedPermissions.contains("android.permission.READ_CALL_LOG")

        if (!isSystem && !isSelf) {
            if (hasSms && hasInternet) {
                score += 25
                findings.add(
                    RiskFinding(
                        titleAr = "تركيبة خطرة: رسائل نصية + إنترنت",
                        detailAr = "الجمع بين قراءة الرسائل والاتصال بالشبكة يُعد مؤشراً يحتاج لمراجعة دقيقة.",
                        severity = RiskLevel.CRITICAL,
                        points = 25,
                    )
                )
            }
            if (hasAccessibility && hasOverlay) {
                score += 30
                findings.add(
                    RiskFinding(
                        titleAr = "تركيبة خطرة: إمكانية الوصول + الظهور فوق التطبيقات",
                        detailAr = "نمط شائع في هجمات سرقة البيانات المصرفية والتحكم غير المصرح به.",
                        severity = RiskLevel.CRITICAL,
                        points = 30,
                    )
                )
            }
            if (hasNotifListener && hasInternet && !isOfficialStore) {
                score += 28
                findings.add(
                    RiskFinding(
                        titleAr = "خطر اعتراض الإشعارات ورموز التحقق",
                        detailAr = "التطبيق يطلب قراءة الإشعارات مع اتصال بالشبكة ومصدره غير رسمي.",
                        severity = RiskLevel.CRITICAL,
                        points = 28,
                    )
                )
            }
            if (hasDeviceAdmin && hasOverlay) {
                score += 30
                findings.add(
                    RiskFinding(
                        titleAr = "نمط برنامج فدية: مسؤول الجهاز + تغطية الشاشة",
                        detailAr = "هذا الجمع قد يُستغل لقفل الجهاز أو منع إزالة التطبيق.",
                        severity = RiskLevel.CRITICAL,
                        points = 30,
                    )
                )
            }
            if (hasAudio && (hasLocation || hasCallLog) && hasInternet && !isOfficialStore) {
                score += 24
                findings.add(
                    RiskFinding(
                        titleAr = "احتمال تجسس: ميكروفون + تتبع + مصدر خارجي",
                        detailAr = "يجمع التطبيق صلاحيات تتبع صوتي ومكاني أو سجل مكالمات وهو مثبت خارج المتاجر الرسمية.",
                        severity = RiskLevel.WARNING,
                        points = 24,
                    )
                )
            }
        }

        // 5. Optional real APK SHA-256 signature & embedded dropper inspection
        var shaPrefix = ""
        if (computeApkHash && appInfo?.sourceDir != null) {
            val fullHash = computeSha256OfFile(appInfo.sourceDir)
            if (fullHash != null) {
                shaPrefix = fullHash.take(16)
                val match = ThreatSignatureDatabase.knownSignatureHashes[fullHash.lowercase()]
                if (match != null) {
                    score += 80
                    findings.add(
                        RiskFinding(
                            titleAr = "تطابق بصمة تهديد معروفة",
                            detailAr = match.first,
                            severity = match.second,
                            points = 80,
                        )
                    )
                }
            }
            if (!isSystem && !isSelf) {
                val suspiciousEmbedded = findSuspiciousApkEntries(appInfo.sourceDir)
                if (suspiciousEmbedded.isNotEmpty()) {
                    score += 26
                    findings.add(
                        RiskFinding(
                            titleAr = "ملفات تنفيذية أو حزم مخفية داخل APK",
                            detailAr = "تم العثور داخل الحزمة على: ${suspiciousEmbedded.take(3).joinToString(", ")}",
                            severity = RiskLevel.WARNING,
                            points = 26,
                        )
                    )
                }
            }
        }

        val cappedScore = score.coerceIn(0, 100)
        val riskLevel = when {
            cappedScore >= 55 -> RiskLevel.CRITICAL
            cappedScore >= 22 -> RiskLevel.WARNING
            else -> RiskLevel.SAFE
        }

        val icon = if (includeIcons) {
            try {
                appInfo?.loadIcon(pm)
            } catch (_: Exception) {
                null
            }
        } else null

        AppAuditResult(
            packageName = packageName,
            appName = appName,
            versionName = versionName,
            isSystemApp = isSystem,
            isDebuggable = isDebuggable,
            installerSource = installerSource,
            isOfficialStore = isOfficialStore,
            requestedPermissions = requestedPermissions,
            dangerousPermissions = dangerousPerms,
            riskScore = cappedScore,
            riskLevel = riskLevel,
            findings = findings.sortedByDescending { it.points },
            sha256Prefix = shaPrefix,
            lastUpdateTime = packageInfo.lastUpdateTime,
            icon = icon,
            signingCertSha256Prefix = certAudit.sha256Prefix,
            isDebugSigned = certAudit.isDebugSigned,
            targetSdkVersion = targetSdk,
            exportedRiskCount = exportedRisks,
            allowBackupExposed = allowBackup,
            cleartextTrafficAllowed = cleartextAllowed,
        )
    }

    private data class CertAudit(
        val sha256Prefix: String,
        val isDebugSigned: Boolean,
    )

    private fun inspectSigningCertificate(packageInfo: PackageInfo): CertAudit {
        return try {
            val sigBytes: ByteArray? = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                val info = packageInfo.signingInfo
                val certs = if (info?.hasMultipleSigners() == true) {
                    info.apkContentsSigners
                } else {
                    info?.signingCertificateHistory
                }
                certs?.firstOrNull()?.toByteArray()
            } else {
                @Suppress("DEPRECATION")
                packageInfo.signatures?.firstOrNull()?.toByteArray()
            }
            if (sigBytes == null || sigBytes.isEmpty()) {
                return CertAudit("", false)
            }
            val shaPrefix = MessageDigest.getInstance("SHA-256")
                .digest(sigBytes)
                .joinToString("") { "%02x".format(it) }
                .take(16)
            var isDebug = false
            try {
                val cf = java.security.cert.CertificateFactory.getInstance("X.509")
                val cert = cf.generateCertificate(sigBytes.inputStream()) as? java.security.cert.X509Certificate
                val dn = cert?.issuerX500Principal?.name.orEmpty() + " " + cert?.subjectX500Principal?.name.orEmpty()
                if (dn.contains("Android Debug", ignoreCase = true) ||
                    dn.contains("CN=Android", ignoreCase = true)
                ) {
                    isDebug = true
                }
            } catch (_: Exception) {
            }
            CertAudit(shaPrefix, isDebug)
        } catch (_: Exception) {
            CertAudit("", false)
        }
    }

    private fun countUnprotectedExportedComponents(packageInfo: PackageInfo): Int {
        var count = 0
        packageInfo.services?.forEach { svc ->
            if (svc.exported && svc.permission.isNullOrBlank()) count++
        }
        packageInfo.receivers?.forEach { rcv ->
            if (rcv.exported && rcv.permission.isNullOrBlank()) count++
        }
        packageInfo.providers?.forEach { prv ->
            if (prv.exported && prv.writePermission.isNullOrBlank() && prv.readPermission.isNullOrBlank()) count++
        }
        return count
    }

    private fun getInstallerPackage(pm: PackageManager, packageName: String): String? {
        return try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                pm.getInstallSourceInfo(packageName).installingPackageName
            } else {
                @Suppress("DEPRECATION")
                pm.getInstallerPackageName(packageName)
            }
        } catch (_: Exception) {
            null
        }
    }

    private fun computeSha256OfFile(path: String): String? {
        return try {
            val file = File(path)
            if (!file.exists() || !file.canRead() || file.length() > 150L * 1024L * 1024L) {
                return null
            }
            val digest = MessageDigest.getInstance("SHA-256")
            FileInputStream(file).use { stream ->
                val buffer = ByteArray(16 * 1024)
                var read = stream.read(buffer)
                while (read > 0) {
                    digest.update(buffer, 0, read)
                    read = stream.read(buffer)
                }
            }
            digest.digest().joinToString("") { "%02x".format(it) }
        } catch (_: Exception) {
            null
        }
    }

    private fun findSuspiciousApkEntries(apkPath: String): List<String> {
        val found = mutableListOf<String>()
        try {
            java.util.zip.ZipFile(apkPath).use { zip ->
                val entries = zip.entries()
                var checked = 0
                while (entries.hasMoreElements() && checked < 600) {
                    val name = entries.nextElement().name.lowercase()
                    checked++
                    if (name.startsWith("assets/") || name.startsWith("res/raw/")) {
                        if (name.endsWith(".apk") || name.endsWith(".dex") ||
                            name.endsWith(".sh") || name.endsWith(".exe") ||
                            name.endsWith(".jar")
                        ) {
                            found.add(name.substringAfterLast("/"))
                        }
                    }
                }
            }
        } catch (_: Exception) {
        }
        return found.distinct()
    }

    /** Computes overall 0..100 device protection score from audited apps & posture. */
    fun calculateOverallScore(
        apps: List<AppAuditResult>,
        quarantinedKeys: Set<String>,
        postureWarnings: Int,
        postureCritical: Int,
    ): Int {
        val activeApps = apps.filterNot { quarantinedKeys.contains(it.packageName) }
        val criticalApps = activeApps.count { it.riskLevel == RiskLevel.CRITICAL }
        val warningApps = activeApps.count { it.riskLevel == RiskLevel.WARNING }
        val penalty = (criticalApps * 18) + (warningApps * 5) +
            (postureCritical * 14) + (postureWarnings * 6)
        return (100 - penalty).coerceIn(15, 100)
    }
}
