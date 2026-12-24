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
import com.example.security.model.ScanCompletionStatus
import com.example.security.model.ScanConfidence
import com.example.security.rules.RuleMatchType
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.withContext
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.FileInputStream
import java.security.MessageDigest
import java.util.zip.ZipFile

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
        val mainActivitiesByPkg = resolved.groupBy(
            keySelector = { it.activityInfo?.packageName.orEmpty() },
            valueTransform = { it.activityInfo?.name.orEmpty() },
        )

        @Suppress("DEPRECATION")
        val legacyFlags = PackageManager.GET_PERMISSIONS or
            PackageManager.GET_ACTIVITIES or
            PackageManager.GET_SERVICES or
            PackageManager.GET_RECEIVERS or
            PackageManager.GET_PROVIDERS or
            PackageManager.GET_SIGNATURES
        pkgNames.mapNotNull { pkg ->
            currentCoroutineContext().ensureActive()
            try {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                    val flags = PackageManager.GET_PERMISSIONS.toLong() or
                        PackageManager.GET_SIGNING_CERTIFICATES.toLong() or
                        PackageManager.GET_ACTIVITIES.toLong() or
                        PackageManager.GET_SERVICES.toLong() or
                        PackageManager.GET_RECEIVERS.toLong() or
                        PackageManager.GET_PROVIDERS.toLong()
                    pm.getPackageInfo(pkg, PackageManager.PackageInfoFlags.of(flags))
                } else if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                    @Suppress("DEPRECATION")
                    val flags = PackageManager.GET_PERMISSIONS or
                        PackageManager.GET_SIGNING_CERTIFICATES or
                        PackageManager.GET_ACTIVITIES or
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
        }.also {
            lastMainActivitiesByPkg = mainActivitiesByPkg
        }
    }

    @Volatile
    private var lastMainActivitiesByPkg: Map<String, List<String>> = emptyMap()

    suspend fun inspectPackage(
        packageInfo: PackageInfo,
        computeApkHash: Boolean,
        includeIcons: Boolean = true,
    ): AppAuditResult = withContext(Dispatchers.IO) {
        currentCoroutineContext().ensureActive()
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
        val minSdk = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) appInfo?.minSdkVersion ?: 0 else 0
        val versionCode = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            packageInfo.longVersionCode
        } else {
            @Suppress("DEPRECATION")
            packageInfo.versionCode.toLong()
        }
        val isSelf = packageName == context.packageName
        val versionName = packageInfo.versionName ?: "1.0"
        val requestedPermissions = packageInfo.requestedPermissions?.toList().orEmpty()

        val installerSource = getInstallerPackage(pm, packageName)
        // A null installer is common on OEM images, restored apps and some
        // Android versions. It is unknown provenance, not proof of an official
        // store and not proof of sideloading. Keep it neutral for heuristics.
        val isOfficialStore = isSystem ||
            isSelf ||
            ThreatSignatureDatabase.trustedInstallers.contains(installerSource)
        val hasKnownExternalInstaller = installerSource != null &&
            !ThreatSignatureDatabase.trustedInstallers.contains(installerSource)

        val certAudit = inspectSigningCertificate(packageInfo)
        val exportedRisks = countUnprotectedExportedComponents(
            packageInfo = packageInfo,
            mainLauncherActivities = lastMainActivitiesByPkg[packageName].orEmpty().toSet(),
        )

        val configRules = ThreatSignatureDatabase.rulesFor(RuleMatchType.MANIFEST_CONFIG)
            .associateBy { it.pattern }
        val findings = mutableListOf<RiskFinding>()
        var score = 0
        var strongMalwareIndicators = 0
        var hasExactSignatureMatch = false

        // 1. Sideloaded check (Warning/Risk factor, not conclusive malware by itself)
        if (!isSystem && !isSelf && hasKnownExternalInstaller) {
            findings.add(
                RiskFinding(
                    titleAr = "مثبت من مصدر خارجي",
                    titleEn = "Sideloaded / non-store installer",
                    detailAr = "تم التثبيت عبر ($installerSource) وليس من متجر رسمي معتمد.",
                    detailEn = "Installed via ($installerSource) rather than a known official store.",
                    severity = RiskLevel.WARNING,
                    points = 0,
                    confidence = ScanConfidence.WARNING,
                    remediationAr = "تحقق من موثوقية مصدر التثبيت وتطابق شهادة التوقيع.",
                )
            )
        }

        // 2. Debuggable build check
        if (!isSystem && !isSelf && isDebuggable) {
            val cfgRule = configRules["flag_debuggable"]
            val pts = (cfgRule?.points ?: 28).coerceAtMost(10)
            score += pts
            findings.add(
                RiskFinding(
                    titleAr = cfgRule?.titleAr ?: "تطبيق بصيغة تصحيح (Debuggable)",
                    titleEn = cfgRule?.titleEn ?: "Debuggable release build",
                    detailAr = "التطبيقات المنشورة لا يجب أن تتيح وضع التصحيح لأنه يسهل التلاعب ببياناتها.",
                    severity = RiskLevel.WARNING,
                    points = pts,
                    ruleId = cfgRule?.id,
                    categoryId = cfgRule?.category?.id,
                    confidence = ScanConfidence.WARNING,
                )
            )
        }

        // 2b. Debug-signed certificate check
        if (!isSystem && !isSelf && certAudit.isDebugSigned) {
            val cfgRule = configRules["debug_signing_cert"]
            val pts = (cfgRule?.points ?: 34).coerceAtMost(18)
            score += pts
            findings.add(
                RiskFinding(
                    titleAr = cfgRule?.titleAr ?: "موقّع بشهادة مطورين غير رسمية (Debug Key)",
                    titleEn = cfgRule?.titleEn ?: "Signed with Android Debug certificate",
                    detailAr = "التطبيق موقّع بمفتاح اختبار (Android Debug) وهو مؤشر على نسخة تطويرية أو معاد تجميعها.",
                    severity = RiskLevel.WARNING,
                    points = pts,
                    ruleId = cfgRule?.id,
                    categoryId = cfgRule?.category?.id,
                    confidence = ScanConfidence.SUSPICIOUS,
                )
            )
        }

        // 2b-bis. Signing certificate rotation / multi-signer check
        if (!isSystem && !isSelf && certAudit.hasCertRotation) {
            score += 10
            findings.add(
                RiskFinding(
                    titleAr = "تدوير شهادة التوقيع أو تعدد الموقّعين",
                    titleEn = "Certificate rotation or multiple signers",
                    detailAr = "يحمل التطبيق أكثر من شهادة في سلسلة التوقيع؛ قد يكون تحديثاً مشروعاً أو يستحق مراجعة المصدر.",
                    severity = RiskLevel.WARNING,
                    points = 10,
                    confidence = ScanConfidence.WARNING,
                )
            )
        }

        // 2c. Clone / Typosquatting app label check
        if (!isSystem && !isSelf) {
            val labelHomograph = HomographTyposquatAnalyzer.analyze(appName)
            if (labelHomograph.homographChars.isNotEmpty()) {
                score += 36
                strongMalwareIndicators++
                findings.add(
                    RiskFinding(
                        titleAr = "انتحال بصري في اسم التطبيق",
                        titleEn = "Visual homograph in app name",
                        detailAr = "اسم التطبيق يحتوي على أحرف مموهة قد تهدف لتقليد تطبيقات رسمية معروفة.",
                        severity = RiskLevel.CRITICAL,
                        points = 36,
                        confidence = ScanConfidence.SUSPICIOUS,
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
                    strongMalwareIndicators++
                    findings.add(
                        RiskFinding(
                            titleAr = "احتمال تطبيق مزيف ينتحل اسم (${spoofedBrand.key})",
                            titleEn = "Potential brand impersonation (${spoofedBrand.key})",
                            detailAr = "يحمل اسم العلامة التجارية لكن معرّف الحزمة ($packageName) لا ينتمي للمصدر الرسمي.",
                            severity = RiskLevel.CRITICAL,
                            points = 42,
                            confidence = ScanConfidence.SUSPICIOUS,
                        )
                    )
                }
            }
        }

        // 2d. Exported unprotected IPC components & weak manifest flags
        if (!isSystem && !isSelf && exportedRisks > 0) {
            val cfgRule = configRules["unprotected_exported_ipc"]
            val pts = (exportedRisks * 6).coerceAtMost(20)
            score += pts
            findings.add(
                RiskFinding(
                    titleAr = "مكونات مكشوفة بدون حماية ($exportedRisks)",
                    titleEn = "Unprotected exported components ($exportedRisks)",
                    detailAr = "يحتوي التطبيق على أنشطة غير رئيسية أو خدمات أو مزودات مُصدّرة (Exported) دون صلاحية وصول.",
                    severity = RiskLevel.WARNING,
                    points = pts,
                    ruleId = cfgRule?.id,
                    categoryId = cfgRule?.category?.id,
                    confidence = ScanConfidence.WARNING,
                )
            )
        }

        if (!isSystem && !isSelf && cleartextAllowed) {
            val cfgRule = configRules["flag_cleartext_traffic"]
            val pts = cfgRule?.points ?: 12
            score += pts
            findings.add(
                RiskFinding(
                    titleAr = cfgRule?.titleAr ?: "يسمح باتصال HTTP غير مشفر",
                    titleEn = cfgRule?.titleEn ?: "Cleartext HTTP traffic allowed",
                    detailAr = "يتيح التطبيق إرسال بيانات بدون تشفير TLS مما يعرضها للاعتراض على الشبكات العامة.",
                    severity = RiskLevel.WARNING,
                    points = pts,
                    ruleId = cfgRule?.id,
                    categoryId = cfgRule?.category?.id,
                    confidence = ScanConfidence.WARNING,
                )
            )
        }

        if (!isSystem && !isSelf && targetSdk in 1..28) {
            score += 16
            findings.add(
                RiskFinding(
                    titleAr = "مستوى استهداف أندرويد قديم (API $targetSdk)",
                    titleEn = "Legacy targetSdkVersion (API $targetSdk)",
                    detailAr = "التطبيق يستهدف إصداراً قديماً وقد يتجاوز بعض قيود الصلاحيات والتخزين الحديثة.",
                    severity = RiskLevel.WARNING,
                    points = 16,
                    confidence = ScanConfidence.WARNING,
                )
            )
        }

        // 3. Individual sensitive permission rules (multi-indicator: never escalates to DETECTED alone)
        val matchedRules = ThreatSignatureDatabase.sensitivePermissionRules.filter {
            requestedPermissions.contains(it.permission)
        }
        val dangerousPerms = matchedRules.map { it.permission }

        if (!isSystem && !isSelf) {
            val highWeightRules = matchedRules.filter { it.riskWeight >= 16 }
            // Camera, microphone, contacts and location are normal for many
            // store apps. They must remain evidence, but cannot turn a quick
            // scan into WARNING by themselves. Combinations below carry the
            // stronger behavioural signal.
            var permissionPoints = 0
            highWeightRules.forEach { rule ->
                val rawPoints = if (isOfficialStore) (rule.riskWeight * 0.35).toInt() else (rule.riskWeight * 0.5).toInt()
                val weightedPts = rawPoints.coerceIn(1, 5)
                permissionPoints += weightedPts
                findings.add(
                    RiskFinding(
                        titleAr = "صلاحية حساسة: ${rule.labelAr}",
                        titleEn = "Sensitive permission: ${rule.labelEn}",
                        detailAr = rule.explanationAr,
                        detailEn = rule.explanationEn,
                        severity = RiskLevel.WARNING,
                        points = weightedPts,
                        ruleId = rule.ruleId.ifBlank { null },
                        confidence = ScanConfidence.WARNING,
                        remediationAr = rule.remediationAr,
                        falsePositiveRisk = "HIGH",
                    )
                )
            }
            score += permissionPoints.coerceAtMost(12)
        }

        // 4. Dangerous permission combinations (Multi-indicator behavioral heuristics)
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
                score += 24
                if (hasKnownExternalInstaller) strongMalwareIndicators++
                findings.add(
                    RiskFinding(
                        titleAr = "تركيبة صلاحيات تستدعي المراجعة: رسائل نصية + إنترنت",
                        detailAr = "الجمع بين قراءة الرسائل والاتصال بالشبكة يُعد مؤشراً يحتاج لمراجعة غرض التطبيق.",
                        severity = RiskLevel.WARNING,
                        points = 24,
                        confidence = if (hasKnownExternalInstaller) ScanConfidence.SUSPICIOUS else ScanConfidence.WARNING,
                    )
                )
            }
            if (hasAccessibility && hasOverlay) {
                score += 28
                if (hasKnownExternalInstaller) strongMalwareIndicators++
                findings.add(
                    RiskFinding(
                        titleAr = "تركيبة صلاحيات حساسة: إمكانية الوصول + الظهور فوق التطبيقات",
                        detailAr = "تركيبة قد تُستغل في هجمات النقر أو قراءة الشاشة إذا لم تكن من تطبيق موثوق.",
                        severity = RiskLevel.WARNING,
                        points = 28,
                        confidence = if (hasKnownExternalInstaller) ScanConfidence.SUSPICIOUS else ScanConfidence.WARNING,
                    )
                )
            }
            if (hasNotifListener && hasInternet && hasKnownExternalInstaller) {
                score += 28
                strongMalwareIndicators++
                findings.add(
                    RiskFinding(
                        titleAr = "خطر اعتراض الإشعارات ورموز التحقق",
                        detailAr = "التطبيق يطلب قراءة الإشعارات مع اتصال بالشبكة ومصدره غير رسمي.",
                        severity = RiskLevel.WARNING,
                        points = 28,
                        confidence = ScanConfidence.SUSPICIOUS,
                    )
                )
            }
            if (hasDeviceAdmin && hasOverlay) {
                score += 28
                if (hasKnownExternalInstaller) strongMalwareIndicators++
                findings.add(
                    RiskFinding(
                        titleAr = "تركيبة صلاحيات قفل الشاشة: مسؤول الجهاز + تغطية الشاشة",
                        detailAr = "هذا الجمع يحتاج مراجعة فورية عند ظهوره خارج تطبيقات إدارة الأجهزة المؤسسية.",
                        severity = RiskLevel.WARNING,
                        points = 28,
                        confidence = if (hasKnownExternalInstaller) ScanConfidence.SUSPICIOUS else ScanConfidence.WARNING,
                    )
                )
            }
            if (hasAudio && (hasLocation || hasCallLog) && hasInternet && hasKnownExternalInstaller) {
                score += 24
                strongMalwareIndicators++
                findings.add(
                    RiskFinding(
                        titleAr = "مؤشر تجسس محتمل: ميكروفون + تتبع + مصدر خارجي",
                        detailAr = "يجمع التطبيق صلاحيات تتبع صوتي ومكاني أو سجل مكالمات وهو مثبت خارج المتاجر الرسمية.",
                        severity = RiskLevel.WARNING,
                        points = 24,
                        confidence = ScanConfidence.SUSPICIOUS,
                    )
                )
            }
        }

        // 5. Optional real APK SHA-256 signature & deep DEX / embedded dropper inspection
        var shaPrefix = ""
        var nativeLibCount = 0
        var completion = if (computeApkHash) ScanCompletionStatus.COMPLETE else ScanCompletionStatus.PARTIAL
        if (computeApkHash && appInfo?.sourceDir != null) {
            val apkFile = File(appInfo.sourceDir)
            if (!apkFile.canRead() || apkFile.length() > MAX_APK_HASH_BYTES) {
                completion = ScanCompletionStatus.PARTIAL
            } else {
                val fullHash = computeSha256OfFile(appInfo.sourceDir)
                if (fullHash != null) {
                    shaPrefix = fullHash.take(16)
                    val matchedRule = ThreatSignatureDatabase.findSha256Rule(fullHash)
                    if (matchedRule != null) {
                        score += 85
                        hasExactSignatureMatch = true
                        strongMalwareIndicators += 2
                        findings.add(
                            RiskFinding(
                                titleAr = "تطابق بصمة تهديد معروفة",
                                titleEn = matchedRule.titleEn,
                                detailAr = matchedRule.titleAr,
                                detailEn = matchedRule.detailEn,
                                severity = matchedRule.severity,
                                points = 85,
                                ruleId = matchedRule.id,
                                categoryId = matchedRule.category.id,
                                confidence = ScanConfidence.DETECTED,
                                remediationAr = matchedRule.remediationAr,
                            )
                        )
                    }
                } else {
                    completion = ScanCompletionStatus.PARTIAL
                }

                val apkDeepAudit = inspectApkArchiveStructure(appInfo.sourceDir, inspectDex = !isSystem && !isSelf)
                nativeLibCount = apkDeepAudit.nativeLibCount
                if (!apkDeepAudit.completed) {
                    completion = ScanCompletionStatus.PARTIAL
                }
                if (!isSystem && !isSelf && apkDeepAudit.embeddedDroppers.isNotEmpty()) {
                    score += 28
                    strongMalwareIndicators++
                    findings.add(
                        RiskFinding(
                            titleAr = "ملفات تنفيذية أو حزم مخفية داخل APK",
                            detailAr = "تم العثور داخل الحزمة على: ${apkDeepAudit.embeddedDroppers.take(4).joinToString(", ")}",
                            severity = RiskLevel.CRITICAL,
                            points = 28,
                            confidence = ScanConfidence.SUSPICIOUS,
                        )
                    )
                }
                if (!isSystem && !isSelf && apkDeepAudit.dexIndicators.isNotEmpty()) {
                    apkDeepAudit.dexIndicators.forEach { f ->
                        score += f.points
                        if (f.severity == RiskLevel.CRITICAL) strongMalwareIndicators++
                        findings.add(f)
                    }
                }
            }
        }

        val cappedScore = score.coerceIn(0, 100)
        // A permission, old target SDK, debug build, cleartext or exported component is
        // review evidence only. Keep it out of the user-facing warning bucket unless the
        // scan also shows an explicit collection pattern (SMS/notifications/audio + network).
        val privacyCollectionSignal = !isSystem && !isSelf && (
            (hasSms && hasInternet) ||
                (hasNotifListener && hasInternet) ||
                (hasAudio && (hasLocation || hasCallLog) && hasInternet)
            )
        val riskLevel = when {
            hasExactSignatureMatch -> RiskLevel.CRITICAL
            strongMalwareIndicators >= 2 && cappedScore >= 55 -> RiskLevel.CRITICAL
            privacyCollectionSignal && cappedScore >= 22 -> RiskLevel.WARNING
            else -> RiskLevel.SAFE
        }

        val confidence = when {
            hasExactSignatureMatch -> ScanConfidence.DETECTED
            strongMalwareIndicators >= 2 && riskLevel == RiskLevel.CRITICAL -> ScanConfidence.SUSPICIOUS
            riskLevel == RiskLevel.CRITICAL -> ScanConfidence.SUSPICIOUS
            riskLevel == RiskLevel.WARNING -> ScanConfidence.WARNING
            else -> ScanConfidence.NO_KNOWN_THREAT
        }

        val scopeNote = buildString {
            append(
                if (computeApkHash) {
                    "شمل الفحص: الأذونات، الشهادة، المكوّنات المكشوفة، وبصمة SHA-256 + DEX"
                } else {
                    "فحص سريع للأذونات والشهادة ومصدر التثبيت (دون تحليل DEX/SHA-256 الكامل)"
                }
            )
            if (nativeLibCount > 0) append(" • $nativeLibCount مكتبة .so أصلية")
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
            findings = findings.distinctBy { it.titleAr }.sortedByDescending { it.points },
            sha256Prefix = shaPrefix,
            lastUpdateTime = packageInfo.lastUpdateTime,
            icon = icon,
            signingCertSha256Prefix = certAudit.sha256Prefix,
            isDebugSigned = certAudit.isDebugSigned,
            targetSdkVersion = targetSdk,
            exportedRiskCount = exportedRisks,
            allowBackupExposed = allowBackup,
            cleartextTrafficAllowed = cleartextAllowed,
            versionCode = versionCode,
            minSdkVersion = minSdk,
            hasCertificateRotation = certAudit.hasCertRotation,
            nativeLibCount = nativeLibCount,
            confidence = confidence,
            completionStatus = completion,
            scanScopeNoteAr = scopeNote,
        )
    }

    private data class CertAudit(
        val sha256Prefix: String,
        val isDebugSigned: Boolean,
        val hasCertRotation: Boolean,
    )

    private fun inspectSigningCertificate(packageInfo: PackageInfo): CertAudit {
        return try {
            var hasCertRotation = false
            val sigBytes: ByteArray? = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                val info = packageInfo.signingInfo
                val history = info?.signingCertificateHistory
                val multiple = info?.hasMultipleSigners() == true
                if (multiple || (history != null && history.size > 1)) {
                    hasCertRotation = true
                }
                val certs = if (multiple) info?.apkContentsSigners else history
                certs?.firstOrNull()?.toByteArray()
            } else {
                @Suppress("DEPRECATION")
                val sigs = packageInfo.signatures
                if (sigs != null && sigs.size > 1) hasCertRotation = true
                sigs?.firstOrNull()?.toByteArray()
            }
            if (sigBytes == null || sigBytes.isEmpty()) {
                return CertAudit("", false, hasCertRotation)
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
            CertAudit(shaPrefix, isDebug, hasCertRotation)
        } catch (_: Exception) {
            CertAudit("", false, false)
        }
    }

    private fun countUnprotectedExportedComponents(
        packageInfo: PackageInfo,
        mainLauncherActivities: Set<String>,
    ): Int {
        var count = 0
        packageInfo.activities?.forEach { act ->
            if (act.exported && act.permission.isNullOrBlank() && !mainLauncherActivities.contains(act.name)) {
                count++
            }
        }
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

    private suspend fun computeSha256OfFile(path: String): String? {
        return try {
            val file = File(path)
            if (!file.exists() || !file.canRead() || file.length() > MAX_APK_HASH_BYTES) {
                return null
            }
            val digest = MessageDigest.getInstance("SHA-256")
            FileInputStream(file).use { stream ->
                val buffer = ByteArray(16 * 1024)
                var read = stream.read(buffer)
                while (read > 0) {
                    currentCoroutineContext().ensureActive()
                    digest.update(buffer, 0, read)
                    read = stream.read(buffer)
                }
            }
            digest.digest().joinToString("") { "%02x".format(it) }
        } catch (_: Exception) {
            null
        }
    }

    private data class ApkStructureAudit(
        val embeddedDroppers: List<String>,
        val dexIndicators: List<RiskFinding>,
        val nativeLibCount: Int,
        val completed: Boolean,
    )

    private suspend fun inspectApkArchiveStructure(
        apkPath: String,
        inspectDex: Boolean,
    ): ApkStructureAudit {
        val foundDroppers = mutableListOf<String>()
        val dexFindings = mutableListOf<RiskFinding>()
        val seenRuleIds = HashSet<String>()
        var nativeLibs = 0
        var completed = true
        val dexRules = ThreatSignatureDatabase.rulesFor(RuleMatchType.APK_BINARY_INDICATOR)
            .filter {
                it.pattern.equals("inmemorydexclassloader", ignoreCase = true) ||
                    it.pattern.equals("dexclassloader", ignoreCase = true) ||
                    it.pattern.equals("stratum+tcp://", ignoreCase = true) ||
                    it.pattern.equals("setcomponentenabledsetting", ignoreCase = true) ||
                    it.pattern.equals("/system/xbin/su", ignoreCase = true)
            }

        try {
            ZipFile(apkPath).use { zip ->
                val entries = zip.entries()
                var checked = 0
                var dexInspectedCount = 0
                while (entries.hasMoreElements() && checked < 1000) {
                    currentCoroutineContext().ensureActive()
                    val entry = entries.nextElement()
                    val name = entry.name.lowercase()
                    checked++
                    if (name.startsWith("lib/") && name.endsWith(".so")) {
                        nativeLibs++
                    }
                    if (name.startsWith("assets/") || name.startsWith("res/raw/")) {
                        if (name.endsWith(".apk") || name.endsWith(".dex") ||
                            name.endsWith(".sh") || name.endsWith(".exe") ||
                            name.endsWith(".jar")
                        ) {
                            foundDroppers.add(name.substringAfterLast("/"))
                        }
                    }
                    if (inspectDex && dexInspectedCount < 2 &&
                        name.startsWith("classes") && name.endsWith(".dex")
                    ) {
                        dexInspectedCount++
                        val text = zip.getInputStream(entry).use { ins ->
                            val out = ByteArrayOutputStream(64 * 1024)
                            val buf = ByteArray(8 * 1024)
                            var total = 0
                            while (total < MAX_DEX_BYTES) {
                                val n = ins.read(buf, 0, minOf(buf.size, MAX_DEX_BYTES - total))
                                if (n <= 0) break
                                out.write(buf, 0, n)
                                total += n
                            }
                            String(out.toByteArray(), Charsets.ISO_8859_1).lowercase()
                        }
                        dexRules.forEach { rule ->
                            if (text.contains(rule.pattern.lowercase()) && seenRuleIds.add(rule.id)) {
                                val pts = if (rule.severity == RiskLevel.CRITICAL) 26 else 14
                                dexFindings.add(
                                    RiskFinding(
                                        titleAr = rule.titleAr,
                                        titleEn = rule.titleEn,
                                        detailAr = "${rule.detailAr} (داخل $name)",
                                        detailEn = "${rule.detailEn} ($name)",
                                        severity = rule.severity,
                                        points = pts,
                                        ruleId = rule.id,
                                        categoryId = rule.category.id,
                                        confidence = if (rule.severity == RiskLevel.CRITICAL) ScanConfidence.SUSPICIOUS else ScanConfidence.WARNING,
                                        remediationAr = rule.remediationAr,
                                    )
                                )
                            }
                        }
                    }
                }
                if (entries.hasMoreElements()) {
                    completed = false
                }
            }
        } catch (_: Exception) {
            completed = false
        }
        return ApkStructureAudit(
            embeddedDroppers = foundDroppers.distinct(),
            dexIndicators = dexFindings,
            nativeLibCount = nativeLibs,
            completed = completed,
        )
    }

    /**
     * Computes honest 0..100 device posture/protection indicator.
     * Never returns 90+ when un-scanned, empty, partial, or rules outdated.
     */
    fun calculateOverallScore(
        apps: List<AppAuditResult>,
        quarantinedKeys: Set<String>,
        postureWarnings: Int,
        postureCritical: Int,
        lastScanMillis: Long = System.currentTimeMillis(),
        wasPartialScan: Boolean = false,
        rulesOutdated: Boolean = false,
    ): Int {
        if (lastScanMillis <= 0L || apps.isEmpty()) {
            val baseUnscanned = 70 - (postureCritical * 12) - (postureWarnings * 5)
            return baseUnscanned.coerceIn(15, 72)
        }
        val activeApps = apps.filterNot { quarantinedKeys.contains(it.packageName) }
        val criticalApps = activeApps.count { it.riskLevel == RiskLevel.CRITICAL }
        val warningApps = activeApps.count { it.riskLevel == RiskLevel.WARNING }
        val rulesPenalty = if (rulesOutdated) 8 else 0
        val penalty = (criticalApps * 18) + (warningApps * 5) +
            (postureCritical * 14) + (postureWarnings * 6) + rulesPenalty
        val raw = (100 - penalty).coerceIn(15, 100)
        return when {
            wasPartialScan && rulesOutdated -> minOf(raw, 84)
            wasPartialScan -> minOf(raw, 88)
            rulesOutdated -> minOf(raw, 89)
            else -> raw
        }
    }

    companion object {
        private const val MAX_APK_HASH_BYTES = 150L * 1024L * 1024L
        private const val MAX_DEX_BYTES = 1536 * 1024
    }
}
