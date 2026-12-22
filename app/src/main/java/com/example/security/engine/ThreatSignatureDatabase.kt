package com.example.security.engine

import com.example.security.model.RiskLevel
import com.example.security.rules.FalsePositiveRisk
import com.example.security.rules.RuleBundle
import com.example.security.rules.RuleCategory
import com.example.security.rules.RuleConfidence
import com.example.security.rules.RuleMatchType
import com.example.security.rules.SignedRuleRepository
import com.example.security.rules.ThreatRule
import java.security.MessageDigest

/**
 * Dynamic, signed-bundle-backed local threat signature & heuristic rule engine.
 * Never depends on remote cloud services to scan; rules come from [activeBundle]
 * which initializes from the verified bundled asset and swaps atomically on update.
 */
object ThreatSignatureDatabase {

    /** Standard EICAR anti-malware test file string (harmless industry verification standard). */
    const val EICAR_TEST_STRING =
        "X5O!P%@AP[4\\PZX54(P^)7CC)7}\$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!\$H+H*"

    @Volatile
    private var activeBundle: RuleBundle = buildInitialBundle()

    val DB_VERSION: String
        get() = activeBundle.versionName

    val LAST_UPDATED_LABEL: String
        get() = activeBundle.createdAtIso.substringBefore("T").ifBlank { "2026-12-22" }

    fun currentBundle(): RuleBundle = activeBundle

    fun defaultFallbackBundle(): RuleBundle = buildInitialBundle()

    @Synchronized
    fun updateActiveBundle(bundle: RuleBundle) {
        activeBundle = bundle
    }

    fun rulesFor(matchType: RuleMatchType): List<ThreatRule> =
        activeBundle.rules.filter { it.matchType == matchType }

    fun findSha256Rule(sha256Lower: String): ThreatRule? =
        activeBundle.rules.firstOrNull {
            it.matchType == RuleMatchType.SHA256 && it.pattern.equals(sha256Lower, ignoreCase = true)
        }

    fun totalRulesCount(): Int = activeBundle.rules.size

    // ---- Backward-compatible dynamic adapters reading strictly from activeBundle ----

    val knownSignatureHashes: Map<String, Pair<String, RiskLevel>>
        get() = rulesFor(RuleMatchType.SHA256).associate { rule ->
            rule.pattern.lowercase() to (rule.titleAr to rule.severity)
        }

    data class MalwareCategory(
        val id: String,
        val nameAr: String,
        val nameEn: String,
        val descriptionAr: String,
        val rulesCount: Int,
    )

    val malwareCategories: List<MalwareCategory>
        get() = RuleCategory.entries.map { cat ->
            MalwareCategory(
                id = cat.id,
                nameAr = cat.nameAr,
                nameEn = cat.nameEn,
                descriptionAr = cat.descriptionAr,
                rulesCount = activeBundle.rules.count { it.category == cat },
            )
        }.filter { it.rulesCount > 0 }

    val ransomwareFileExtensions: Set<String>
        get() = rulesFor(RuleMatchType.EXTENSION).mapTo(LinkedHashSet()) { it.pattern.lowercase() }

    val ransomwareNoteFilenames: List<String>
        get() = rulesFor(RuleMatchType.FILENAME_CONTAINS).map { it.pattern.lowercase() }

    val suspiciousScriptPatterns: List<Pair<String, String>>
        get() = rulesFor(RuleMatchType.CONTENT_ASCII).map { it.pattern.lowercase() to it.titleAr }

    val trustedInstallers: Set<String>
        get() = activeBundle.trustedInstallers

    data class PermissionRule(
        val permission: String,
        val labelAr: String,
        val riskWeight: Int,
        val explanationAr: String,
        val ruleId: String = "",
        val labelEn: String = "",
        val explanationEn: String = "",
        val remediationAr: String = "",
        val confidence: RuleConfidence = RuleConfidence.WARNING,
    )

    val sensitivePermissionRules: List<PermissionRule>
        get() = rulesFor(RuleMatchType.SENSITIVE_PERMISSION).map { r ->
            PermissionRule(
                permission = r.pattern,
                labelAr = r.titleAr,
                riskWeight = r.points,
                explanationAr = r.detailAr,
                ruleId = r.id,
                labelEn = r.titleEn,
                explanationEn = r.detailEn,
                remediationAr = r.remediationAr,
                confidence = r.confidence,
            )
        }

    val suspiciousTlds: Set<String>
        get() = rulesFor(RuleMatchType.SUSPICIOUS_TLD).mapTo(LinkedHashSet()) { it.pattern.lowercase() }

    val phishingKeywords: List<String>
        get() = rulesFor(RuleMatchType.PHISHING_KEYWORD).map { it.pattern.lowercase() }

    val impersonationBrands: List<String>
        get() = rulesFor(RuleMatchType.IMPER_BRAND).map { it.pattern.lowercase() }

    val officialBrandPackages: Map<String, List<String>>
        get() = activeBundle.officialBrandPackages

    val apkBinaryIndicators: List<Triple<String, String, RiskLevel>>
        get() = rulesFor(RuleMatchType.APK_BINARY_INDICATOR).map {
            Triple(it.pattern.lowercase(), it.titleAr, it.severity)
        }

    val mediaExploitIndicators: List<Triple<String, String, RiskLevel>>
        get() = rulesFor(RuleMatchType.MEDIA_EXPLOIT).map {
            Triple(it.pattern.lowercase(), it.titleAr, it.severity)
        }

    val pdfExploitIndicators: List<Triple<String, String, RiskLevel>>
        get() = rulesFor(RuleMatchType.PDF_EXPLOIT).map {
            Triple(it.pattern.lowercase(), it.titleAr, it.severity)
        }

    val ooxmlExploitEntries: List<String>
        get() = rulesFor(RuleMatchType.OOXML_ENTRY).map { it.pattern.lowercase() }

    private fun buildInitialBundle(): RuleBundle {
        val rules = buildList {
            // 1. Real industry test & indicator SHA-256 signatures (MALWARE)
            add(
                rule(
                    id = "mal-sha-eicar-std",
                    category = RuleCategory.MALWARE,
                    matchType = RuleMatchType.SHA256,
                    pattern = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f",
                    confidence = RuleConfidence.DETECTED,
                    severity = RiskLevel.CRITICAL,
                    fp = FalsePositiveRisk.LOW,
                    points = 100,
                    titleAr = "EICAR-Standard-Test-File (ملف اختبار قياسي لمكافحة الفيروسات)",
                    titleEn = "EICAR-Standard-Test-File (Industry AV Verification)",
                    detailAr = "تطابق تام لبصمة SHA-256 مع توقيع الاختبار القياسي EICAR.",
                    detailEn = "Exact SHA-256 match for the standard harmless EICAR test signature.",
                    remediationAr = "احذف ملف الاختبار أو أزله من الحجر بعد انتهاء التحقق.",
                    remediationEn = "Delete or purge the test file after engine verification.",
                )
            )
            add(
                rule(
                    id = "mal-sha-eicar-lf",
                    category = RuleCategory.MALWARE,
                    matchType = RuleMatchType.SHA256,
                    pattern = "131f95c51cc819465fa1797f6ccacf9d494aaaff46fa3eac73ae63ffbdfd8267",
                    confidence = RuleConfidence.DETECTED,
                    severity = RiskLevel.CRITICAL,
                    fp = FalsePositiveRisk.LOW,
                    points = 100,
                    titleAr = "EICAR-Standard-Test-File (ملف اختبار قياسي - LF)",
                    titleEn = "EICAR-Standard-Test-File (LF variant)",
                    detailAr = "تطابق لبصمة SHA-256 الخاصة بنسخة اختبار EICAR ذات سطر LF.",
                    detailEn = "Exact SHA-256 match for LF-terminated EICAR test file.",
                    remediationAr = "احذف ملف الاختبار بعد التحقق.",
                    remediationEn = "Remove test file after verification.",
                )
            )
            add(
                rule(
                    id = "mal-sha-eicar-crlf",
                    category = RuleCategory.MALWARE,
                    matchType = RuleMatchType.SHA256,
                    pattern = "a0c04cf6645cf8984c66be2d414b1412be4498a6f5959ef949b76df5e69f4018",
                    confidence = RuleConfidence.DETECTED,
                    severity = RiskLevel.CRITICAL,
                    fp = FalsePositiveRisk.LOW,
                    points = 100,
                    titleAr = "EICAR-Standard-Test-File (ملف اختبار قياسي - CRLF)",
                    titleEn = "EICAR-Standard-Test-File (CRLF variant)",
                    detailAr = "تطابق لبصمة SHA-256 الخاصة بنسخة اختبار EICAR ذات سطر CRLF.",
                    detailEn = "Exact SHA-256 match for CRLF-terminated EICAR test file.",
                    remediationAr = "احذف ملف الاختبار بعد التحقق.",
                    remediationEn = "Remove test file after verification.",
                )
            )

            // 2. Ransomware Extensions (22 rules - RANSOMWARE)
            val ransomExts = listOf(
                ".locked", ".encrypted", ".crypto", ".crypt", ".wcry", ".wncry",
                ".locky", ".cerber", ".ryuk", ".djvu", ".wannacry", ".zepto",
                ".osiris", ".thor", ".aesir", ".dharma", ".phobos", ".stop",
                ".makop", ".hive", ".blackcat", ".akira", ".lockbit", ".conti",
            )
            ransomExts.forEachIndexed { idx, ext ->
                add(
                    rule(
                        id = "ransom-ext-${idx + 1}",
                        category = RuleCategory.RANSOMWARE,
                        matchType = RuleMatchType.EXTENSION,
                        pattern = ext,
                        confidence = RuleConfidence.DETECTED,
                        severity = RiskLevel.CRITICAL,
                        fp = FalsePositiveRisk.LOW,
                        points = 90,
                        titleAr = "امتداد مرتبط ببرامج الفدية ($ext)",
                        titleEn = "Ransomware encryption extension ($ext)",
                        detailAr = "امتداد شائع لملفات تم تشفيرها عبر عائلات برامج الفدية.",
                        detailEn = "File extension commonly appended by known ransomware families.",
                        remediationAr = "لا تشغّل ملفات مريبة بهذا الامتداد وعزل المجلد وتحقق من النسخ الاحتياطية.",
                        remediationEn = "Quarantine suspicious files and verify clean backups immediately.",
                    )
                )
            }

            // 3. Ransomware Notes (9 rules - RANSOMWARE)
            val ransomNotes = listOf(
                "readme_to_decrypt", "how_to_decrypt", "decrypt_instruction",
                "restore_files", "recover_files", "how_to_recover",
                "readme_for_decrypt", "your_files_are_locked", "decrypt_my_files",
            )
            ransomNotes.forEachIndexed { idx, note ->
                add(
                    rule(
                        id = "ransom-note-${idx + 1}",
                        category = RuleCategory.RANSOMWARE,
                        matchType = RuleMatchType.FILENAME_CONTAINS,
                        pattern = note,
                        confidence = RuleConfidence.DETECTED,
                        severity = RiskLevel.CRITICAL,
                        fp = FalsePositiveRisk.LOW,
                        points = 88,
                        titleAr = "ملف مذكرة فدية محتمل ($note)",
                        titleEn = "Potential ransomware note filename ($note)",
                        detailAr = "اسم الملف يطابق أسماء مذكرات الفدية التي تتركها برمجيات التشفير.",
                        detailEn = "Filename matches patterns commonly used for ransomware instruction notes.",
                        remediationAr = "افصل الجهاز عن الشبكة وافحص المجلدات قبل إجراء أي تعديل.",
                        remediationEn = "Disconnect network and inspect the containing folder carefully.",
                    )
                )
            }

            // 4. Suspicious Script / Miner / Dropper / Ransomware / Rootkit ASCII indicators
            val scripts = listOf(
                Triple("eicar-standard-antivirus-test-file", RuleCategory.MALWARE, "توقيع اختبار الفيروسات القياسي (EICAR)"),
                Triple("stratum+tcp://", RuleCategory.CRYPTOMINER, "اتصال تعدين عملات خفي (stratum+tcp)"),
                Triple("stratum+ssl://", RuleCategory.CRYPTOMINER, "اتصال تعدين مشفر (stratum+ssl)"),
                Triple("coinhive", RuleCategory.CRYPTOMINER, "سكربت تعدين عملات غير مصرح به (Coinhive)"),
                Triple("xmrig", RuleCategory.CRYPTOMINER, "أداة تعدين خفية (XMRig Cryptominer)"),
                Triple("xmr-stak", RuleCategory.CRYPTOMINER, "أداة تعدين خفية (XMR-Stak Cryptominer)"),
                Triple("cryptonight", RuleCategory.CRYPTOMINER, "خوارزمية تعدين مشبوهة (CryptoNight)"),
                Triple("minergate", RuleCategory.CRYPTOMINER, "مؤشر أداة تعدين خفية (MinerGate)"),
                Triple("powershell -enc", RuleCategory.DROPPER, "أمر PowerShell مشفر مشبوه (Encoded Dropper)"),
                Triple("powershell -w hidden", RuleCategory.DROPPER, "أمر PowerShell مخفي النافذة"),
                Triple("wscript.shell", RuleCategory.DROPPER, "سكربت تنفيذ نظام (WScript.Shell Dropper)"),
                Triple("vssadmin delete shadows", RuleCategory.RANSOMWARE, "محاولة حذف النسخ الاحتياطية (Ransomware Behavior)"),
                Triple("bcdedit /set {default} recoveryenabled no", RuleCategory.RANSOMWARE, "تعطيل الاستعادة (Ransomware Behavior)"),
                Triple("curl ", RuleCategory.DROPPER, "أمر تنزيل عن بُعد داخل سكربت تنفيذي"),
                Triple("wget ", RuleCategory.DROPPER, "أمر سحب ملفات عن بُعد داخل سكربت"),
                Triple("chmod 777", RuleCategory.DROPPER, "منح صلاحيات تنفيذ كاملة مشبوهة (Shell Dropper)"),
                Triple("pm install -r", RuleCategory.DROPPER, "محاولة تثبيت حزمة APK صامتاً"),
                Triple("runtime.getruntime().exec(\"su", RuleCategory.RISKWARE, "محاولة تنفيذ أوامر الجذر (su)"),
                Triple("/system/xbin/su", RuleCategory.RISKWARE, "استدعاء ثنائي الجذر (Root Binary)"),
                Triple("dexclassloader", RuleCategory.DROPPER, "تحميل شفرة DEX ديناميكية"),
                Triple("inmemorydexclassloader", RuleCategory.DROPPER, "تحميل شفرة DEX بالذاكرة مباشرة (InMemory)"),
                Triple("base64_decode(", RuleCategory.DROPPER, "تفكيك حمولة مشفرة داخل سكربت"),
                Triple("eval(atob(", RuleCategory.DROPPER, "تنفيذ JavaScript مشفر (JS Dropper)"),
                Triple("how_to_decrypt", RuleCategory.RANSOMWARE, "نص مذكرة فدية محتملة داخل الملف"),
                Triple("your files have been encrypted", RuleCategory.RANSOMWARE, "مذكرة تشفير فدية داخل النص"),
                Triple("all your files are encrypted", RuleCategory.RANSOMWARE, "مذكرة تشفير فدية داخل النص"),
                Triple("auto_open", RuleCategory.RISKWARE, "ماكرو تشغيل تلقائي مشبوه (Office Macro)"),
                Triple("autoopen", RuleCategory.RISKWARE, "ماكرو تشغيل تلقائي مشبوه (Office Macro)"),
            )
            scripts.forEachIndexed { idx, (pat, cat, titleAr) ->
                val isCritical = pat.contains("eicar") || pat.contains("vssadmin") ||
                    pat.contains("bcdedit") || pat.contains("decrypt") ||
                    pat.contains("encrypted") || pat.contains("stratum+") ||
                    pat.contains("xmrig") || pat.contains("coinhive") ||
                    pat.contains("pm install") || pat.contains("exec(\"su")
                add(
                    rule(
                        id = "script-${idx + 1}",
                        category = cat,
                        matchType = RuleMatchType.CONTENT_ASCII,
                        pattern = pat,
                        confidence = if (isCritical) RuleConfidence.DETECTED else RuleConfidence.SUSPICIOUS,
                        severity = if (isCritical) RiskLevel.CRITICAL else RiskLevel.WARNING,
                        fp = if (isCritical) FalsePositiveRisk.LOW else FalsePositiveRisk.MEDIUM,
                        points = if (isCritical) 92 else 42,
                        titleAr = titleAr,
                        titleEn = "Suspicious indicator: $pat",
                        detailAr = "رُصد النمط ($pat) داخل محتوى الملف وفق قواعد التحليل المحلية.",
                        detailEn = "Matched pattern ($pat) in file content.",
                        remediationAr = "لا تشغّل الملف واعزله في الحجر الصحي إذا لم يكن مصدراً تطويرياً موثوقاً.",
                        remediationEn = "Avoid executing the file and quarantine unless from a trusted developer build.",
                    )
                )
            }

            // 5. Deep Pre-install APK / DEX Binary Indicators
            val apkIndicators = listOf(
                Triple("bind_accessibility_service", RuleCategory.TROJAN, "يطلب خدمة إمكانية الوصول (حساس/تروجان مصرفي)" to RiskLevel.WARNING),
                Triple("bind_device_admin", RuleCategory.TROJAN, "يطلب صلاحية مسؤول الجهاز (Device Admin)" to RiskLevel.WARNING),
                Triple("bind_notification_listener_service", RuleCategory.SPYWARE, "يعترض الإشعارات ورموز التحقق (OTP)" to RiskLevel.WARNING),
                Triple("inmemorydexclassloader", RuleCategory.DROPPER, "يحمل شفرة تنفيذية مباشرة بالذاكرة (InMemoryDexClassLoader)" to RiskLevel.CRITICAL),
                Triple("dexclassloader", RuleCategory.DROPPER, "تحميل ديناميكي لحزم DEX خارجية (DexClassLoader)" to RiskLevel.WARNING),
                Triple("sendtextmessage", RuleCategory.TROJAN, "يستدعي إرسال رسائل SMS برمجياً (sendTextMessage)" to RiskLevel.WARNING),
                Triple("/system/xbin/su", RuleCategory.RISKWARE, "استدعاء ثنائي الجذر (Root Check / Exploit)" to RiskLevel.WARNING),
                Triple("request_install_packages", RuleCategory.DROPPER, "يطلب تثبيت حزم APK أخرى (REQUEST_INSTALL_PACKAGES)" to RiskLevel.WARNING),
                Triple("system_alert_window", RuleCategory.TROJAN, "يطلب الظهور فوق التطبيقات الأخرى (Overlay)" to RiskLevel.WARNING),
                Triple("stratum+tcp://", RuleCategory.CRYPTOMINER, "مؤشر تعدين عملات خفي داخل الحزمة (stratum+tcp)" to RiskLevel.CRITICAL),
                Triple("setcomponentenabledsetting", RuleCategory.STALKERWARE, "تغيير ظهور أيقونة التطبيق برمجياً (احتمال إخفاء الأيقونة)" to RiskLevel.WARNING),
                Triple("getcalllog", RuleCategory.STALKERWARE, "قراءة سجل المكالمات داخل DEX" to RiskLevel.WARNING),
            )
            apkIndicators.forEachIndexed { idx, (pat, cat, pair) ->
                val (titleAr, sev) = pair
                add(
                    rule(
                        id = "apk-bin-${idx + 1}",
                        category = cat,
                        matchType = RuleMatchType.APK_BINARY_INDICATOR,
                        pattern = pat,
                        confidence = if (sev == RiskLevel.CRITICAL) RuleConfidence.DETECTED else RuleConfidence.SUSPICIOUS,
                        severity = sev,
                        fp = FalsePositiveRisk.MEDIUM,
                        points = if (sev == RiskLevel.CRITICAL) 65 else 28,
                        titleAr = titleAr,
                        titleEn = "APK/DEX capability indicator: $pat",
                        detailAr = "رُصد المؤشر ($pat) داخل بيانات Manifest أو DEX قبل التثبيت.",
                        detailEn = "Observed indicator ($pat) inside APK manifest or classes.dex.",
                        remediationAr = "تحقق من مصدر الحزمة وتوافق الصلاحيات مع الغرض المعلن قبل التثبيت.",
                        remediationEn = "Verify package origin and declared purpose before installing.",
                    )
                )
            }

            // 6. Media & SVG Polyglot / Script Payloads
            val mediaExploits = listOf(
                Triple("<?php", "كود PHP خبيث مدمج داخل وسائط (Polyglot Webshell)", RiskLevel.CRITICAL),
                Triple("<script", "كود JavaScript مدمج داخل صورة أو ملف وسائط", RiskLevel.CRITICAL),
                Triple("javascript:", "رابط تنفيذي javascript: مدمج في ملف وسائط/SVG", RiskLevel.CRITICAL),
                Triple("<foreignobject", "عنصر SVG خطر يسمح بحقن HTML/Script", RiskLevel.CRITICAL),
                Triple("onerror=", "معالج أحداث HTML/SVG مشبوه (onerror=)", RiskLevel.CRITICAL),
                Triple("onload=", "معالج تحميل تلقائي SVG/HTML مشبوه (onload=)", RiskLevel.CRITICAL),
                Triple("eval(atob(", "حمولة مشفرة داخل بيانات الصورة/الفيديو", RiskLevel.CRITICAL),
                Triple("window.location", "توجيه متصفح خفي مدمج داخل ملف وسائط مزيف", RiskLevel.WARNING),
                Triple("/bin/sh", "أمر Shell مدمج داخل ملف وسائط", RiskLevel.CRITICAL),
                Triple("pm install", "أمر تثبيت صامت مدمج داخل ملف", RiskLevel.CRITICAL),
            )
            mediaExploits.forEachIndexed { idx, (pat, titleAr, sev) ->
                add(
                    rule(
                        id = "media-exp-${idx + 1}",
                        category = RuleCategory.MALWARE,
                        matchType = RuleMatchType.MEDIA_EXPLOIT,
                        pattern = pat,
                        confidence = RuleConfidence.DETECTED,
                        severity = sev,
                        fp = FalsePositiveRisk.LOW,
                        points = if (sev == RiskLevel.CRITICAL) 90 else 44,
                        titleAr = titleAr,
                        titleEn = "Embedded media payload: $pat",
                        detailAr = "رُصد النمط الخطير ($pat) داخل ترويسة أو ذيل ملف الوسائط.",
                        detailEn = "Dangerous token ($pat) detected inside media container or trailer.",
                        remediationAr = "احذف الملف أو انقله للحجر الصحي فوراً ولا تفتحه بمشغلات أو متصفحات.",
                        remediationEn = "Quarantine or delete the media file instead of opening it.",
                    )
                )
            }

            // 7. Weaponized PDF Indicators
            val pdfExploits = listOf(
                Triple("/javascript", "ملف PDF يحتوي على كود JavaScript نشط", RiskLevel.CRITICAL),
                Triple("/js", "ملف PDF يحتوي على مقطع JS تنفيذي", RiskLevel.WARNING),
                Triple("/openaction", "تشغيل تلقائي فوري عند فتح PDF (OpenAction)", RiskLevel.CRITICAL),
                Triple("/launch", "محاولة تشغيل برنامج خارجي من داخل PDF (Launch)", RiskLevel.CRITICAL),
                Triple("/embeddedfile", "ملف مرفق مخفي داخل مستند PDF", RiskLevel.WARNING),
                Triple("/richmedia", "محتوى RichMedia قابل للاستغلال داخل PDF", RiskLevel.WARNING),
            )
            pdfExploits.forEachIndexed { idx, (pat, titleAr, sev) ->
                add(
                    rule(
                        id = "pdf-exp-${idx + 1}",
                        category = RuleCategory.RISKWARE,
                        matchType = RuleMatchType.PDF_EXPLOIT,
                        pattern = pat,
                        confidence = if (sev == RiskLevel.CRITICAL) RuleConfidence.SUSPICIOUS else RuleConfidence.WARNING,
                        severity = sev,
                        fp = FalsePositiveRisk.MEDIUM,
                        points = if (sev == RiskLevel.CRITICAL) 75 else 36,
                        titleAr = titleAr,
                        titleEn = "Active/Suspicious PDF object ($pat)",
                        detailAr = "تم اكتشاف الكائن ($pat) داخل بنية مستند PDF.",
                        detailEn = "PDF structure contains object token ($pat).",
                        remediationAr = "افتح المستند في عارض معزول يعطّل السكربتات أو انقله للحجر الصحي.",
                        remediationEn = "Open only in a hardened viewer with JavaScript disabled, or quarantine.",
                    )
                )
            }

            // 8. Office OOXML Macro / ActiveX Entries
            listOf("vbaproject.bin", "activex/", "embeddings/").forEachIndexed { idx, entry ->
                add(
                    rule(
                        id = "ooxml-${idx + 1}",
                        category = RuleCategory.RISKWARE,
                        matchType = RuleMatchType.OOXML_ENTRY,
                        pattern = entry,
                        confidence = RuleConfidence.SUSPICIOUS,
                        severity = RiskLevel.CRITICAL,
                        fp = FalsePositiveRisk.MEDIUM,
                        points = 74,
                        titleAr = "وحدات ماكرو أو كائنات نشطة داخل مستند Office ($entry)",
                        titleEn = "Office macro or embedded object ($entry)",
                        detailAr = "يحتوي المستند على المكون ($entry) الذي قد ينفذ أوامر عند تفعيل الماكرو.",
                        detailEn = "Document contains active component ($entry).",
                        remediationAr = "لا تفعّل الماكرو إلا إذا تأكدت تماماً من هوية المرسل.",
                        remediationEn = "Do not enable macros unless sender authenticity is verified.",
                    )
                )
            }

            // 9. Sensitive Permission Rules (PRIVACY_RISK / TROJAN / SPYWARE)
            val perms = listOf(
                PermissionSpec("android.permission.BIND_ACCESSIBILITY_SERVICE", RuleCategory.TROJAN, "خدمة إمكانية الوصول", "Accessibility Service", 32,
                    "صلاحية شديدة الحساسية قد تُستغل في مراقبة الشاشة أو النقر التلقائي إذا استُخدمت خارج غرضها.",
                    "High-impact accessibility permission that requires strict user trust."),
                PermissionSpec("android.permission.BIND_DEVICE_ADMIN", RuleCategory.TROJAN, "مسؤول الجهاز (Device Admin)", "Device Administrator", 30,
                    "تتيح قفل الجهاز أو تقييد إزالة التطبيق ما لم يوافق المستخدم بوعي.",
                    "Allows locking the device or blocking uninstallation."),
                PermissionSpec("android.permission.BIND_NOTIFICATION_LISTENER_SERVICE", RuleCategory.SPYWARE, "قراءة الإشعارات الكاملة", "Notification Listener", 26,
                    "تمكّن التطبيق من الاطلاع على محتوى الإشعارات ورموز التحقق OTP.",
                    "Reads full notification content including OTP messages."),
                PermissionSpec("android.permission.READ_SMS", RuleCategory.SPYWARE, "قراءة الرسائل النصية", "Read SMS", 22,
                    "تمكّن التطبيق من قراءة الرسائل الواردة ورموز التحقق.",
                    "Reads incoming SMS messages and verification codes."),
                PermissionSpec("android.permission.SEND_SMS", RuleCategory.TROJAN, "إرسال رسائل نصية", "Send SMS", 24,
                    "تسمح بإرسال رسائل قد يترتب عليها رسوم عند إساءة الاستخدام.",
                    "Can send outbound SMS messages."),
                PermissionSpec("android.permission.RECEIVE_SMS", RuleCategory.SPYWARE, "استقبال الرسائل النصية", "Receive SMS", 18,
                    "تتيح اعتراض الرسائل النصية فور وصولها.",
                    "Intercepts incoming SMS events."),
                PermissionSpec("android.permission.REQUEST_INSTALL_PACKAGES", RuleCategory.DROPPER, "تثبيت تطبيقات أخرى", "Install External Packages", 22,
                    "تسمح للتطبيق بطلب تثبيت ملفات APK إضافية.",
                    "Allows requesting installation of external APKs."),
                PermissionSpec("android.permission.MANAGE_EXTERNAL_STORAGE", RuleCategory.PRIVACY_RISK, "إدارة جميع ملفات الجهاز", "Manage All Files", 20,
                    "صلاحية وصول شاملة لكل ملفات الذاكرة المشتركة.",
                    "Broad access across shared device files."),
                PermissionSpec("android.permission.SYSTEM_ALERT_WINDOW", RuleCategory.RISKWARE, "الظهور فوق التطبيقات", "Display Over Apps", 16,
                    "تتيح رسم نوافذ فوق التطبيقات الأخرى.",
                    "Draws overlay windows over other apps."),
                PermissionSpec("android.permission.READ_CALL_LOG", RuleCategory.STALKERWARE, "سجل المكالمات", "Read Call Log", 16,
                    "تسمح بالوصول إلى سجل المكالمات وأوقاتها.",
                    "Reads incoming and outgoing call history."),
                PermissionSpec("android.permission.PROCESS_OUTGOING_CALLS", RuleCategory.STALKERWARE, "اعتراض المكالمات الصادرة", "Intercept Outgoing Calls", 20,
                    "تسمح بمراقبة أو تعديل أرقام المكالمات الصادرة.",
                    "Monitors or modifies outgoing phone calls."),
                PermissionSpec("android.permission.RECORD_AUDIO", RuleCategory.PRIVACY_RISK, "تسجيل الصوت", "Microphone Recording", 12,
                    "وصول إلى الميكروفون ويجب اقتصاره على التطبيقات الضرورية.",
                    "Accesses device microphone."),
                PermissionSpec("android.permission.CAMERA", RuleCategory.PRIVACY_RISK, "الكاميرا", "Camera Access", 10,
                    "وصول إلى الكاميرا.",
                    "Accesses device camera."),
                PermissionSpec("android.permission.ACCESS_FINE_LOCATION", RuleCategory.PRIVACY_RISK, "الموقع الدقيق", "Precise Location", 10,
                    "وصول إلى الموقع الجغرافي الدقيق.",
                    "Accesses precise GPS location."),
                PermissionSpec("android.permission.READ_CONTACTS", RuleCategory.PRIVACY_RISK, "جهات الاتصال", "Read Contacts", 10,
                    "وصول إلى قائمة جهات الاتصال.",
                    "Reads stored address book contacts."),
            )
            perms.forEachIndexed { idx, spec ->
                add(
                    rule(
                        id = "perm-${idx + 1}",
                        category = spec.category,
                        matchType = RuleMatchType.SENSITIVE_PERMISSION,
                        pattern = spec.perm,
                        confidence = RuleConfidence.WARNING,
                        severity = if (spec.weight >= 24) RiskLevel.WARNING else RiskLevel.WARNING,
                        fp = FalsePositiveRisk.HIGH,
                        points = spec.weight,
                        titleAr = spec.labelAr,
                        titleEn = spec.labelEn,
                        detailAr = spec.detailAr,
                        detailEn = spec.detailEn,
                        remediationAr = "راجع حاجة التطبيق الفعلية لهذه الصلاحية من إعدادات التطبيق.",
                        remediationEn = "Review whether the app genuinely requires this permission.",
                    )
                )
            }

            // 10. Suspicious TLDs & Phishing Keywords & Brand Impersonation (PHISHING)
            val tlds = listOf(
                "zip", "mov", "xyz", "top", "click", "gq", "tk", "ml", "cf", "ga",
                "work", "support", "rest", "fit", "cam", "icu", "buzz",
            )
            tlds.forEachIndexed { idx, tld ->
                add(
                    rule(
                        id = "phish-tld-${idx + 1}",
                        category = RuleCategory.PHISHING,
                        matchType = RuleMatchType.SUSPICIOUS_TLD,
                        pattern = tld,
                        confidence = RuleConfidence.WARNING,
                        severity = RiskLevel.WARNING,
                        fp = FalsePositiveRisk.MEDIUM,
                        points = 22,
                        titleAr = "امتداد نطاق مرتفع الشيوع في التصيد (.$tld)",
                        titleEn = "Elevated phishing risk TLD (.$tld)",
                        detailAr = "يكثر استخدام النطاق .$tld في حملات الروابط المؤقتة والتصيد.",
                        detailEn = "The .$tld domain extension frequently appears in phishing campaigns.",
                        remediationAr = "تحقق من هوية النطاق الكامل قبل إدخال أي بيانات.",
                        remediationEn = "Verify the full domain authenticity before submitting credentials.",
                    )
                )
            }

            val phishKeywords = listOf(
                "login", "verify", "update-account", "bank", "paypal", "secure-login",
                "confirm", "wallet", "bonus", "gift", "claim", "password", "otp",
                "suspend", "unlock", "free-prize", "تسجيل", "تحديث-الحساب", "جائزة", "ربح",
            )
            phishKeywords.forEachIndexed { idx, kw ->
                add(
                    rule(
                        id = "phish-kw-${idx + 1}",
                        category = RuleCategory.PHISHING,
                        matchType = RuleMatchType.PHISHING_KEYWORD,
                        pattern = kw,
                        confidence = RuleConfidence.WARNING,
                        severity = RiskLevel.WARNING,
                        fp = FalsePositiveRisk.HIGH,
                        points = 12,
                        titleAr = "كلمة حساسة شائعة في روابط التصيد ($kw)",
                        titleEn = "Phishing-related URL keyword ($kw)",
                        detailAr = "وجود هذه الكلمة في المسار أو النطاق قد يشير لصفحة تصيد عند اجتماعها مع مؤشرات أخرى.",
                        detailEn = "Credential or lure keyword observed in URL path/host.",
                        remediationAr = "تأكد من النطاق الرسمي قبل تسجيل الدخول.",
                        remediationEn = "Confirm official root domain before logging in.",
                    )
                )
            }

            val brands = listOf(
                "google", "whatsapp", "paypal", "apple", "microsoft", "facebook",
                "instagram", "telegram", "binance", "amazon", "bank", "stc", "rajhi",
            )
            brands.forEachIndexed { idx, brand ->
                add(
                    rule(
                        id = "brand-${idx + 1}",
                        category = RuleCategory.TROJAN,
                        matchType = RuleMatchType.IMPER_BRAND,
                        pattern = brand,
                        confidence = RuleConfidence.SUSPICIOUS,
                        severity = RiskLevel.CRITICAL,
                        fp = FalsePositiveRisk.MEDIUM,
                        points = 36,
                        titleAr = "مؤشر انتحال علامة تجارية ($brand)",
                        titleEn = "Brand impersonation target ($brand)",
                        detailAr = "مقارنة اسم العلامة التجارية بالنطاق الفرعي أو اسم الحزمة غير الرسمية.",
                        detailEn = "Used to detect deceptive brand usage in subdomains or non-official packages.",
                        remediationAr = "ثبّت التطبيقات وافتح الحسابات عبر النطاق الرسمي فقط.",
                        remediationEn = "Access only official verified brand domains and package IDs.",
                    )
                )
            }

            // 11. Vulnerable Manifest / Signing Configuration Rules (VULNERABLE_CONFIG)
            val configs = listOf(
                Triple("flag_debuggable", "تطبيق بصيغة تصحيح (Debuggable Build)", RiskLevel.CRITICAL),
                Triple("debug_signing_cert", "شهادة توقيع اختبارية (Android Debug Key)", RiskLevel.CRITICAL),
                Triple("flag_cleartext_traffic", "يسمح باتصال HTTP غير مشفر (Cleartext)", RiskLevel.WARNING),
                Triple("unprotected_exported_ipc", "مكوّنات مُصدّرة بدون صلاحية وصول (Exported IPC)", RiskLevel.WARNING),
            )
            configs.forEachIndexed { idx, (pat, titleAr, sev) ->
                add(
                    rule(
                        id = "cfg-${idx + 1}",
                        category = RuleCategory.VULNERABLE_CONFIG,
                        matchType = RuleMatchType.MANIFEST_CONFIG,
                        pattern = pat,
                        confidence = RuleConfidence.WARNING,
                        severity = sev,
                        fp = FalsePositiveRisk.LOW,
                        points = if (sev == RiskLevel.CRITICAL) 30 else 14,
                        titleAr = titleAr,
                        titleEn = "Security configuration risk: $pat",
                        detailAr = "إعداد أمني ضعيف ($pat) قد يعرّض بيانات التطبيق أو اتصاله للاستغلال.",
                        detailEn = "Insecure manifest or signing configuration ($pat) increases attack surface.",
                        remediationAr = "استبدل الحزمة بإصدار إنتاجي موثوق من المتجر الرسمي إن أمكن.",
                        remediationEn = "Prefer an official release build signed with a production key.",
                    )
                )
            }
        }

        val trusted = setOf(
            "com.android.vending",
            "com.google.android.packageinstaller",
            "com.sec.android.app.samsungapps",
            "com.huawei.appmarket",
            "com.amazon.venezia",
            "com.xiaomi.mipicks",
        )
        val officialBrands = mapOf(
            "whatsapp" to listOf("com.whatsapp"),
            "telegram" to listOf("org.telegram.", "tw.nekomimi."),
            "paypal" to listOf("com.paypal."),
            "instagram" to listOf("com.instagram."),
            "facebook" to listOf("com.facebook."),
            "binance" to listOf("com.binance."),
            "google" to listOf("com.google.", "com.android."),
            "microsoft" to listOf("com.microsoft."),
            "amazon" to listOf("com.amazon."),
            "rajhi" to listOf("com.alrajhi", "com.rajhi"),
            "stc" to listOf("com.stc.", "sa.com.stc"),
        )

        val base = RuleBundle(
            bundleId = "remo-local-core",
            versionName = "2026.12.22-R5",
            versionCode = 5,
            createdAtIso = "2026-12-22T00:00:00Z",
            createdAtMillis = 1766361600000L,
            signatureAlg = "SHA256",
            signatureBase64 = "",
            payloadSha256 = "",
            rules = rules,
            trustedInstallers = trusted,
            officialBrandPackages = officialBrands,
        )
        val sha = MessageDigest.getInstance("SHA-256")
            .digest(SignedRuleRepository.canonicalPayloadBytes(base))
            .joinToString("") { "%02x".format(it) }
        return base.copy(payloadSha256 = sha)
    }

    private data class PermissionSpec(
        val perm: String,
        val category: RuleCategory,
        val labelAr: String,
        val labelEn: String,
        val weight: Int,
        val detailAr: String,
        val detailEn: String,
    )

    private fun rule(
        id: String,
        category: RuleCategory,
        matchType: RuleMatchType,
        pattern: String,
        confidence: RuleConfidence,
        severity: RiskLevel,
        fp: FalsePositiveRisk,
        points: Int,
        titleAr: String,
        titleEn: String,
        detailAr: String,
        detailEn: String,
        remediationAr: String,
        remediationEn: String,
    ) = ThreatRule(
        id = id,
        category = category,
        matchType = matchType,
        pattern = pattern,
        confidence = confidence,
        severity = severity,
        falsePositiveRisk = fp,
        points = points,
        titleAr = titleAr,
        titleEn = titleEn,
        detailAr = detailAr,
        detailEn = detailEn,
        remediationAr = remediationAr,
        remediationEn = remediationEn,
    )
}
