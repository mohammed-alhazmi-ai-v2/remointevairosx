package com.example.security.engine

import com.example.security.model.RiskLevel

object ThreatSignatureDatabase {
    const val DB_VERSION = "2026.12.21-R4"
    const val LAST_UPDATED_LABEL = "21 ديسمبر 2026"

    /** Standard EICAR anti-malware test file string (harmless industry verification standard). */
    const val EICAR_TEST_STRING =
        "X5O!P%@AP[4\\PZX54(P^)7CC)7}\$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!\$H+H*"

    /** Real SHA-256 hashes of industry test signatures & known indicator hashes. */
    val knownSignatureHashes: Map<String, Pair<String, RiskLevel>> = mapOf(
        "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f" to
            ("EICAR-Standard-Test-File (ملف اختبار قياسي لمكافحة الفيروسات)" to RiskLevel.CRITICAL),
        "131f95c51cc819465fa1797f6ccacf9d494aaaff46fa3eac73ae63ffbdfd8267" to
            ("EICAR-Standard-Test-File (ملف اختبار قياسي - LF)" to RiskLevel.CRITICAL),
        "a0c04cf6645cf8984c66be2d414b1412be4498a6f5959ef949b76df5e69f4018" to
            ("EICAR-Standard-Test-File (ملف اختبار قياسي - CRLF)" to RiskLevel.CRITICAL),
    )

    data class MalwareCategory(
        val id: String,
        val nameAr: String,
        val nameEn: String,
        val descriptionAr: String,
        val rulesCount: Int,
    )

    val malwareCategories: List<MalwareCategory> = listOf(
        MalwareCategory(
            id = "ransomware",
            nameAr = "برامج الفدية (Ransomware)",
            nameEn = "Ransomware",
            descriptionAr = "رصد امتدادات التشفير الحديثة، مذكرات الفدية، وفخاخ الكناري الموضعية.",
            rulesCount = 27,
        ),
        MalwareCategory(
            id = "banking_trojan",
            nameAr = "التروجان المصرفي (Banking Trojan)",
            nameEn = "Banking Trojans",
            descriptionAr = "كشف تركيبات إمكانية الوصول + قراءة الإشعارات + الظهور فوق التطبيقات + OTP.",
            rulesCount = 24,
        ),
        MalwareCategory(
            id = "spyware",
            nameAr = "برامج التجسس والملاحقة (Spyware / Stalkerware)",
            nameEn = "Spyware & Stalkerware",
            descriptionAr = "مراقبة تسجيل الصوت والموقع وسجل المكالمات واعتراض الإشعارات والرسائل.",
            rulesCount = 22,
        ),
        MalwareCategory(
            id = "rootkit",
            nameAr = "الروت كيت وثغرات التصعيد (Rootkits / Exploits)",
            nameEn = "Rootkits & Exploits",
            descriptionAr = "رصد محاولات كسر الحماية، تنفيذ أوامر su، وأدوات تصعيد الصلاحيات.",
            rulesCount = 16,
        ),
        MalwareCategory(
            id = "dropper",
            nameAr = "المنصّبات وحزم APK الخبيثة (Droppers)",
            nameEn = "Droppers & APK Loaders",
            descriptionAr = "فحص تحميل DEX الديناميكي، الملفات التنفيذية المموهة، وصلاحيات التثبيت.",
            rulesCount = 19,
        ),
        MalwareCategory(
            id = "script_macro",
            nameAr = "السكربتات والماكرو الخبيث (Scripts & Macros)",
            nameEn = "Malicious Scripts & Macros",
            descriptionAr = "تحليل أوامر Shell وPowerShell والسكربتات المشفرة ومستندات OLE2.",
            rulesCount = 18,
        ),
        MalwareCategory(
            id = "adware",
            nameAr = "البرمجيات الإعلانية (Adware / Riskware)",
            nameEn = "Adware & Riskware",
            descriptionAr = "كشف النوافذ المنبثقة فوق الشاشة وملء الشاشة القسري والامتدادات المزدوجة.",
            rulesCount = 14,
        ),
        MalwareCategory(
            id = "phishing",
            nameAr = "التصيد والاحتيال (Phishing / SMS Fraud)",
            nameEn = "Phishing & SMS Fraud",
            descriptionAr = "تحليل الروابط الاحتيالية وPunycode والحروف المتشابهة وعناوين IP المباشرة.",
            rulesCount = 26,
        ),
        MalwareCategory(
            id = "cryptominer",
            nameAr = "تعدين العملات الخفي (Cryptominer)",
            nameEn = "Cryptominers",
            descriptionAr = "رصد بروتوكولات وأدوات التعدين مثل stratum+tcp وxmrig وcoinhive.",
            rulesCount = 14,
        ),
    )

    val ransomwareFileExtensions: Set<String> = setOf(
        ".locked", ".encrypted", ".crypto", ".crypt", ".wcry", ".wncry",
        ".locky", ".cerber", ".ryuk", ".djvu", ".wannacry", ".zepto",
        ".osiris", ".thor", ".aesir", ".zzzzz", ".wallet", ".dharma",
        ".phobos", ".stop", ".makop", ".hive", ".blackcat", ".akira",
        ".play", ".lockbit", ".conti",
    )

    val ransomwareNoteFilenames: List<String> = listOf(
        "readme_to_decrypt", "how_to_decrypt", "decrypt_instruction",
        "restore_files", "recover_files", "how_to_recover",
        "readme_for_decrypt", "your_files_are_locked", "decrypt_my_files",
    )

    val suspiciousScriptPatterns: List<Pair<String, String>> = listOf(
        "eicar-standard-antivirus-test-file" to "توقيع اختبار الفيروسات القياسي (EICAR)",
        "stratum+tcp://" to "برمجية تعدين عملات خفية (Cryptominer)",
        "stratum+ssl://" to "اتصال تعدين عملات مشفر مشبوه (Cryptominer)",
        "coinhive" to "سكربت تعدين عملات غير مصرح به (Cryptominer)",
        "xmrig" to "أداة تعدين خفية (XMRig Cryptominer)",
        "xmr-stak" to "أداة تعدين خفية (XMR-Stak Cryptominer)",
        "cryptonight" to "خوارزمية تعدين مشبوهة (Cryptonight)",
        "minergate" to "مؤشر برنامج تعدين خفي (MinerGate)",
        "powershell -enc" to "أمر PowerShell مشفر مشبوه (Encoded Dropper)",
        "powershell -w hidden" to "أمر PowerShell مخفي (Hidden Execution)",
        "wscript.shell" to "سكربت نظام ويندوز مشبوه (WScript Dropper)",
        "vssadmin delete shadows" to "محاولة حذف النسخ الاحتياطية (Ransomware Behavior)",
        "bcdedit /set {default} recoveryenabled no" to "تعطيل الاستعادة (Ransomware Behavior)",
        "curl " to "أمر تنزيل عن بُعد داخل ملف نصي (Downloader Indicator)",
        "wget " to "أمر تنزيل عن بُعد داخل ملف نصي (Downloader Indicator)",
        "chmod 777" to "منح صلاحيات تنفيذ كاملة مشبوهة (Shell Dropper)",
        "pm install -r" to "محاولة تثبيت حزمة APK صامتاً (Silent Dropper)",
        "runtime.getruntime().exec(\"su" to "محاولة تنفيذ أوامر الجذر (Rootkit Indicator)",
        "/system/xbin/su" to "استدعاء ثنائي الجذر (Rootkit Indicator)",
        "dexclassloader" to "تحميل شفرة ديناميكية مشبوهة (DEX Loader)",
        "inmemorydexclassloader" to "تحميل شفرة في الذاكرة (Fileless Malware Indicator)",
        "base64_decode(" to "تفكيك حمولة مشفرة (Obfuscated Script)",
        "eval(atob(" to "تنفيذ جافاسكربت مشفر (JS Dropper)",
        "how_to_decrypt" to "نص مذكرة فدية محتملة (Ransomware Note)",
        "your files have been encrypted" to "مذكرة تشفير فدية (Ransomware Note)",
        "all your files are encrypted" to "مذكرة تشفير فدية (Ransomware Note)",
        "auto_open" to "ماكرو تشغيل تلقائي مشبوه (Office Macro)",
        "autoopen" to "ماكرو تشغيل تلقائي مشبوه (Office Macro)",
    )

    val trustedInstallers: Set<String> = setOf(
        "com.android.vending",
        "com.google.android.packageinstaller",
        "com.sec.android.app.samsungapps",
        "com.huawei.appmarket",
        "com.amazon.venezia",
        "com.xiaomi.mipicks",
    )

    data class PermissionRule(
        val permission: String,
        val labelAr: String,
        val riskWeight: Int,
        val explanationAr: String,
    )

    val sensitivePermissionRules: List<PermissionRule> = listOf(
        PermissionRule(
            "android.permission.BIND_ACCESSIBILITY_SERVICE",
            "خدمة إمكانية الوصول",
            35,
            "صلاحية شديدة الحساسية قد تُستغل في التروجان المصرفي لمراقبة الشاشة والنقر التلقائي.",
        ),
        PermissionRule(
            "android.permission.BIND_DEVICE_ADMIN",
            "مسؤول الجهاز (Device Admin)",
            32,
            "تتيح منع إلغاء تثبيت التطبيق أو قفل الجهاز وقد تُستغل في برامج الفدية والتجسس.",
        ),
        PermissionRule(
            "android.permission.BIND_NOTIFICATION_LISTENER_SERVICE",
            "قراءة الإشعارات الكاملة",
            28,
            "تمكن التطبيق من اعتراض رموز التحقق OTP والرسائل البنكية مباشرة من الإشعارات.",
        ),
        PermissionRule(
            "android.permission.READ_SMS",
            "قراءة الرسائل النصية",
            22,
            "تمكن التطبيق من قراءة رموز التحقق البنكية ورسائل OTP.",
        ),
        PermissionRule(
            "android.permission.SEND_SMS",
            "إرسال رسائل نصية",
            25,
            "قد تُستخدم في احتيال الرسائل للاشتراك في خدمات مدفوعة دون علم المستخدم.",
        ),
        PermissionRule(
            "android.permission.RECEIVE_SMS",
            "استقبال الرسائل النصية",
            18,
            "تتيح اعتراض الرسائل الواردة فور وصولها.",
        ),
        PermissionRule(
            "android.permission.REQUEST_INSTALL_PACKAGES",
            "تثبيت تطبيقات أخرى",
            22,
            "يمكن للتطبيق العمل كـ Dropper وتثبيت ملفات APK خارجية.",
        ),
        PermissionRule(
            "android.permission.MANAGE_EXTERNAL_STORAGE",
            "إدارة جميع ملفات الجهاز",
            20,
            "صلاحية واسعة جداً تمنح وصولاً كاملاً لكل ملفات الذاكرة والصور والمستندات.",
        ),
        PermissionRule(
            "android.permission.SYSTEM_ALERT_WINDOW",
            "الظهور فوق التطبيقات",
            16,
            "قد تُستخدم لإنشاء نوافذ احتيالية أو إعلانات مزعجة فوق شاشات الدخول.",
        ),
        PermissionRule(
            "android.permission.READ_CALL_LOG",
            "سجل المكالمات",
            16,
            "تسمح بالوصول إلى أرقام المكالمات الواردة والصادرة وتوقيتها.",
        ),
        PermissionRule(
            "android.permission.PROCESS_OUTGOING_CALLS",
            "اعتراض المكالمات الصادرة",
            20,
            "تمكن من إعادة توجيه المكالمات أو مراقبتها.",
        ),
        PermissionRule(
            "android.permission.RECORD_AUDIO",
            "تسجيل الصوت",
            12,
            "وصول إلى الميكروفون ويجب اقتصاره على التطبيقات الضرورية.",
        ),
        PermissionRule(
            "android.permission.CAMERA",
            "الكاميرا",
            10,
            "وصول إلى عدسة الكاميرا.",
        ),
        PermissionRule(
            "android.permission.ACCESS_FINE_LOCATION",
            "الموقع الدقيق",
            10,
            "يمكن للتطبيق تحديد موقعك الجغرافي بدقة عالية.",
        ),
        PermissionRule(
            "android.permission.READ_CONTACTS",
            "جهات الاتصال",
            10,
            "الوصول إلى قائمة الأرقام والبريد الإلكتروني المخزنة.",
        ),
    )

    val suspiciousTlds: Set<String> = setOf(
        "zip", "mov", "xyz", "top", "click", "gq", "tk", "ml", "cf", "ga",
        "work", "support", "rest", "fit", "cam", "icu", "buzz",
    )

    val phishingKeywords: List<String> = listOf(
        "login", "verify", "update-account", "bank", "paypal", "secure-login",
        "confirm", "wallet", "bonus", "gift", "claim", "password", "otp",
        "suspend", "unlock", "free-prize", "تسجيل", "تحديث-الحساب", "جائزة", "ربح",
    )

    val impersonationBrands: List<String> = listOf(
        "google", "whatsapp", "paypal", "apple", "microsoft", "facebook",
        "instagram", "telegram", "binance", "amazon", "bank", "stc", "rajhi",
    )

    val officialBrandPackages: Map<String, List<String>> = mapOf(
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

    /** Deep pre-install APK binary XML / DEX capability & trojan indicators. */
    val apkBinaryIndicators: List<Triple<String, String, RiskLevel>> = listOf(
        Triple("bind_accessibility_service", "يطلب خدمة إمكانية الوصول (خطر تروجان مصرفي)", RiskLevel.CRITICAL),
        Triple("bind_device_admin", "يطلب صلاحية مسؤول الجهاز (منع الإزالة/فدية)", RiskLevel.CRITICAL),
        Triple("bind_notification_listener_service", "يعترض الإشعارات ورموز OTP", RiskLevel.CRITICAL),
        Triple("inmemorydexclassloader", "يحمل شفرة تنفيذية مباشرة بالذاكرة (Fileless Malware)", RiskLevel.CRITICAL),
        Triple("dexclassloader", "تحميل ديناميكي لحزم DEX خارجية (Dropper)", RiskLevel.WARNING),
        Triple("sendtextmessage", "إرسال رسائل SMS برمجياً بالخلفية", RiskLevel.CRITICAL),
        Triple("/system/xbin/su", "استدعاء ثنائي الجذر (Root Exploit)", RiskLevel.CRITICAL),
        Triple("request_install_packages", "يطلب تثبيت حزم APK أخرى", RiskLevel.WARNING),
        Triple("system_alert_window", "يطلب الظهور فوق التطبيقات الأخرى", RiskLevel.WARNING),
        Triple("stratum+tcp://", "مؤشر تعدين عملات خفي داخل الحزمة", RiskLevel.CRITICAL),
    )

    /** Script, webshell, and XSS indicators hidden inside images, SVG, EXIF metadata, or video containers. */
    val mediaExploitIndicators: List<Triple<String, String, RiskLevel>> = listOf(
        Triple("<?php", "كود PHP خبيث مدمج داخل وسائط (Polyglot Webshell)", RiskLevel.CRITICAL),
        Triple("<script", "كود JavaScript مدمج داخل صورة أو ملف وسائط", RiskLevel.CRITICAL),
        Triple("javascript:", "رابط تنفيذي javascript: مدمج في ملف وسائط/SVG", RiskLevel.CRITICAL),
        Triple("<foreignobject", "عنصر SVG خطر يسمح بحقن HTML/Script", RiskLevel.CRITICAL),
        Triple("onerror=", "معالج أحداث HTML/SVG مشبوه لتنفيذ شفرة تلقائياً", RiskLevel.CRITICAL),
        Triple("onload=", "معالج تحميل تلقائي SVG/HTML مشبوه", RiskLevel.CRITICAL),
        Triple("eval(atob(", "حمولة مشفرة داخل بيانات الصورة/الفيديو", RiskLevel.CRITICAL),
        Triple("window.location", "توجيه متصفح خفي مدمج داخل ملف وسائط مزيف", RiskLevel.WARNING),
        Triple("/bin/sh", "أمر Shell مدمج داخل ملف وسائط", RiskLevel.CRITICAL),
        Triple("pm install", "أمر تثبيت صامت مدمج داخل ملف", RiskLevel.CRITICAL),
    )

    /** Weaponized PDF exploit & active-content indicators. */
    val pdfExploitIndicators: List<Triple<String, String, RiskLevel>> = listOf(
        Triple("/javascript", "ملف PDF يحتوي على كود JavaScript نشط", RiskLevel.CRITICAL),
        Triple("/js", "ملف PDF يحتوي على مقطع JS تنفيذي", RiskLevel.WARNING),
        Triple("/openaction", "تشغيل تلقائي فوري عند فتح PDF (OpenAction)", RiskLevel.CRITICAL),
        Triple("/launch", "محاولة تشغيل برنامج خارجي من داخل PDF (Launch Action)", RiskLevel.CRITICAL),
        Triple("/embeddedfile", "ملف مرفق مخفي داخل مستند PDF", RiskLevel.WARNING),
        Triple("/richmedia", "محتوى RichMedia قابل للاستغلال داخل PDF", RiskLevel.WARNING),
    )

    /** Office OOXML macro & ActiveX payload entries inside .docx/.xlsx/.pptx. */
    val ooxmlExploitEntries: List<String> = listOf(
        "vbaproject.bin",
        "activex/",
        "embeddings/",
    )

    fun totalRulesCount(): Int =
        malwareCategories.sumOf { it.rulesCount } + knownSignatureHashes.size +
            ransomwareFileExtensions.size + ransomwareNoteFilenames.size +
            suspiciousScriptPatterns.size + apkBinaryIndicators.size +
            mediaExploitIndicators.size + pdfExploitIndicators.size +
            ooxmlExploitEntries.size
}
