package com.example.security.rules

import com.example.security.model.RiskLevel

enum class RuleCategory(
    val id: String,
    val nameAr: String,
    val nameEn: String,
    val descriptionAr: String,
    val descriptionEn: String,
) {
    MALWARE(
        id = "malware",
        nameAr = "البرمجيات الخبيثة العامة",
        nameEn = "Malware & Test Signatures",
        descriptionAr = "بصمات SHA-256 وتواقيع الكشف القياسية (مثل EICAR) والملفات التنفيذية المموهة.",
        descriptionEn = "SHA-256 indicators, EICAR verification signatures, and disguised executables.",
    ),
    TROJAN(
        id = "trojan",
        nameAr = "التروجان المصرفي والانتحال",
        nameEn = "Banking Trojans & Masquerading",
        descriptionAr = "تركيبات الوصول الحساسة، اعتراض OTP، وانتحال أسماء التطبيقات.",
        descriptionEn = "Accessibility abuse, OTP interception, and package/brand masquerading.",
    ),
    SPYWARE(
        id = "spyware",
        nameAr = "برامج التجسس (Spyware)",
        nameEn = "Spyware",
        descriptionAr = "مؤشرات جمع الميكروفون والموقع وسجل المكالمات والرسائل النصية خفية.",
        descriptionEn = "Indicators of covert audio, location, call log, and SMS harvesting.",
    ),
    STALKERWARE(
        id = "stalkerware",
        nameAr = "برمجيات الملاحقة (Stalkerware)",
        nameEn = "Stalkerware",
        descriptionAr = "حزم مراقبة متخفية أو إعادة توجيه مكالمات وصلاحيات تتبع مستمر.",
        descriptionEn = "Covert surveillance monitors, call forwarding, and persistent tracking.",
    ),
    RANSOMWARE(
        id = "ransomware",
        nameAr = "برامج الفدية (Ransomware)",
        nameEn = "Ransomware",
        descriptionAr = "امتدادات التشفير المعروفة، مذكرات الفدية، وأوامر حذف النسخ الاحتياطية.",
        descriptionEn = "Known ransomware file extensions, ransom notes, and shadow-copy deletion commands.",
    ),
    DROPPER(
        id = "dropper",
        nameAr = "المنصّبات وتحميل DEX (Droppers)",
        nameEn = "Droppers & Dynamic Loaders",
        descriptionAr = "التحميل الديناميكي في الذاكرة، حزم APK المخبأة، وأوامر التثبيت الصامت.",
        descriptionEn = "In-memory DEX loading, hidden APK payloads, and silent install commands.",
    ),
    CRYPTOMINER(
        id = "cryptominer",
        nameAr = "تعدين العملات الخفي (Cryptominers)",
        nameEn = "Cryptominers",
        descriptionAr = "مؤشرات برمجيات وبروتوكولات التعدين مثل stratum+tcp وxmrig.",
        descriptionEn = "Mining protocols and tools such as stratum+tcp, xmrig, and coinhive.",
    ),
    PHISHING(
        id = "phishing",
        nameAr = "التصيد والاحتيال (Phishing)",
        nameEn = "Phishing & Scams",
        descriptionAr = "الكلمات الاحتيالية، النطاقات عالية الخطورة، ومؤشرات الخداع المالي.",
        descriptionEn = "Phishing keywords, high-risk TLDs, and credential-harvesting patterns.",
    ),
    RISKWARE(
        id = "riskware",
        nameAr = "برمجيات عالية المخاطر (Riskware)",
        nameEn = "Riskware & Adware",
        descriptionAr = "ثغرات الأرشيف، الماكرو التلقائي، والنوافذ العائمة المكثفة.",
        descriptionEn = "Archive exploits, Office auto-macros, and intrusive overlay capabilities.",
    ),
    PRIVACY_RISK(
        id = "privacy_risk",
        nameAr = "مخاطر الخصوصية (Privacy Risk)",
        nameEn = "Privacy Risks",
        descriptionAr = "الوصول غير المبرر لجهات الاتصال والكاميرا والميكروفون والموقع.",
        descriptionEn = "Broad access to contacts, camera, microphone, and precise location.",
    ),
    VULNERABLE_CONFIG(
        id = "vulnerable_config",
        nameAr = "إعدادات ضعيفة (Vulnerable Config)",
        nameEn = "Vulnerable Configurations",
        descriptionAr = "تطبيقات Debuggable، شهادة اختبار، أو اتصال HTTP غير مشفر.",
        descriptionEn = "Debuggable builds, debug certificates, cleartext traffic, and exported IPC.",
    ),
}

enum class RuleMatchType {
    SHA256,
    EXTENSION,
    FILENAME_CONTAINS,
    CONTENT_ASCII,
    APK_BINARY_INDICATOR,
    MEDIA_EXPLOIT,
    PDF_EXPLOIT,
    OOXML_ENTRY,
    SUSPICIOUS_TLD,
    PHISHING_KEYWORD,
    IMPER_BRAND,
    SENSITIVE_PERMISSION,
    MANIFEST_CONFIG,
}

enum class RuleConfidence(val labelAr: String, val labelEn: String) {
    DETECTED("مكتشف بثقة عالية", "Detected"),
    SUSPICIOUS("مؤشرات مريبة", "Suspicious"),
    WARNING("تحذير إعداد/سلوك", "Warning"),
}

enum class FalsePositiveRisk(val labelAr: String, val labelEn: String) {
    LOW("منخفض", "Low"),
    MEDIUM("متوسط", "Medium"),
    HIGH("مرتفع", "High"),
}

data class ThreatRule(
    val id: String,
    val category: RuleCategory,
    val matchType: RuleMatchType,
    val pattern: String,
    val confidence: RuleConfidence,
    val severity: RiskLevel,
    val falsePositiveRisk: FalsePositiveRisk,
    val points: Int,
    val titleAr: String,
    val titleEn: String,
    val detailAr: String,
    val detailEn: String,
    val remediationAr: String,
    val remediationEn: String,
    val secondaryValue: String? = null,
)

data class RuleBundle(
    val bundleId: String,
    val versionName: String,
    val versionCode: Int,
    val createdAtIso: String,
    val createdAtMillis: Long,
    val signatureAlg: String,
    val signatureBase64: String,
    val payloadSha256: String,
    val rules: List<ThreatRule>,
    val trustedInstallers: Set<String>,
    val officialBrandPackages: Map<String, List<String>>,
)

enum class BundleVerificationStatus(val labelAr: String, val labelEn: String) {
    VERIFIED_SIGNED("حزمة موقّعة وموثقة رقمياً (ECDSA)", "Cryptographically Signed & Verified (ECDSA)"),
    BUNDLED_CHECKSUM_VERIFIED("حزمة التطبيق المدمجة (سلامة SHA-256 محققة)", "Bundled Rule Set (SHA-256 Integrity Verified)"),
    UNVERIFIED_OR_INVALID("تحقق التوقيع غير مكتمل", "Signature Unverified"),
}

data class RuleBundleHistoryEntry(
    val versionName: String,
    val versionCode: Int,
    val appliedAtMillis: Long,
    val rulesCount: Int,
    val addedCount: Int,
    val removedCount: Int,
    val sourceLabel: String,
    val signatureVerified: Boolean,
)

data class RuleBundleStatus(
    val bundleId: String,
    val versionName: String,
    val versionCode: Int,
    val createdAtIso: String,
    val rulesCount: Int,
    val updatedAtMillis: Long,
    val sizeBytes: Long,
    val verificationStatus: BundleVerificationStatus,
    val signatureVerified: Boolean,
    val sourceLabel: String,
    val isOutdated: Boolean,
    val categoryCounts: Map<RuleCategory, Int>,
    val history: List<RuleBundleHistoryEntry>,
)

sealed class RuleUpdateOutcome {
    data class Success(
        val status: RuleBundleStatus,
        val addedCount: Int,
        val removedCount: Int,
    ) : RuleUpdateOutcome()

    data class AlreadyUpToDate(val versionName: String, val versionCode: Int) : RuleUpdateOutcome()
    data class RejectedDowngrade(val currentVersionCode: Int, val incomingVersionCode: Int) : RuleUpdateOutcome()
    data class RejectedInvalidSignature(val reason: String) : RuleUpdateOutcome()
    data class RejectedCorruptOrSchema(val reason: String) : RuleUpdateOutcome()
    data class NetworkError(val reason: String) : RuleUpdateOutcome()
}
