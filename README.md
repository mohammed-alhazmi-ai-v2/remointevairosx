# Remo Antivirus / ريمو انتيفيروس

تطبيق أمان وحماية محلي لنظام Android يعمل بالكامل دون اتصال كشرط أساسي (**Offline-First**)، مبني بلغة Kotlin وJetpack Compose وفق مبادئ الشفافية التقنية، القابلية للاختبار، والامتثال لسياسات Google Play.

---

## المبادئ الهندسية ونموذج الصدق (Honest Security Model)

لا يدّعي ريمو انتيفيروس استبدال محركات الحماية التجارية السحابية أو حلول EDR على مستوى النواة. بدلاً من ذلك يقدّم تحليلاً محلياً حقيقياً مع نموذج ثقة صريح (`ScanConfidence`):

| الحالة | الوصف بالعربية | الوصف بالإنجليزية |
|---|---|---|
| `DETECTED` | تطابق قوي مع قاعدة موقّعة أو توقيع SHA-256 / بنية Polyglot / ZipSlip | Strong match with local rule or signature |
| `SUSPICIOUS` | تراكم مؤشرات متعددة (مثال: تثبيت خارجي + شهادة تصحيح + صلاحيات حساسة) | Multiple correlated risk indicators |
| `WARNING` | إعداد أو سلوك يحتاج مراجعة (دون الجزم بوجود برمجية خبيثة) | Risky configuration or single indicator |
| `NO_KNOWN_THREAT` | **لم يُرصد تهديد وفق القواعد المحلية المتاحة** (لا يطلق عبارة «آمن تماماً» عند وجود قيود) | No known threat detected (local rules) |
| `NOT_FULLY_SCANNED` | **لم يكتمل الفحص أو تعذر التحقق** (أرشيف تالف، ملف أكبر من حد الفحص، مهلة منتهية، أو تعذر فحص DNS/TLS بسبب عدم الاتصال) | Incomplete scan or offline/verification limit |

---

## المزايا والوحدات التقنية

### 1. محرك القواعد المحلية الموقّعة (`SignedRuleRepository` + `rules_bundle.json`)
- يحتوي ملف `app/src/main/assets/rules_bundle.json` على **164 قاعدة** موزّعة على **11 فئة** (`RuleCategory`).
- يُدمج داخل التطبيق **المفتاح العمومي ECDSA P-256 (SPKI X.509)** فقط للتحقق، دون تخزين أي مفتاح خاص في الشيفرة.
- أي تحديث خارجي عبر منتقي الملفات (**SAF JSON**) أو عبر رابط **`https://`** اختياري يخضع لـ:
  1. التحقق من بصمة `payloadSha256` القياسية.
  2. التحقق من التوقيع الرقمي `SHA256withECDSA`.
  3. منع الرجوع لإصدار أقدم (`versionCode <= current.versionCode`).
  4. التبديل الذري (`active_bundle.json.tmp` -> `active_bundle.json`) مع نسخة احتياطية للاسترجاع عند أي خلل.
- تنبيه صريح عند مرور أكثر من **14 يوماً** على تاريخ إصدار الحزمة، مع خفض السقف الأقصى لمؤشر الجاهزية.

### 2. الفحص العميق للتطبيقات والملفات والأرشيفات والوسائط
- **`AppSecurityScanner`**: يفحص التطبيقات الظاهرة عبر `<queries>` المتوافقة مع سياسات المتجر، شهادة التوقيع، المكونات المصدّرة غير المحمية (`exported`)، الصلاحيات الحساسة، مصادر التثبيت، وبنية APK/DEX عبر الارتباط متعدد المؤشرات (لا تُعتبر صلاحية واحدة دليلاً قاطعاً وحدها).
- **`FileSecurityScanner` & `MediaDocumentForensics`**:
  - حساب فعلي لبصمتي **SHA-256** و**MD5**.
  - كشف اختراق المسارات **ZipSlip (`../`)** وقنابل الضغط **ZipBomb** ضمن حدود الذاكرة والمهلة (`ScanLimitConfig.QUICK_PRESET` مقابل `ScanLimitConfig.FULL_PRESET`) مع دعم الإلغاء التعاوني (`ensureActive()`).
  - كشف صور وفيديوهات **Polyglot** (حمولات ZIP/ELF/DEX/سكربتات بعد علامات `JPEG EOI` و`PNG IEND`) ومستندات PDF الملغومة (`/JavaScript` و`/OpenAction` و`/Launch`).

### 3. خزينة الحجر الصحي المشفّرة (`QuarantineVaultManager`)
- تشفير الملفات المعزولة محلياً باستخدام **AES-256-GCM** عبر `AndroidKeyStore` داخل `filesDir/quarantine_vault/`.
- التحقق من **GCM Tag** وبصمة **SHA-256** قبل حذف الملف المصدر أو عند فك التشفير للاستعادة، مع مربع تأكيد صريح للمستخدم للاستعادة أو الحذف النهائي.

### 4. السجل السلوكي المحلي وجدار الحماية وفاحص الروابط
- **`BehavioralMonitor` (Room v2 — `behavioral_events`)**: يسجل تغير الصلاحيات الصامت، تبدّل مصدر التثبيت أو شهادة التوقيع، تراكم المؤشرات الخطرة، وتنبيهات فخاخ الفدية (`RansomwareCanaryEngine`).
- **جدار الحماية المحلي (`SecurityFirewallVpnService` + `FirewallStateBus`)**: حظر محلي لكل تطبيق أو وضع الإغلاق الكامل، مع رسائل أخطاء صريحة عند غياب إذن Android VPN أو فشل تأسيس الواجهة (دون ادعاء تصفية DNS غير مفعّلة).
- **فاحص الروابط (`UrlPhishingAnalyzer`)**: فحص محلي لأحرف التمويه (Homograph/Punycode)، المنافذ المشبوهة، `http://` لصفحات الدخول، وتوضيح صريح عند تعذر الفحص الحي عبر الشبكة.
- **عزل النسخ الاحتياطي (`backup_rules.xml` & `data_extraction_rules.xml`)**: استبعاد قواعد البيانات المحلية وخزينة الحجر ومخزن القواعد وتفضيلات DataStore من النسخ السحابي التلقائي.

---

## قيود النظام وصلاحيات Android (Google Play Compliance)

- لا يطلب التطبيق صلاحيات حساسة مقيدة مثل: `QUERY_ALL_PACKAGES` أو `MANAGE_EXTERNAL_STORAGE` أو `READ_MEDIA_IMAGES` أو `READ_MEDIA_VIDEO` أو `BIND_ACCESSIBILITY_SERVICE` أو `BIND_DEVICE_ADMIN`.
- بسبب قيود عزل التطبيقات (Sandbox) في Android، لا يستطيع أي تطبيق عادي فحص الذاكرة العشوائية لتطبيقات أخرى أو ملفات النظام المحمية، ويتم فحص الملفات والمجلدات والبطاقات الخارجية بأمان عبر **SAF** و**Android Photo Picker**.
- السحابة (Firebase Auth / Firestore) اختيارية تماماً للمزامنة ولا تؤثر على عمل أي وحدة فحص أو حجر أو جدار محلي عند العمل دون إنترنت.

---

## الاختبارات والتكامل المستمر (Testing & CI)

### تشغيل الاختبارات محلياً
```bash
./gradlew :app:testDebugUnitTest
./gradlew lintDebug assembleDebug
```

تشمل حزمة الاختبارات الحالية (`app/src/test/java/com/example/`):
- `RuleEngineAndBundleTest`: التحقق من توقيع ECDSA P-256، رفض التلاعب، منع الـ Downgrade، التبديل الذري، واكتمال الفئات الـ 11.
- `DeepScannerForensicsTest`: EICAR، ZipSlip، ZipBomb، الأرشيفات التالفة (`NOT_FULLY_SCANNED`)، Polyglot PNG، PDF ملغوم، مقارنة `QUICK` و`FULL`، والإلغاء التعاوني، وسقف النتيجة الصادق.
- `QuarantineVaultAndBehaviorTest`: تشفير AES-256-GCM في الحجر، فك التشفير والتحقق من SHA-256، رفض العبث بوسم GCM، وسجل Room v2 السلوكي.
- `UrlFirewallBackupSecurityTest`: المنافذ المشبوهة، تعذر الاتصال الحي في URL، خريطة أخطاء VPN، واستثناءات `backup_rules.xml`.
- `SecurityScreensComposeTest`: اختبارات واجهة Compose لبطاقات الرئيسية، خطأ الجدار، عمق الفحص، إدارة القواعد، وتأكيد الحذف في الحجر.
- `AuthAndSecurityUnitTest`: مصادقة Firebase ومعالجة الأخطاء وفاحص الحافظة وإعدادات الجهاز.

### مسار GitHub Actions (`.github/workflows/android-release.yml`)
- عند كل `pull_request` أو `push` على `main`/`master`: تشغيل `testDebugUnitTest` و`lintDebug` و`assembleDebug` ورفع تقارير الفحص.
- عند الوسوم `v*` أو التشغيل اليدوي: بناء APK وAAB موقعين باستخدام أسرار مستودع GitHub (`RELEASE_KEYSTORE_BASE64`, `STORE_PASSWORD`, `KEY_PASSWORD`).
