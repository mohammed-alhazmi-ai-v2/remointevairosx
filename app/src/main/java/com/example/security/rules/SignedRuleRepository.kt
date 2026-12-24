package com.example.security.rules

import android.content.Context
import android.net.Uri
import android.util.Base64
import com.example.security.engine.ThreatSignatureDatabase
import com.example.security.model.RiskLevel
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.net.HttpURLConnection
import java.net.URL
import java.security.KeyFactory
import java.security.MessageDigest
import java.security.PublicKey
import java.security.Signature
import java.security.spec.X509EncodedKeySpec
import javax.net.ssl.HttpsURLConnection

/**
 * Offline-first signed local threat rule repository.
 *
 * Security design:
 * - Embeds only an ECDSA P-256 public key (SPKI X.509) — never a private key.
 * - Bundled rules_bundle.json ships in APK assets and is verified by SHA-256 integrity checksum.
 * - External/remote/SAF rule updates MUST carry a valid SHA256withECDSA signature AND a strictly
 *   newer versionCode (anti-downgrade) AND pass full JSON schema validation.
 * - Swaps active rules atomically via temp-file + backup rollback so a corrupt update or
 *   crash cannot wipe working local rules.
 */
class SignedRuleRepository(
    private val context: Context,
    private val trustedPublicKey: PublicKey? = defaultPinnedPublicKey(),
    private val clockMillis: () -> Long = { System.currentTimeMillis() },
) {

    private val vaultDir: File
        get() = File(context.filesDir, "rules_vault").apply {
            if (!exists()) mkdirs()
        }

    private val activeBundleFile: File
        get() = File(vaultDir, "active_bundle.json")

    private val backupBundleFile: File
        get() = File(vaultDir, "active_bundle.json.bak")

    private val historyFile: File
        get() = File(vaultDir, "history.json")

    private val _status = MutableStateFlow(initializeSync())
    val status: StateFlow<RuleBundleStatus> = _status.asStateFlow()

    @Synchronized
    private fun initializeSync(): RuleBundleStatus {
        val activeFile = activeBundleFile
        if (activeFile.exists() && activeFile.length() > 0L) {
            val loaded = runCatching {
                val raw = activeFile.readText(Charsets.UTF_8)
                val parsed = parseAndVerifyBundle(
                    rawJson = raw,
                    requireEcdsaSignature = false,
                    publicKey = trustedPublicKey,
                )
                parsed
            }.getOrNull()
            if (loaded != null && loaded.bundle.rules.isNotEmpty()) {
                ThreatSignatureDatabase.updateActiveBundle(loaded.bundle)
                val sigOk = loaded.signatureVerified
                val verStatus = if (sigOk) {
                    BundleVerificationStatus.VERIFIED_SIGNED
                } else {
                    BundleVerificationStatus.BUNDLED_CHECKSUM_VERIFIED
                }
                return buildStatus(
                    bundle = loaded.bundle,
                    updatedAtMillis = loaded.bundle.createdAtMillis,
                    sizeBytes = activeFile.length(),
                    verificationStatus = verStatus,
                    signatureVerified = sigOk,
                    sourceLabel = if (sigOk) "حزمة موقّعة محلية / Local Signed Vault" else "الحزمة المدمجة / Bundled Assets",
                )
            }
        }

        // Fall back to bundled APK asset or compiled-in default bundle
        val assetBundleText = runCatching {
            context.assets.open("rules_bundle.json").bufferedReader(Charsets.UTF_8).use { it.readText() }
        }.getOrNull()

        if (!assetBundleText.isNullOrBlank()) {
            val parsedAsset = runCatching {
                parseAndVerifyBundle(
                    rawJson = assetBundleText,
                    requireEcdsaSignature = false,
                    publicKey = trustedPublicKey,
                )
            }.getOrNull()
            if (parsedAsset != null) {
                ThreatSignatureDatabase.updateActiveBundle(parsedAsset.bundle)
                val sigOk = parsedAsset.signatureVerified
                return buildStatus(
                    bundle = parsedAsset.bundle,
                    updatedAtMillis = parsedAsset.bundle.createdAtMillis,
                    sizeBytes = assetBundleText.toByteArray(Charsets.UTF_8).size.toLong(),
                    verificationStatus = if (sigOk) {
                        BundleVerificationStatus.VERIFIED_SIGNED
                    } else {
                        BundleVerificationStatus.BUNDLED_CHECKSUM_VERIFIED
                    },
                    signatureVerified = sigOk,
                    sourceLabel = "حزمة التطبيق المدمجة / Bundled Assets",
                )
            }
        }

        val fallback = ThreatSignatureDatabase.defaultFallbackBundle()
        ThreatSignatureDatabase.updateActiveBundle(fallback)
        return buildStatus(
            bundle = fallback,
            updatedAtMillis = fallback.createdAtMillis,
            sizeBytes = 0L,
            verificationStatus = BundleVerificationStatus.BUNDLED_CHECKSUM_VERIFIED,
            signatureVerified = false,
            sourceLabel = "القواعد الافتراضية المدمجة / Built-in Fallback",
        )
    }

    /** Re-verifies current active rules integrity without requiring network access. */
    suspend fun verifyLocalIntegrity(): RuleBundleStatus = withContext(Dispatchers.IO) {
        val next = initializeSync()
        _status.value = next
        next
    }

    /**
     * Imports and applies a signed `.json` rule bundle picked by the user via Android SAF.
     * Enforces SHA-256 checksum + ECDSA signature + anti-downgrade + atomic swap.
     */
    suspend fun importSignedBundleFromUri(
        uri: Uri,
        requireSignature: Boolean = true,
    ): RuleUpdateOutcome = withContext(Dispatchers.IO) {
        try {
            val raw = context.contentResolver.openInputStream(uri)?.use { stream ->
                val bytes = ByteArray(MAX_BUNDLE_BYTES + 1)
                var total = 0
                while (total < bytes.size) {
                    val n = stream.read(bytes, total, bytes.size - total)
                    if (n <= 0) break
                    total += n
                }
                if (total > MAX_BUNDLE_BYTES) {
                    return@withContext RuleUpdateOutcome.RejectedCorruptOrSchema(
                        "حجم حزمة القواعد يتجاوز الحد الأقصى المسموح (2 MB)."
                    )
                }
                String(bytes, 0, total, Charsets.UTF_8)
            } ?: return@withContext RuleUpdateOutcome.RejectedCorruptOrSchema("تعذر فتح ملف حزمة القواعد المحدد.")

            applyIncomingBundleJson(
                rawJson = raw,
                sourceLabel = "استيراد محلي (SAF)",
                requireEcdsaSignature = requireSignature,
            )
        } catch (e: Exception) {
            RuleUpdateOutcome.RejectedCorruptOrSchema(e.message ?: "تعذر قراءة حزمة القواعد.")
        }
    }

    /**
     * Optional HTTPS signed bundle fetch. Requires explicit `https://` feed URL.
     * On offline or HTTP errors, returns NetworkError and leaves local active rules untouched.
     */
    suspend fun downloadAndApplySignedBundle(
        feedUrl: String,
        requireSignature: Boolean = true,
    ): RuleUpdateOutcome = withContext(Dispatchers.IO) {
        val trimmed = feedUrl.trim()
        if (!trimmed.startsWith("https://", ignoreCase = true)) {
            return@withContext RuleUpdateOutcome.NetworkError(
                "يُسمح بالتنزيل عبر HTTPS فقط لحماية سلامة التحديثات."
            )
        }
        var conn: HttpURLConnection? = null
        try {
            val url = URL(trimmed)
            conn = (url.openConnection() as? HttpsURLConnection)?.apply {
                connectTimeout = 5000
                readTimeout = 7000
                requestMethod = "GET"
                useCaches = false
                setRequestProperty("Cache-Control", "no-cache")
                setRequestProperty("Accept", "application/json")
                setRequestProperty("User-Agent", "RemoAntivirus-RuleUpdater/1.0")
            } ?: return@withContext RuleUpdateOutcome.NetworkError("اتصال HTTPS غير مدعوم لهذا الرابط.")

            val code = conn.responseCode
            if (code !in 200..299) {
                return@withContext RuleUpdateOutcome.NetworkError("استجابة الخادم غير ناجحة (HTTP $code).")
            }
            val raw = conn.inputStream.bufferedReader(Charsets.UTF_8).use { reader ->
                val text = reader.readText()
                if (text.toByteArray(Charsets.UTF_8).size > MAX_BUNDLE_BYTES) {
                    return@withContext RuleUpdateOutcome.RejectedCorruptOrSchema("حزمة القواعد أكبر من 2 MB.")
                }
                text
            }
            applyIncomingBundleJson(
                rawJson = raw,
                sourceLabel = "تحديث عبر HTTPS",
                requireEcdsaSignature = requireSignature,
            )
        } catch (e: Exception) {
            RuleUpdateOutcome.NetworkError("تعذر الاتصال بمصدر التحديث — استمر بالاعتماد على القواعد المحلية.")
        } finally {
            conn?.disconnect()
        }
    }

    /**
     * Refreshes the signed rules from the project's public release feed.
     * The feed is only a transport source; the pinned ECDSA key, checksum,
     * schema and anti-downgrade checks remain mandatory in applyIncomingBundleJson.
     */
    suspend fun refreshDefaultSignedBundle(): RuleUpdateOutcome =
        downloadAndApplySignedBundle(DEFAULT_RULE_FEED_URL, requireSignature = true)

    @Synchronized
    fun applyIncomingBundleJson(
        rawJson: String,
        sourceLabel: String,
        requireEcdsaSignature: Boolean = true,
    ): RuleUpdateOutcome {
        val parsed = try {
            parseAndVerifyBundle(
                rawJson = rawJson,
                requireEcdsaSignature = requireEcdsaSignature,
                publicKey = trustedPublicKey,
            )
        } catch (sigEx: InvalidBundleSignatureException) {
            return RuleUpdateOutcome.RejectedInvalidSignature(sigEx.message ?: "فشل التحقق من التوقيع الرقمي.")
        } catch (schemaEx: InvalidBundleSchemaException) {
            return RuleUpdateOutcome.RejectedCorruptOrSchema(schemaEx.message ?: "صيغة حزمة القواعد تالفة أو غير صالحة.")
        } catch (e: Exception) {
            return RuleUpdateOutcome.RejectedCorruptOrSchema(e.message ?: "تعذر تحليل حزمة القواعد.")
        }

        val currentBundle = ThreatSignatureDatabase.currentBundle()
        val incoming = parsed.bundle

        if (incoming.versionCode == currentBundle.versionCode) {
            return RuleUpdateOutcome.AlreadyUpToDate(incoming.versionName, incoming.versionCode)
        }
        if (incoming.versionCode < currentBundle.versionCode) {
            return RuleUpdateOutcome.RejectedDowngrade(
                currentVersionCode = currentBundle.versionCode,
                incomingVersionCode = incoming.versionCode,
            )
        }

        val oldIds = currentBundle.rules.map { it.id }.toSet()
        val newIds = incoming.rules.map { it.id }.toSet()
        val addedCount = (newIds - oldIds).size
        val removedCount = (oldIds - newIds).size

        // Atomic write with backup rollback
        val target = activeBundleFile
        val tempFile = File(vaultDir, "active_bundle.json.tmp")
        val bakFile = backupBundleFile
        var backedUp = false
        try {
            tempFile.writeText(rawJson, Charsets.UTF_8)
            val reread = parseAndVerifyBundle(
                rawJson = tempFile.readText(Charsets.UTF_8),
                requireEcdsaSignature = requireEcdsaSignature,
                publicKey = trustedPublicKey,
            )
            if (reread.bundle.versionCode != incoming.versionCode) {
                throw IllegalStateException("Atomic write verification mismatch")
            }

            if (target.exists()) {
                if (bakFile.exists()) bakFile.delete()
                if (target.copyTo(bakFile, overwrite = true).exists()) {
                    backedUp = true
                }
                if (target.exists() && !target.delete()) {
                    // Fallback overwrite if delete fails on FS
                    tempFile.copyTo(target, overwrite = true)
                    tempFile.delete()
                } else if (!tempFile.renameTo(target)) {
                    tempFile.copyTo(target, overwrite = true)
                    tempFile.delete()
                }
            } else {
                if (!tempFile.renameTo(target)) {
                    tempFile.copyTo(target, overwrite = true)
                    tempFile.delete()
                }
            }
        } catch (e: Exception) {
            tempFile.delete()
            if (backedUp && bakFile.exists()) {
                runCatching { bakFile.copyTo(target, overwrite = true) }
            }
            return RuleUpdateOutcome.RejectedCorruptOrSchema("فشل الحفظ الذري لحزمة القواعد وتمت استعادة النسخة السابقة.")
        }

        val appliedAt = clockMillis()
        appendHistoryEntry(
            RuleBundleHistoryEntry(
                versionName = incoming.versionName,
                versionCode = incoming.versionCode,
                appliedAtMillis = appliedAt,
                rulesCount = incoming.rules.size,
                addedCount = addedCount,
                removedCount = removedCount,
                sourceLabel = sourceLabel,
                signatureVerified = parsed.signatureVerified,
            )
        )

        ThreatSignatureDatabase.updateActiveBundle(incoming)
        val verStatus = if (parsed.signatureVerified) {
            BundleVerificationStatus.VERIFIED_SIGNED
        } else {
            BundleVerificationStatus.BUNDLED_CHECKSUM_VERIFIED
        }
        val nextStatus = buildStatus(
            bundle = incoming,
            updatedAtMillis = appliedAt,
            sizeBytes = target.length(),
            verificationStatus = verStatus,
            signatureVerified = parsed.signatureVerified,
            sourceLabel = sourceLabel,
        )
        _status.value = nextStatus
        return RuleUpdateOutcome.Success(
            status = nextStatus,
            addedCount = addedCount,
            removedCount = removedCount,
        )
    }

    private fun buildStatus(
        bundle: RuleBundle,
        updatedAtMillis: Long,
        sizeBytes: Long,
        verificationStatus: BundleVerificationStatus,
        signatureVerified: Boolean,
        sourceLabel: String,
    ): RuleBundleStatus {
        val now = clockMillis()
        val ageMs = now - bundle.createdAtMillis.coerceAtLeast(0L)
        val outdated = bundle.createdAtMillis > 0L && ageMs > OUTDATED_THRESHOLD_MILLIS
        val counts = RuleCategory.entries.associateWith { cat ->
            bundle.rules.count { it.category == cat }
        }
        return RuleBundleStatus(
            bundleId = bundle.bundleId,
            versionName = bundle.versionName,
            versionCode = bundle.versionCode,
            createdAtIso = bundle.createdAtIso,
            rulesCount = bundle.rules.size,
            updatedAtMillis = updatedAtMillis,
            sizeBytes = sizeBytes,
            verificationStatus = verificationStatus,
            signatureVerified = signatureVerified,
            sourceLabel = sourceLabel,
            isOutdated = outdated,
            categoryCounts = counts,
            history = readHistoryEntries(),
        )
    }

    private fun appendHistoryEntry(entry: RuleBundleHistoryEntry) {
        val current = readHistoryEntries().toMutableList()
        current.add(0, entry)
        val trimmed = current.take(15)
        val arr = JSONArray()
        trimmed.forEach { h ->
            arr.put(
                JSONObject().apply {
                    put("versionName", h.versionName)
                    put("versionCode", h.versionCode)
                    put("appliedAtMillis", h.appliedAtMillis)
                    put("rulesCount", h.rulesCount)
                    put("addedCount", h.addedCount)
                    put("removedCount", h.removedCount)
                    put("sourceLabel", h.sourceLabel)
                    put("signatureVerified", h.signatureVerified)
                }
            )
        }
        runCatching {
            historyFile.writeText(arr.toString(), Charsets.UTF_8)
        }
    }

    private fun readHistoryEntries(): List<RuleBundleHistoryEntry> {
        if (!historyFile.exists()) return emptyList()
        return runCatching {
            val arr = JSONArray(historyFile.readText(Charsets.UTF_8))
            buildList {
                for (i in 0 until arr.length()) {
                    val o = arr.optJSONObject(i) ?: continue
                    add(
                        RuleBundleHistoryEntry(
                            versionName = o.optString("versionName"),
                            versionCode = o.optInt("versionCode"),
                            appliedAtMillis = o.optLong("appliedAtMillis"),
                            rulesCount = o.optInt("rulesCount"),
                            addedCount = o.optInt("addedCount"),
                            removedCount = o.optInt("removedCount"),
                            sourceLabel = o.optString("sourceLabel"),
                            signatureVerified = o.optBoolean("signatureVerified", false),
                        )
                    )
                }
            }
        }.getOrDefault(emptyList())
    }

    data class VerifiedBundleParse(
        val bundle: RuleBundle,
        val signatureVerified: Boolean,
    )

    class InvalidBundleSignatureException(message: String) : IllegalArgumentException(message)
    class InvalidBundleSchemaException(message: String) : IllegalArgumentException(message)

    companion object {
        private const val MAX_BUNDLE_BYTES = 2 * 1024 * 1024
        const val OUTDATED_THRESHOLD_MILLIS = 14L * 24L * 60L * 60L * 1000L
        const val DEFAULT_RULE_FEED_URL =
            "https://raw.githubusercontent.com/mohammed-alhazmi-ai-v2/remointevairosx/main/app/src/main/assets/rules_bundle.json"

        /**
         * Pinned ECDSA P-256 public key (SPKI X.509 DER Base64) used to verify externally distributed
         * signed rule bundles. The corresponding private key is never bundled in this repository.
         */
        const val PINNED_RULE_PUBLIC_KEY_SPKI_BASE64 =
            "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE7MwTGWiYvWvU4OCNIBcLLkIKALlTGci4QPQclrZV/PAtxsLnjqyMvO0fX5jkMWZXRPVy4SCPAjhtUR2aY1tL/A=="

        fun defaultPinnedPublicKey(): PublicKey? = runCatching {
            val bytes = Base64.decode(PINNED_RULE_PUBLIC_KEY_SPKI_BASE64, Base64.DEFAULT)
            KeyFactory.getInstance("EC").generatePublic(X509EncodedKeySpec(bytes))
        }.getOrNull()

        fun parseAndVerifyBundle(
            rawJson: String,
            requireEcdsaSignature: Boolean,
            publicKey: PublicKey?,
        ): VerifiedBundleParse {
            val root = try {
                JSONObject(rawJson)
            } catch (e: Exception) {
                throw InvalidBundleSchemaException("تنسيق JSON غير صالح.")
            }

            val bundleId = root.optString("bundleId").trim()
            val versionName = root.optString("versionName").trim()
            val versionCode = root.optInt("versionCode", -1)
            val createdAtIso = root.optString("createdAtIso").trim()
            val createdAtMillis = root.optLong("createdAtMillis", -1L)
            val signatureAlg = root.optString("signatureAlg").trim()
            val signatureBase64 = root.optString("signatureBase64").trim()
            val declaredPayloadSha = root.optString("payloadSha256").trim().lowercase()

            if (bundleId.isBlank() || versionName.isBlank() || versionCode <= 0 || createdAtMillis <= 0L) {
                throw InvalidBundleSchemaException("بيانات تعريف الحزمة غير مكتملة (bundleId/versionCode).")
            }
            if (declaredPayloadSha.length != 64) {
                throw InvalidBundleSchemaException("بصمة payloadSha256 مفقودة أو غير صالحة.")
            }

            val rulesJson = root.optJSONArray("rules")
                ?: throw InvalidBundleSchemaException("قائمة القواعد مفقودة داخل الحزمة.")
            if (rulesJson.length() == 0) {
                throw InvalidBundleSchemaException("حزمة القواعد فارغة.")
            }

            val parsedRules = ArrayList<ThreatRule>(rulesJson.length())
            val seenIds = HashSet<String>()
            for (i in 0 until rulesJson.length()) {
                val r = rulesJson.optJSONObject(i)
                    ?: throw InvalidBundleSchemaException("قاعدة تالفة عند الفهرس $i.")
                val id = r.optString("id").trim()
                val pattern = r.optString("pattern")
                if (id.isBlank() || pattern.isBlank() || !seenIds.add(id)) {
                    throw InvalidBundleSchemaException("معرّف أو نمط قاعدة غير صالح: $id")
                }
                val category = RuleCategory.entries.firstOrNull {
                    it.name.equals(r.optString("category"), ignoreCase = true) ||
                        it.id.equals(r.optString("category"), ignoreCase = true)
                } ?: throw InvalidBundleSchemaException("فئة قاعدة غير معروفة: ${r.optString("category")}")

                val matchType = RuleMatchType.entries.firstOrNull {
                    it.name.equals(r.optString("matchType"), ignoreCase = true)
                } ?: throw InvalidBundleSchemaException("نوع مطابقة غير معروف: ${r.optString("matchType")}")

                val confidence = RuleConfidence.entries.firstOrNull {
                    it.name.equals(r.optString("confidence"), ignoreCase = true)
                } ?: RuleConfidence.SUSPICIOUS

                val severity = RiskLevel.entries.firstOrNull {
                    it.name.equals(r.optString("severity"), ignoreCase = true)
                } ?: RiskLevel.WARNING

                val fpRisk = FalsePositiveRisk.entries.firstOrNull {
                    it.name.equals(r.optString("falsePositiveRisk"), ignoreCase = true)
                } ?: FalsePositiveRisk.MEDIUM

                val points = r.optInt("points", 20).coerceIn(1, 100)
                val titleAr = r.optString("titleAr").trim().ifBlank { id }
                val titleEn = r.optString("titleEn").trim().ifBlank { titleAr }
                val detailAr = r.optString("detailAr").trim().ifBlank { titleAr }
                val detailEn = r.optString("detailEn").trim().ifBlank { titleEn }
                val remediationAr = r.optString("remediationAr").trim().ifBlank { "راجع المصدر قبل الفتح أو التثبيت." }
                val remediationEn = r.optString("remediationEn").trim().ifBlank { "Review the source carefully before opening or installing." }
                val secondaryValue = if (r.has("secondaryValue") && !r.isNull("secondaryValue")) {
                    r.optString("secondaryValue").takeIf { it.isNotBlank() }
                } else null

                parsedRules.add(
                    ThreatRule(
                        id = id,
                        category = category,
                        matchType = matchType,
                        pattern = pattern,
                        confidence = confidence,
                        severity = severity,
                        falsePositiveRisk = fpRisk,
                        points = points,
                        titleAr = titleAr,
                        titleEn = titleEn,
                        detailAr = detailAr,
                        detailEn = detailEn,
                        remediationAr = remediationAr,
                        remediationEn = remediationEn,
                        secondaryValue = secondaryValue,
                    )
                )
            }

            val installersArr = root.optJSONArray("trustedInstallers") ?: JSONArray()
            val trustedInstallers = buildSet {
                for (i in 0 until installersArr.length()) {
                    installersArr.optString(i).trim().takeIf { it.isNotBlank() }?.let(::add)
                }
            }

            val brandsObj = root.optJSONObject("officialBrandPackages") ?: JSONObject()
            val officialBrandPackages = buildMap {
                val keys = brandsObj.keys()
                while (keys.hasNext()) {
                    val brand = keys.next()
                    val arr = brandsObj.optJSONArray(brand) ?: continue
                    val prefixes = buildList {
                        for (i in 0 until arr.length()) {
                            arr.optString(i).trim().takeIf { it.isNotBlank() }?.let(::add)
                        }
                    }
                    if (prefixes.isNotEmpty()) put(brand, prefixes)
                }
            }

            val bundle = RuleBundle(
                bundleId = bundleId,
                versionName = versionName,
                versionCode = versionCode,
                createdAtIso = createdAtIso,
                createdAtMillis = createdAtMillis,
                signatureAlg = signatureAlg,
                signatureBase64 = signatureBase64,
                payloadSha256 = declaredPayloadSha,
                rules = parsedRules,
                trustedInstallers = trustedInstallers,
                officialBrandPackages = officialBrandPackages,
            )

            // 1. Canonical SHA-256 check
            val canonicalBytes = canonicalPayloadBytes(bundle)
            val actualPayloadSha = MessageDigest.getInstance("SHA-256")
                .digest(canonicalBytes)
                .joinToString("") { "%02x".format(it) }
            if (actualPayloadSha != declaredPayloadSha) {
                throw InvalidBundleSignatureException("بصمة سلامة القواعد (SHA-256) لا تطابق المحتوى — قد تكون الحزمة معدّلة.")
            }

            // 2. ECDSA verification
            var sigVerified = false
            if (signatureBase64.isNotBlank() && signatureAlg == "SHA256withECDSA" && publicKey != null) {
                val sigBytes = try {
                    Base64.decode(signatureBase64, Base64.DEFAULT)
                } catch (e: Exception) {
                    throw InvalidBundleSignatureException("توقيع Base64 غير صالح.")
                }
                val verifier = Signature.getInstance("SHA256withECDSA")
                verifier.initVerify(publicKey)
                verifier.update(canonicalBytes)
                sigVerified = verifier.verify(sigBytes)
                if (!sigVerified) {
                    throw InvalidBundleSignatureException("التوقيع الرقمي ECDSA غير صحيح للحزمة.")
                }
            } else if (requireEcdsaSignature) {
                throw InvalidBundleSignatureException("الحزمة غير موقّعة بـ SHA256withECDSA ولا يمكن اعتمادها كتحديث خارجي.")
            }

            return VerifiedBundleParse(bundle = bundle, signatureVerified = sigVerified)
        }

        fun canonicalPayloadBytes(bundle: RuleBundle): ByteArray {
            val sb = StringBuilder()
            sb.append(bundle.bundleId).append('|')
            sb.append(bundle.versionName).append('|')
            sb.append(bundle.versionCode).append('|')
            sb.append(bundle.createdAtIso).append('|')
            sb.append(bundle.createdAtMillis).append('|')
            bundle.trustedInstallers.sorted().forEach { sb.append(it).append(';') }
            sb.append('|')
            bundle.officialBrandPackages.keys.sorted().forEach { brand ->
                sb.append(brand).append('=')
                sb.append(bundle.officialBrandPackages[brand].orEmpty().sorted().joinToString(","))
                sb.append(';')
            }
            sb.append('|')
            bundle.rules.sortedBy { it.id }.forEach { r ->
                sb.append(r.id).append(':')
                    .append(r.category.name).append(':')
                    .append(r.matchType.name).append(':')
                    .append(r.pattern).append(':')
                    .append(r.confidence.name).append(':')
                    .append(r.severity.name).append(':')
                    .append(r.falsePositiveRisk.name).append(':')
                    .append(r.points).append(':')
                    .append(r.secondaryValue.orEmpty())
                    .append('\n')
            }
            return sb.toString().toByteArray(Charsets.UTF_8)
        }

        fun serializeBundleToJson(bundle: RuleBundle): String {
            val root = JSONObject()
            root.put("bundleId", bundle.bundleId)
            root.put("versionName", bundle.versionName)
            root.put("versionCode", bundle.versionCode)
            root.put("createdAtIso", bundle.createdAtIso)
            root.put("createdAtMillis", bundle.createdAtMillis)
            root.put("signatureAlg", bundle.signatureAlg)
            root.put("signatureBase64", bundle.signatureBase64)
            val payloadBytes = canonicalPayloadBytes(bundle)
            val payloadSha = MessageDigest.getInstance("SHA-256")
                .digest(payloadBytes)
                .joinToString("") { "%02x".format(it) }
            root.put("payloadSha256", payloadSha)

            val installersArr = JSONArray()
            bundle.trustedInstallers.sorted().forEach { installersArr.put(it) }
            root.put("trustedInstallers", installersArr)

            val brandsObj = JSONObject()
            bundle.officialBrandPackages.keys.sorted().forEach { brand ->
                val arr = JSONArray()
                bundle.officialBrandPackages[brand].orEmpty().forEach { arr.put(it) }
                brandsObj.put(brand, arr)
            }
            root.put("officialBrandPackages", brandsObj)

            val rulesArr = JSONArray()
            bundle.rules.forEach { r ->
                rulesArr.put(
                    JSONObject().apply {
                        put("id", r.id)
                        put("category", r.category.name)
                        put("matchType", r.matchType.name)
                        put("pattern", r.pattern)
                        put("confidence", r.confidence.name)
                        put("severity", r.severity.name)
                        put("falsePositiveRisk", r.falsePositiveRisk.name)
                        put("points", r.points)
                        put("titleAr", r.titleAr)
                        put("titleEn", r.titleEn)
                        put("detailAr", r.detailAr)
                        put("detailEn", r.detailEn)
                        put("remediationAr", r.remediationAr)
                        put("remediationEn", r.remediationEn)
                        if (!r.secondaryValue.isNullOrBlank()) {
                            put("secondaryValue", r.secondaryValue)
                        }
                    }
                )
            }
            root.put("rules", rulesArr)
            return root.toString(2)
        }
    }
}
