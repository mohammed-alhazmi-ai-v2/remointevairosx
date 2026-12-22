package com.example.security.engine

import android.content.Context
import android.content.Intent
import android.content.SharedPreferences
import android.net.Uri
import android.provider.DocumentsContract
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.security.MessageDigest

enum class CanaryTrapStatus(val labelAr: String) {
    UNARMED("غير مفعّل"),
    INTACT("سليم ومحمي"),
    BREACHED("تحذير! تم المساس بالفخ"),
}

data class CanaryFileState(
    val fileName: String,
    val expectedHashPrefix: String,
    val currentStatus: CanaryTrapStatus,
    val locationLabel: String = "منطقة محمية داخلية",
)

data class CanaryTrapReport(
    val overallStatus: CanaryTrapStatus,
    val armedAtMillis: Long,
    val lastCheckedMillis: Long,
    val files: List<CanaryFileState>,
    val breachReasonAr: String? = null,
    val hasSharedStorageTraps: Boolean = false,
    val scopeLimitationAr: String = "يراقب ملفات الطُعم الموضعية والمجلدات المرخصة عبر SAF فقط؛ ولا يعترض كل كتابة على النظام.",
)

/**
 * Exclusive EDR-grade defense: Ransomware Canary Decoy Trap.
 * Places harmless decoy files with SHA-256 fingerprints in BOTH:
 * 1) App-private storage (detects root-level / local tamper)
 * 2) Optional user-authorized Shared Storage / Downloads / SD folders via Android SAF
 *    (detects real-world ransomware encrypting user folders!).
 */
class RansomwareCanaryEngine(private val context: Context) {

    private val prefs: SharedPreferences =
        context.getSharedPreferences("remo_canary_trap", Context.MODE_PRIVATE)

    private val decoyDir: File
        get() = File(context.filesDir, "remo_canary_trap").apply {
            if (!exists()) mkdirs()
        }

    private val decoyDefinitions = listOf(
        "vault_notes_backup.txt" to "REMO-CANARY-INTEGRITY-TOKEN-01: Do not modify or encrypt this decoy file.\n",
        "finance_summary_decoy.csv" to "id,label,status\n1,REMO_CANARY_TRAP_02,PROTECTED\n",
        "device_config_canary.json" to "{\"guard\":\"remo_antivirus\",\"canary\":3,\"state\":\"intact\"}\n",
    )

    fun armCanaryTraps(): CanaryTrapReport {
        val hashes = JSONObject()
        val now = System.currentTimeMillis()
        decoyDefinitions.forEach { (name, content) ->
            val file = File(decoyDir, name)
            file.writeText(content, Charsets.UTF_8)
            val hash = sha256(file)
            hashes.put(name, hash)
        }
        prefs.edit()
            .putString(KEY_HASHES, hashes.toString())
            .putLong(KEY_ARMED_AT, now)
            .putLong(KEY_LAST_CHECKED, now)
            .apply()
        return checkIntegrity()
    }

    /**
     * Plants a harmless decoy file inside a user-authorized shared folder (SAF DocumentTree)
     * so real-world ransomware attacking shared Documents/Downloads is caught immediately.
     */
    fun armSharedFolderCanary(treeUri: Uri): Pair<Boolean, CanaryTrapReport> {
        return try {
            try {
                context.contentResolver.takePersistableUriPermission(
                    treeUri,
                    Intent.FLAG_GRANT_READ_URI_PERMISSION or Intent.FLAG_GRANT_WRITE_URI_PERMISSION,
                )
            } catch (_: Exception) {
            }

            val rootDocId = DocumentsContract.getTreeDocumentId(treeUri)
            val parentDocUri = DocumentsContract.buildDocumentUriUsingTree(treeUri, rootDocId)
            val folderLabel = rootDocId.substringAfterLast(":").ifBlank { "مجلد مشترك" }
            val decoyName = ".remo_canary_guard_${System.currentTimeMillis() % 10000}.txt"
            val decoyText = "REMO-SHARED-CANARY-TRAP: Do not modify or encrypt ($folderLabel).\n"
            val bytes = decoyText.toByteArray(Charsets.UTF_8)
            val expectedHash = sha256Bytes(bytes)

            val createdUri = DocumentsContract.createDocument(
                context.contentResolver,
                parentDocUri,
                "text/plain",
                decoyName,
            ) ?: return false to checkIntegrity()

            context.contentResolver.openOutputStream(createdUri)?.use { out ->
                out.write(bytes)
                out.flush()
            } ?: return false to checkIntegrity()

            val existing = JSONArray(prefs.getString(KEY_SAF_TRAPS, "[]") ?: "[]")
            val entry = JSONObject().apply {
                put("uri", createdUri.toString())
                put("name", decoyName)
                put("folder", folderLabel)
                put("hash", expectedHash)
            }
            existing.put(entry)
            prefs.edit()
                .putString(KEY_SAF_TRAPS, existing.toString())
                .putLong(KEY_ARMED_AT, System.currentTimeMillis())
                .apply()

            if (prefs.getString(KEY_HASHES, null) == null) {
                armCanaryTraps()
            }
            true to checkIntegrity()
        } catch (_: Exception) {
            false to checkIntegrity()
        }
    }

    fun disarmCanaryTraps(): CanaryTrapReport {
        try {
            decoyDir.listFiles()?.forEach { it.delete() }
        } catch (_: Exception) {
        }
        try {
            val safArr = JSONArray(prefs.getString(KEY_SAF_TRAPS, "[]") ?: "[]")
            for (i in 0 until safArr.length()) {
                val obj = safArr.optJSONObject(i) ?: continue
                val uriStr = obj.optString("uri")
                if (uriStr.isNotBlank()) {
                    try {
                        DocumentsContract.deleteDocument(context.contentResolver, Uri.parse(uriStr))
                    } catch (_: Exception) {
                    }
                }
            }
        } catch (_: Exception) {
        }
        prefs.edit().clear().apply()
        return CanaryTrapReport(
            overallStatus = CanaryTrapStatus.UNARMED,
            armedAtMillis = 0L,
            lastCheckedMillis = 0L,
            files = emptyList(),
            hasSharedStorageTraps = false,
        )
    }

    fun checkIntegrity(): CanaryTrapReport {
        val rawHashes = prefs.getString(KEY_HASHES, null)
            ?: return CanaryTrapReport(
                overallStatus = CanaryTrapStatus.UNARMED,
                armedAtMillis = 0L,
                lastCheckedMillis = 0L,
                files = emptyList(),
                hasSharedStorageTraps = false,
            )

        val armedAt = prefs.getLong(KEY_ARMED_AT, 0L)
        val now = System.currentTimeMillis()
        prefs.edit().putLong(KEY_LAST_CHECKED, now).apply()

        val expectedJson = try {
            JSONObject(rawHashes)
        } catch (_: Exception) {
            return CanaryTrapReport(CanaryTrapStatus.UNARMED, 0L, now, emptyList())
        }

        val states = mutableListOf<CanaryFileState>()
        var breachedReason: String? = null

        decoyDefinitions.forEach { (name, _) ->
            val expectedHash = expectedJson.optString(name, "")
            val file = File(decoyDir, name)
            val status = when {
                !file.exists() -> {
                    breachedReason = "تم حذف أو إعادة تسمية ملف الطُعم ($name)!"
                    CanaryTrapStatus.BREACHED
                }
                sha256(file) != expectedHash -> {
                    breachedReason = "تم تعديل أو تشفير محتوى ملف الطُعم ($name)!"
                    CanaryTrapStatus.BREACHED
                }
                else -> CanaryTrapStatus.INTACT
            }
            states.add(
                CanaryFileState(
                    fileName = name,
                    expectedHashPrefix = expectedHash.take(16),
                    currentStatus = status,
                    locationLabel = "محمية داخلية",
                )
            )
        }

        var hasSaf = false
        try {
            val safArr = JSONArray(prefs.getString(KEY_SAF_TRAPS, "[]") ?: "[]")
            for (i in 0 until safArr.length()) {
                val obj = safArr.optJSONObject(i) ?: continue
                val uriStr = obj.optString("uri")
                val name = obj.optString("name")
                val folder = obj.optString("folder", "مجلد مشترك")
                val expectedHash = obj.optString("hash")
                if (uriStr.isBlank() || expectedHash.isBlank()) continue
                hasSaf = true

                val actualHash = readSha256FromUri(Uri.parse(uriStr))
                val status = when {
                    actualHash == null -> {
                        breachedReason = "تم حذف أو نقل فخ الفدية المشترك ($name في $folder)!"
                        CanaryTrapStatus.BREACHED
                    }
                    actualHash != expectedHash -> {
                        breachedReason = "تنبيه فدية حرج! تم تعديل أو تشفير فخ ($name في $folder)!"
                        CanaryTrapStatus.BREACHED
                    }
                    else -> CanaryTrapStatus.INTACT
                }
                states.add(
                    CanaryFileState(
                        fileName = name,
                        expectedHashPrefix = expectedHash.take(16),
                        currentStatus = status,
                        locationLabel = "مجلد مشترك: $folder",
                    )
                )
            }
        } catch (_: Exception) {
        }

        val overall = if (states.any { it.currentStatus == CanaryTrapStatus.BREACHED }) {
            CanaryTrapStatus.BREACHED
        } else {
            CanaryTrapStatus.INTACT
        }

        return CanaryTrapReport(
            overallStatus = overall,
            armedAtMillis = armedAt,
            lastCheckedMillis = now,
            files = states,
            breachReasonAr = breachedReason,
            hasSharedStorageTraps = hasSaf,
        )
    }

    private fun readSha256FromUri(uri: Uri): String? {
        return try {
            context.contentResolver.openInputStream(uri)?.use { stream ->
                val digest = MessageDigest.getInstance("SHA-256")
                val buf = ByteArray(8 * 1024)
                var read = stream.read(buf)
                while (read > 0) {
                    digest.update(buf, 0, read)
                    read = stream.read(buf)
                }
                digest.digest().joinToString("") { "%02x".format(it) }
            }
        } catch (_: Exception) {
            null
        }
    }

    private fun sha256(file: File): String {
        return try {
            sha256Bytes(file.readBytes())
        } catch (_: Exception) {
            ""
        }
    }

    private fun sha256Bytes(bytes: ByteArray): String {
        val digest = MessageDigest.getInstance("SHA-256")
        return digest.digest(bytes).joinToString("") { "%02x".format(it) }
    }

    companion object {
        private const val KEY_HASHES = "canary_hashes"
        private const val KEY_SAF_TRAPS = "canary_saf_traps"
        private const val KEY_ARMED_AT = "canary_armed_at"
        private const val KEY_LAST_CHECKED = "canary_last_checked"
    }
}
