package com.example.security.engine

import android.content.Context
import android.content.SharedPreferences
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
)

data class CanaryTrapReport(
    val overallStatus: CanaryTrapStatus,
    val armedAtMillis: Long,
    val lastCheckedMillis: Long,
    val files: List<CanaryFileState>,
    val breachReasonAr: String? = null,
)

/**
 * Exclusive EDR-grade defense: Ransomware Canary Decoy Trap.
 * Places tiny harmless decoy files inside app-private storage and fingerprints them
 * with SHA-256. Any unexpected encryption, modification, or deletion triggers an
 * instant critical ransomware warning.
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

    fun disarmCanaryTraps(): CanaryTrapReport {
        try {
            decoyDir.listFiles()?.forEach { it.delete() }
        } catch (_: Exception) {
        }
        prefs.edit().clear().apply()
        return CanaryTrapReport(
            overallStatus = CanaryTrapStatus.UNARMED,
            armedAtMillis = 0L,
            lastCheckedMillis = 0L,
            files = emptyList(),
        )
    }

    fun checkIntegrity(): CanaryTrapReport {
        val rawHashes = prefs.getString(KEY_HASHES, null)
            ?: return CanaryTrapReport(
                overallStatus = CanaryTrapStatus.UNARMED,
                armedAtMillis = 0L,
                lastCheckedMillis = 0L,
                files = emptyList(),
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
                )
            )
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
        )
    }

    private fun sha256(file: File): String {
        return try {
            val digest = MessageDigest.getInstance("SHA-256")
            digest.digest(file.readBytes()).joinToString("") { "%02x".format(it) }
        } catch (_: Exception) {
            ""
        }
    }

    companion object {
        private const val KEY_HASHES = "canary_hashes"
        private const val KEY_ARMED_AT = "canary_armed_at"
        private const val KEY_LAST_CHECKED = "canary_last_checked"
    }
}
