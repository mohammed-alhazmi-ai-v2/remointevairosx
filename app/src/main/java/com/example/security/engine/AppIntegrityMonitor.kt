package com.example.security.engine

import android.content.Context
import android.content.SharedPreferences
import com.example.security.model.AppAuditResult
import org.json.JSONArray
import org.json.JSONObject

data class IntegrityDriftAlert(
    val packageName: String,
    val appName: String,
    val addedPermissions: List<String>,
    val installerChanged: Boolean,
    val oldInstaller: String,
    val newInstaller: String,
    val versionChanged: Boolean,
    val oldVersion: String,
    val newVersion: String,
)

data class IntegritySnapshotSummary(
    val capturedAtMillis: Long,
    val appCount: Int,
    val alerts: List<IntegrityDriftAlert>,
)

/**
 * Exclusive feature: App Integrity Drift Monitor.
 * Saves a local baseline snapshot of every installed app's sensitive permissions,
 * version, and installer source, then detects silent "permission creep" or
 * installer hijacking after updates.
 */
class AppIntegrityMonitor(context: Context) {

    private val prefs: SharedPreferences =
        context.getSharedPreferences("remo_integrity_baseline", Context.MODE_PRIVATE)

    fun captureBaseline(apps: List<AppAuditResult>): Long {
        val now = System.currentTimeMillis()
        val root = JSONObject()
        root.put("capturedAt", now)
        val arr = JSONArray()
        apps.forEach { app ->
            val obj = JSONObject()
            obj.put("pkg", app.packageName)
            obj.put("name", app.appName)
            obj.put("ver", app.versionName)
            obj.put("installer", app.installerSource ?: "unknown")
            val perms = JSONArray()
            app.dangerousPermissions.forEach { perms.put(it) }
            obj.put("perms", perms)
            arr.put(obj)
        }
        root.put("apps", arr)
        prefs.edit().putString(KEY_SNAPSHOT, root.toString()).apply()
        return now
    }

    fun compareWithBaseline(currentApps: List<AppAuditResult>): IntegritySnapshotSummary {
        val raw = prefs.getString(KEY_SNAPSHOT, null)
            ?: return IntegritySnapshotSummary(0L, 0, emptyList())

        return try {
            val root = JSONObject(raw)
            val capturedAt = root.optLong("capturedAt", 0L)
            val arr = root.optJSONArray("apps") ?: JSONArray()
            val baselineMap = mutableMapOf<String, BaselineEntry>()

            for (i in 0 until arr.length()) {
                val obj = arr.getJSONObject(i)
                val pkg = obj.getString("pkg")
                val permsArr = obj.optJSONArray("perms") ?: JSONArray()
                val perms = buildSet {
                    for (j in 0 until permsArr.length()) {
                        add(permsArr.getString(j))
                    }
                }
                baselineMap[pkg] = BaselineEntry(
                    version = obj.optString("ver", ""),
                    installer = obj.optString("installer", "unknown"),
                    permissions = perms,
                )
            }

            val alerts = mutableListOf<IntegrityDriftAlert>()
            currentApps.forEach { app ->
                val base = baselineMap[app.packageName] ?: return@forEach
                val added = app.dangerousPermissions.filter { !base.permissions.contains(it) }
                val newInstaller = app.installerSource ?: "unknown"
                val installerChanged = base.installer != newInstaller
                val versionChanged = base.version != app.versionName

                if (added.isNotEmpty() || installerChanged) {
                    alerts.add(
                        IntegrityDriftAlert(
                            packageName = app.packageName,
                            appName = app.appName,
                            addedPermissions = added.map { prettyPermission(it) },
                            installerChanged = installerChanged,
                            oldInstaller = base.installer,
                            newInstaller = newInstaller,
                            versionChanged = versionChanged,
                            oldVersion = base.version,
                            newVersion = app.versionName,
                        )
                    )
                }
            }

            IntegritySnapshotSummary(
                capturedAtMillis = capturedAt,
                appCount = baselineMap.size,
                alerts = alerts,
            )
        } catch (_: Exception) {
            IntegritySnapshotSummary(0L, 0, emptyList())
        }
    }

    private fun prettyPermission(permission: String): String {
        val rule = ThreatSignatureDatabase.sensitivePermissionRules.firstOrNull {
            it.permission == permission
        }
        return rule?.labelAr ?: permission.substringAfterLast(".")
    }

    private data class BaselineEntry(
        val version: String,
        val installer: String,
        val permissions: Set<String>,
    )

    companion object {
        private const val KEY_SNAPSHOT = "baseline_json"
    }
}
