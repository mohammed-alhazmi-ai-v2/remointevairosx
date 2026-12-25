package com.example.security.engine

import android.app.ActivityManager
import android.content.Context
import android.content.Intent
import android.content.pm.ApplicationInfo
import android.net.Uri
import android.os.Build
import android.os.Debug
import android.provider.Settings
import com.example.security.model.RiskLevel

enum class MemoryPressure(val labelAr: String) {
    HEALTHY("مريح"),
    TIGHT("مشغول"),
    CRITICAL("مضغوط"),
}

data class RamSnapshot(
    val totalBytes: Long,
    val availableBytes: Long,
    val usedPercent: Int,
    val pressure: MemoryPressure,
    val lowMemoryFlag: Boolean,
    val thresholdBytes: Long,
)

data class BackgroundAppUsage(
    val packageName: String,
    val label: String,
    val isSystemApp: Boolean,
    val importance: Int,
    val importanceLabelAr: String,
    val pssBytes: Long,
    val canForceStop: Boolean,
    val isRunning: Boolean,
    val startedAtMillis: Long = 0L,
)

data class PerformanceReport(
    val ram: RamSnapshot,
    val runningApps: List<BackgroundAppUsage>,
    val boostCandidates: List<BackgroundAppUsage>,
    val ownProcessPssBytes: Long,
    val thermal: ThermalSnapshot,
    val suggestionsAr: List<String>,
    val scannedAtMillis: Long,
)

object PerformanceBooster {

    private fun importanceLabelAr(importance: Int): String = when (importance) {
        ActivityManager.RunningAppProcessInfo.IMPORTANCE_FOREGROUND -> "في المقدمة"
        ActivityManager.RunningAppProcessInfo.IMPORTANCE_VISIBLE -> "ظاهر"
        ActivityManager.RunningAppProcessInfo.IMPORTANCE_SERVICE -> "خدمة نشطة"
        ActivityManager.RunningAppProcessInfo.IMPORTANCE_BACKGROUND -> "خلفية"
        ActivityManager.RunningAppProcessInfo.IMPORTANCE_CACHED -> "مخبأة في الذاكرة"
        ActivityManager.RunningAppProcessInfo.IMPORTANCE_EMPTY -> "فارغة"
        else -> "خلفية"
    }

    fun pressureFor(usedPercent: Int, lowMemory: Boolean): MemoryPressure = when {
        lowMemory || usedPercent >= 90 -> MemoryPressure.CRITICAL
        usedPercent >= 75 -> MemoryPressure.TIGHT
        else -> MemoryPressure.HEALTHY
    }

    fun ramSnapshot(context: Context): RamSnapshot {
        val am = context.getSystemService(Context.ACTIVITY_SERVICE) as? ActivityManager
        val info = ActivityManager.MemoryInfo()
        am?.getMemoryInfo(info)
        val total = info.totalMem.coerceAtLeast(1L)
        val avail = info.availMem.coerceIn(0L, total)
        val usedPercent = ((total - avail) * 100L / total).toInt().coerceIn(0, 100)
        return RamSnapshot(
            totalBytes = total,
            availableBytes = avail,
            usedPercent = usedPercent,
            pressure = pressureFor(usedPercent, info.lowMemory),
            lowMemoryFlag = info.lowMemory,
            thresholdBytes = info.threshold,
        )
    }

    fun ownProcessPssBytes(context: Context): Long {
        val mem = Debug.MemoryInfo()
        Debug.getMemoryInfo(mem)
        return (mem.totalPss.toLong().coerceAtLeast(0L)) * 1024L
    }

    fun inspect(context: Context): PerformanceReport {
        val ram = ramSnapshot(context)
        val am = context.getSystemService(Context.ACTIVITY_SERVICE) as? ActivityManager
        val pm = context.packageManager
        val processes = am?.runningAppProcesses.orEmpty()

        val usages = processes.map { proc ->
            val pkg = proc.processName
            val ai = runCatching { pm.getApplicationInfo(pkg, 0) }.getOrNull()
            val isSystem = ai?.let {
                (it.flags and ApplicationInfo.FLAG_SYSTEM) != 0 ||
                    (it.flags and ApplicationInfo.FLAG_UPDATED_SYSTEM_APP) != 0
            } ?: false
            val label = ai?.let { runCatching { pm.getApplicationLabel(it).toString() }.getOrNull() } ?: pkg
            val pssKb = runCatching {
                val infos = am?.getProcessMemoryInfo(intArrayOf(proc.pid))
                infos?.firstOrNull()?.totalPss?.toLong()?.coerceAtLeast(0L) ?: 0L
            }.getOrDefault(0L)
            BackgroundAppUsage(
                packageName = pkg,
                label = label,
                isSystemApp = isSystem,
                importance = proc.importance,
                importanceLabelAr = importanceLabelAr(proc.importance),
                pssBytes = pssKb * 1024L,
                canForceStop = !isSystem && pkg != context.packageName,
                isRunning = true,
            )
        }.sortedByDescending { it.pssBytes }

        val candidates = usages.filter {
            it.canForceStop &&
                (it.importance >= ActivityManager.RunningAppProcessInfo.IMPORTANCE_BACKGROUND)
        }.sortedByDescending { it.pssBytes }

        val suggestions = mutableListOf<String>()
        when (ram.pressure) {
            MemoryPressure.CRITICAL -> suggestions += "الذاكرة مضغوطة الآن. أوقف تطبيقات الخلفية الثقيلة من القائمة أدناه أو أعد تشغيل الهاتف."
            MemoryPressure.TIGHT -> suggestions += "الذاكرة مشغولة بنسبة ${ram.usedPercent}٪. إيقاف تطبيقات الخلفية الكبيرة قد يخفف الضغط."
            MemoryPressure.HEALTHY -> suggestions += "الذاكرة في حالة مريحة (${ram.usedPercent}٪ مستخدمة). لا حاجة لأي إجراء."
        }
        if (candidates.isNotEmpty()) {
            val top = candidates.first()
            suggestions += "أكبر مرشّح للإيقاف: ${top.label} ويستهلك نحو ${formatBytes(top.pssBytes)} في الذاكرة."
        }
        suggestions += "نظام Android يدير الذاكرة تلقائيًا، لذا الإيقاف هنا اختياري وبإذنك فقط — لن نوقف أي تطبيق دون تأكيدك."

        return PerformanceReport(
            ram = ram,
            runningApps = usages,
            boostCandidates = candidates,
            ownProcessPssBytes = ownProcessPssBytes(context),
            thermal = ThermalGuard.snapshot(context),
            suggestionsAr = suggestions,
            scannedAtMillis = System.currentTimeMillis(),
        )
    }

    /** Score 0..100 where 100 is the healthiest performance state. */
    fun healthScore(report: PerformanceReport): Int {
        var score = 100
        score -= (report.ram.usedPercent - 40).coerceAtLeast(0) / 2
        if (report.ram.lowMemoryFlag) score -= 25
        score -= (report.boostCandidates.size.coerceAtMost(10)) * 2
        score -= when (report.thermal.level) {
            ThermalLevel.COOL -> 0
            ThermalLevel.WARM -> 8
            ThermalLevel.HOT -> 20
            ThermalLevel.CRITICAL -> 35
        }
        return score.coerceIn(0, 100)
    }

    fun riskLevelFor(report: PerformanceReport): RiskLevel = when {
        report.ram.pressure == MemoryPressure.CRITICAL || report.thermal.level == ThermalLevel.CRITICAL -> RiskLevel.CRITICAL
        report.ram.pressure == MemoryPressure.TIGHT || report.thermal.level == ThermalLevel.HOT -> RiskLevel.WARNING
        else -> RiskLevel.SAFE
    }

    fun formatBytes(bytes: Long): String {
        if (bytes <= 0L) return "0 B"
        val units = arrayOf("B", "KB", "MB", "GB")
        var value = bytes.toDouble()
        var unit = 0
        while (value >= 1024.0 && unit < units.lastIndex) {
            value /= 1024.0
            unit++
        }
        return if (unit == 0) "${value.toLong()} ${units[unit]}" else String.format("%.1f %s", value, units[unit])
    }

    // ---- User-consented actions (never automatic) ----

    /** Opens Android's own app-info screen where the user can force-stop safely. */
    fun appInfoIntent(context: Context, packageName: String): Intent =
        Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS).apply {
            data = Uri.parse("package:$packageName")
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        }

    /** Opens Android battery-optimization settings for background control. */
    fun batteryOptimizationIntent(): Intent =
        Intent(Settings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS).apply {
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        }

    /** Opens Android memory/usage access settings (usage stats) if available. */
    fun usageAccessIntent(): Intent {
        val intent = Intent(Settings.ACTION_USAGE_ACCESS_SETTINGS)
        intent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        return intent
    }

    fun isOwnPackage(context: Context, packageName: String): Boolean =
        packageName == context.packageName

    // ---- Real one-tap cleanup (own sandbox only; never touches other apps' data) ----

    data class CleanupResult(
        val freedBytes: Long,
        val filesDeleted: Int,
        val cacheBytesBefore: Long,
        val cacheBytesAfter: Long,
        val detailsAr: List<String>,
    )

    private fun dirSize(file: java.io.File): Long {
        if (!file.exists()) return 0L
        if (file.isFile) return file.length()
        var total = 0L
        file.listFiles()?.forEach { total += dirSize(it) }
        return total
    }

    private fun cleanDir(dir: java.io.File?): Pair<Long, Int> {
        if (dir == null || !dir.exists()) return 0L to 0
        var freed = 0L
        var count = 0
        dir.listFiles()?.forEach { child ->
            if (child.isDirectory) {
                val (f, c) = cleanDir(child)
                freed += f
                count += c
                if (child.delete()) count++
            } else {
                val len = child.length()
                if (child.delete()) {
                    freed += len
                    count++
                }
            }
        }
        return freed to count
    }

    /**
     * Measures and clears this app's own caches: internal cacheDir, external
     * cacheDir, code cache, and stale Room WAL/SHM sidecar files older than
     * one hour. Other apps' caches cannot be deleted directly on modern
     * Android — those are handled by opening their official settings page.
     */
    fun measureCaches(context: Context): Long {
        val dirs = listOfNotNull(
            context.cacheDir,
            runCatching { context.externalCacheDir }.getOrNull(),
            runCatching { context.codeCacheDir }.getOrNull(),
        )
        return dirs.sumOf { dirSize(it) }
    }

    fun cleanOwnCaches(context: Context): CleanupResult {
        val before = measureCaches(context)
        var freed = 0L
        var count = 0
        val details = mutableListOf<String>()

        val internal = cleanDir(context.cacheDir)
        freed += internal.first; count += internal.second
        if (internal.second > 0) details += "حُذفت ملفات مؤقتة داخلية (${formatBytes(internal.first)})"

        runCatching { context.externalCacheDir }.getOrNull()?.let { ext ->
            val r = cleanDir(ext)
            freed += r.first; count += r.second
            if (r.second > 0) details += "حُذفت ملفات مؤقتة خارجية خاصة بالتطبيق (${formatBytes(r.first)})"
        }
        runCatching { context.codeCacheDir }.getOrNull()?.let { code ->
            val r = cleanDir(code)
            freed += r.first; count += r.second
        }

        // Stale SQLite sidecars in the databases folder (older than 1 hour only,
        // so an active database is never disturbed mid-write).
        var staleFreed = 0L
        var staleCount = 0
        runCatching { context.getDatabasePath("security.db").parentFile }.getOrNull()
            ?.listFiles()
            ?.filter { it.name.endsWith("-wal") || it.name.endsWith("-shm") }
            ?.forEach { sidecar ->
                if (System.currentTimeMillis() - sidecar.lastModified() > 3_600_000L) {
                    val len = sidecar.length()
                    if (sidecar.delete()) {
                        staleFreed += len
                        staleCount++
                    }
                }
            }
        if (staleCount > 0) {
            freed += staleFreed; count += staleCount
            details += "نُظّفت مخلفات قاعدة البيانات القديمة (${formatBytes(staleFreed)})"
        }

        val after = measureCaches(context)
        if (count == 0) details += "لا ملفات مؤقتة قابلة للتنظيف الآن — الجهاز نظيف أصلًا."
        details += "مخلفات تطبيقات أخرى لا يمكن حذفها مباشرة في Android الحديث؛ افتح «مسرّع الهاتف» لمراجعة تطبيقات الخلفية الثقيلة وإيقافها بإذنك."
        return CleanupResult(
            freedBytes = freed,
            filesDeleted = count,
            cacheBytesBefore = before,
            cacheBytesAfter = after,
            detailsAr = details,
        )
    }
}
