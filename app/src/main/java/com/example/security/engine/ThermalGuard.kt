package com.example.security.engine

import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.os.BatteryManager
import android.os.Build
import android.os.PowerManager
import androidx.annotation.RequiresApi
import com.example.security.model.RiskLevel

enum class ThermalLevel(val labelAr: String) {
    COOL("بارد"),
    WARM("دافئ"),
    HOT("ساخن"),
    CRITICAL("حار جدًا"),
}

data class ThermalSnapshot(
    val level: ThermalLevel,
    val batteryPercent: Int,
    val isCharging: Boolean,
    val chargingTextAr: String,
    val hintAr: String,
    /** Raw Android thermal status (0..6) on API 29+, or -1 when unavailable. */
    val thermalStatus: Int = -1,
    /** True when the level came from a real thermal sensor reading. */
    val sensorAvailable: Boolean = false,
)

object ThermalGuard {

    // Android thermal status constants exist from API 29. Mirror their values
    // here so the mapping is safe to reference on every API level.
    private const val THERMAL_NONE = 0
    private const val THERMAL_LIGHT = 1
    private const val THERMAL_MODERATE = 2
    private const val THERMAL_SEVERE = 3
    private const val THERMAL_CRITICAL = 4
    private const val THERMAL_EMERGENCY = 5
    private const val THERMAL_SHUTDOWN = 6

    fun levelFor(status: Int): ThermalLevel = when (status) {
        THERMAL_CRITICAL, THERMAL_EMERGENCY, THERMAL_SHUTDOWN -> ThermalLevel.CRITICAL
        THERMAL_SEVERE -> ThermalLevel.HOT
        THERMAL_MODERATE -> ThermalLevel.WARM
        else -> ThermalLevel.COOL
    }

    fun shouldSkipHeavyWork(status: Int): Boolean = status >= THERMAL_SEVERE

    /** Current thermal status, or [THERMAL_NONE] on API < 29 / when unavailable. */
    fun currentThermalStatus(context: Context): Int {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.Q) return THERMAL_NONE
        val power = context.getSystemService(Context.POWER_SERVICE) as? PowerManager ?: return THERMAL_NONE
        return thermalStatusQ(power)
    }

    @RequiresApi(Build.VERSION_CODES.Q)
    private fun thermalStatusQ(power: PowerManager): Int = power.currentThermalStatus

    fun snapshot(context: Context): ThermalSnapshot {
        val status = currentThermalStatus(context)
        val sensorAvailable = Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q
        val level = levelFor(status)

        // Battery percentage / charging state works on every supported API level.
        val batteryIntent = context.registerReceiver(null, IntentFilter(Intent.ACTION_BATTERY_CHANGED))
        val percent = batteryPercentOf(batteryIntent)
        val charging = isChargingIntent(batteryIntent, context)

        val chargingText = when {
            charging && percent >= 0 -> "يشحن — $percent٪"
            charging -> "يشحن الآن"
            percent >= 0 -> "البطارية $percent٪"
            else -> "غير متصل بالشاحن"
        }
        val hint = when (level) {
            ThermalLevel.COOL -> if (sensorAvailable) {
                "حرارة الجهاز طبيعية. الفحص المجدول يعمل كالمعتاد."
            } else {
                "قراءة حرارة النظام غير متاحة على هذا الإصدار؛ نعرض حالة البطارية فقط ولا نوقف أي فحص بسببها."
            }
            ThermalLevel.WARM -> "الجهاز دافئ قليلًا. نُبقي الفحص خفيفًا ونؤجل الأعمال الثقيلة."
            ThermalLevel.HOT -> "الجهاز ساخن. سيتم تأجيل الفحص المجدول الثقيل حتى يبرد."
            ThermalLevel.CRITICAL -> "الجهاز حار جدًا. أُوقف الفحص الثقيل مؤقتًا لحماية البطارية."
        }
        return ThermalSnapshot(
            level = level,
            batteryPercent = percent,
            isCharging = charging,
            chargingTextAr = chargingText,
            hintAr = hint,
            thermalStatus = status,
            sensorAvailable = sensorAvailable,
        )
    }

    fun riskLevelFor(level: ThermalLevel): RiskLevel = when (level) {
        ThermalLevel.COOL -> RiskLevel.SAFE
        ThermalLevel.WARM -> RiskLevel.WARNING
        ThermalLevel.HOT, ThermalLevel.CRITICAL -> RiskLevel.CRITICAL
    }

    private fun batteryPercentOf(intent: Intent?): Int {
        if (intent == null) return -1
        val level = intent.getIntExtra(BatteryManager.EXTRA_LEVEL, -1)
        val scale = intent.getIntExtra(BatteryManager.EXTRA_SCALE, -1)
        if (level < 0 || scale <= 0) return -1
        return ((level.toLong() * 100L) / scale.toLong()).toInt().coerceIn(0, 100)
    }

    private fun isChargingIntent(intent: Intent?, context: Context): Boolean {
        if (intent != null) {
            val status = intent.getIntExtra(BatteryManager.EXTRA_STATUS, -1)
            return status == BatteryManager.BATTERY_STATUS_CHARGING ||
                status == BatteryManager.BATTERY_STATUS_FULL
        }
        val battery = context.getSystemService(Context.BATTERY_SERVICE) as? BatteryManager
        return battery?.isCharging == true
    }
}
