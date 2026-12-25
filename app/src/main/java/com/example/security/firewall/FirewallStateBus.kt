package com.example.security.firewall

import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow

data class FirewallLiveState(
    val isRunning: Boolean = false,
    val isLockdownActive: Boolean = false,
    val blockedAppCount: Int = 0,
    val sessionBlockedPackets: Long = 0L,
    val sessionBlockedBytes: Long = 0L,
    val startedAtMillis: Long = 0L,
    val lastErrorCode: String? = null,
)

object FirewallStateBus {
    private val _state = MutableStateFlow(FirewallLiveState())
    val state: StateFlow<FirewallLiveState> = _state.asStateFlow()

    fun updateRunning(
        isRunning: Boolean,
        isLockdownActive: Boolean,
        blockedAppCount: Int,
        startedAtMillis: Long = if (isRunning) _state.value.startedAtMillis.takeIf { it > 0 } ?: System.currentTimeMillis() else 0L,
        lastErrorCode: String? = null,
    ) {
        _state.value = _state.value.copy(
            isRunning = isRunning,
            isLockdownActive = isLockdownActive,
            blockedAppCount = blockedAppCount,
            startedAtMillis = startedAtMillis,
            lastErrorCode = lastErrorCode,
            sessionBlockedPackets = if (isRunning) _state.value.sessionBlockedPackets else 0L,
            sessionBlockedBytes = if (isRunning) _state.value.sessionBlockedBytes else 0L,
        )
    }

    fun recordDroppedPacket(bytes: Long) {
        _state.value = _state.value.copy(
            sessionBlockedPackets = _state.value.sessionBlockedPackets + 1L,
            sessionBlockedBytes = _state.value.sessionBlockedBytes + bytes,
        )
    }

    fun recordDroppedPackets(packets: Long, bytes: Long) {
        if (packets <= 0L) return
        _state.value = _state.value.copy(
            sessionBlockedPackets = _state.value.sessionBlockedPackets + packets,
            sessionBlockedBytes = _state.value.sessionBlockedBytes + bytes,
        )
    }

    fun describeError(errorCode: String?, isArabic: Boolean): String? {
        if (errorCode.isNullOrBlank()) return null
        return when (errorCode) {
            "VPN_PERMISSION_REQUIRED" -> if (isArabic) {
                "يلزم منح إذن VPN من نافذة نظام Android قبل تفعيل نفق الحظر."
            } else {
                "Android VPN permission must be granted before activating the local sinkhole."
            }
            "TUNNEL_ESTABLISH_FAILED" -> if (isArabic) {
                "تعذر إنشاء واجهة VPN المحلية (قد يكون هناك تطبيق VPN آخر نشط على الجهاز)."
            } else {
                "Failed to establish the local VPN interface (another VPN may already be active)."
            }
            "TUNNEL_IO_FAILED" -> if (isArabic) {
                "انقطع الاتصال الداخلي لنفق VPN أو تم إغلاق الواجهة من النظام."
            } else {
                "The local VPN tunnel interface was closed or encountered an I/O error."
            }
            "FOREGROUND_START_FAILED" -> if (isArabic) {
                "تعذر ترقية خدمة الجدار إلى خدمة أمامية (راجع قيود البطارية/الإشعارات)."
            } else {
                "Could not start the firewall foreground service; check battery or notification restrictions."
            }
            "CONFIGURATION_FAILED" -> if (isArabic) {
                "تعذر تحميل قواعد التطبيقات وتطبيق إعدادات النفق المحلي."
            } else {
                "Failed to configure per-app firewall routing rules."
            }
            else -> if (isArabic) "خطأ في الجدار المحلي ($errorCode)" else "Firewall error ($errorCode)"
        }
    }
}
