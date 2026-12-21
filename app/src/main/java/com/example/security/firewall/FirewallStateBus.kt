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
}
