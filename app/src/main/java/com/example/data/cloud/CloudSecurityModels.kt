package com.example.data.cloud

import androidx.annotation.Keep
import com.google.firebase.Timestamp
import com.google.firebase.firestore.DocumentId
import com.google.firebase.firestore.IgnoreExtraProperties
import com.google.firebase.firestore.ServerTimestamp

@Keep
@IgnoreExtraProperties
data class UserSecurityProfile(
    val userId: String = "",
    val displayName: String = "",
    val lastSecurityScore: Long = 100L,
    val lastThreatCount: Long = 0L,
    val lastScanMillis: Long = 0L,
    val masterProtectionEnabled: Boolean = true,
    val appLanguage: String = "AR",
    val totalSyncedScans: Long = 0L,
    @ServerTimestamp val createdAt: Timestamp? = null,
    @ServerTimestamp val updatedAt: Timestamp? = null,
)

@Keep
@IgnoreExtraProperties
data class CloudScanReport(
    @DocumentId val id: String = "",
    val userId: String = "",
    val scanType: String = "QUICK",
    val securityScore: Long = 100L,
    val scannedCount: Long = 0L,
    val threatCount: Long = 0L,
    val summary: String = "",
    @ServerTimestamp val createdAt: Timestamp? = null,
    @ServerTimestamp val updatedAt: Timestamp? = null,
)

sealed interface CloudUiState<out T> {
    data object Loading : CloudUiState<Nothing>
    data class Success<T>(val data: T) : CloudUiState<T>
    data class Error(val message: String) : CloudUiState<Nothing>
}
