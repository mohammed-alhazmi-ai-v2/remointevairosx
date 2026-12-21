package com.example.ui.viewmodel

import android.util.Log
import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import com.example.data.cloud.CloudScanReport
import com.example.data.cloud.CloudSecurityRepository
import com.example.data.cloud.CloudUiState
import com.example.data.cloud.UserSecurityProfile
import com.example.data.local.ScanRecordEntity
import com.example.data.local.SecuritySettings
import com.google.firebase.firestore.FirebaseFirestoreException
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.catch
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.launch

class CloudSyncViewModel(
    private val repository: CloudSecurityRepository,
    private val currentUserId: String,
    private val displayName: String,
) : ViewModel() {

    val profileState: StateFlow<CloudUiState<UserSecurityProfile?>> =
        repository.observeProfile(currentUserId)
            .map<UserSecurityProfile?, CloudUiState<UserSecurityProfile?>> { CloudUiState.Success(it) }
            .catch { error ->
                val firestoreError = generateSequence(error) { it.cause }
                    .filterIsInstance<FirebaseFirestoreException>()
                    .firstOrNull()
                if (firestoreError == null && error is CancellationException) throw error
                val root = firestoreError ?: error
                Log.w(TAG, "Error observing security profile", root)
                emit(CloudUiState.Error(root.message ?: "تعذر تحميل الملف السحابي"))
            }
            .stateIn(
                scope = viewModelScope,
                started = SharingStarted.WhileSubscribed(STOP_TIMEOUT_MILLIS),
                initialValue = CloudUiState.Loading,
            )

    val reportsState: StateFlow<CloudUiState<List<CloudScanReport>>> =
        repository.observeScanReports(currentUserId)
            .map<List<CloudScanReport>, CloudUiState<List<CloudScanReport>>> { CloudUiState.Success(it) }
            .catch { error ->
                val firestoreError = generateSequence(error) { it.cause }
                    .filterIsInstance<FirebaseFirestoreException>()
                    .firstOrNull()
                if (firestoreError == null && error is CancellationException) throw error
                val root = firestoreError ?: error
                Log.w(TAG, "Error observing cloud scan reports", root)
                emit(CloudUiState.Error(root.message ?: "تعذر تحميل تقارير الفحص السحابية"))
            }
            .stateIn(
                scope = viewModelScope,
                started = SharingStarted.WhileSubscribed(STOP_TIMEOUT_MILLIS),
                initialValue = CloudUiState.Loading,
            )

    private val _isSyncing = MutableStateFlow(false)
    val isSyncing: StateFlow<Boolean> = _isSyncing.asStateFlow()

    private val _syncMessage = MutableStateFlow<String?>(null)
    val syncMessage: StateFlow<String?> = _syncMessage.asStateFlow()

    fun syncNow(
        settings: SecuritySettings,
        securityScore: Int,
        latestRecord: ScanRecordEntity?,
        isOnline: Boolean = true,
    ) {
        if (_isSyncing.value) return
        val isArabic = settings.appLanguage.name == "AR"
        if (!isOnline) {
            _syncMessage.value = if (isArabic) {
                "لا يوجد اتصال بالإنترنت حالياً — تم حفظ بياناتك محلياً ولن تُزامَن إلا عند عودة الشبكة."
            } else {
                "Currently offline — local data stays saved on-device; cloud sync requires an active connection."
            }
            return
        }
        viewModelScope.launch {
            _isSyncing.value = true
            _syncMessage.value = null

            val currentReportsCount = (reportsState.value as? CloudUiState.Success)?.data?.size?.toLong() ?: 0L
            val reportResult = if (latestRecord != null) {
                repository.uploadScanReport(
                    scanType = latestRecord.scanType,
                    securityScore = securityScore,
                    scannedCount = latestRecord.totalScanned,
                    threatCount = latestRecord.highRiskCount + latestRecord.warningCount,
                    summary = latestRecord.summary,
                )
            } else {
                Result.success(Unit)
            }

            val profileResult = repository.upsertSecurityProfile(
                displayName = displayName,
                lastSecurityScore = securityScore,
                lastThreatCount = settings.lastThreatCount,
                lastScanMillis = settings.lastScanMillis,
                masterProtectionEnabled = settings.masterProtectionEnabled,
                appLanguage = settings.appLanguage.name,
                totalSyncedScans = if (latestRecord != null && reportResult.isSuccess) {
                    currentReportsCount + 1L
                } else {
                    currentReportsCount
                },
            )

            _isSyncing.value = false
            _syncMessage.value = if (profileResult.isSuccess && reportResult.isSuccess) {
                if (isArabic) {
                    "تمت مزامنة حالة الحماية والتقرير مع السحابة بنجاح"
                } else {
                    "Security status & report synced to cloud"
                }
            } else {
                val err = profileResult.exceptionOrNull() ?: reportResult.exceptionOrNull()
                formatCloudError(err, isArabic = isArabic)
            }
        }
    }

    fun deleteReport(reportId: String) {
        viewModelScope.launch {
            val result = repository.deleteScanReport(reportId)
            if (result.isFailure) {
                _syncMessage.value = formatCloudError(result.exceptionOrNull(), isArabic = true)
            }
        }
    }

    fun clearSyncMessage() {
        _syncMessage.value = null
    }

    private fun formatCloudError(err: Throwable?, isArabic: Boolean): String {
        val code = (err as? FirebaseFirestoreException)?.code
        return when (code) {
            FirebaseFirestoreException.Code.UNAVAILABLE ->
                if (isArabic) "تعذر الوصول لخادم Firestore حالياً — بياناتك المحلية محفوظة."
                else "Firestore is currently unavailable — local data remains safe."
            FirebaseFirestoreException.Code.PERMISSION_DENIED ->
                if (isArabic) "تم رفض الصلاحية في قواعد Firestore لهذا الحساب."
                else "Firestore permission denied for this account."
            else -> err?.localizedMessage?.takeIf { it.isNotBlank() }
                ?: if (isArabic) "تعذرت المزامنة مع السحابة" else "Cloud sync failed"
        }
    }

    private companion object {
        const val TAG = "CloudSyncVM"
        const val STOP_TIMEOUT_MILLIS = 5000L
    }
}
