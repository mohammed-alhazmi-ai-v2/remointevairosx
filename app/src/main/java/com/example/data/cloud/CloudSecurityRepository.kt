package com.example.data.cloud

import android.content.Context
import com.example.R
import com.google.firebase.Firebase
import com.google.firebase.auth.FirebaseAuth
import com.google.firebase.auth.auth
import com.google.firebase.firestore.DocumentSnapshot
import com.google.firebase.firestore.FieldValue
import com.google.firebase.firestore.FirebaseFirestore
import com.google.firebase.firestore.FirebaseFirestoreException
import com.google.firebase.firestore.Query
import com.google.firebase.firestore.snapshots
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.TimeoutCancellationException
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.catch
import kotlinx.coroutines.flow.emitAll
import kotlinx.coroutines.flow.flow
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.tasks.await
import kotlinx.coroutines.withTimeout

private val ALLOWED_LANGUAGES = setOf("AR", "EN")
private val ALLOWED_SCAN_TYPES = setOf("QUICK", "FULL", "FILE", "STORAGE", "AUTO")
private const val FIRESTORE_WRITE_TIMEOUT_MS = 15_000L

class CloudSecurityRepository(
    private val db: FirebaseFirestore,
    private val auth: FirebaseAuth = Firebase.auth,
) {
    constructor(context: Context) : this(
        FirebaseFirestore.getInstance(
            context.applicationContext.getString(R.string.firestore_database_id)
        )
    )

    private fun requireUserId(): String {
        val uid = auth.currentUser?.uid
        if (uid.isNullOrBlank()) {
            throw IllegalStateException("User must be signed in before accessing Firestore.")
        }
        return uid
    }

    fun observeProfile(userId: String): Flow<UserSecurityProfile?> = flow {
        if (userId.isBlank()) return@flow
        val path = "users/$userId"
        emitAll(
            db.collection("users").document(userId)
                .snapshots()
                .map { snapshot ->
                    if (!snapshot.exists()) null
                    else snapshot.toObject(
                        UserSecurityProfile::class.java,
                        DocumentSnapshot.ServerTimestampBehavior.ESTIMATE,
                    )
                }
                .catch { error ->
                    val firestoreError = generateSequence(error) { it.cause }
                        .filterIsInstance<FirebaseFirestoreException>()
                        .firstOrNull()
                    if (firestoreError == null && error is CancellationException) throw error
                    val toLog = firestoreError ?: (error as? Exception)
                    if (toLog != null && auth.currentUser?.uid == userId) {
                        handleFirestoreError(toLog, OperationType.GET, path)
                    }
                    throw error
                }
        )
    }

    fun observeScanReports(userId: String): Flow<List<CloudScanReport>> = flow {
        if (userId.isBlank()) return@flow
        val path = "users/$userId/scan_reports"
        emitAll(
            db.collection("users").document(userId)
                .collection("scan_reports")
                .orderBy("createdAt", Query.Direction.DESCENDING)
                .limit(20)
                .snapshots()
                .map { snapshot ->
                    snapshot.toObjects(
                        CloudScanReport::class.java,
                        DocumentSnapshot.ServerTimestampBehavior.ESTIMATE,
                    )
                }
                .catch { error ->
                    val firestoreError = generateSequence(error) { it.cause }
                        .filterIsInstance<FirebaseFirestoreException>()
                        .firstOrNull()
                    if (firestoreError == null && error is CancellationException) throw error
                    val toLog = firestoreError ?: (error as? Exception)
                    if (toLog != null && auth.currentUser?.uid == userId) {
                        handleFirestoreError(toLog, OperationType.LIST, path)
                    }
                    throw error
                }
        )
    }

    suspend fun upsertSecurityProfile(
        displayName: String,
        lastSecurityScore: Int,
        lastThreatCount: Int,
        lastScanMillis: Long,
        masterProtectionEnabled: Boolean,
        appLanguage: String,
        totalSyncedScans: Long,
    ): Result<Unit> {
        var docPath = "users/${auth.currentUser?.uid ?: "unauthenticated"}"
        return try {
            val uid = requireUserId()
            val docRef = db.collection("users").document(uid)
            docPath = docRef.path

            val safeName = displayName.trim().ifBlank { "Remo User" }.take(120)
            val safeScore = lastSecurityScore.coerceIn(0, 100).toLong()
            val safeThreats = lastThreatCount.coerceIn(0, 10000).toLong()
            val safeScanMillis = lastScanMillis.coerceAtLeast(0L)
            val safeLang = appLanguage.uppercase().takeIf { it in ALLOWED_LANGUAGES } ?: "AR"
            val safeTotalScans = totalSyncedScans.coerceIn(0L, 1_000_000L)

            withTimeout(FIRESTORE_WRITE_TIMEOUT_MS) {
                val existingSnap = docRef.get().await()
                if (existingSnap.exists()) {
                    docRef.update(
                        mapOf(
                            "displayName" to safeName,
                            "lastSecurityScore" to safeScore,
                            "lastThreatCount" to safeThreats,
                            "lastScanMillis" to safeScanMillis,
                            "masterProtectionEnabled" to masterProtectionEnabled,
                            "appLanguage" to safeLang,
                            "totalSyncedScans" to safeTotalScans,
                            "updatedAt" to FieldValue.serverTimestamp(),
                        )
                    ).await()
                } else {
                    docRef.set(
                        mapOf(
                            "userId" to uid,
                            "displayName" to safeName,
                            "lastSecurityScore" to safeScore,
                            "lastThreatCount" to safeThreats,
                            "lastScanMillis" to safeScanMillis,
                            "masterProtectionEnabled" to masterProtectionEnabled,
                            "appLanguage" to safeLang,
                            "totalSyncedScans" to safeTotalScans,
                            "createdAt" to FieldValue.serverTimestamp(),
                            "updatedAt" to FieldValue.serverTimestamp(),
                        )
                    ).await()
                }
            }
            Result.success(Unit)
        } catch (e: TimeoutCancellationException) {
            handleFirestoreError(e, OperationType.WRITE, docPath)
            Result.failure(
                IllegalStateException("انتهت مهلة تأكيد المزامنة من السحابة — بياناتك المحلية محفوظة ولن يتم ادعاء مزامنة كاذبة.")
            )
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            handleFirestoreError(e, OperationType.WRITE, docPath)
            Result.failure(e)
        }
    }

    suspend fun uploadScanReport(
        scanType: String,
        securityScore: Int,
        scannedCount: Int,
        threatCount: Int,
        summary: String,
    ): Result<Unit> {
        var docPath = "users/${auth.currentUser?.uid ?: "unauthenticated"}/scan_reports"
        return try {
            val uid = requireUserId()
            val docRef = db.collection("users").document(uid)
                .collection("scan_reports").document()
            docPath = docRef.path

            val normalizedType = when (scanType.uppercase()) {
                "FOLDER" -> "STORAGE"
                else -> scanType.uppercase().takeIf { it in ALLOWED_SCAN_TYPES } ?: "QUICK"
            }

            withTimeout(FIRESTORE_WRITE_TIMEOUT_MS) {
                docRef.set(
                    mapOf(
                        "userId" to uid,
                        "scanType" to normalizedType,
                        "securityScore" to securityScore.coerceIn(0, 100).toLong(),
                        "scannedCount" to scannedCount.coerceIn(0, 1_000_000).toLong(),
                        "threatCount" to threatCount.coerceIn(0, 10_000).toLong(),
                        "summary" to summary.trim().take(500),
                        "createdAt" to FieldValue.serverTimestamp(),
                        "updatedAt" to FieldValue.serverTimestamp(),
                    )
                ).await()
            }
            Result.success(Unit)
        } catch (e: TimeoutCancellationException) {
            handleFirestoreError(e, OperationType.CREATE, docPath)
            Result.failure(
                IllegalStateException("انتهت مهلة رفع التقرير للسحابة — تم الاحتفاظ بالسجل محلياً.")
            )
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            handleFirestoreError(e, OperationType.CREATE, docPath)
            Result.failure(e)
        }
    }

    suspend fun deleteScanReport(reportId: String): Result<Unit> {
        var docPath = "users/${auth.currentUser?.uid ?: "unauthenticated"}/scan_reports/$reportId"
        return try {
            val uid = requireUserId()
            require(reportId.isNotBlank()) { "Report ID must not be blank" }
            val docRef = db.collection("users").document(uid)
                .collection("scan_reports").document(reportId)
            docPath = docRef.path
            withTimeout(FIRESTORE_WRITE_TIMEOUT_MS) {
                docRef.delete().await()
            }
            Result.success(Unit)
        } catch (e: TimeoutCancellationException) {
            handleFirestoreError(e, OperationType.DELETE, docPath)
            Result.failure(IllegalStateException("انتهت مهلة حذف التقرير من السحابة."))
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            handleFirestoreError(e, OperationType.DELETE, docPath)
            Result.failure(e)
        }
    }
}
