package com.example.security.engine

import android.content.Context
import android.net.Uri
import android.os.Build
import android.os.Environment
import android.os.StatFs
import android.os.storage.StorageManager
import android.provider.DocumentsContract
import com.example.security.model.FileScanResult
import com.example.security.model.RiskLevel
import com.example.security.model.ScanConfidence
import com.example.security.model.ScanLimitConfig
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.withContext

data class StorageVolumeSummary(
    val id: String,
    val label: String,
    val isRemovable: Boolean,
    val state: String,
    val freeSpaceBytes: Long,
    val totalSpaceBytes: Long,
)

data class FolderScanProgress(
    val isScanning: Boolean = false,
    val scannedFiles: Int = 0,
    val currentFileName: String = "",
    val threatsFound: Int = 0,
    val warningsFound: Int = 0,
    val notFullyScannedCount: Int = 0,
    val folderLabel: String = "",
    val flaggedResults: List<FileScanResult> = emptyList(),
    val limitReached: Boolean = false,
    val timedOut: Boolean = false,
    val skippedUnreadableCount: Int = 0,
    val scanModeLabel: String = "QUICK",
)

/**
 * Play-policy compliant recursive folder / internal & external SD card scanner using SAF DocumentsContract.
 * Zero broad storage permissions required.
 */
class StorageVolumeScanner(private val context: Context) {

    private val fileScanner = FileSecurityScanner(context)

    fun getDeviceStorageVolumes(): List<StorageVolumeSummary> {
        val result = mutableListOf<StorageVolumeSummary>()
        val sm = context.getSystemService(Context.STORAGE_SERVICE) as? StorageManager

        try {
            val internalStat = StatFs(Environment.getDataDirectory().path)
            result.add(
                StorageVolumeSummary(
                    id = "internal",
                    label = "ذاكرة الهاتف الداخلية",
                    isRemovable = false,
                    state = Environment.MEDIA_MOUNTED,
                    freeSpaceBytes = internalStat.availableBytes,
                    totalSpaceBytes = internalStat.totalBytes,
                )
            )
        } catch (_: Exception) {
        }

        if (sm != null && Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) {
            sm.storageVolumes.forEachIndexed { index, vol ->
                if (!vol.isPrimary) {
                    val label = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                        vol.getDescription(context) ?: "بطاقة ذاكرة خارجية $index"
                    } else {
                        "بطاقة ذاكرة خارجية $index"
                    }
                    result.add(
                        StorageVolumeSummary(
                            id = vol.uuid ?: "ext_$index",
                            label = label,
                            isRemovable = vol.isRemovable,
                            state = vol.state,
                            freeSpaceBytes = 0L,
                            totalSpaceBytes = 0L,
                        )
                    )
                }
            }
        }
        return result
    }

    suspend fun scanDocumentTree(
        treeUri: Uri,
        maxFiles: Int? = null,
        scanLimitConfig: ScanLimitConfig = ScanLimitConfig.QUICK_PRESET,
        onProgress: (FolderScanProgress) -> Unit,
    ): FolderScanProgress = withContext(Dispatchers.IO) {
        val resolver = context.contentResolver
        val effectiveMaxFiles = maxFiles ?: scanLimitConfig.maxFolderFiles
        val deadlineMs = System.currentTimeMillis() + scanLimitConfig.maxScanDurationMs

        val rootDocId = try {
            DocumentsContract.getTreeDocumentId(treeUri)
        } catch (_: Exception) {
            return@withContext FolderScanProgress(
                isScanning = false,
                folderLabel = "تعذر قراءة المجلد المحدد",
                skippedUnreadableCount = 1,
                scanModeLabel = scanLimitConfig.modeName,
            )
        }

        val queue = ArrayDeque<String>()
        queue.add(rootDocId)

        var scanned = 0
        var threats = 0
        var warnings = 0
        var partialCount = 0
        var skippedUnreadable = 0
        var limitReached = false
        var timedOut = false
        val flagged = mutableListOf<FileScanResult>()
        val folderName = rootDocId.substringAfterLast(":").ifBlank { "المجلد المحدد" }

        onProgress(
            FolderScanProgress(
                isScanning = true,
                folderLabel = folderName,
                currentFileName = "جارٍ فهرسة الملفات...",
                scanModeLabel = scanLimitConfig.modeName,
            )
        )

        while (queue.isNotEmpty() && scanned < effectiveMaxFiles) {
            currentCoroutineContext().ensureActive()
            if (System.currentTimeMillis() > deadlineMs) {
                timedOut = true
                limitReached = true
                break
            }
            val currentDocId = queue.removeFirst()
            val childrenUri = DocumentsContract.buildChildDocumentsUriUsingTree(treeUri, currentDocId)
            val projection = arrayOf(
                DocumentsContract.Document.COLUMN_DOCUMENT_ID,
                DocumentsContract.Document.COLUMN_DISPLAY_NAME,
                DocumentsContract.Document.COLUMN_MIME_TYPE,
            )

            try {
                resolver.query(childrenUri, projection, null, null, null)?.use { cursor ->
                    val idIdx = cursor.getColumnIndex(DocumentsContract.Document.COLUMN_DOCUMENT_ID)
                    val nameIdx = cursor.getColumnIndex(DocumentsContract.Document.COLUMN_DISPLAY_NAME)
                    val mimeIdx = cursor.getColumnIndex(DocumentsContract.Document.COLUMN_MIME_TYPE)

                    while (cursor.moveToNext()) {
                        currentCoroutineContext().ensureActive()
                        if (System.currentTimeMillis() > deadlineMs) {
                            timedOut = true
                            limitReached = true
                            break
                        }
                        if (scanned >= effectiveMaxFiles) {
                            limitReached = true
                            break
                        }
                        val docId = if (idIdx >= 0) cursor.getString(idIdx) else continue
                        val name = if (nameIdx >= 0) cursor.getString(nameIdx) ?: "file" else "file"
                        val mime = if (mimeIdx >= 0) cursor.getString(mimeIdx) ?: "" else ""

                        if (mime == DocumentsContract.Document.MIME_TYPE_DIR) {
                            queue.add(docId)
                        } else {
                            scanned++
                            val docUri = DocumentsContract.buildDocumentUriUsingTree(treeUri, docId)
                            onProgress(
                                FolderScanProgress(
                                    isScanning = true,
                                    scannedFiles = scanned,
                                    currentFileName = name,
                                    threatsFound = threats,
                                    warningsFound = warnings,
                                    notFullyScannedCount = partialCount,
                                    folderLabel = folderName,
                                    flaggedResults = flagged.toList(),
                                    skippedUnreadableCount = skippedUnreadable,
                                    scanModeLabel = scanLimitConfig.modeName,
                                )
                            )
                            try {
                                val res = fileScanner.scanUri(docUri, scanLimitConfig)
                                if (res.confidence == ScanConfidence.NOT_FULLY_SCANNED) {
                                    partialCount++
                                }
                                when (res.riskLevel) {
                                    RiskLevel.CRITICAL -> {
                                        threats++
                                        flagged.add(res)
                                    }
                                    RiskLevel.WARNING -> {
                                        warnings++
                                        flagged.add(res)
                                    }
                                    RiskLevel.SAFE -> {
                                        if (res.confidence == ScanConfidence.NOT_FULLY_SCANNED) {
                                            flagged.add(res)
                                        }
                                    }
                                }
                            } catch (_: Exception) {
                                skippedUnreadable++
                            }
                        }
                    }
                }
            } catch (_: Exception) {
                skippedUnreadable++
            }
        }
        if (scanned >= effectiveMaxFiles && queue.isNotEmpty()) {
            limitReached = true
        }

        val finalState = FolderScanProgress(
            isScanning = false,
            scannedFiles = scanned,
            currentFileName = if (timedOut) "توقف عند انتهاء المهلة ($scanned ملف)" else "اكتمل فحص $scanned ملف",
            threatsFound = threats,
            warningsFound = warnings,
            notFullyScannedCount = partialCount,
            folderLabel = folderName,
            flaggedResults = flagged.toList(),
            limitReached = limitReached,
            timedOut = timedOut,
            skippedUnreadableCount = skippedUnreadable,
            scanModeLabel = scanLimitConfig.modeName,
        )
        onProgress(finalState)
        finalState
    }
}
