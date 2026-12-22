package com.example.data.local

import androidx.room.Entity
import androidx.room.PrimaryKey

@Entity(tableName = "scan_records")
data class ScanRecordEntity(
    @PrimaryKey(autoGenerate = true) val id: Long = 0L,
    val scanType: String, // QUICK, FULL, FILE, AUTO, FOLDER, INSTALL
    val timestampMillis: Long,
    val totalScanned: Int,
    val highRiskCount: Int,
    val warningCount: Int,
    val durationMillis: Long,
    val summary: String,
)

@Entity(tableName = "quarantined_items")
data class QuarantinedItemEntity(
    @PrimaryKey val itemKey: String, // packageName or "file:<sha256>"
    val title: String,
    val subtitle: String,
    val itemType: String, // APP or FILE
    val riskLevel: String, // CRITICAL, WARNING
    val reason: String,
    val quarantinedAtMillis: Long,
    val sha256Hash: String = "",
    val status: String = "ISOLATED", // ISOLATED, IGNORED
    val vaultFileName: String = "",
    val originalUri: String = "",
    val originalSizeBytes: Long = 0L,
    val detectedRuleIds: String = "",
)

@Entity(tableName = "firewall_rules")
data class FirewallRuleEntity(
    @PrimaryKey val packageName: String,
    val appName: String,
    val isBlocked: Boolean,
    val updatedAtMillis: Long = System.currentTimeMillis(),
)

@Entity(tableName = "firewall_events")
data class FirewallEventEntity(
    @PrimaryKey(autoGenerate = true) val id: Long = 0L,
    val packageName: String,
    val appName: String,
    val action: String, // BLOCKED_PACKET, RULE_ENABLED, RULE_DISABLED, VPN_STARTED, VPN_STOPPED
    val bytesCount: Long = 0L,
    val timestampMillis: Long = System.currentTimeMillis(),
)

@Entity(tableName = "behavioral_events")
data class BehavioralEventEntity(
    @PrimaryKey(autoGenerate = true) val id: Long = 0L,
    val eventType: String, // PERM_CREEP, INSTALLER_HIJACK, CERT_CHANGED, MULTI_INDICATOR_SPIKE, CANARY_BREACH, QUARANTINE_ISOLATED, QUARANTINE_RESTORED
    val packageName: String,
    val targetTitle: String,
    val severity: String, // CRITICAL, WARNING, INFO
    val confidence: String, // DETECTED, SUSPICIOUS, WARNING
    val detail: String,
    val timestampMillis: Long = System.currentTimeMillis(),
)
