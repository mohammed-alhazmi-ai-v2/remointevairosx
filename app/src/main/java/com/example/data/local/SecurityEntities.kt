package com.example.data.local

import androidx.room.Entity
import androidx.room.PrimaryKey

@Entity(tableName = "scan_records")
data class ScanRecordEntity(
    @PrimaryKey(autoGenerate = true) val id: Long = 0L,
    val scanType: String, // QUICK, FULL, FILE, AUTO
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
