package com.example.data.local

import androidx.room.Dao
import androidx.room.Insert
import androidx.room.OnConflictStrategy
import androidx.room.Query
import kotlinx.coroutines.flow.Flow

@Dao
interface SecurityDao {

    // Scan history
    @Query("SELECT * FROM scan_records ORDER BY timestampMillis DESC LIMIT 50")
    fun observeScanRecords(): Flow<List<ScanRecordEntity>>

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun insertScanRecord(record: ScanRecordEntity)

    @Query("DELETE FROM scan_records")
    suspend fun clearScanRecords()

    // Quarantine / Ignore list
    @Query("SELECT * FROM quarantined_items ORDER BY quarantinedAtMillis DESC")
    fun observeQuarantinedItems(): Flow<List<QuarantinedItemEntity>>

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun upsertQuarantinedItem(item: QuarantinedItemEntity)

    @Query("DELETE FROM quarantined_items WHERE itemKey = :itemKey")
    suspend fun deleteQuarantinedItem(itemKey: String)

    // Firewall rules
    @Query("SELECT * FROM firewall_rules ORDER BY isBlocked DESC, appName ASC")
    fun observeFirewallRules(): Flow<List<FirewallRuleEntity>>

    @Query("SELECT packageName FROM firewall_rules WHERE isBlocked = 1")
    suspend fun getBlockedPackagesSnapshot(): List<String>

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun upsertFirewallRule(rule: FirewallRuleEntity)

    @Query("DELETE FROM firewall_rules")
    suspend fun clearFirewallRules()

    // Firewall events
    @Query("SELECT * FROM firewall_events ORDER BY timestampMillis DESC LIMIT 80")
    fun observeFirewallEvents(): Flow<List<FirewallEventEntity>>

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun insertFirewallEvent(event: FirewallEventEntity)

    @Query("DELETE FROM firewall_events")
    suspend fun clearFirewallEvents()
}
