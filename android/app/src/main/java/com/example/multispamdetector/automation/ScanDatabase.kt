package com.example.multispamdetector.automation

import androidx.room.Dao
import androidx.room.Database
import androidx.room.Entity
import androidx.room.Index
import androidx.room.Insert
import androidx.room.OnConflictStrategy
import androidx.room.Query
import androidx.room.RoomDatabase
import kotlinx.coroutines.flow.Flow

enum class ScanModule { SMS, GMAIL, WEBSITE, PAYMENT }
enum class ScanMode { LOCAL, CONNECTED }

@Entity(
    tableName = "scan_jobs",
    indices = [Index(value = ["module", "mode", "eventKey"], unique = true)]
)
data class ScanJob(
    @androidx.room.PrimaryKey val id: String,
    val module: String,
    val mode: String,
    val eventKey: String,
    val createdAt: Long,
    val updatedAt: Long = createdAt,
    val state: String = "QUEUED",
    val failures: Int = 0,
    val claim: String? = null,
    val leaseUntil: Long = 0,
    val classification: String? = null,
    val riskScore: Double? = null,
    val errorCode: String? = null,
    val senderLabel: String? = null,
    val reasonSummary: String? = null,
    val alertStatus: String? = null,
    val sourceLabel: String? = null
)

internal data class LastModuleScan(val module: String, val scannedAt: Long)

internal data class ScanCount(val severity: Int, val total: Int)

@Dao
internal interface ScanDao {
    @Query("""
        SELECT severity, COUNT(*) AS total FROM (
            SELECT MAX(CASE classification WHEN 'SCAM' THEN 3 WHEN 'HIGH_RISK' THEN 3
                WHEN 'SUSPICIOUS' THEN 2 WHEN 'SAFE' THEN 1 ELSE 0 END) AS severity
            FROM scan_jobs WHERE state = 'SUCCEEDED' GROUP BY eventKey
        ) GROUP BY severity
    """)
    fun counts(): Flow<List<ScanCount>>

    @Query("SELECT * FROM scan_jobs WHERE classification IN ('SCAM','HIGH_RISK') AND state = 'SUCCEEDED' ORDER BY updatedAt DESC LIMIT :limit")
    fun threats(limit: Int): Flow<List<ScanJob>>

    @Query("UPDATE scan_jobs SET alertStatus = :status WHERE id = :id")
    suspend fun updateAlert(id: String, status: String)

    @Query("UPDATE scan_jobs SET sourceLabel = NULL WHERE module = 'SMS' AND sourceLabel IS NOT NULL")
    suspend fun clearSmsPreviews()

    @Query("UPDATE scan_jobs SET sourceLabel = :host WHERE module = 'WEBSITE' AND mode = :mode AND eventKey = :key AND sourceLabel IS NULL")
    suspend fun fillWebsiteHost(mode: String, key: String, host: String)

    @Insert(onConflict = OnConflictStrategy.IGNORE)
    suspend fun insert(job: ScanJob): Long

    @Insert(onConflict = OnConflictStrategy.IGNORE)
    suspend fun insertAll(jobs: List<ScanJob>): List<Long>

    @Query("SELECT EXISTS(SELECT 1 FROM scan_jobs WHERE module = :module AND mode = :mode AND eventKey = :eventKey)")
    suspend fun exists(module: String, mode: String, eventKey: String): Boolean

    @Query("SELECT * FROM scan_jobs WHERE module = :module AND mode = :mode AND eventKey = :eventKey")
    suspend fun byEvent(module: String, mode: String, eventKey: String): ScanJob

    @Query("SELECT * FROM scan_jobs WHERE id = :id")
    suspend fun byId(id: String): ScanJob?

    @Query("SELECT * FROM scan_jobs WHERE state IN ('QUEUED', 'RUNNING')")
    suspend fun unfinished(): List<ScanJob>

    @Query("SELECT * FROM scan_jobs ORDER BY updatedAt DESC, id LIMIT :limit")
    fun recent(limit: Int): Flow<List<ScanJob>>

    @Query("SELECT module, MAX(updatedAt) AS scannedAt FROM scan_jobs WHERE state = 'SUCCEEDED' GROUP BY module")
    fun lastSuccessfulScans(): Flow<List<LastModuleScan>>

    @Query("""
        UPDATE scan_jobs SET state = 'RUNNING', claim = :claim, leaseUntil = :deadline, updatedAt = :now
        WHERE id = :id AND (state = 'QUEUED' OR (state = 'RUNNING' AND leaseUntil <= :now))
    """)
    suspend fun claim(id: String, claim: String, now: Long, deadline: Long): Int

    @Query("""
        UPDATE scan_jobs SET state = :state, claim = NULL, leaseUntil = 0, updatedAt = :now,
            failures = failures + :failure, classification = :classification, riskScore = :riskScore,
            errorCode = :errorCode
        WHERE id = :id AND claim = :claim
    """)
    suspend fun finish(
        id: String, claim: String, state: String, now: Long, failure: Int,
        classification: String?, riskScore: Double?, errorCode: String?
    ): Int
}

@Database(entities = [ScanJob::class], version = 3, exportSchema = false)
internal abstract class ScanDatabase : RoomDatabase() {
    abstract fun scans(): ScanDao
}
