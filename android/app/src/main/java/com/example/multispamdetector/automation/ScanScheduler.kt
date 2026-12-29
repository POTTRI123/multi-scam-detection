package com.example.multispamdetector.automation

import android.content.Context
import android.content.SharedPreferences
import androidx.room.Room
import androidx.room.migration.Migration
import androidx.sqlite.db.SupportSQLiteDatabase
import androidx.work.BackoffPolicy
import androidx.work.Constraints
import androidx.work.ExistingWorkPolicy
import androidx.work.ExistingPeriodicWorkPolicy
import androidx.work.PeriodicWorkRequestBuilder
import androidx.work.NetworkType
import androidx.work.OneTimeWorkRequestBuilder
import androidx.work.WorkManager
import androidx.work.await
import androidx.work.workDataOf
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import java.util.UUID
import java.util.concurrent.TimeUnit

internal class ScanScheduler(
    private val work: WorkManager,
    private val preferences: SharedPreferences,
    val scans: ScanDao
) {
    private val scheduling = Mutex()

    fun masterEnabled() = preferences.getBoolean("master", false)

    fun moduleEnabled(module: ScanModule) = preferences.getBoolean(module.name, false)

    fun isEnabled(module: ScanModule): Boolean = masterEnabled() && moduleEnabled(module)

    fun smsPreviewsEnabled() = preferences.getBoolean("sms_previews", false)

    fun setSmsPreviewPreference(enabled: Boolean) {
        preferences.edit().putBoolean("sms_previews", enabled).apply()
    }

    fun notificationsEnabled() = preferences.getBoolean("notifications", true)

    fun setNotificationsEnabled(enabled: Boolean) {
        preferences.edit().putBoolean("notifications", enabled).apply()
    }

    fun canNotify(module: ScanModule) = isEnabled(module) && notificationsEnabled()

    fun gmailInterval() = preferences.getLong("gmail_minutes", 30L)

    suspend fun setGmailInterval(minutes: Long) = scheduling.withLock {
        require(minutes in GMAIL_INTERVALS)
        preferences.edit().putLong("gmail_minutes", minutes).apply()
        scheduleGmailPolling()
    }

    // The caller provides an opaque identifier. Message bodies, URLs, and account tokens
    // belong at their respective module boundary and never enter WorkManager data.
    suspend fun enqueue(module: ScanModule, mode: ScanMode, eventKey: String): String? = scheduling.withLock {
        require(EVENT_KEY.matches(eventKey)) { "Expected an opaque SHA-256 identifier" }
        if (!isEnabled(module)) return@withLock null

        scans.insert(ScanJob(UUID.randomUUID().toString(), module.name, mode.name, eventKey, now()))
        val job = scans.byEvent(module.name, mode.name, eventKey)
        scheduleIfPending(job)
        job.id
    }

    suspend fun reconcile() = scheduling.withLock { reconcilePending() }

    private suspend fun reconcilePending() {
        if (!preferences.getBoolean("master", false)) return
        scheduleGmailPolling()
        for (job in scans.unfinished()) scheduleIfPending(job)
    }

    suspend fun setMasterEnabled(enabled: Boolean) = scheduling.withLock {
        preferences.edit().putBoolean("master", enabled).apply()
        if (enabled) reconcilePending() else work.cancelAllWorkByTag(WORK_TAG).await()
    }

    suspend fun setModuleEnabled(module: ScanModule, enabled: Boolean) = scheduling.withLock {
        val edit = preferences.edit().putBoolean(module.name, enabled)
        if (module == ScanModule.GMAIL) edit.putBoolean("gmail_polling", enabled)
        edit.apply()
        if (enabled) reconcilePending() else work.cancelAllWorkByTag(moduleTag(module)).await()
    }

    fun gmailPollingEnabled(): Boolean =
        isEnabled(ScanModule.GMAIL) && preferences.getBoolean("gmail_polling", false)

    suspend fun setGmailPolling(enabled: Boolean) = setModuleEnabled(ScanModule.GMAIL, enabled)

    private suspend fun scheduleGmailPolling() {
        if (!gmailPollingEnabled()) return
        val request = PeriodicWorkRequestBuilder<GmailScanWorker>(gmailInterval(), TimeUnit.MINUTES)
            .setConstraints(Constraints.Builder().setRequiredNetworkType(NetworkType.CONNECTED).build())
            .setBackoffCriteria(BackoffPolicy.EXPONENTIAL, 30, TimeUnit.SECONDS)
            .addTag(WORK_TAG)
            .addTag(moduleTag(ScanModule.GMAIL))
            .build()
        work.enqueueUniquePeriodicWork(GMAIL_PERIODIC, ExistingPeriodicWorkPolicy.UPDATE, request).await()
    }

    private suspend fun scheduleIfPending(job: ScanJob) {
        val module = ScanModule.valueOf(job.module)
        if (!isEnabled(module) || job.state !in setOf("QUEUED", "RUNNING")) return

        val constraints = Constraints.Builder()
            .setRequiredNetworkType(
                if (job.mode == ScanMode.CONNECTED.name) NetworkType.CONNECTED else NetworkType.NOT_REQUIRED
            ).build()
        val request = OneTimeWorkRequestBuilder<ScanWorker>()
            .setInputData(workDataOf(ScanWorker.JOB_ID to job.id))
            .setConstraints(constraints)
            .setBackoffCriteria(BackoffPolicy.EXPONENTIAL, 30, TimeUnit.SECONDS)
            .addTag(WORK_TAG)
            .addTag(moduleTag(module))
            .build()
        work.enqueueUniqueWork("automation.scan.${job.id}", ExistingWorkPolicy.KEEP, request).await()
    }

    private fun moduleTag(module: ScanModule) = "automation.module.${module.name}"

    companion object {
        private val scanHistoryMigration = object : Migration(1, 2) {
            override fun migrate(db: SupportSQLiteDatabase) {
                db.execSQL("ALTER TABLE scan_jobs ADD COLUMN senderLabel TEXT")
                db.execSQL("ALTER TABLE scan_jobs ADD COLUMN reasonSummary TEXT")
                db.execSQL("ALTER TABLE scan_jobs ADD COLUMN alertStatus TEXT")
            }
        }

        private val scanSourceMigration = object : Migration(2, 3) {
            override fun migrate(db: SupportSQLiteDatabase) {
                db.execSQL("ALTER TABLE scan_jobs ADD COLUMN sourceLabel TEXT")
            }
        }

        val GMAIL_INTERVALS = listOf(15L, 30L, 60L, 120L)
        private const val GMAIL_PERIODIC = "automation.gmail.periodic"
        private const val WORK_TAG = "automation.scan"
        private val EVENT_KEY = Regex("[a-f0-9]{64}")

        @Volatile private var instance: ScanScheduler? = null

        fun get(context: Context): ScanScheduler = instance ?: synchronized(this) {
            instance ?: run {
                val app = context.applicationContext
                val database = Room.databaseBuilder(app, ScanDatabase::class.java, "automation.db")
                    .addMigrations(scanHistoryMigration, scanSourceMigration).build()
                ScanScheduler(
                    WorkManager.getInstance(app),
                    app.getSharedPreferences("automation_settings", Context.MODE_PRIVATE),
                    database.scans()
                ).also { instance = it }
            }
        }

        fun now(): Long = System.currentTimeMillis()
    }
}
