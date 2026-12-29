package com.example.multispamdetector.automation

import android.content.Context
import androidx.room.Room
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import androidx.work.Configuration
import androidx.work.WorkInfo
import androidx.work.WorkManager
import androidx.work.Worker
import androidx.work.WorkerFactory
import androidx.work.WorkerParameters
import androidx.work.testing.WorkManagerTestInitHelper
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.flow.first
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Assert.assertNull
import org.junit.Test
import org.junit.runner.RunWith
import java.util.UUID
import java.util.concurrent.TimeUnit

@RunWith(AndroidJUnit4::class)
class ScanAutomationTest {
    private val context = InstrumentationRegistry.getInstrumentation().targetContext

    @Test
    fun roomRejectsDuplicatesAndRecoversExpiredClaims() = runBlocking {
        val database = Room.inMemoryDatabaseBuilder(context, ScanDatabase::class.java).build()
        try {
            val scans = database.scans()
            val eventKey = "a".repeat(64)
            for (module in ScanModule.entries) {
                val job = ScanJob(module.name, module.name, ScanMode.LOCAL.name, eventKey, 1L)
                assertTrue(scans.insert(job) != -1L)
                assertEquals(-1L, scans.insert(job.copy(id = "${job.id}-duplicate")))
            }

            val id = ScanModule.SMS.name
            assertEquals(1, scans.claim(id, "original", now = 2L, deadline = 10L))
            assertEquals(0, scans.claim(id, "replacement", now = 9L, deadline = 20L))
            assertEquals(1, scans.claim(id, "replacement", now = 10L, deadline = 20L))
            assertEquals(0, scans.finish(id, "original", "SUCCEEDED", 11L, 0, "SAFE", 5.0, null))
            assertEquals(1, scans.finish(id, "replacement", "SUCCEEDED", 11L, 0, "SUSPICIOUS", 45.0, null))
            assertEquals("SUSPICIOUS", scans.byId(id)?.classification)
            assertEquals(0, scans.claim(id, "next", now = 30L, deadline = 40L))
            scans.insert(ScanJob("payment", "PAYMENT", "CONNECTED", eventKey, 15L,
                state = "SUCCEEDED", classification = "SCAM", riskScore = 90.0))
            assertEquals(listOf(ScanCount(3, 1)), scans.counts().first())
            scans.updateAlert("payment", "SUPPRESSED")
            assertEquals("SUPPRESSED", scans.threats(5).first().single().alertStatus)
        } finally {
            database.close()
        }
    }

    @Test
    fun connectedWorkWaitsAndPauseThenResumeKeepsTheSameQueueEntry() = runBlocking {
        val configuration = Configuration.Builder()
            .setWorkerFactory(object : WorkerFactory() {
                override fun createWorker(
                    appContext: Context,
                    workerClassName: String,
                    workerParameters: WorkerParameters
                ) = if (workerClassName == ScanWorker::class.java.name) {
                    SuccessfulTestWorker(appContext, workerParameters)
                } else {
                    null
                }
            })
            .build()
        WorkManagerTestInitHelper.initializeTestWorkManager(context, configuration)
        val manager = WorkManager.getInstance(context)
        val driver = requireNotNull(WorkManagerTestInitHelper.getTestDriver(context))
        val database = Room.inMemoryDatabaseBuilder(context, ScanDatabase::class.java).build()
        val preferences = InstrumentationRegistry.getInstrumentation().context
            .getSharedPreferences("scheduler-test", Context.MODE_PRIVATE)
        val scheduler = ScanScheduler(manager, preferences, database.scans())
        val key = UUID.randomUUID().toString().replace("-", "").repeat(2)
        val module = ScanModule.WEBSITE

        fun workFor(jobId: String): List<WorkInfo> =
            manager.getWorkInfosForUniqueWork("automation.scan.$jobId").get(10, TimeUnit.SECONDS)

        try {
            scheduler.setMasterEnabled(true)
            scheduler.setModuleEnabled(module, true)
            scheduler.setNotificationsEnabled(false)
            assertEquals(false, scheduler.canNotify(module))
            scheduler.setNotificationsEnabled(true)
            assertEquals(true, scheduler.canNotify(module))
            scheduler.setGmailInterval(60L)
            assertEquals(60L, scheduler.gmailInterval())
            val jobId = requireNotNull(scheduler.enqueue(module, ScanMode.CONNECTED, key))
            assertEquals(jobId, scheduler.enqueue(module, ScanMode.CONNECTED, key))
            val initial = workFor(jobId).single()
            assertEquals(WorkInfo.State.ENQUEUED, initial.state)

            scheduler.setModuleEnabled(module, false)
            assertEquals(WorkInfo.State.CANCELLED, workFor(jobId).single().state)
            assertNull(scheduler.enqueue(module, ScanMode.CONNECTED, key))

            scheduler.setModuleEnabled(module, true)
            val resumed = workFor(jobId).single { it.state == WorkInfo.State.ENQUEUED }
            assertNotNull(scheduler.scans.byId(jobId))
            driver.setAllConstraintsMet(resumed.id)
            val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(10)
            while (manager.getWorkInfoById(resumed.id).get(10, TimeUnit.SECONDS)?.state != WorkInfo.State.SUCCEEDED) {
                check(System.nanoTime() < deadline) { "Work did not complete after network constraints were met" }
                kotlinx.coroutines.delay(25)
            }
            scheduler.setMasterEnabled(false)
            scheduler.setGmailPolling(true)
            assertEquals(false, scheduler.masterEnabled())
            assertEquals(false, scheduler.gmailPollingEnabled())
            scheduler.setGmailPolling(false)
            assertNull(scheduler.enqueue(module, ScanMode.CONNECTED, key))
        } finally {
            scheduler.setModuleEnabled(module, false)
            scheduler.setMasterEnabled(false)
            database.close()
        }
    }

    private class SuccessfulTestWorker(context: Context, parameters: WorkerParameters) :
        Worker(context, parameters) {
        override fun doWork(): Result = Result.success()
    }
}
