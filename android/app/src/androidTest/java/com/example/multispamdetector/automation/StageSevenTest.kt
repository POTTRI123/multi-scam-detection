package com.example.multispamdetector.automation

import android.Manifest
import android.content.pm.PackageManager
import android.os.Build
import androidx.room.Room
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import com.example.multispamdetector.ApiService
import com.example.multispamdetector.GmailResult
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Test
import org.junit.runner.RunWith
import java.net.ServerSocket
import java.util.UUID

@RunWith(AndroidJUnit4::class)
class StageSevenTest {
    private val context = InstrumentationRegistry.getInstrumentation().targetContext

    @Test
    fun refusedConnectionFallsBackAndUnsignedGmailIsRejected() = runBlocking {
        val previous = ApiService.getBaseUrl(context)
        val port = ServerSocket(0).use { it.localPort }
        ApiService.updateServerConfig(context, "http://127.0.0.1:$port")
        try {
            assertEquals("LEGITIMATE", ModuleScans.website(context, "https://example.com/", cloud = true).prediction)
            assertEquals("SUSPICIOUS", ModuleScans.payment(context, "Approve this UPI collect request to receive your refund.", null, null).classification)
            assertTrue(ApiService.scanGmail(context = context).authorizationRequired)
        } finally {
            ApiService.updateServerConfig(context, previous)
        }
    }

    @Test
    fun deniedNotificationPermissionPreservesThreatHistory() = runBlocking {
        assumeTrue(Build.VERSION.SDK_INT >= 33)
        assumeTrue(context.checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED)
        val scheduler = ScanScheduler.get(context)
        val previouslyEnabled = scheduler.moduleEnabled(ScanModule.GMAIL)
        val master = scheduler.masterEnabled()
        val alerts = scheduler.notificationsEnabled()
        try {
            scheduler.setMasterEnabled(true)
            scheduler.setModuleEnabled(ScanModule.GMAIL, true)
            scheduler.setNotificationsEnabled(true)
            ModuleScans.gmailResults(context, UUID.randomUUID().toString(), listOf(
                GmailResult(messageId = UUID.randomUUID().toString(), result = "SCAM", riskScore = 99.0)
            ))
            val threat = scheduler.scans.threats(5).first().first()
            assertEquals(99.0, threat.riskScore ?: 0.0, 0.0)
            assertEquals("SUPPRESSED", threat.alertStatus)
        } finally {
            scheduler.setModuleEnabled(ScanModule.GMAIL, previouslyEnabled)
            scheduler.setNotificationsEnabled(alerts)
            scheduler.setMasterEnabled(master)
        }
    }

    @Test
    fun scanAndDedupKeySurviveDatabaseReopen() = runBlocking {
        val name = "stage-seven-${UUID.randomUUID()}.db"
        val job = ScanJob("synthetic", "SMS", "LOCAL", "a".repeat(64), 42, state = "SUCCEEDED", classification = "SAFE")
        try {
            val first = Room.databaseBuilder(context, ScanDatabase::class.java, name).build()
            try {
                assertTrue(first.scans().insert(job) != -1L)
            } finally {
                first.close()
            }
            val reopened = Room.databaseBuilder(context, ScanDatabase::class.java, name).build()
            try {
                assertEquals("SAFE", reopened.scans().byId(job.id)?.classification)
                assertEquals(-1L, reopened.scans().insert(job.copy(id = "duplicate")))
            } finally {
                reopened.close()
            }
        } finally {
            context.deleteDatabase(name)
        }
        Unit
    }
}

