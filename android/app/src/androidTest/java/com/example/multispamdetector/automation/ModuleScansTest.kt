package com.example.multispamdetector.automation

import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import com.example.multispamdetector.GmailResult
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import java.util.UUID

@RunWith(AndroidJUnit4::class)
class ModuleScansTest {
    private val context = InstrumentationRegistry.getInstrumentation().targetContext

    @Test
    fun incomingSmsDetectsPaymentOnceAndSkipsVerificationCodes() = runBlocking {
        val scheduler = ScanScheduler.get(context)
        val master = scheduler.masterEnabled()
        val sms = scheduler.moduleEnabled(ScanModule.SMS)
        val paymentEnabled = scheduler.moduleEnabled(ScanModule.PAYMENT)
        try {
            scheduler.setMasterEnabled(false)
            scheduler.setModuleEnabled(ScanModule.SMS, true)
            scheduler.setModuleEnabled(ScanModule.PAYMENT, true)
            assertNull(ModuleScans.incomingSms(context, "synthetic-paused", 0L, "Check this message."))
            scheduler.setMasterEnabled(true)
            val stamp = System.currentTimeMillis()
            val sender = "synthetic-${UUID.randomUUID()}"
            val content = "Approve the UPI collect request to receive your refund."
            assertNotNull(ModuleScans.incomingSms(context, sender, stamp, content))
            assertNull(ModuleScans.incomingSms(context, sender, stamp, content))
            assertNull(ModuleScans.incomingSms(context, sender, stamp + 1, "Your OTP is 123456."))
            val latest = ScanScheduler.get(context).scans.recent(20).first()
            val payment = latest.first { it.module == ScanModule.PAYMENT.name }
            assertEquals("SUSPICIOUS", payment.classification)
            assertEquals(1, latest.count { it.module == ScanModule.SMS.name && it.eventKey == payment.eventKey })
        } finally {
            scheduler.setModuleEnabled(ScanModule.SMS, sms)
            scheduler.setModuleEnabled(ScanModule.PAYMENT, paymentEnabled)
            scheduler.setMasterEnabled(master)
        }
    }

    @Test
    fun localUrlAndEmailAssessmentAndMailboxResultImport() = runBlocking {
        val url = "https://example.com/${UUID.randomUUID()}"
        val first = ModuleScans.website(context, url, cloud = false)
        assertEquals("LEGITIMATE", first.prediction)
        assertEquals(first, ModuleScans.website(context, "$url#same-resource", cloud = false))
        assertEquals("ERROR", ModuleScans.website(context, "https://user:secret@example.com", cloud = false).prediction)

        val email = ModuleScans.email(context, "Meeting agenda ${UUID.randomUUID()}", "Meeting", "sender@example.com")
        assertTrue(email.prediction in setOf("SAFE", "SUSPICIOUS", "SCAM"))

        val mailbox = UUID.randomUUID().toString()
        val results = listOf(GmailResult(messageId = "synthetic-message", result = "SCAM", riskScore = 87.0))
        ModuleScans.gmailResults(context, mailbox, results)
        ModuleScans.gmailResults(context, mailbox, results)
        val connected = ScanScheduler.get(context).scans.recent(20).first()
            .filter { it.module == ScanModule.GMAIL.name && it.mode == ScanMode.CONNECTED.name && it.riskScore == 87.0 }
        assertEquals(1, connected.count { it.classification == "SCAM" && it.createdAt >= (System.currentTimeMillis() - 10_000L) })
    }
}
