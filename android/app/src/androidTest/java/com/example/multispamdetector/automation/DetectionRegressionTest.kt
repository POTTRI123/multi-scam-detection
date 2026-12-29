package com.example.multispamdetector.automation

import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import com.example.multispamdetector.OfflineSmsDetector
import com.example.multispamdetector.WebsiteDetector
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class DetectionRegressionTest {
    @Test
    fun websiteClassifiesBrandImpersonationAndIntermediateRisk() {
        assertEquals("LEGITIMATE", WebsiteDetector.detectUrl("https://example.org/").prediction)
        assertEquals("PHISHING", WebsiteDetector.detectUrl("https://notpaypal.com/").prediction)
        assertEquals("SUSPICIOUS", WebsiteDetector.detectUrl("https://example.xyz/").prediction)
        assertTrue(WebsiteDetector.detectUrl("https://notpaypal.com/").reasons.isNotEmpty())
    }

    @Test
    fun smsUsesContextInsteadOfFlaggingOrdinaryTerms() {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        assertEquals("NOT SCAM", OfflineSmsDetector.detect(context, "We will discuss bitcoin at our meeting tomorrow.").prediction)
        assertEquals("SCAM", OfflineSmsDetector.detect(context, "Verify your account now or it will be blocked. Click https://example.invalid/verify").prediction)
        assertTrue(!OfflineSmsDetector.detect(context, "Meet at six.").message.contains("Meet at six."))
    }
}