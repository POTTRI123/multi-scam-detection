package com.example.multispamdetector.automation

import android.Manifest
import android.app.Notification
import android.app.NotificationManager
import android.content.pm.PackageManager
import androidx.core.app.NotificationCompat
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import java.util.UUID

@RunWith(AndroidJUnit4::class)
class SmsNotificationFlowTest {
    private val context = InstrumentationRegistry.getInstrumentation().targetContext

    @Test
    fun incomingSmsUsesMessageStyleAndKeepsTheRedactedPreviewLocal() = runBlocking {
        assertEquals(PackageManager.PERMISSION_GRANTED, context.checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS))
        val scheduler = ScanScheduler.get(context)
        val manager = context.getSystemService(NotificationManager::class.java)
        val master = scheduler.masterEnabled()
        val sms = scheduler.moduleEnabled(ScanModule.SMS)
        val notifications = scheduler.notificationsEnabled()
        val previews = scheduler.smsPreviewsEnabled()
        val sender = "Test-${UUID.randomUUID()}-789"
        val text = "The meeting starts at six. Bring the notes."
        val receivedAt = System.currentTimeMillis()
        var notificationTag: String? = null
        try {
            scheduler.setModuleEnabled(ScanModule.SMS, true)
            scheduler.setMasterEnabled(true)
            scheduler.setNotificationsEnabled(true)
            ModuleScans.setSmsPreviews(context, true)

            assertNotNull(ModuleScans.incomingSms(context, sender, receivedAt, text))
            assertNull(ModuleScans.incomingSms(context, sender, receivedAt, text))
            val scanned = scheduler.scans.recent(30).first().first {
                it.module == ScanModule.SMS.name && it.sourceLabel == text
            }
            notificationTag = scanned.eventKey
            assertEquals("POSTED", scanned.alertStatus)
            val posted = withTimeout(5_000) {
                while (true) {
                    val match = manager.activeNotifications.firstOrNull { it.tag == scanned.eventKey }
                    if (match != null) return@withTimeout match.notification
                    delay(50)
                }
                error("Notification lookup did not complete")
            }
            assertEquals(Notification.CATEGORY_MESSAGE, posted.category)
            val style = requireNotNull(NotificationCompat.MessagingStyle.extractMessagingStyleFromNotification(posted))
            assertTrue(style.messages.single().text.toString().contains(text))
            assertTrue(style.messages.single().person?.name.toString().endsWith("789"))
            assertTrue(posted.publicVersion.extras.getCharSequence(Notification.EXTRA_TITLE).toString().startsWith("SMS"))
            assertNull(ModuleScans.redactedSmsPreview("Your verification code is 123456."))
            assertEquals("Contact [address] or visit [link]",
                ModuleScans.redactedSmsPreview("Contact test@example.com or visit https://example.com/a?q=private"))
        } finally {
            notificationTag?.let { manager.cancel(it, 1) }
            if (!previews) ModuleScans.setSmsPreviews(context, false)
            scheduler.setModuleEnabled(ScanModule.SMS, sms)
            scheduler.setNotificationsEnabled(notifications)
            scheduler.setMasterEnabled(master)
        }
    }
}

