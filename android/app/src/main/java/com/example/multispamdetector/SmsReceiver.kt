package com.example.multispamdetector

import android.Manifest
import android.app.NotificationChannel
import android.app.NotificationManager
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import android.util.Log
import androidx.core.app.NotificationCompat
import androidx.core.app.NotificationManagerCompat
import androidx.core.content.ContextCompat
import com.example.multispamdetector.automation.ModuleScans
import com.example.multispamdetector.automation.ScanScheduler
import com.example.multispamdetector.automation.ScanModule
import kotlinx.coroutines.runBlocking
import java.util.Locale
import java.util.concurrent.Executors

class SmsReceiver : BroadcastReceiver() {

    companion object {
        private const val TAG = "SmsReceiver"
        private val scanExecutor = Executors.newSingleThreadExecutor()

        // Notification channels
        private const val CHANNEL_SCAM_ID = "scam_sms_critical_v2"
        private const val CHANNEL_SAFE_ID = "scam_sms_safe_v2"
        private const val CHANNEL_SCAM_NAME = "🚨 Scam SMS Alerts"
        private const val CHANNEL_SAFE_NAME = "✅ Safe SMS Verified"

        private val processedSmsMap = LinkedHashMap<String, Long>(50, 0.75f, true)
        private const val DEDUP_WINDOW_MS = 15_000L

        @Synchronized
        fun isDuplicateSms(key: String): Boolean {
            val now = System.currentTimeMillis()
            val last = processedSmsMap[key]
            if (last != null && now - last < DEDUP_WINDOW_MS) return true
            processedSmsMap[key] = now
            if (processedSmsMap.size > 100) {
                val oldest = processedSmsMap.entries.minByOrNull { it.value }
                oldest?.let { processedSmsMap.remove(it.key) }
            }
            return false
        }

        fun showTestSmsScamNotification(context: Context) {
            createNotificationChannelsStatic(context)
            val notif = NotificationCompat.Builder(context, CHANNEL_SCAM_ID)
                .setSmallIcon(R.drawable.ic_stat_scam_alert)
                .setContentTitle("🚨 SCAM SMS DETECTED [CRITICAL]")
                .setContentText("From +919876543210 • 98% confidence")
                .setStyle(
                    NotificationCompat.BigTextStyle().bigText(
                        "From: +919876543210\n" +
                        "Risk Level: CRITICAL | Confidence: 98.5%\n\n" +
                        "Reason: Electricity disconnect threat, fraudulent APK download link\n\n" +
                        "Message:\n\"Your electricity power will be disconnected tonight. Update PAN immediately at http://bescom-update.xyz\"\n\n" +
                        "🛡️ Do NOT click links, install apps, or share OTPs!"
                    )
                )
                .setPriority(NotificationCompat.PRIORITY_MAX)
                .setCategory(NotificationCompat.CATEGORY_ALARM)
                .setDefaults(NotificationCompat.DEFAULT_ALL)
                .setVibrate(longArrayOf(0, 500, 200, 500))
                .setVisibility(NotificationCompat.VISIBILITY_PUBLIC)
                .setAutoCancel(true)
                .setColor(android.graphics.Color.RED)
                .build()

            try {
                NotificationManagerCompat.from(context).notify(7771, notif)
            } catch (_: SecurityException) {}
        }

        fun showTestSmsSafeNotification(context: Context) {
            createNotificationChannelsStatic(context)
            val notif = NotificationCompat.Builder(context, CHANNEL_SAFE_ID)
                .setSmallIcon(R.drawable.ic_stat_safe_shield)
                .setContentTitle("✅ Safe SMS Verified")
                .setContentText("From HDFCBK — Legitimate message")
                .setStyle(
                    NotificationCompat.BigTextStyle().bigText(
                        "From: HDFCBK\n" +
                        "Confidence: 95.0%\n\n" +
                        "Message:\n\"Your account XX1234 has been credited with INR 5,000.00 on 06-10-2026. Available balance INR 45,200.00.\""
                    )
                )
                .setPriority(NotificationCompat.PRIORITY_HIGH)
                .setCategory(NotificationCompat.CATEGORY_STATUS)
                .setDefaults(NotificationCompat.DEFAULT_ALL)
                .setVibrate(longArrayOf(0, 200, 100, 200))
                .setVisibility(NotificationCompat.VISIBILITY_PUBLIC)
                .setAutoCancel(true)
                .setColor(android.graphics.Color.GREEN)
                .build()

            try {
                NotificationManagerCompat.from(context).notify(7772, notif)
            } catch (_: SecurityException) {}
        }

        private fun createNotificationChannelsStatic(context: Context) {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                val nm = context.getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager

                val scamChannel = NotificationChannel(
                    CHANNEL_SCAM_ID,
                    CHANNEL_SCAM_NAME,
                    NotificationManager.IMPORTANCE_HIGH
                ).apply {
                    description = "Real-time critical SMS scam alerts"
                    enableVibration(true)
                    vibrationPattern = longArrayOf(0, 500, 200, 500)
                    enableLights(true)
                    lightColor = android.graphics.Color.RED
                    lockscreenVisibility = android.app.Notification.VISIBILITY_PUBLIC
                    setBypassDnd(true)
                    setShowBadge(true)
                }
                nm.createNotificationChannel(scamChannel)

                val safeChannel = NotificationChannel(
                    CHANNEL_SAFE_ID,
                    CHANNEL_SAFE_NAME,
                    NotificationManager.IMPORTANCE_HIGH
                ).apply {
                    description = "Verified safe SMS confirmations"
                    enableVibration(true)
                    lightColor = android.graphics.Color.GREEN
                    lockscreenVisibility = android.app.Notification.VISIBILITY_PUBLIC
                    setShowBadge(true)
                }
                nm.createNotificationChannel(safeChannel)
            }
        }
    }

    override fun onReceive(context: Context, intent: Intent?) {
        Log.d(TAG, "SMS RECEIVER TRIGGERED | Action: ${intent?.action}")

        if (intent?.action != "android.provider.Telephony.SMS_RECEIVED") {
            Log.d(TAG, "Ignoring non-SMS broadcast")
            return
        }

        val scheduler = ScanScheduler.get(context)
        if (!scheduler.isEnabled(ScanModule.SMS) && !scheduler.isEnabled(ScanModule.PAYMENT)) return

        // Keep BroadcastReceiver alive while processing in background thread
        val pendingResult = goAsync()
        scanExecutor.execute {
            try {
                val messages = android.provider.Telephony.Sms.Intents.getMessagesFromIntent(intent)

                if (messages == null || messages.isEmpty()) {
                    Log.e(TAG, "No SMS messages found in intent")
                    return@execute
                }

                // Combine multipart SMS into single body
                val senderAddress = messages[0].displayOriginatingAddress ?: "Unknown"
                val messageBody = buildString {
                    for (smsMessage in messages) {
                        val part = smsMessage.messageBody
                        if (!part.isNullOrEmpty()) append(part)
                    }
                }.trim()

                if (messageBody.isEmpty()) {
                    Log.e(TAG, "SMS body is empty")
                    return@execute
                }

                runBlocking {
                    ModuleScans.incomingSms(
                        context.applicationContext, senderAddress, messages[0].timestampMillis, messageBody
                    )
                }
            } catch (e: Exception) {
                Log.e(TAG, "Error processing SMS: ${e.message}", e)
                try {
                    createNotificationChannels(context)
                    if (scheduler.canNotify(ScanModule.SMS)) showErrorNotification(context, "SMS detection failed.")
                } catch (ne: Exception) {
                    Log.e(TAG, "Could not show error notification: ${ne.message}")
                }
            } finally {
                pendingResult.finish()
            }
        }
    }

    private fun createNotificationChannels(context: Context) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val nm = context.getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager

            val scamChannel = NotificationChannel(
                CHANNEL_SCAM_ID,
                CHANNEL_SCAM_NAME,
                NotificationManager.IMPORTANCE_HIGH
            ).apply {
                description = "Real-time critical SMS scam alerts"
                enableVibration(true)
                enableLights(true)
                lightColor = android.graphics.Color.RED
            }
            nm.createNotificationChannel(scamChannel)

            val safeChannel = NotificationChannel(
                CHANNEL_SAFE_ID,
                CHANNEL_SAFE_NAME,
                NotificationManager.IMPORTANCE_HIGH
            ).apply {
                description = "Verified safe SMS confirmations"
                enableVibration(true)
                lightColor = android.graphics.Color.GREEN
            }
            nm.createNotificationChannel(safeChannel)
        }
    }

    private fun hasNotificationPermission(context: Context): Boolean {
        return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            ContextCompat.checkSelfPermission(context, Manifest.permission.POST_NOTIFICATIONS) ==
                PackageManager.PERMISSION_GRANTED
        } else {
            true
        }
    }

    private fun showScamNotification(
        context: Context,
        sender: String,
        message: String,
        confidence: Double,
        riskLevel: String,
        reasons: String
    ) {
        if (!hasNotificationPermission(context)) {
            Log.e(TAG, "POST_NOTIFICATIONS permission NOT granted, cannot show notification")
            return
        }

        val emoji = when (riskLevel) {
            "CRITICAL" -> "🚨"
            "HIGH" -> "⚠️"
            else -> "⚠️"
        }

        val preview = if (message.length > 120) "${message.take(120)}…" else message
        val reasonText = if (reasons.isNotBlank() && reasons != message) "\n\nReason: $reasons" else ""

        val notification = NotificationCompat.Builder(context, CHANNEL_SCAM_ID)
            .setSmallIcon(R.drawable.ic_stat_scam_alert)
            .setContentTitle("$emoji SCAM SMS DETECTED [$riskLevel]")
            .setContentText("From $sender • ${String.format(Locale.US, "%.0f", confidence)}% confidence")
            .setStyle(
                NotificationCompat.BigTextStyle()
                    .bigText(
                        "From: $sender\n" +
                        "Risk Level: $riskLevel | Confidence: ${String.format(Locale.US, "%.1f", confidence)}%$reasonText\n\n" +
                        "Message:\n\"$preview\"\n\n" +
                        "🛡 Do NOT click any links, install apps, share OTP, or call back unfamiliar numbers."
                    )
            )
            .setPriority(NotificationCompat.PRIORITY_MAX)
            .setCategory(NotificationCompat.CATEGORY_ALARM)
            .setDefaults(NotificationCompat.DEFAULT_ALL)
            .setAutoCancel(true)
            .setColor(android.graphics.Color.RED)
            .build()

        try {
            val notifId = (System.currentTimeMillis() % 100000).toInt() + 1000
            NotificationManagerCompat.from(context).notify(notifId, notification)
            Log.d(TAG, "SCAM NOTIFICATION DISPLAYED ID=$notifId RiskLevel=$riskLevel")
        } catch (e: SecurityException) {
            Log.e(TAG, "Permission denied showing scam notification", e)
        }
    }

    private fun showSafeNotification(
        context: Context,
        sender: String,
        message: String,
        confidence: Double
    ) {
        if (!hasNotificationPermission(context)) return

        val preview = if (message.length > 100) "${message.take(100)}…" else message

        val notification = NotificationCompat.Builder(context, CHANNEL_SAFE_ID)
            .setSmallIcon(R.drawable.ic_stat_safe_shield)
            .setContentTitle("✅ Safe SMS Verified")
            .setContentText("From $sender — Legitimate message")
            .setStyle(
                NotificationCompat.BigTextStyle()
                    .bigText("From: $sender\nConfidence: ${String.format(Locale.US, "%.1f", confidence)}%\n\nMessage:\n\"$preview\"")
            )
            .setPriority(NotificationCompat.PRIORITY_HIGH)
            .setCategory(NotificationCompat.CATEGORY_STATUS)
            .setDefaults(NotificationCompat.DEFAULT_ALL)
            .setVibrate(longArrayOf(0, 200, 100, 200))
            .setVisibility(NotificationCompat.VISIBILITY_PUBLIC)
            .setAutoCancel(true)
            .setColor(android.graphics.Color.GREEN)
            .build()

        try {
            val notifId = (System.currentTimeMillis() % 100000).toInt() + 2000
            NotificationManagerCompat.from(context).notify(notifId, notification)
            Log.d(TAG, "SAFE NOTIFICATION DISPLAYED ID=$notifId")
        } catch (e: SecurityException) {
            Log.e(TAG, "Permission denied showing safe notification", e)
        }
    }

    private fun showErrorNotification(context: Context, errorMessage: String) {
        if (!hasNotificationPermission(context)) return

        val notification = NotificationCompat.Builder(context, CHANNEL_SCAM_ID)
            .setSmallIcon(R.drawable.ic_stat_scam_alert)
            .setContentTitle("⚠️ SMS Detection Error")
            .setContentText(errorMessage)
            .setStyle(NotificationCompat.BigTextStyle().bigText(errorMessage))
            .setPriority(NotificationCompat.PRIORITY_HIGH)
            .setAutoCancel(true)
            .build()

        try {
            val notifId = (System.currentTimeMillis() % 100000).toInt() + 3000
            NotificationManagerCompat.from(context).notify(notifId, notification)
        } catch (_: SecurityException) {}
    }
}