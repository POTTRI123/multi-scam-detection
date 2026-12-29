package com.example.multispamdetector

import android.Manifest
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.content.Context
import android.content.pm.PackageManager
import android.graphics.Color
import android.os.Build
import androidx.core.app.NotificationCompat
import androidx.core.app.NotificationManagerCompat

object WebsiteNotificationHelper {

    private const val CHANNEL_ID = "website_detection_v2"
    private const val CHANNEL_NAME = "🚨 Phishing Website Alerts"

    fun showResult(
        context: Context,
        url: String,
        prediction: String,
        confidence: Double,
        reason: String? = null
    ) {
        if (!com.example.multispamdetector.automation.ScanScheduler.get(context).canNotify(com.example.multispamdetector.automation.ScanModule.WEBSITE)) return

        createNotificationChannel(context)

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            if (context.checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED) {
                return
            }
        }

        val upperPrediction = prediction.uppercase()
        val isPhishing = upperPrediction.contains("PHISHING") || upperPrediction.contains("SCAM")

        val title: String
        val message: String

        if (isPhishing) {
            title = "🚨 DANGEROUS PHISHING WEBSITE DETECTED"
            message = "URL: $url\n" +
                      "Confidence: ${"%.1f".format(confidence)}%\n" +
                      if (!reason.isNullOrBlank()) "Warning: $reason\n" else "" +
                      "🛡️ Recommendation: Do NOT enter passwords, OTPs, or credit cards on this site!"
        } else {
            title = "✅ Website Verified Safe"
            message = "URL: $url\nResult: Legitimate (${"%.1f".format(confidence)}% Confidence)"
        }

        val notification = NotificationCompat.Builder(context, CHANNEL_ID)
            .setSmallIcon(if (isPhishing) R.drawable.ic_stat_scam_alert else R.drawable.ic_stat_safe_shield)
            .setContentTitle(title)
            .setContentText(if (isPhishing) "🚨 Dangerous phishing link: $url" else "Safe link: $url")
            .setStyle(NotificationCompat.BigTextStyle().bigText(message))
            .setPriority(if (isPhishing) NotificationCompat.PRIORITY_MAX else NotificationCompat.PRIORITY_HIGH)
            .setCategory(NotificationCompat.CATEGORY_ALARM)
            .setDefaults(NotificationCompat.DEFAULT_ALL)
            .setVibrate(longArrayOf(0, 500, 200, 500))
            .setVisibility(NotificationCompat.VISIBILITY_PUBLIC)
            .setAutoCancel(true)
            .setColor(if (isPhishing) Color.RED else Color.GREEN)
            .build()

        try {
            val notifId = (System.currentTimeMillis() % 100000).toInt() + 4000
            NotificationManagerCompat.from(context).notify(notifId, notification)
        } catch (_: SecurityException) {}
    }

    private fun createNotificationChannel(context: Context) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val channel = NotificationChannel(
                CHANNEL_ID,
                CHANNEL_NAME,
                NotificationManager.IMPORTANCE_HIGH
            ).apply {
                description = "Real-time heads-up alerts when phishing websites are opened in browsers"
                enableVibration(true)
                vibrationPattern = longArrayOf(0, 500, 200, 500)
                enableLights(true)
                lightColor = Color.RED
                lockscreenVisibility = Notification.VISIBILITY_PUBLIC
                setShowBadge(true)
                setBypassDnd(true)
            }

            val manager = context.getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
            manager.createNotificationChannel(channel)
        }
    }
}