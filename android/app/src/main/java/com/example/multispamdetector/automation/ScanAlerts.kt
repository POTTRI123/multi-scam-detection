package com.example.multispamdetector.automation

import android.annotation.SuppressLint
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.os.Build
import androidx.core.app.NotificationCompat
import androidx.core.app.NotificationManagerCompat
import androidx.core.app.Person
import com.example.multispamdetector.MainActivity
import com.example.multispamdetector.R

internal object ScanAlerts {
    private const val THREATS = "protection_threats"
    private const val SMS_RESULTS = "incoming_sms_scan_results"

    @SuppressLint("MissingPermission")
    suspend fun deliver(context: Context, job: ScanJob, incomingSms: Boolean = false) {
        val threat = job.classification in setOf("SCAM", "HIGH_RISK")
        if (!threat && !incomingSms) return
        val channel = if (threat) THREATS else SMS_RESULTS
        val scheduler = ScanScheduler.get(context)
        val manager = NotificationManagerCompat.from(context)
        val module = ScanModule.valueOf(job.module)
        var status = "SUPPRESSED"
        try {
            val permitted = Build.VERSION.SDK_INT < 33 ||
                context.checkSelfPermission(android.Manifest.permission.POST_NOTIFICATIONS) ==
                    android.content.pm.PackageManager.PERMISSION_GRANTED
            if (scheduler.canNotify(module) && permitted && manager.areNotificationsEnabled()) {
                if (Build.VERSION.SDK_INT >= 26) {
                    val service = context.getSystemService(NotificationManager::class.java)
                    service.createNotificationChannel(NotificationChannel(
                        channel,
                        if (threat) "Threat alerts" else "SMS scan results",
                        if (threat) NotificationManager.IMPORTANCE_HIGH else NotificationManager.IMPORTANCE_DEFAULT
                    ))
                }
                val channelEnabled = Build.VERSION.SDK_INT < 26 ||
                    context.getSystemService(NotificationManager::class.java)
                        .getNotificationChannel(channel)?.importance != NotificationManager.IMPORTANCE_NONE
                if (channelEnabled) {
                    val open = PendingIntent.getActivity(context, 0, Intent(context, MainActivity::class.java)
                        .addFlags(Intent.FLAG_ACTIVITY_CLEAR_TOP), PendingIntent.FLAG_IMMUTABLE)
                    val notification = NotificationCompat.Builder(context, channel)
                        .setSmallIcon(if (threat) R.drawable.ic_stat_scam_alert else android.R.drawable.ic_dialog_email)
                        .setVisibility(NotificationCompat.VISIBILITY_PRIVATE)
                        .setContentIntent(open)
                        .setOnlyAlertOnce(true)
                        .setAutoCancel(true)

                    if (incomingSms) {
                        val label = when (job.classification) {
                            "SCAM" -> "Scam"
                            "HIGH_RISK" -> "High risk"
                            "SUSPICIOUS" -> "Suspicious"
                            else -> "Safe"
                        }
                        val sender = Person.Builder().setName(job.senderLabel ?: "Unknown sender").build()
                        val preview = job.sourceLabel?.takeIf { scheduler.smsPreviewsEnabled() }
                        val message = if (preview == null) label else "$label · $preview"
                        val style = NotificationCompat.MessagingStyle(Person.Builder().setName("You").build())
                            .addMessage(message, job.createdAt, sender)
                        notification
                            .setCategory(NotificationCompat.CATEGORY_MESSAGE)
                            .setContentTitle("SMS · $label")
                            .setContentText(message)
                            .setStyle(style)
                            .setPublicVersion(NotificationCompat.Builder(context, channel)
                                .setSmallIcon(android.R.drawable.ic_dialog_email)
                                .setContentTitle("SMS · $label")
                                .build())
                    } else {
                        notification
                            .setContentTitle("High-risk ${job.module.lowercase()} scan")
                            .setContentText("Open the dashboard to review the scan.")
                    }
                    manager.notify(job.eventKey, 1, notification.build())
                    status = "POSTED"
                }
            }
        } catch (error: SecurityException) {
            android.util.Log.w("ScanAlerts", "Notification permission changed", error)
        }
        scheduler.scans.updateAlert(job.id, status)
    }
}

