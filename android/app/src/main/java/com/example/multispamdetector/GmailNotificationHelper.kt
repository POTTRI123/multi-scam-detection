package com.example.multispamdetector

import android.Manifest
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import androidx.core.app.NotificationCompat
import androidx.core.app.NotificationManagerCompat

object GmailNotificationHelper {

    // ============================================================
    // NOTIFICATION CHANNEL
    // ============================================================

    private const val CHANNEL_ID = "gmail_scam_alerts"
    private const val CHANNEL_NAME = "Gmail Scam Alerts"

    // ============================================================
    // EXISTING SCANNED EMAIL NOTIFICATION
    // ============================================================

    fun showScamAlert(
        context: Context,
        email: ScannedEmail
    ) {

        createNotificationChannel(context)

        if (!hasNotificationPermission(context)) {
            return
        }

        val title = "🚨 SCAM EMAIL DETECTED"

        val warningReason = if (email.reasons.isNotEmpty()) {

            email.reasons.joinToString(" • ")

        } else {

            "Phishing patterns detected in email content"
        }

        val bigText = StringBuilder()
            .append("⚠️ Suspicious Email Alert!\n\n")
            .append("From: ")
            .append(email.sender)
            .append("\n")
            .append("Subject: ")
            .append(email.subject)
            .append("\n")
            .append("Risk Level: ")
            .append(email.riskLevel)
            .append(" (")
            .append(String.format("%.1f", email.confidence))
            .append("% Confidence)\n\n")
            .append("Detected Flags: ")
            .append(warningReason)
            .append("\n\n")
            .append("🛡️ Recommendation: Do NOT click links, open attachments, or reply with personal/financial information.")
            .toString()

        val notification = NotificationCompat.Builder(
            context,
            CHANNEL_ID
        )
            .setSmallIcon(R.drawable.ic_stat_scam_alert)
            .setContentTitle(title)
            .setContentText(
                "From: ${email.sender} (${email.riskLevel} Risk)"
            )
            .setStyle(
                NotificationCompat.BigTextStyle()
                    .bigText(bigText)
            )
            .setPriority(
                NotificationCompat.PRIORITY_MAX
            )
            .setDefaults(
                NotificationCompat.DEFAULT_ALL
            )
            .setAutoCancel(true)
            .build()

        NotificationManagerCompat
            .from(context)
            .notify(
                generateNotificationId(),
                notification
            )
    }


    // ============================================================
    // BACKEND GMAIL RESULT NOTIFICATION
    // ============================================================

    fun showBackendGmailResult(
        context: Context,
        email: GmailResult
    ) {

        createNotificationChannel(context)

        if (!hasNotificationPermission(context)) {
            return
        }

        val result = email.result
            .trim()
            .uppercase()

        // --------------------------------------------------------
        // RESULT TYPE
        // --------------------------------------------------------

        val title: String
        val shortText: String
        val recommendation: String

        when {

            result == "SCAM" -> {

                title = "🔴 Gmail Scam Detected"

                shortText =
                    "${email.subject.ifBlank { "Suspicious email" }} • SCAM"

                recommendation =
                    "Do NOT click links, open attachments, or provide personal/financial information."
            }

            result == "SUSPICIOUS" -> {

                title = "🟡 Gmail Suspicious Email"

                shortText =
                    "${email.subject.ifBlank { "Suspicious email" }} • SUSPICIOUS"

                recommendation =
                    "Verify the sender before clicking links or providing any information."
            }

            result == "NOT_SCAM" ||
                    result == "SAFE" -> {

                title = "🟢 Gmail Safe"

                shortText =
                    "${email.subject.ifBlank { "Email" }} • NOT SCAM"

                recommendation =
                    "No major scam indicators were detected."
            }

            else -> {

                title = "⚪ Gmail Detection Result"

                shortText =
                    email.subject.ifBlank {
                        "Gmail detection completed"
                    }

                recommendation =
                    "Review the email carefully."
            }
        }

        // --------------------------------------------------------
        // SENDER
        // --------------------------------------------------------

        val sender = email.sender.ifBlank {
            "Unknown sender"
        }

        // --------------------------------------------------------
        // SUBJECT
        // --------------------------------------------------------

        val subject = email.subject.ifBlank {
            "(No Subject)"
        }

        // --------------------------------------------------------
        // RISK
        // --------------------------------------------------------

        val risk = email.riskLevel.ifBlank {
            "UNKNOWN"
        }

        // --------------------------------------------------------
        // CONFIDENCE
        // --------------------------------------------------------

        val confidence =
            String.format("%.1f", email.confidence)

        // --------------------------------------------------------
        // RISK SCORE
        // --------------------------------------------------------

        val riskScore =
            String.format("%.1f", email.riskScore)

        // --------------------------------------------------------
        // SUSPICIOUS WORDS
        // --------------------------------------------------------

        val suspiciousWordsText =
            if (email.suspiciousWords.isNotEmpty()) {

                email.suspiciousWords
                    .take(5)
                    .joinToString(" • ")

            } else {

                "None detected"
            }

        // --------------------------------------------------------
        // URL COUNT
        // --------------------------------------------------------

        val urlCount = email.urls.size

        // --------------------------------------------------------
        // FULL NOTIFICATION
        // --------------------------------------------------------

        val bigText = StringBuilder()
            .append("$title\n\n")
            .append("From: ")
            .append(sender)
            .append("\n")
            .append("Subject: ")
            .append(subject)
            .append("\n\n")
            .append("Result: ")
            .append(
                when {
                    result == "SCAM" -> "SCAM"
                    result == "SUSPICIOUS" -> "SUSPICIOUS"
                    result == "NOT_SCAM" ||
                            result == "SAFE" -> "NOT SCAM"
                    else -> result
                }
            )
            .append("\n")
            .append("Risk Level: ")
            .append(risk)
            .append("\n")
            .append("Risk Score: ")
            .append(riskScore)
            .append("\n")
            .append("Confidence: ")
            .append(confidence)
            .append("%\n")
            .append("Links Detected: ")
            .append(urlCount)
            .append("\n\n")
            .append("Suspicious Indicators: ")
            .append(suspiciousWordsText)
            .append("\n\n")
            .append("🛡️ ")
            .append(recommendation)
            .toString()

        // --------------------------------------------------------
        // OPEN APP WHEN NOTIFICATION IS TAPPED
        // --------------------------------------------------------

        val intent = Intent(
            context,
            MainActivity::class.java
        ).apply {

            flags =
                Intent.FLAG_ACTIVITY_NEW_TASK or
                        Intent.FLAG_ACTIVITY_CLEAR_TOP

            putExtra(
                "OPEN_GMAIL",
                true
            )

            putExtra(
                "GMAIL_MESSAGE_ID",
                email.messageId
            )
        }

        val pendingIntent = PendingIntent.getActivity(
            context,
            generateNotificationId(),
            intent,
            PendingIntent.FLAG_UPDATE_CURRENT or
                    PendingIntent.FLAG_IMMUTABLE
        )

        // --------------------------------------------------------
        // BUILD NOTIFICATION
        // --------------------------------------------------------

        val notification =
            NotificationCompat.Builder(
                context,
                CHANNEL_ID
            )
                .setSmallIcon(
                    R.drawable.ic_stat_scam_alert
                )
                .setContentTitle(title)
                .setContentText(shortText)
                .setStyle(
                    NotificationCompat.BigTextStyle()
                        .bigText(bigText)
                )
                .setContentIntent(
                    pendingIntent
                )
                .setPriority(
                    NotificationCompat.PRIORITY_HIGH
                )
                .setDefaults(
                    NotificationCompat.DEFAULT_ALL
                )
                .setAutoCancel(true)
                .build()

        NotificationManagerCompat
            .from(context)
            .notify(
                generateNotificationId(),
                notification
            )
    }


    // ============================================================
    // NOTIFICATION PERMISSION
    // ============================================================

    private fun hasNotificationPermission(
        context: Context
    ): Boolean {
        if (!com.example.multispamdetector.automation.ScanScheduler.get(context).canNotify(com.example.multispamdetector.automation.ScanModule.GMAIL)) return false

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {

            return context.checkSelfPermission(
                Manifest.permission.POST_NOTIFICATIONS
            ) == PackageManager.PERMISSION_GRANTED
        }

        return true
    }


    // ============================================================
    // CREATE NOTIFICATION CHANNEL
    // ============================================================

    private fun createNotificationChannel(
        context: Context
    ) {

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {

            val channel = NotificationChannel(
                CHANNEL_ID,
                CHANNEL_NAME,
                NotificationManager.IMPORTANCE_HIGH
            ).apply {

                description =
                    "Real-time alerts when scam, suspicious, or safe Gmail messages are detected"

                enableVibration(true)

                enableLights(true)
            }

            val manager =
                context.getSystemService(
                    Context.NOTIFICATION_SERVICE
                ) as NotificationManager

            manager.createNotificationChannel(
                channel
            )
        }
    }


    // ============================================================
    // UNIQUE NOTIFICATION ID
    // ============================================================

    private fun generateNotificationId(): Int {

        return (
                System.currentTimeMillis() % 100000
                ).toInt()
    }
}