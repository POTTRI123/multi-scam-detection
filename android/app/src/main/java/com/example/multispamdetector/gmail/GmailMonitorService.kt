package com.example.multispamdetector

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Context
import android.content.Intent
import android.os.Build
import android.os.IBinder
import androidx.core.app.NotificationCompat
import androidx.core.app.NotificationManagerCompat
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch

class GmailMonitorService : Service() {

    companion object {

        const val ACTION_START =
            "com.example.multispamdetector.START_GMAIL_MONITOR"

        const val ACTION_STOP =
            "com.example.multispamdetector.STOP_GMAIL_MONITOR"

        private const val SERVICE_CHANNEL_ID =
            "gmail_monitor_service"

        private const val SERVICE_CHANNEL_NAME =
            "Gmail Protection"

        private const val SERVICE_NOTIFICATION_ID =
            9001

        private const val CHECK_INTERVAL =
            60_000L
    }

    private val serviceScope =
        CoroutineScope(
            SupervisorJob() + Dispatchers.IO
        )

    private var isRunning = false

    // ------------------------------------------------------------
    // SERVICE CREATED
    // ------------------------------------------------------------

    override fun onCreate() {
        super.onCreate()

        createServiceNotificationChannel()
    }

    // ------------------------------------------------------------
    // SERVICE START COMMAND
    // ------------------------------------------------------------

    override fun onStartCommand(
        intent: Intent?,
        flags: Int,
        startId: Int
    ): Int {

        when (intent?.action) {

            ACTION_STOP -> {

                stopMonitoring()

                return START_NOT_STICKY
            }

            ACTION_START,
            null -> {

                startMonitoring()
            }
        }

        return START_STICKY
    }

    // ------------------------------------------------------------
    // START MONITORING
    // ------------------------------------------------------------

    private fun startMonitoring() {

        if (isRunning) {
            return
        }

        isRunning = true

        // Foreground notification must be shown immediately
        startForeground(
            SERVICE_NOTIFICATION_ID,
            createServiceNotification(
                "Monitoring Gmail automatically"
            )
        )

        serviceScope.launch {

            while (isActive && isRunning) {

                try {

                    checkGmailResults()

                } catch (e: Exception) {

                    updateServiceNotification(
                        "Gmail monitoring error"
                    )
                }

                delay(CHECK_INTERVAL)
            }
        }
    }

    // ------------------------------------------------------------
    // CHECK BACKEND
    // ------------------------------------------------------------

    private suspend fun checkGmailResults() {

        val response =
            ApiService.getAutomaticGmailResults(
                applicationContext
            )

        if (!response.success) {

            updateServiceNotification(
                "Backend connection failed"
            )

            return
        }

        val results =
            response.results

        if (results.isEmpty()) {

            updateServiceNotification(
                "Monitoring Gmail • No messages"
            )

            return
        }

        // --------------------------------------------------------
        // SHARED PREFERENCES
        // --------------------------------------------------------

        val prefs =
            getSharedPreferences(
                "gmail_notification_prefs",
                Context.MODE_PRIVATE
            )

        val notifiedIds =
            prefs.getStringSet(
                "notified_gmail_ids",
                emptySet()
            )?.toMutableSet()
                ?: mutableSetOf()

        val initialized =
            prefs.getBoolean(
                "gmail_notifications_initialized",
                false
            )

        // --------------------------------------------------------
        // FIRST RUN
        // --------------------------------------------------------

        if (!initialized) {

            results
                .map {
                    it.messageId
                }
                .filter {
                    it.isNotBlank()
                }
                .forEach {
                    notifiedIds.add(it)
                }

            prefs.edit()
                .putStringSet(
                    "notified_gmail_ids",
                    notifiedIds
                )
                .putBoolean(
                    "gmail_notifications_initialized",
                    true
                )
                .apply()

            updateServiceNotification(
                "Monitoring Gmail • ${results.size} messages"
            )

            return
        }

        // --------------------------------------------------------
        // CHECK FOR NEW EMAILS
        // --------------------------------------------------------

        var newMessages = 0

        results.forEach { email ->

            val messageId =
                email.messageId

            if (
                messageId.isNotBlank() &&
                !notifiedIds.contains(messageId)
            ) {

                GmailNotificationHelper
                    .showBackendGmailResult(
                        applicationContext,
                        email
                    )

                notifiedIds.add(
                    messageId
                )

                newMessages++
            }
        }

        // --------------------------------------------------------
        // SAVE PROCESSED IDS
        // --------------------------------------------------------

        prefs.edit()
            .putStringSet(
                "notified_gmail_ids",
                notifiedIds
            )
            .apply()

        // --------------------------------------------------------
        // UPDATE SERVICE NOTIFICATION
        // --------------------------------------------------------

        if (newMessages > 0) {

            updateServiceNotification(
                "Detected $newMessages new Gmail message(s)"
            )

        } else {

            updateServiceNotification(
                "Monitoring Gmail • ${results.size} messages"
            )
        }
    }

    // ------------------------------------------------------------
    // STOP MONITORING
    // ------------------------------------------------------------

    private fun stopMonitoring() {

        isRunning = false

        stopForeground(
            STOP_FOREGROUND_REMOVE
        )

        stopSelf()
    }

    // ------------------------------------------------------------
    // SERVICE NOTIFICATION
    // ------------------------------------------------------------

    private fun createServiceNotification(
        message: String
    ): Notification {

        val intent =
            Intent(
                this,
                MainActivity::class.java
            ).apply {

                flags =
                    Intent.FLAG_ACTIVITY_NEW_TASK or
                            Intent.FLAG_ACTIVITY_CLEAR_TOP

                putExtra(
                    "OPEN_GMAIL",
                    true
                )
            }

        val pendingIntent =
            PendingIntent.getActivity(
                this,
                9002,
                intent,
                PendingIntent.FLAG_UPDATE_CURRENT or
                        PendingIntent.FLAG_IMMUTABLE
            )

        return NotificationCompat.Builder(
            this,
            SERVICE_CHANNEL_ID
        )
            .setSmallIcon(
                R.drawable.ic_stat_scam_alert
            )
            .setContentTitle(
                "🛡️ Gmail Protection Active"
            )
            .setContentText(
                message
            )
            .setContentIntent(
                pendingIntent
            )
            .setOngoing(true)
            .setPriority(
                NotificationCompat.PRIORITY_LOW
            )
            .setCategory(
                NotificationCompat.CATEGORY_SERVICE
            )
            .build()
    }

    // ------------------------------------------------------------
    // UPDATE SERVICE NOTIFICATION
    // ------------------------------------------------------------

    private fun updateServiceNotification(
        message: String
    ) {

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {

            val permission =
                checkSelfPermission(
                    android.Manifest.permission.POST_NOTIFICATIONS
                )

            if (
                permission !=
                android.content.pm.PackageManager.PERMISSION_GRANTED
            ) {
                return
            }
        }

        NotificationManagerCompat
            .from(this)
            .notify(
                SERVICE_NOTIFICATION_ID,
                createServiceNotification(message)
            )
    }

    // ------------------------------------------------------------
    // CREATE CHANNEL
    // ------------------------------------------------------------

    private fun createServiceNotificationChannel() {

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {

            val channel =
                NotificationChannel(
                    SERVICE_CHANNEL_ID,
                    SERVICE_CHANNEL_NAME,
                    NotificationManager.IMPORTANCE_LOW
                ).apply {

                    description =
                        "Shows that automatic Gmail scam protection is running"

                    setShowBadge(false)
                }

            val manager =
                getSystemService(
                    Context.NOTIFICATION_SERVICE
                ) as NotificationManager

            manager.createNotificationChannel(
                channel
            )
        }
    }

    // ------------------------------------------------------------
    // SERVICE DESTROYED
    // ------------------------------------------------------------

    override fun onDestroy() {

        isRunning = false

        serviceScope.cancel()

        super.onDestroy()
    }

    // ------------------------------------------------------------
    // BOUND SERVICE
    // ------------------------------------------------------------

    override fun onBind(
        intent: Intent?
    ): IBinder? {

        return null
    }
}