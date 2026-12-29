package com.example.multispamdetector

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.content.Context
import android.graphics.Color
import android.os.Build
import android.service.notification.NotificationListenerService
import android.service.notification.StatusBarNotification
import android.util.Log
import com.example.multispamdetector.automation.ModuleScans
import kotlinx.coroutines.CancellationException
import androidx.core.app.NotificationCompat
import androidx.core.app.NotificationManagerCompat
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.launch
import java.util.Locale

// =============================================================
// UNIFIED SCAM NOTIFICATION LISTENER
// Handles: Gmail / Email + Payment (UPI / PhonePe / GPay / Paytm)
// =============================================================

class GmailNotificationListener : NotificationListenerService() {

    companion object {
        private const val TAG = "ScamNotifyListener"

        // ── Gmail / Email packages ────────────────────────────
        private val EMAIL_PACKAGES = setOf(
            "com.google.android.gm",                  // Gmail
            "com.microsoft.office.outlook",            // Outlook
            "com.yahoo.mobile.client.android.mail",    // Yahoo Mail
            "com.samsung.android.email.provider",      // Samsung Email
            "com.fsck.k9",                             // K-9 / Thunderbird
            "com.mailbox.email"
        )

        // ── Payment / UPI app packages ────────────────────────
        private val PAYMENT_PACKAGES = setOf(
            "com.phonepe.app",                         // PhonePe
            "com.google.android.apps.nbu.paisa.user",  // Google Pay
            "net.one97.paytm",                         // Paytm
            "in.org.npci.upiapp",                      // BHIM
            "com.amazon.mShop.android.shopping",       // Amazon Pay
            "com.mobikwik_new",                        // MobiKwik
            "com.freecharge.android",                  // FreeCharge
            "com.myairtelapp",                         // Airtel Payments Bank
            "com.whatsapp",                            // WhatsApp Pay
            "com.instagram.android",                   // Instagram (payment links)
            "com.sbi.lotusintouch",                    // SBI YONO
            "com.csam.icici.bank.imobile",             // ICICI iMobile
            "com.snapwork.hdfc",                       // HDFC MobileBanking
            "com.axis.mobile",                         // Axis Mobile
            "com.kotak.mahindra.kotak.payment.bank"    // Kotak 811
        )

        // ── Keywords that indicate incoming COLLECT REQUEST ───
        private val COLLECT_REQUEST_KEYWORDS = listOf(
            "collect request", "collect req", "pay now", "payment request",
            "approve payment", "payment pending", "waiting for your approval",
            "incoming request", "money request", "requesting ₹", "requesting rs",
            "sent you a request", "wants to collect", "has requested"
        )

        // ── Keywords that indicate SCAM in payment notification ─
        private val PAYMENT_SCAM_KEYWORDS = listOf(
            "enter pin to receive",       // Pin reverse scam
            "scan to receive",            // QR reverse scam
            "enter upi pin to get",
            "anydesk", "teamviewer", "quicksupport",  // Remote access scam
            "refund initiated", "refund pending",     // Fake refund scam
            "verify account", "account suspended",    // Urgency scam
            "lottery", "prize", "winner",
            "free recharge", "cashback offer",
            "otp", "one time password",
            "helpdesk", "customer care",
            "call back", "callback immediately",
            "kyc", "kyc pending", "kyc expired"
        )

        // ── Notification channels ─────────────────────────────
        private const val CHANNEL_PAYMENT_SCAM = "payment_scam_alert"
        private const val CHANNEL_EMAIL_SCAM   = "email_scam_alert"
        private const val CHANNEL_COLLECT_REQ  = "collect_request_alert"

        @Volatile
        var isServiceConnected = false
            private set

        fun reconnectIfGranted(context: Context) {
            if (isServiceConnected || !GmailScamDetector.isNotificationAccessGranted(context)) return
            try {
                requestRebind(android.content.ComponentName(context, GmailNotificationListener::class.java))
            } catch (error: SecurityException) {
                Log.w(TAG, "Notification listener rebind was denied")
            }
        }

        // Dedup cache
        private val recentlySeen = LinkedHashMap<String, Long>(100, 0.75f, true)
        private const val DEDUP_WINDOW_MS = 60_000L

        fun isDuplicateNotification(key: String): Boolean {
            val now = System.currentTimeMillis()
            val last = recentlySeen[key]
            if (last != null && now - last < DEDUP_WINDOW_MS) return true
            recentlySeen[key] = now
            if (recentlySeen.size > 200) {
                val oldest = recentlySeen.entries.minByOrNull { it.value }
                oldest?.let { recentlySeen.remove(it.key) }
            }
            return false
        }

        private data class PaymentVerdict(
            val classification: String,
            val reason: String,
            val scamMatches: List<String> = emptyList()
        )

        private fun classifyPaymentNotification(text: String): PaymentVerdict? {
            val lower = text.lowercase(Locale.ROOT)
            val matches = PAYMENT_SCAM_KEYWORDS.filter { lower.contains(it) }
            val pinTrap = "pin" in lower && listOf("receive", "get money", "credit").any { it in lower }
            return when {
                pinTrap -> PaymentVerdict("SCAM", "Asks for a PIN to receive money.", matches)
                matches.isNotEmpty() -> PaymentVerdict(
                    "SCAM", "Matched known payment scam wording: ${matches.take(3).joinToString()}.", matches
                )
                COLLECT_REQUEST_KEYWORDS.any { it in lower } ->
                    PaymentVerdict("SUSPICIOUS", "Payment collect request requires separate verification.")
                Regex("""\b(?:upi|payment|paid|credited|debited|reimbursement|refund|transaction|received money)\b|₹""")
                    .containsMatchIn(lower) ->
                    PaymentVerdict("SAFE", "No known scam indicators found in this payment notification.")
                else -> null
            }
        }

        private suspend fun recordPaymentVerdict(
            context: Context, eventId: String, postedAt: Long, appName: String, verdict: PaymentVerdict
        ): Boolean = try {
            ModuleScans.paymentNotification(context, eventId, postedAt, appName, verdict.classification, verdict.reason)
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (error: Exception) {
            Log.e(TAG, "Could not save payment notification verdict (${error.javaClass.simpleName})")
            // History storage failure should not suppress the live warning.
            true
        }

        suspend fun showTestPaymentScamAlert(context: Context) {
            val sample = "Scan QR code and enter UPI PIN to receive a refund"
            val verdict = checkNotNull(classifyPaymentNotification(sample))
            if (!recordPaymentVerdict(context, "payment-test", System.currentTimeMillis(), "PhonePe (test)", verdict)) return
            createPaymentChannelsStatic(context)
            val notif = NotificationCompat.Builder(context, CHANNEL_PAYMENT_SCAM)
                .setSmallIcon(R.drawable.ic_stat_scam_alert)
                .setContentTitle("🚨 PAYMENT SCAM DETECTED — PhonePe (Test)")
                .setContentText("Do NOT enter your UPI PIN!")
                .setStyle(
                    NotificationCompat.BigTextStyle().bigText(
                        "🚨 SAMPLE AUTOMATIC PAYMENT SCAM ALERT\n" +
                        "App: PhonePe\n\n" +
                        "\"Scan QR code and enter UPI PIN to receive ₹5,000 refund\"\n\n" +
                        "Detected: Fake refund trap, PIN reverse deception\n\n" +
                        "🛡️ WHAT TO DO:\n" +
                        "• Never enter UPI PIN to receive money\n" +
                        "• Report spam in PhonePe immediately"
                    )
                )
                .setPriority(NotificationCompat.PRIORITY_MAX)
                .setCategory(NotificationCompat.CATEGORY_ALARM)
                .setDefaults(NotificationCompat.DEFAULT_ALL)
                .setAutoCancel(true)
                .setColor(Color.RED)
                .build()

            try {
                NotificationManagerCompat.from(context).notify(8888, notif)
            } catch (_: SecurityException) {}
        }

        private fun createPaymentChannelsStatic(context: Context) {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                val nm = context.getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
                nm.createNotificationChannel(NotificationChannel(
                    CHANNEL_PAYMENT_SCAM,
                    "🚨 Payment Scam Alerts",
                    NotificationManager.IMPORTANCE_HIGH
                ).apply {
                    description = "Critical payment and UPI scam warnings"
                    enableVibration(true)
                    enableLights(true)
                    lightColor = Color.RED
                })
            }
        }
    }

    private val serviceScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)

    // =========================================================
    // LIFECYCLE
    // =========================================================

    override fun onListenerConnected() {
        super.onListenerConnected()
        isServiceConnected = true
        Log.d(TAG, "✅ Unified Scam Notification Listener — CONNECTED")
    }

    override fun onListenerDisconnected() {
        isServiceConnected = false
        Log.d(TAG, "❌ Unified Scam Notification Listener — DISCONNECTED")
        super.onListenerDisconnected()
    }

    // =========================================================
    // NOTIFICATION INTERCEPTOR
    // =========================================================

    override fun onNotificationPosted(sbn: StatusBarNotification?) {
        super.onNotificationPosted(sbn)
        if (sbn == null) return

        val packageName = sbn.packageName ?: return
        val module = when (packageName) {
            in EMAIL_PACKAGES -> if (BuildConfig.DEBUG) com.example.multispamdetector.automation.ScanModule.GMAIL else return
            in PAYMENT_PACKAGES -> com.example.multispamdetector.automation.ScanModule.PAYMENT
            else -> return
        }
        if (!com.example.multispamdetector.automation.ScanScheduler.get(this).isEnabled(module)) return
        val notification = sbn.notification ?: return
        val extras = notification.extras ?: return

        // Skip ongoing system notifications (sync, calls, music)
        if ((notification.flags and Notification.FLAG_ONGOING_EVENT) != 0) return

        when (packageName) {
            in EMAIL_PACKAGES  -> handleEmailNotification(sbn, packageName, extras)
            in PAYMENT_PACKAGES -> handlePaymentNotification(sbn, packageName, extras)
        }
    }

    // =========================================================
    // EMAIL HANDLER — Gmail / Outlook / Yahoo
    // =========================================================

    private fun handleEmailNotification(
        sbn: StatusBarNotification,
        packageName: String,
        extras: android.os.Bundle
    ) {
        val title   = extras.getCharSequence(Notification.EXTRA_TITLE)?.toString()?.trim() ?: ""
        val text    = extras.getCharSequence(Notification.EXTRA_TEXT)?.toString()?.trim() ?: ""
        val bigText = extras.getCharSequence(Notification.EXTRA_BIG_TEXT)?.toString()?.trim() ?: ""
        val subText = extras.getCharSequence(Notification.EXTRA_SUB_TEXT)?.toString()?.trim() ?: ""
        val lines   = extras.getCharSequenceArray(Notification.EXTRA_TEXT_LINES)
        val linesText = lines?.filterNotNull()?.joinToString(" ") { it.trim() } ?: ""

        val snippet = when {
            linesText.length > bigText.length && linesText.length > text.length -> linesText
            bigText.length > text.length -> bigText
            else -> text
        }

        if (title.isBlank() && snippet.isBlank()) return
        if (title.contains("Syncing", ignoreCase = true) ||
            title.contains("Sending", ignoreCase = true)) return

        val cacheKey = "${sbn.id}_${title}_${snippet.take(30)}"
        if (isDuplicateNotification(cacheKey)) return



        val sender: String
        val subject: String
        if (title.contains(": ")) {
            val parts = title.split(": ", limit = 2)
            sender  = parts[0].trim()
            subject = parts[1].trim()
        } else {
            sender  = subText.ifBlank { title }
            subject = title
        }

        serviceScope.launch {
            try {
                val result = GmailScamDetector.analyzeEmail(
                    context  = applicationContext,
                    sender   = sender,
                    subject  = subject,
                    snippet  = snippet
                )
                Log.d(TAG, "Email analysis: isScam=${result.isScam} Risk=${result.riskLevel}")
                if (result.isScam) {
                    GmailNotificationHelper.showScamAlert(applicationContext, result)
                }
            } catch (e: Exception) {
                Log.e(TAG, "Email analysis error: ${e.message}", e)
            }
        }
    }

    // =========================================================
    // PAYMENT HANDLER — PhonePe / GPay / Paytm / BHIM
    // =========================================================

    private fun handlePaymentNotification(
        sbn: StatusBarNotification,
        packageName: String,
        extras: android.os.Bundle
    ) {
        val title   = extras.getCharSequence(Notification.EXTRA_TITLE)?.toString()?.trim() ?: ""
        val text    = extras.getCharSequence(Notification.EXTRA_TEXT)?.toString()?.trim() ?: ""
        val bigText = extras.getCharSequence(Notification.EXTRA_BIG_TEXT)?.toString()?.trim() ?: ""

        val fullText = "$title $text $bigText".trim()
        if (fullText.isBlank() || Regex(
            """(?i)\b(?:otp|passcode|upi pin|password|verification code)\b.{0,10}\d{4,10}"""
        ).containsMatchIn(fullText)) return

        val cacheKey = "pay_${sbn.key}_${sbn.postTime}"
        if (isDuplicateNotification(cacheKey)) return

        val verdict = classifyPaymentNotification(fullText) ?: return
        val appName = paymentAppName(packageName)
        serviceScope.launch {
            if (!recordPaymentVerdict(applicationContext, sbn.key, sbn.postTime, appName, verdict)) return@launch
            when (verdict.classification) {
                "SUSPICIOUS" -> showCollectRequestAlert(title, text, appName)
                "SCAM" -> showPaymentScamAlert(title, fullText.take(200), appName, verdict.scamMatches)
            }
        }
    }

    // =========================================================
    // SHOW COLLECT REQUEST CAUTION NOTIFICATION
    // =========================================================

    private fun showCollectRequestAlert(title: String, text: String, appName: String) {
        createPaymentChannels()
        if (!hasNotifPermission()) return

        val notif = NotificationCompat.Builder(applicationContext, CHANNEL_COLLECT_REQ)
            .setSmallIcon(R.drawable.ic_stat_scam_alert)
            .setContentTitle("⚠️ Incoming Collect Request — $appName")
            .setContentText("Someone is requesting money from you")
            .setStyle(
                NotificationCompat.BigTextStyle().bigText(
                    "App: $appName\n\n" +
                    "\"$title — $text\"\n\n" +
                    "⚠️ CAUTION:\n" +
                    "• Collect requests DEBIT your account — they do NOT send money to you.\n" +
                    "• Only approve if YOU initiated this payment.\n" +
                    "• Never approve requests from strangers or unknown merchants.\n" +
                    "• Banks and government agencies NEVER send collect requests."
                )
            )
            .setPriority(NotificationCompat.PRIORITY_HIGH)
            .setCategory(NotificationCompat.CATEGORY_ALARM)
            .setDefaults(NotificationCompat.DEFAULT_ALL)
            .setAutoCancel(true)
            .setColor(Color.parseColor("#FF8C00"))
            .build()

        try {
            val id = (System.currentTimeMillis() % 100000).toInt() + 5000
            NotificationManagerCompat.from(applicationContext).notify(id, notif)
        } catch (_: SecurityException) {}
    }

    // =========================================================
    // SHOW PAYMENT SCAM CRITICAL NOTIFICATION
    // =========================================================

    private fun showPaymentScamAlert(
        title: String,
        text: String,
        appName: String,
        scamFlags: List<String>
    ) {
        createPaymentChannels()
        if (!hasNotifPermission()) return

        val flagsText = if (scamFlags.isNotEmpty())
            "\n\nDetected: ${scamFlags.take(3).joinToString(", ")}"
        else ""

        val notif = NotificationCompat.Builder(applicationContext, CHANNEL_PAYMENT_SCAM)
            .setSmallIcon(R.drawable.ic_stat_scam_alert)
            .setContentTitle("🚨 PAYMENT SCAM DETECTED — $appName")
            .setContentText("Do NOT approve or enter your UPI PIN!")
            .setStyle(
                NotificationCompat.BigTextStyle().bigText(
                    "🚨 HIGH RISK PAYMENT NOTIFICATION\n" +
                    "App: $appName\n\n" +
                    "\"${text.take(150)}\"\n" +
                    flagsText + "\n\n" +
                    "🛡️ WHAT TO DO:\n" +
                    "• Do NOT enter your UPI PIN\n" +
                    "• Do NOT scan any QR code\n" +
                    "• Do NOT install AnyDesk/TeamViewer\n" +
                    "• Do NOT call back any number in this message\n" +
                    "• Report spam in $appName immediately"
                )
            )
            .setPriority(NotificationCompat.PRIORITY_MAX)
            .setCategory(NotificationCompat.CATEGORY_ALARM)
            .setDefaults(NotificationCompat.DEFAULT_ALL)
            .setAutoCancel(true)
            .setColor(Color.RED)
            .build()

        try {
            val id = (System.currentTimeMillis() % 100000).toInt() + 6000
            NotificationManagerCompat.from(applicationContext).notify(id, notif)
        } catch (_: SecurityException) {}
    }

    // =========================================================
    // HELPERS
    // =========================================================

    private fun paymentAppName(packageName: String): String = when (packageName) {
        "com.phonepe.app"                          -> "PhonePe"
        "com.google.android.apps.nbu.paisa.user"   -> "Google Pay"
        "net.one97.paytm"                          -> "Paytm"
        "in.org.npci.upiapp"                       -> "BHIM"
        "com.amazon.mShop.android.shopping"        -> "Amazon Pay"
        "com.mobikwik_new"                         -> "MobiKwik"
        "com.freecharge.android"                   -> "FreeCharge"
        "com.myairtelapp"                          -> "Airtel Pay"
        "com.whatsapp"                             -> "WhatsApp Pay"
        "com.sbi.lotusintouch"                     -> "SBI YONO"
        "com.csam.icici.bank.imobile"              -> "ICICI iMobile"
        "com.snapwork.hdfc"                        -> "HDFC Mobile"
        "com.axis.mobile"                          -> "Axis Mobile"
        else                                       -> packageName.substringAfterLast(".")
    }

    private fun createPaymentChannels() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val nm = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager

            nm.createNotificationChannel(NotificationChannel(
                CHANNEL_PAYMENT_SCAM,
                "🚨 Payment Scam Alerts",
                NotificationManager.IMPORTANCE_HIGH
            ).apply {
                description = "Critical payment and UPI scam warnings"
                enableVibration(true)
                enableLights(true)
                lightColor = Color.RED
            })

            nm.createNotificationChannel(NotificationChannel(
                CHANNEL_COLLECT_REQ,
                "⚠️ Collect Request Warnings",
                NotificationManager.IMPORTANCE_HIGH
            ).apply {
                description = "Incoming UPI collect request cautions"
                enableVibration(true)
                lightColor = Color.parseColor("#FF8C00")
            })

            nm.createNotificationChannel(NotificationChannel(
                CHANNEL_EMAIL_SCAM,
                "📧 Email Scam Alerts",
                NotificationManager.IMPORTANCE_HIGH
            ).apply {
                description = "Gmail and email phishing warnings"
                enableVibration(true)
                lightColor = Color.RED
            })
        }
    }

    private fun hasNotifPermission(): Boolean {
        if (!com.example.multispamdetector.automation.ScanScheduler.get(this).canNotify(com.example.multispamdetector.automation.ScanModule.PAYMENT)) return false
        return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            checkSelfPermission(android.Manifest.permission.POST_NOTIFICATIONS) ==
                android.content.pm.PackageManager.PERMISSION_GRANTED
        } else true
    }
}
