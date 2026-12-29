package com.example.multispamdetector.automation

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Log
import com.example.multispamdetector.ApiService
import com.example.multispamdetector.GmailScamDetector
import com.example.multispamdetector.GmailResult
import com.example.multispamdetector.OfflineSmsDetector
import com.example.multispamdetector.PaymentDetectionResult
import com.example.multispamdetector.ScamResult
import com.example.multispamdetector.WebsiteDetector
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import okhttp3.HttpUrl.Companion.toHttpUrlOrNull
import java.security.KeyStore
import java.util.Locale
import java.util.UUID
import javax.crypto.KeyGenerator
import javax.crypto.Mac
import javax.crypto.SecretKey

internal object ModuleScans {
    private const val TAG = "ModuleScans"
    private const val KEY_ALIAS = "automation_event_hmac"
    private const val URL_CACHE_MS = 600_000L
    private val websiteLock = Mutex()
    private val incomingSmsLock = Mutex()
    private val smsPreviewLock = Mutex()
    private val websites = LinkedHashMap<String, Pair<Long, ScamResult>>()
    private val credentials = Regex(
        """(?i)\b(?:otp|verification code|upi\s*pin|password|passcode)\b\s*(?:(?:is|code|number)\s*|[:=\-]\s*){0,2}[0-9]{4,10}\b"""
    )

    suspend fun sms(context: Context, message: String, sendToBackend: Boolean = false): ScamResult {
        if (credentials.containsMatchIn(message)) {
            return ScamResult("ERROR", null, "Remove verification codes before scanning.")
        }
        val key = eventKey("manual-sms", message)
        if (sendToBackend && ApiService.getBaseUrl(context).startsWith("https://")) {
            val online = ApiService.detectSms(message = message, context = context)
            if (classification(online.prediction) != null) {
                recordSms(context, ScanMode.CONNECTED, key, online, message)
                return online
            }
        }
        val local = localSms(context, message)
        recordSms(context, ScanMode.LOCAL, key, local, message)
        return local
    }

    suspend fun incomingSms(
        context: Context, sender: String, receivedAt: Long, message: String
    ): ScamResult? {
        return incomingSmsLock.withLock {
            if (credentials.containsMatchIn(message)) return@withLock null
            val key = eventKey("incoming-sms", sender, receivedAt.toString(), message)
            val scheduler = ScanScheduler.get(context)
            val scans = scheduler.scans
            val sms = ScanModule.SMS
            val payment = ScanModule.PAYMENT
            val smsEligible = scheduler.isEnabled(sms) && !scans.exists(sms.name, ScanMode.LOCAL.name, key)
            val paymentEligible = scheduler.isEnabled(payment) && !scans.exists(payment.name, ScanMode.LOCAL.name, key)
            val smsResult = if (smsEligible) localSms(context, message) else null
            val paymentResult = if (paymentEligible) {
                localPayment(message, null).takeIf { it.classification == "SUSPICIOUS" }?.asScamResult()
            } else null
            val activeSms = smsResult?.takeIf { scheduler.isEnabled(sms) }
            val activePayment = paymentResult?.takeIf { scheduler.isEnabled(payment) }
            val (jobs, inserted) = smsPreviewLock.withLock {
                val records = listOfNotNull(
                    activeSms?.let {
                        completedJob(sms, ScanMode.LOCAL, key, it)?.copy(
                            senderLabel = maskedSender(sender),
                            sourceLabel = smsPreview(scheduler, message)
                        )
                    },
                    activePayment?.let { completedJob(payment, ScanMode.LOCAL, key, it) }
                )
                records to if (records.isEmpty()) emptyList() else scans.insertAll(records)
            }
            jobs.zip(inserted).forEach { (job, row) ->
                if (row != -1L) ScanAlerts.deliver(context, job, incomingSms = job.module == sms.name)
            }
            activeSms ?: activePayment
        }
    }

    suspend fun website(context: Context, input: String, cloud: Boolean): ScamResult {
        val candidate = WebsiteDetector.normalizeUrl(input)
        val url = candidate?.toHttpUrlOrNull()?.newBuilder()?.fragment(null)?.build()
            ?: return ScamResult("ERROR", null, "Enter a valid HTTP or HTTPS URL.")
        if (url.username.isNotEmpty() || url.password.isNotEmpty()) {
            return ScamResult("ERROR", null, "Remove credentials from the URL.")
        }
        val key = eventKey("website", url.toString())
        return websiteLock.withLock {
            val now = android.os.SystemClock.elapsedRealtime()
            val cacheKey = "$cloud:$key"
            websites[cacheKey]?.takeIf { now - it.first < URL_CACHE_MS }?.let { return@withLock it.second }
            val online = if (cloud) ApiService.detectWebsite(url.toString(), context) else null
            val mode = if (online != null && online.prediction !in setOf("OFFLINE", "ERROR")) {
                ScanMode.CONNECTED
            } else {
                ScanMode.LOCAL
            }
            val result = if (mode == ScanMode.CONNECTED) requireNotNull(online) else {
                withContext(Dispatchers.Default) { WebsiteDetector.detectUrl(url.toString()) }
            }
            if (!cloud || mode == ScanMode.CONNECTED) {
                websites[cacheKey] = now to result
                if (websites.size > 100) websites.remove(websites.keys.first())
            }
            record(context, ScanModule.WEBSITE, mode, key, result, sourceLabel = url.host)
            result
        }
    }

    suspend fun paymentNotification(
        context: Context, eventId: String, postedAt: Long, appName: String,
        verdict: String, reason: String
    ): Boolean {
        val scheduler = ScanScheduler.get(context)
        if (!scheduler.isEnabled(ScanModule.PAYMENT)) return false
        val key = eventKey("payment-notification", eventId, postedAt.toString())
        val job = ScanJob(
            UUID.randomUUID().toString(), ScanModule.PAYMENT.name, ScanMode.LOCAL.name, key,
            createdAt = postedAt, state = "SUCCEEDED", classification = verdict,
            sourceLabel = appName, reasonSummary = reason
        )
        return scheduler.scans.insert(job) != -1L
    }

    suspend fun payment(context: Context, text: String, amount: Double?, upiId: String?): PaymentDetectionResult {
        if (credentials.containsMatchIn(text)) return localPayment(text, upiId).copy(
            classification = "ERROR", riskLevel = "UNKNOWN", riskScore = 0.0, confidence = 0.0,
            reasons = listOf("Remove verification codes and banking credentials before scanning."),
            recommendedAction = "Remove the credential and submit the remaining text."
        )
        val remote = ApiService.detectPayment(text, amount, upiId, context)
        val offline = remote.classification == "OFFLINE"
        val result = if (offline) localPayment(text, upiId) else remote
        record(
            context, ScanModule.PAYMENT, if (offline) ScanMode.LOCAL else ScanMode.CONNECTED,
            eventKey("manual-payment", text, amount?.toString().orEmpty(), upiId.orEmpty()),
            result.asScamResult()
        )
        return result
    }

    suspend fun email(context: Context, text: String, subject: String, sender: String): ScamResult {
        val scanned = GmailScamDetector.analyzeEmail(context, sender, subject, text)
        val result = ScamResult(
            when (scanned.riskLevel) {
                "HIGH" -> "SCAM"
                "MEDIUM" -> "SUSPICIOUS"
                else -> "SAFE"
            },
            scanned.confidence, scanned.reasons.joinToString(" • "), scanned.confidence,
            scanned.riskLevel, scanned.reasons
        )
        record(
            context, ScanModule.GMAIL, ScanMode.LOCAL,
            eventKey("manual-email", sender, subject, text), result,
            sourceLabel = redactedSmsPreview(subject)
        )
        return result
    }

    suspend fun gmailResults(context: Context, mailbox: String, results: List<GmailResult>) {
        for (result in results) {
            if (result.messageId.isBlank()) continue
            val key = eventKey("gmail", mailbox, result.messageId)
            val reasons = if (result.suspiciousWords.isEmpty()) emptyList() else {
                listOf("Matched ${result.suspiciousWords.size} suspicious phrase indicators.")
            }
            record(
                context, ScanModule.GMAIL, ScanMode.CONNECTED, key,
                ScamResult(result.result, result.confidence, null, result.riskScore, result.riskLevel, reasons),
                sourceLabel = redactedSmsPreview(result.subject) ?: "Message reference ${key.take(8)}"
            )
        }
    }

    private suspend fun localSms(context: Context, message: String) = withContext(Dispatchers.Default) {
        val result = OfflineSmsDetector.detect(context, message)
        ScamResult(
            result.prediction, result.confidence,
            result.message.takeUnless { it == message } ?: if (result.prediction == "NOT SCAM") "No strong SMS scam indicator detected." else "The SMS classifier flagged the wording.",
            riskScore = result.riskScore,
            reasons = listOfNotNull(result.message.takeUnless { it == message })
        )
    }

    private fun localPayment(text: String, upiId: String?): PaymentDetectionResult {
        val value = text.lowercase(Locale.ROOT)
        val identifiers = Regex("""\b[\w.\-]+@[\w.\-]+\b""")
        val paymentContext = upiId != null || identifiers.containsMatchIn(value) ||
            Regex("""\b(?:upi|payment|paid|credited|debited|rupees|qr code)\b|₹""").containsMatchIn(value)
        val reasons = if (paymentContext) buildList {
            if ("collect request" in value || "approve request" in value) add("Requests approval of a payment.")
            if ("upi pin" in value && Regex("""\b(receive|refund|cashback|credit)\b""").containsMatchIn(value)) {
                add("Asks for a UPI PIN to receive money.")
            }
            if (Regex("""\b(credited|paid successfully|payment successful)\b""").containsMatchIn(value) &&
                Regex("""\b(click|link|verify|confirm)\b""").containsMatchIn(value)) {
                add("Claims a payment and requests a separate verification action.")
            }
        } else emptyList()
        val suspicious = reasons.isNotEmpty()
        return PaymentDetectionResult(
            classification = if (suspicious) "SUSPICIOUS" else "UNKNOWN",
            riskScore = if (suspicious) 60.0 else 0.0,
            riskLevel = if (suspicious) "MEDIUM" else "UNKNOWN",
            confidence = if (suspicious) 0.6 else 0.0,
            reasons = reasons.ifEmpty { listOf("Offline checks could not verify this payment.") },
            threatIndicators = emptyList(),
            recommendedAction = "Verify the payment in your bank or UPI app.",
            timestamp = System.currentTimeMillis()
        )
    }

    private fun PaymentDetectionResult.asScamResult() = ScamResult(
        classification, confidence, null, riskScore, riskLevel, reasons
    )

    private fun classification(prediction: String): String? = when (prediction.uppercase(Locale.ROOT)) {
        "SCAM", "PHISHING" -> "SCAM"
        "HIGH_RISK" -> "HIGH_RISK"
        "SUSPICIOUS" -> "SUSPICIOUS"
        "SAFE", "NOT SCAM", "NOT_SCAM", "LEGITIMATE", "HAM" -> "SAFE"
        else -> null
    }

    private fun completedJob(module: ScanModule, mode: ScanMode, key: String, result: ScamResult): ScanJob? {
        val normalized = classification(result.prediction) ?: return null
        return ScanJob(
            UUID.randomUUID().toString(), module.name, mode.name, key, ScanScheduler.now(),
            state = "SUCCEEDED", classification = normalized,
            riskScore = result.riskScore.takeIf { it.isFinite() }?.coerceIn(0.0, 100.0),
            reasonSummary = result.reasons.asSequence()
                .mapNotNull(::redactedSmsPreview).distinct().take(3)
                .joinToString(" • ").ifBlank { null }
                ?: when (normalized) {
                "SCAM", "HIGH_RISK" -> "The detector found high-risk scam indicators."
                "SUSPICIOUS" -> "The detector found suspicious indicators."
                else -> "The detector found no strong scam indicators."
            }
        )
    }

    suspend fun setSmsPreviews(context: Context, enabled: Boolean) = smsPreviewLock.withLock {
        val scheduler = ScanScheduler.get(context)
        scheduler.setSmsPreviewPreference(enabled)
        if (!enabled) scheduler.scans.clearSmsPreviews()
    }

    private fun smsPreview(scheduler: ScanScheduler, message: String): String? {
        if (!scheduler.smsPreviewsEnabled()) return null
        return redactedSmsPreview(message)
    }

    internal fun redactedSmsPreview(message: String): String? {
        val sensitive = Regex("""(?i)\b(?:otp|one.time|verification code|passcode|password|pin|token|cvv|cvc|security code)\b""")
        if (sensitive.containsMatchIn(message)) return null
        return message
            .replace(Regex("""(?i)(?:https?://|www\.)\S+"""), "[link]")
            .replace(Regex("""[\w.+-]+@[\w.-]+"""), "[address]")
            .replace(Regex("""(?<!\d)\d(?:[ -]?\d){3,}(?!\d)"""), "[number]")
            .replace(Regex("""[\p{Cc}\p{Cf}\s]+"""), " ")
            .trim()
            .let { if (it.length > 120) it.take(120).trimEnd() + "…" else it }
            .ifBlank { null }
    }

    private suspend fun recordSms(
        context: Context, mode: ScanMode, key: String, result: ScamResult, message: String
    ) = smsPreviewLock.withLock {
        record(context, ScanModule.SMS, mode, key, result,
            sourceLabel = smsPreview(ScanScheduler.get(context), message))
    }

    private suspend fun record(
        context: Context, module: ScanModule, mode: ScanMode, key: String, result: ScamResult,
        sourceLabel: String? = null
    ) {
        val job = completedJob(module, mode, key, result)?.copy(sourceLabel = sourceLabel) ?: return
        val scans = ScanScheduler.get(context).scans
        if (scans.insert(job) != -1L) {
            ScanAlerts.deliver(context, job)
        } else if (module == ScanModule.WEBSITE && sourceLabel != null) {
            scans.fillWebsiteHost(mode.name, key, sourceLabel)
        }
    }

    private fun maskedSender(sender: String): String =
        if (sender.any(Char::isDigit)) "Sender •••${sender.filter(Char::isDigit).takeLast(3)}" else "Sender hidden"

    private suspend fun eventKey(vararg values: String): String = withContext(Dispatchers.IO) {
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(eventKeySecret())
        values.forEach { value ->
            val bytes = value.encodeToByteArray()
            mac.update(bytes.size.toString().encodeToByteArray())
            mac.update(0.toByte())
            mac.update(bytes)
        }
        mac.doFinal().joinToString("") { "%02x".format(Locale.ROOT, it.toInt() and 0xff) }
    }

    @Synchronized
    private fun eventKeySecret(): SecretKey {
        val store = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        (store.getKey(KEY_ALIAS, null) as? SecretKey)?.let { return it }
        return KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_HMAC_SHA256, "AndroidKeyStore").run {
            init(KeyGenParameterSpec.Builder(KEY_ALIAS, KeyProperties.PURPOSE_SIGN).build())
            generateKey()
        }
    }
}
