package com.example.multispamdetector

import android.content.ComponentName
import android.content.Context
import android.provider.Settings
import androidx.compose.runtime.mutableStateListOf
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.util.Locale
import java.util.regex.Pattern

object GmailScamDetector {

    // In-memory list of scanned emails for the UI
    val scannedEmails = mutableStateListOf<ScannedEmail>()

    // Cache of recently processed email hashes to prevent duplicate alerts
    private val processedCache = LinkedHashMap<String, Long>(50, 0.75f, true)
    private const val CACHE_EXPIRE_MS = 30_000L // 30s duplicate suppression

    private val URL_PATTERN = Pattern.compile(
        "(https?://[a-zA-Z0-9+&@#/%?=~_|!:,.;\\-]*[a-zA-Z0-9+&@#/%=~_|])",
        Pattern.CASE_INSENSITIVE
    )

    private val SUSPICIOUS_KEYWORDS = listOf(
        "account suspended",
        "account blocked",
        "verify your account",
        "verify identity",
        "unauthorized activity",
        "unauthorized transaction",
        "urgent action required",
        "security alert",
        "suspended indefinitely",
        "update billing",
        "update payment",
        "kyc update",
        "kyc pending",
        "card blocked",
        "pan card update",
        "lottery winner",
        "claim your prize",
        "you have won",
        "won cash",
        "won $",
        "won £",
        "won ₹",
        "wire transfer",
        "bitcoin payment",
        "crypto wallet",
        "beneficiary of",
        "inheritance fund",
        "confidential proposal",
        "click link below",
        "click here",
        "confirm password",
        "reset password",
        "verify identity immediately",
        "package delivery failed",
        "customs fee unpaid",
        "part time job",
        "daily income",
        "apk download",
        "free recharge"
    )

    private val SUSPICIOUS_TLDS = listOf(
        ".xyz", ".top", ".club", ".work", ".click", ".link", ".buzz", ".gq", ".cf", ".tk", ".ml", ".icu", ".site", ".online"
    )

    /**
     * Checks if notification access is granted by the user.
     * Checks both exact ComponentName and PackageName matching.
     */
    fun isNotificationAccessGranted(context: Context): Boolean {
        val packageName = context.packageName
        val flat = Settings.Secure.getString(
            context.contentResolver,
            "enabled_notification_listeners"
        ) ?: return false

        val expectedComponent = ComponentName(context, GmailNotificationListener::class.java).flattenToString()
        return flat.contains(expectedComponent) || flat.contains(packageName)
    }

    /**
     * Core offline analysis function for an email notification.
     * Evaluates text, sender, links, and offline ML model.
     */
    suspend fun analyzeEmail(
        context: Context,
        sender: String,
        subject: String,
        snippet: String
    ): ScannedEmail = withContext(Dispatchers.Default) {

        val fullText = "$subject $snippet".trim()
        val lowerText = fullText.lowercase(Locale.ENGLISH)
        val reasons = mutableListOf<String>()

        var scamScore = 0.0

        // 1. Keyword analysis
        var keywordHits = 0
        for (keyword in SUSPICIOUS_KEYWORDS) {
            if (lowerText.contains(keyword)) {
                keywordHits++
                if (reasons.size < 3) {
                    reasons.add("Contains flagged phrase: \"$keyword\"")
                }
            }
        }

        if (keywordHits >= 2) {
            scamScore += 50.0
        } else if (keywordHits == 1) {
            scamScore += 35.0
        }

        // 2. Sender spoofing / suspicious address analysis
        val lowerSender = sender.lowercase(Locale.ENGLISH)
        if (
            (lowerSender.contains("bank") || lowerSender.contains("security") || lowerSender.contains("support") || lowerSender.contains("service")) &&
            (lowerSender.contains("@gmail.com") || lowerSender.contains("@yahoo.com") || lowerSender.contains("@hotmail.com"))
        ) {
            scamScore += 40.0
            reasons.add("Free email provider claiming to be official support/bank")
        }

        // 3. Extract and inspect URLs using WebsiteDetector
        val urls = extractUrls(fullText)
        if (urls.isNotEmpty()) {
            for (url in urls) {
                val webResult = WebsiteDetector.detectUrl(url)
                if (webResult.prediction == "PHISHING") {
                    scamScore += 45.0
                    reasons.add("Embedded link flagged: ${webResult.message}")
                    break
                }

                val lowerUrl = url.lowercase(Locale.ENGLISH)
                for (tld in SUSPICIOUS_TLDS) {
                    if (lowerUrl.contains(tld)) {
                        scamScore += 30.0
                        reasons.add("Contains suspicious domain ($tld)")
                        break
                    }
                }

                if (lowerUrl.contains("@") || lowerUrl.contains("bit.ly") || lowerUrl.contains("tinyurl.com")) {
                    scamScore += 25.0
                    reasons.add("Contains obfuscated or shortened link")
                }
            }
        }

        // 4. On-Device Offline Hybrid ML Model
        try {
            val mlResult = OfflineSmsDetector.detect(context, fullText)
            if (mlResult.prediction == "SCAM") {
                scamScore += 40.0
                reasons.add("AI text classifier flagged content as scam")
            }
        } catch (_: Exception) {
            // Fallback gracefully
        }

        // Final score calculation
        val confidence = scamScore.coerceIn(10.0, 99.0)
        val isScam = scamScore >= 35.0 // Sensitive threshold to never miss phishing emails

        val riskLevel = when {
            scamScore >= 70.0 -> "HIGH"
            scamScore >= 35.0 -> "MEDIUM"
            else -> "LOW"
        }

        val emailId = "${sender.hashCode()}_${subject.hashCode()}_${System.currentTimeMillis()}"

        val scanned = ScannedEmail(
            id = emailId,
            sender = sender.ifBlank { "Unknown Sender" },
            subject = subject.ifBlank { "(No Subject)" },
            snippet = snippet.ifBlank { "(No Preview Text)" },
            isScam = isScam,
            riskLevel = riskLevel,
            confidence = Math.round(confidence * 10.0) / 10.0,
            reasons = reasons
        )

        // Store in UI list (keep last 25)
        withContext(Dispatchers.Main) {
            if (scannedEmails.size >= 25) {
                scannedEmails.removeLast()
            }
            scannedEmails.add(0, scanned)
        }

        scanned
    }

    fun isDuplicateNotification(key: String): Boolean {
        val now = System.currentTimeMillis()
        val lastSeen = processedCache[key]
        if (lastSeen != null && (now - lastSeen) < CACHE_EXPIRE_MS) {
            return true
        }
        processedCache[key] = now
        return false
    }

    private fun extractUrls(text: String): List<String> {
        val urls = mutableListOf<String>()
        val matcher = URL_PATTERN.matcher(text)
        while (matcher.find()) {
            urls.add(matcher.group())
        }
        return urls
    }
}
