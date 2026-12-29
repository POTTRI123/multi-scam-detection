package com.example.multispamdetector

import android.net.Uri
import java.util.Locale
import java.util.regex.Pattern

object WebsiteDetector {

    // ============================================================
    // TRUSTED DOMAINS WHITELIST (Instant Safe Bypass)
    // ============================================================
    private val TRUSTED_DOMAINS = setOf(
        "google.com",
        "google.co.in",
        "gmail.com",
        "youtube.com",
        "chatgpt.com",
        "openai.com",
        "claude.ai",
        "anthropic.com",
        "microsoft.com",
        "office.com",
        "outlook.com",
        "live.com",
        "bing.com",
        "apple.com",
        "icloud.com",
        "amazon.com",
        "amazon.in",
        "flipkart.com",
        "walmart.com",
        "ebay.com",
        "github.com",
        "gitlab.com",
        "stackoverflow.com",
        "facebook.com",
        "instagram.com",
        "whatsapp.com",
        "x.com",
        "twitter.com",
        "linkedin.com",
        "reddit.com",
        "netflix.com",
        "spotify.com",
        "zoom.us",
        "wikipedia.org",
        "paypal.com",
        "sbi.co.in",
        "onlinesbi.sbi",
        "hdfcbank.com",
        "icicibank.com",
        "axisbank.com",
        "paytm.com",
        "phonepe.com"
    )

    // ============================================================
    // HIGH-RISK BRAND TARGETS (Brand Impersonation / Spoofing)
    // ============================================================
    private val BRAND_TARGETS = mapOf(
        "paypal" to "paypal.com",
        "google" to "google.com",
        "apple" to "apple.com",
        "icloud" to "icloud.com",
        "amazon" to "amazon.com",
        "netflix" to "netflix.com",
        "microsoft" to "microsoft.com",
        "chase" to "chase.com",
        "wellsfargo" to "wellsfargo.com",
        "bankofamerica" to "bankofamerica.com",
        "sbi" to "sbi.co.in",
        "hdfc" to "hdfcbank.com",
        "icici" to "icicibank.com",
        "axis" to "axisbank.com",
        "paytm" to "paytm.com",
        "phonepe" to "phonepe.com",
        "facebook" to "facebook.com",
        "instagram" to "instagram.com",
        "binance" to "binance.com",
        "coinbase" to "coinbase.com",
        "metamask" to "metamask.io"
    )

    // ============================================================
    // SUSPICIOUS PHISHING KEYWORDS
    // ============================================================
    private val SUSPICIOUS_KEYWORDS = listOf(
        "login",
        "signin",
        "sign-in",
        "verify",
        "verification",
        "security",
        "account",
        "update",
        "banking",
        "wallet",
        "kyc",
        "pan",
        "otp",
        "claim",
        "bonus",
        "reward",
        "prize",
        "suspended",
        "unlock",
        "recover",
        "authenticate",
        "credential",
        "password",
        "invoice",
        "billing",
        "confirm"
    )

    // ============================================================
    // HIGH-RISK TLDs ABUSED BY PHISHERS
    // ============================================================
    private val HIGH_RISK_TLDS = setOf(
        ".xyz", ".top", ".tk", ".ml", ".ga", ".cf", ".gq",
        ".buzz", ".club", ".work", ".fit", ".icu", ".loan",
        ".rest", ".click", ".link", ".live", ".shop", ".online",
        ".site", ".vip", ".monster", ".quest", ".cc"
    )

    // ============================================================
    // URL SHORTENERS
    // ============================================================
    private val SHORTENERS = setOf(
        "bit.ly", "tinyurl.com", "goo.gl", "t.co", "ow.ly",
        "is.gd", "buff.ly", "adf.ly", "bit.do", "shorturl.at",
        "rebrand.ly", "cutt.ly"
    )

    private val IP_PATTERN = Pattern.compile(
        "^((25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\\.){3}(25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)$"
    )

    fun normalizeUrl(input: String): String? {
        var url = input.trim()
        if (url.isEmpty()) return null

        if (!url.startsWith("http://") && !url.startsWith("https://")) {
            url = "https://$url"
        }

        val uri = try {
            Uri.parse(url)
        } catch (_: Exception) {
            return null
        }

        if (uri.host.isNullOrBlank()) return null
        if (uri.scheme != "http" && uri.scheme != "https") return null

        return uri.normalizeScheme().toString()
    }

    /**
     * Standalone On-Device Phishing & Scam Detection.
     * Evaluates ANY website URL entirely on the phone without requiring an API key.
     */
    fun detectUrl(input: String): ScamResult {
        val normalized = normalizeUrl(input)
            ?: return ScamResult(
                prediction = "ERROR",
                confidence = null,
                message = "Invalid URL format"
            )

        val uri = Uri.parse(normalized)
        val host = (uri.host ?: "").lowercase(Locale.ENGLISH).trim('.')
        val pathAndQuery = (uri.path ?: "") + (if (uri.query != null) "?${uri.query}" else "")
        val lowerUrl = normalized.lowercase(Locale.ENGLISH)

        // 1. Check Trusted Domain Whitelist
        if (isTrusted(host)) {
            return ScamResult(
                prediction = "LEGITIMATE",
                confidence = 99.0,
                message = "Verified trusted domain ($host)"
            )
        }

        var scamScore = 0.0
        val reasons = mutableListOf<String>()

        // 2. Check Brand Impersonation / Spoofing (e.g. paypal-login-verify.xyz)
        for ((brand, legitDomain) in BRAND_TARGETS) {
            if (host.contains(brand) && host != legitDomain && !host.endsWith(".$legitDomain")) {
                scamScore += 50.0
                reasons.add("Brand Impersonation: URL mimics $brand on unauthorized domain ($host)")
                break
            }
        }

        // 3. IP address as host
        if (IP_PATTERN.matcher(host).matches()) {
            scamScore += 45.0
            reasons.add("IP address used as host instead of registered domain name")
        }

        // 4. Obfuscation using '@' symbol
        if (lowerUrl.contains("@")) {
            scamScore += 35.0
            reasons.add("Contains '@' symbol (credential injection / redirection trick)")
        }

        // 5. High-Risk TLDs
        for (tld in HIGH_RISK_TLDS) {
            if (host.endsWith(tld)) {
                scamScore += 30.0
                reasons.add("Uses high-risk top-level domain ($tld) frequently abused by scammers")
                break
            }
        }

        // 6. Subdomain nesting (excessive dots in host)
        val subdomains = host.split('.')
        if (subdomains.size > 3) {
            scamScore += 20.0
            reasons.add("Excessive subdomains (${subdomains.size} levels)")
        }

        // 7. Excessive hyphens in host (e.g. secure-login-bank-account-update)
        val hyphenCount = host.count { it == '-' }
        if (hyphenCount >= 3) {
            scamScore += 25.0
            reasons.add("Domain contains $hyphenCount hyphens (common pattern in phishing domains)")
        } else if (hyphenCount >= 2) {
            scamScore += 15.0
        }

        // 8. Digits in host
        val digitCount = host.count { it.isDigit() }
        if (digitCount >= 4) {
            scamScore += 20.0
            reasons.add("Domain contains multiple numerical digits ($digitCount digits)")
        }

        // 9. Shortener detection
        for (shortener in SHORTENERS) {
            if (host == shortener || host.endsWith(".$shortener")) {
                scamScore += 20.0
                reasons.add("Shortened URL hiding real destination ($shortener)")
                break
            }
        }

        // 10. URL Length
        if (normalized.length > 110) {
            scamScore += 20.0
            reasons.add("Suspiciously long URL (${normalized.length} characters)")
        } else if (normalized.length > 80) {
            scamScore += 10.0
        }

        // 11. Phishing Keywords in URL Path/Query
        var keywordCount = 0
        for (keyword in SUSPICIOUS_KEYWORDS) {
            if (lowerUrl.contains(keyword)) {
                keywordCount++
                if (keywordCount <= 2) {
                    reasons.add("Contains sensitive action keyword: \"$keyword\"")
                }
            }
        }

        if (keywordCount >= 3) {
            scamScore += 35.0
        } else if (keywordCount >= 1) {
            scamScore += 20.0
        }

        // 12. Insecure HTTP on login/account URL
        if (lowerUrl.startsWith("http://") && keywordCount > 0) {
            scamScore += 25.0
            reasons.add("Insecure HTTP protocol requesting authentication credentials")
        }

        // Final Classification
        val isPhishing = scamScore >= 45.0
        val confidence = if (isPhishing) {
            (50.0 + scamScore / 2.0).coerceIn(60.0, 99.0)
        } else {
            (100.0 - scamScore).coerceIn(55.0, 98.0)
        }

        val prediction = when { isPhishing -> "PHISHING"; scamScore >= 25.0 -> "SUSPICIOUS"; else -> "LEGITIMATE" }

        val formattedMessage = if (reasons.isNotEmpty()) {
            reasons.joinToString(" • ")
        } else {
            "Standard web structure and safety indicators"
        }

        return ScamResult(
            prediction = prediction,
            confidence = Math.round(confidence * 10.0) / 10.0,
            message = formattedMessage,
            riskScore = scamScore.coerceIn(0.0, 100.0),
            riskLevel = when (prediction) { "PHISHING" -> "HIGH"; "SUSPICIOUS" -> "MEDIUM"; else -> "LOW" },
            reasons = reasons,
            recommendedAction = if (isPhishing) "Avoid opening this link." else "Verify the domain before entering sensitive information."
        )
    }

    private fun isTrusted(host: String): Boolean {
        if (TRUSTED_DOMAINS.contains(host)) return true
        for (trusted in TRUSTED_DOMAINS) {
            if (host.endsWith(".$trusted")) return true
        }
        return false
    }

    fun calculateSuspicionScore(url: String): Int {
        val res = detectUrl(url)
        return if (res.prediction == "PHISHING") {
            (res.confidence ?: 50.0).toInt()
        } else {
            0
        }
    }
}