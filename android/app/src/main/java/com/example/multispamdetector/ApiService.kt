
package com.example.multispamdetector

import android.content.Context
import android.util.Log
import com.example.multispamdetector.automation.ModuleScans
import com.example.multispamdetector.gmail.GmailSession
import kotlinx.coroutines.CancellationException
import okhttp3.HttpUrl.Companion.toHttpUrlOrNull
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import org.json.JSONArray
import org.json.JSONObject
import java.util.concurrent.TimeUnit

object ApiService {

    private const val TAG = "ApiService"

    private const val PREF_NAME = "server_config_prefs"
    private const val KEY_SERVER_IP = "server_ip"
    private const val KEY_SERVER_PORT = "server_port"

    private const val KEY_BASE_URL = "backend_base_url"

    private val jsonMediaType =
        "application/json; charset=utf-8".toMediaType()

    private val client = OkHttpClient.Builder()
        .connectTimeout(10, TimeUnit.SECONDS)
        .readTimeout(30, TimeUnit.SECONDS)
        .writeTimeout(15, TimeUnit.SECONDS)
        .build()

    // ---------------------------------------------------------
    // SERVER CONFIGURATION
    // ---------------------------------------------------------

    private val gmailClient = client.newBuilder()
        .readTimeout(80, TimeUnit.SECONDS)
        .callTimeout(90, TimeUnit.SECONDS)
        .followRedirects(false)
        .followSslRedirects(false)
        .build()

    fun normalizeBaseUrl(input: String): String? {
        val url = input.trim().toHttpUrlOrNull() ?: return null
        if (!url.isHttps && !BuildConfig.DEBUG) return null
        if (url.username.isNotEmpty() || url.password.isNotEmpty() || url.query != null || url.fragment != null) return null
        return url.toString().trimEnd('/')
    }

    fun getBaseUrl(context: Context? = null): String {
        val prefs = context?.getSharedPreferences(PREF_NAME, Context.MODE_PRIVATE)
        val explicit = prefs?.getString(KEY_BASE_URL, null)?.let(::normalizeBaseUrl)
        if (explicit != null) return explicit
        val configured = normalizeBaseUrl(BuildConfig.BACKEND_BASE_URL)
        if (configured != null) return configured
        if (!BuildConfig.DEBUG) return ""
        val oldIp = prefs?.getString(KEY_SERVER_IP, null)?.trim()
        val oldPort = prefs?.getInt(KEY_SERVER_PORT, 8000) ?: 8000
        val legacy = oldIp?.let { normalizeBaseUrl("http://$it:$oldPort") }
        return legacy ?: "http://10.0.2.2:8000"
    }

    fun updateServerConfig(context: Context, address: String) {
        val url = requireNotNull(normalizeBaseUrl(address)) { "Enter a valid HTTPS server address." }
        context.getSharedPreferences(PREF_NAME, Context.MODE_PRIVATE).edit()
            .putString(KEY_BASE_URL, url)
            .apply()
    }

    // ---------------------------------------------------------
    // HEALTH CHECK
    // ---------------------------------------------------------

    suspend fun checkServerHealth(
        context: Context? = null
    ): Boolean = withContext(Dispatchers.IO) {
        val url = "${getBaseUrl(context)}/health"

        try {
            Log.d(TAG, "Checking backend: $url")

            val request = Request.Builder()
                .url(url)
                .get()
                .build()

            client.newCall(request).execute().use { response ->
                val body = response.body?.string().orEmpty()

                Log.d(TAG, "Health HTTP ${response.code}")
                Log.d(TAG, "Health response: $body")

                if (!response.isSuccessful) {
                    return@withContext false
                }

                val json = JSONObject(body)
                json.optBoolean("success", false) ||
                        json.optString("status") == "healthy"
            }
        } catch (e: Exception) {
            Log.e(TAG, "Health check failed: ${e.message}", e)
            false
        }
    }

    // ---------------------------------------------------------
    // SMS DETECTION
    // ---------------------------------------------------------

    suspend fun detectSms(
        message: String,
        sender: String = "",
        context: Context? = null
    ): ScamResult = withContext(Dispatchers.IO) {
        val json = JSONObject().apply {
            put("message", message)
            put("sender", sender)
        }

        try {
            postWithFallback(
                context,
                "/api/v1/sms",
                "/predict/sms",
                json
            ).use { response ->
                val body = response.body?.string().orEmpty()

                Log.d(TAG, "SMS HTTP ${response.code}")

                if (!response.isSuccessful) {
                    return@withContext offlineScamResult(
                        "Server error (${response.code}): $body"
                    )
                }

                parseScamResult(JSONObject(body))
            }
        } catch (e: Exception) {
            Log.e(TAG, "SMS detection failed: ${e.message}", e)
            offlineScamResult("Server connection failed: ${e.message}")
        }
    }

    // ---------------------------------------------------------
    // WEBSITE PHISHING DETECTION
    // ---------------------------------------------------------

    suspend fun detectWebsite(
        url: String,
        context: Context? = null
    ): ScamResult = withContext(Dispatchers.IO) {
        val json = JSONObject().apply {
            put("url", url)
        }

        try {
            postWithFallback(
                context,
                "/api/v1/website",
                "/predict/phishing",
                json
            ).use { response ->
                val body = response.body?.string().orEmpty()

                Log.d(TAG, "Website HTTP ${response.code}")

                if (!response.isSuccessful) {
                    return@withContext offlineScamResult(
                        "Server error (${response.code}): $body"
                    )
                }

                parseScamResult(JSONObject(body))
            }
        } catch (e: Exception) {
            Log.e(TAG, "Website detection failed: ${e.message}", e)
            offlineScamResult("Server connection failed: ${e.message}")
        }
    }

    // ---------------------------------------------------------
    // PAYMENT SCAM DETECTION
    // ---------------------------------------------------------

    suspend fun detectPayment(
        paymentText: String,
        amount: Double? = null,
        upiId: String? = null,
        context: Context? = null
    ): PaymentDetectionResult = withContext(Dispatchers.IO) {
        val json = JSONObject().apply {
            put("payment_text", paymentText)

            if (amount != null) put("amount", amount)
            if (!upiId.isNullOrBlank()) put("upi_id", upiId)
        }

        try {
            val request = Request.Builder()
                .url("${getBaseUrl(context)}/api/v1/payment")
                .post(json.toString().toRequestBody(jsonMediaType))
                .build()

            client.newCall(request).execute().use { response ->
                val body = response.body?.string().orEmpty()

                Log.d(TAG, "Payment HTTP ${response.code}")

                if (!response.isSuccessful) {
                    return@withContext offlinePaymentResult(
                        "Server returned ${response.code}: $body"
                    )
                }

                parsePaymentResult(JSONObject(body))
            }
        } catch (e: Exception) {
            Log.e(TAG, "Payment detection failed: ${e.message}", e)
            offlinePaymentResult("Backend connection failed: ${e.message}")
        }
    }

    // ---------------------------------------------------------
    // EMAIL SCAM DETECTION
    // ---------------------------------------------------------

    suspend fun detectEmail(
        emailText: String,
        subject: String = "",
        sender: String = "",
        context: Context? = null
    ): ScamResult = withContext(Dispatchers.IO) {
        val fullText = "$subject $emailText $sender".trim()
        val json = JSONObject().apply {
            put("text", fullText)
        }
        try {
            val request = Request.Builder()
                .url("${getBaseUrl(context)}/check-email")
                .post(json.toString().toRequestBody(jsonMediaType))
                .build()

            client.newCall(request).execute().use { response ->
                val body = response.body?.string().orEmpty()
                if (!response.isSuccessful) {
                    val local = if (context != null) {
                        GmailScamDetector.analyzeEmail(context, sender, subject, emailText)
                    } else null

                    return@withContext ScamResult(
                        prediction = if (local?.isScam == true) "SCAM" else "SAFE",
                        confidence = local?.confidence ?: 80.0,
                        message = if (local != null) "[Offline] Risk: ${local.riskLevel}" else "Server error ${response.code}"
                    )
                }

                val obj = JSONObject(body)
                val isThreat = obj.optBoolean("is_threat", false)
                val pred = obj.optString("prediction", if (isThreat) "SCAM" else "SAFE")
                val conf = obj.optDouble("confidence", 90.0)
                ScamResult(
                    prediction = pred,
                    confidence = conf,
                    message = if (isThreat) "Phishing / Scam Email Detected" else "Verified Safe Email"
                )
            }
        } catch (e: Exception) {
            val local = if (context != null) {
                GmailScamDetector.analyzeEmail(context, sender, subject, emailText)
            } else null

            ScamResult(
                prediction = if (local?.isScam == true) "SCAM" else "SAFE",
                confidence = local?.confidence ?: 80.0,
                message = if (local != null) "[Offline Fallback] Risk: ${local.riskLevel}" else (e.message ?: "Email check failed")
            )
        }
    }


    // ---------------------------------------------------------
    // GMAIL AUTHORIZATION
    // ---------------------------------------------------------

    suspend fun hasGmailSession(context: Context): Boolean = withContext(Dispatchers.IO) {
        val base = getBaseUrl(context)
        base.startsWith("https://") && GmailSession.read(context, base) != null
    }

    const val GMAIL_HTTPS_REQUIRED = "Gmail needs an HTTPS backend. Set it in Protection settings → Backend address and connection test."

    suspend fun gmailReadinessError(context: Context): String? = withContext(Dispatchers.IO) {
        val base = getBaseUrl(context)
        if (!base.startsWith("https://")) return@withContext GMAIL_HTTPS_REQUIRED
        try {
            val request = Request.Builder().url("$base/health").build()
            gmailClient.newCall(request).execute().use { response ->
                if (!response.isSuccessful) {
                    return@use "The backend health check failed (HTTP ${response.code})."
                }
                val health = JSONObject(response.body?.string().orEmpty())
                when {
                    !health.optBoolean("success") -> "The address did not return a healthy backend."
                    !health.optBoolean("android_gmail") -> "The backend is online, but Gmail authorization is not configured there."
                    else -> null
                }
            }
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (error: Exception) {
            Log.w(TAG, "Gmail health check failed (${error.javaClass.simpleName})")
            "Could not verify the HTTPS backend. Check the address and internet connection."
        }
    }

    suspend fun authorizeGmail(serverAuthCode: String, context: Context): String? = withContext(Dispatchers.IO) {
        val base = getBaseUrl(context)
        if (!base.startsWith("https://")) return@withContext GMAIL_HTTPS_REQUIRED
        val body = JSONObject().put("server_auth_code", serverAuthCode)
        try {
            val request = Request.Builder().url("$base/gmail/android-auth")
                .post(body.toString().toRequestBody(jsonMediaType)).build()
            gmailClient.newCall(request).execute().use { response ->
                when (response.code) {
                    400, 401, 403 -> return@use "Google authorization was rejected. Reconnect and grant Gmail read-only access."
                    503 -> return@use "Gmail authorization is unavailable on the backend. Check the server configuration."
                }
                if (!response.isSuccessful) return@use "Gmail authorization failed (HTTP ${response.code})."
                val result = JSONObject(response.body?.string().orEmpty())
                val token = result.optString("session_token")
                if (!result.optBoolean("success") || !Regex("[A-Za-z0-9_-]{43}").matches(token)) {
                    return@use "The backend did not issue a Gmail session."
                }
                GmailSession.write(context, base, token)
                null
            }
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (error: Exception) {
            Log.e(TAG, "Gmail authorization failed (${error.javaClass.simpleName})")
            "Could not finish Gmail authorization. Check the HTTPS backend and try again."
        }
    }

    suspend fun disconnectGmail(context: Context): String? = withContext(Dispatchers.IO) {
        val base = getBaseUrl(context)
        val token = if (base.startsWith("https://")) GmailSession.read(context, base) else null
        if (token == null) return@withContext "No Gmail connection is available for this server."
        try {
            val request = Request.Builder().url("$base/gmail/android-auth")
                .header("Authorization", "Bearer $token").delete().build()
            gmailClient.newCall(request).execute().use { response ->
                when (response.code) {
                    204 -> {
                        GmailSession.clearIfCurrent(context, base, token)
                        null
                    }
                    401 -> {
                        GmailSession.clearIfCurrent(context, base, token)
                        "The server session expired. Review the app’s access in your Google Account."
                    }
                    409 -> "A Gmail scan is finishing. Try disconnecting again shortly."
                    else -> "Gmail disconnect failed (HTTP ${response.code}). Try again."
                }
            }
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (error: Exception) {
            Log.w(TAG, "Disconnect failed (${error.javaClass.simpleName})")
            "Could not reach the Gmail backend. Try again."
        }
    }

    suspend fun scanGmail(
        maxResults: Int = 10, context: Context, background: Boolean = false
    ): GmailScanResponse = withContext(Dispatchers.IO) {
        val base = getBaseUrl(context)
        val token = if (base.startsWith("https://")) GmailSession.read(context, base) else null
        if (token == null) return@withContext GmailScanResponse(
            error = "Connect Gmail to an HTTPS backend.", authorizationRequired = true
        )
        val payload = JSONObject().put("max_results", maxResults.coerceIn(1, 10))
        val request = Request.Builder().url("$base/gmail/android-scan")
            .header("Authorization", "Bearer $token")
            .post(payload.toString().toRequestBody(jsonMediaType)).build()
        try {
            gmailClient.newCall(request).execute().use { response ->
                if (response.code == 401) {
                    GmailSession.clearIfCurrent(context, base, token)
                    return@use GmailScanResponse(error = "Reconnect Gmail.", authorizationRequired = true)
                }
                if (!response.isSuccessful) {
                    return@use GmailScanResponse(
                        error = "Gmail scan unavailable (HTTP ${response.code}).",
                        retryable = response.code == 409 || response.code == 429 || response.code >= 500
                    )
                }
                val obj = JSONObject(response.body?.string().orEmpty())
                val results = parseGmailResults(obj.optJSONArray("results"))
                if (!obj.optBoolean("success")) {
                    return@use GmailScanResponse(error = "Gmail scan could not complete.", retryable = true)
                }
                if (background && !com.example.multispamdetector.automation.ScanScheduler.get(context)
                        .gmailPollingEnabled()) {
                    return@use GmailScanResponse(success = true)
                }
                if (getBaseUrl(context) != base || GmailSession.read(context, base) != token) {
                    return@use GmailScanResponse(error = "The Gmail account changed.", authorizationRequired = true)
                }
                ModuleScans.gmailResults(context, token, results)
                GmailScanResponse(success = true, results = results)
            }
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (error: Exception) {
            Log.w(TAG, "Gmail scan unavailable (${error.javaClass.simpleName})")
            GmailScanResponse(error = "Gmail scan is temporarily unavailable.", retryable = true)
        }
    }

    suspend fun getAutomaticGmailResults(context: Context): GmailAutomaticResultsResponse = withContext(Dispatchers.IO) {
        val base = getBaseUrl(context)
        val token = if (base.startsWith("https://")) GmailSession.read(context, base) else null
        if (token == null) return@withContext GmailAutomaticResultsResponse(error = "Connect Gmail to continue.")
        val request = Request.Builder().url("$base/gmail/automatic-results")
            .header("Authorization", "Bearer $token").build()
        try {
            gmailClient.newCall(request).execute().use { response ->
                if (response.code == 401) GmailSession.clearIfCurrent(context, base, token)
                if (!response.isSuccessful) {
                    return@use GmailAutomaticResultsResponse(error = "Gmail results are unavailable (HTTP ${response.code}).")
                }
                val obj = JSONObject(response.body?.string().orEmpty())
                val results = parseGmailResults(obj.optJSONArray("results"))
                if (getBaseUrl(context) != base || GmailSession.read(context, base) != token) {
                    return@use GmailAutomaticResultsResponse(error = "The Gmail account changed.")
                }
                ModuleScans.gmailResults(context, token, results)
                GmailAutomaticResultsResponse(obj.optBoolean("success"), results, obj.optString("updated_at", ""))
            }
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (error: Exception) {
            Log.w(TAG, "Gmail results unavailable (${error.javaClass.simpleName})")
            GmailAutomaticResultsResponse(error = "Gmail results are temporarily unavailable.")
        }
    }

    private fun postWithFallback(
        context: Context?,
        primaryPath: String,
        fallbackPath: String,
        json: JSONObject
    ): okhttp3.Response {
        val baseUrl = getBaseUrl(context)

        val primaryRequest = Request.Builder()
            .url("$baseUrl$primaryPath")
            .post(json.toString().toRequestBody(jsonMediaType))
            .build()

        Log.d(TAG, "POST $baseUrl$primaryPath")

        val primaryResponse =
            client.newCall(primaryRequest).execute()

        if (
            primaryResponse.code != 404 &&
            primaryResponse.code != 405
        ) {
            return primaryResponse
        }

        primaryResponse.close()

        val fallbackRequest = Request.Builder()
            .url("$baseUrl$fallbackPath")
            .post(json.toString().toRequestBody(jsonMediaType))
            .build()

        Log.d(TAG, "Fallback POST $baseUrl$fallbackPath")

        return client.newCall(fallbackRequest).execute()
    }

    // ---------------------------------------------------------
    // PARSE SCAM RESULT
    // ---------------------------------------------------------

    private fun parseScamResult(obj: JSONObject): ScamResult {
        val reasons = parseStringArray(obj.optJSONArray("reasons"))
        val indicators = parseStringArray(
            obj.optJSONArray("threat_indicators")
        )

        val prediction = obj.optString(
            "classification",
            obj.optString("prediction", "UNKNOWN")
        )

        return ScamResult(
            prediction = prediction,
            confidence = obj.optDouble("confidence", 0.0),
            message = if (reasons.isNotEmpty()) {
                reasons.joinToString("; ")
            } else {
                obj.optString("message", "")
            },
            riskScore = obj.optDouble("risk_score", 0.0),
            riskLevel = obj.optString("risk_level", "UNKNOWN"),
            reasons = reasons,
            threatIndicators = indicators,
            recommendedAction = obj.optString(
                "recommended_action",
                ""
            ).ifBlank { null }
        )
    }

    private fun offlineScamResult(message: String) = ScamResult(
        prediction = "OFFLINE",
        confidence = 0.0,
        message = message
    )

    // ---------------------------------------------------------
    // PARSE PAYMENT RESULT
    // ---------------------------------------------------------

    private fun parsePaymentResult(
        obj: JSONObject
    ): PaymentDetectionResult {
        return PaymentDetectionResult(
            classification = obj.optString(
                "classification",
                obj.optString("prediction", "SUSPICIOUS")
            ),
            riskScore = obj.optDouble("risk_score", 0.0),
            riskLevel = obj.optString("risk_level", "MEDIUM"),
            confidence = obj.optDouble("confidence", 0.0),
            reasons = parseStringArray(obj.optJSONArray("reasons")),
            threatIndicators = parseStringArray(
                obj.optJSONArray("threat_indicators")
            ),
            recommendedAction = obj.optString(
                "recommended_action",
                "Be cautious with payment requests"
            ),
            timestamp = System.currentTimeMillis()
        )
    }

    private fun offlinePaymentResult(
        message: String
    ) = PaymentDetectionResult(
        classification = "OFFLINE",
        riskScore = 0.0,
        riskLevel = "UNKNOWN",
        confidence = 0.0,
        reasons = listOf(message),
        threatIndicators = emptyList(),
        recommendedAction = "Be cautious with payment requests",
        timestamp = System.currentTimeMillis()
    )

    // ---------------------------------------------------------
    // JSON ARRAY HELPER
    // ---------------------------------------------------------

    private fun parseStringArray(
        array: JSONArray?
    ): List<String> {
        if (array == null) return emptyList()

        val list = mutableListOf<String>()

        for (i in 0 until array.length()) {
            val value = array.optString(i, "")

            if (value.isNotBlank() && value != "null") {
                list.add(value)
            }
        }

        return list
    }

    // ---------------------------------------------------------
    // PARSE GMAIL RESULTS
    // ---------------------------------------------------------

    private fun parseGmailResults(
        array: JSONArray?
    ): List<GmailResult> {
        if (array == null) return emptyList()

        val results = mutableListOf<GmailResult>()

        for (i in 0 until array.length()) {
            try {
                val item = array.optJSONObject(i) ?: continue

                results.add(
                    GmailResult(
                        messageId = item.optString("message_id", ""),
                        threadId = item.optString("thread_id", ""),
                        sender = item.optString("sender", ""),
                        recipient = item.optString("recipient", ""),
                        subject = item.optString("subject", ""),
                        date = item.optString("date", ""),
                        result = item.optString("result", "UNKNOWN"),
                        riskLevel = item.optString("risk_level", "UNKNOWN"),
                        riskScore = item.optDouble("risk_score", 0.0),
                        confidence = item.optDouble("confidence", 0.0),
                        suspiciousWords = parseStringArray(
                            item.optJSONArray("suspicious_words")
                        ),
                        urls = parseStringArray(
                            item.optJSONArray("urls")
                        )
                    )
                )
            } catch (e: Exception) {
                Log.e(
                    TAG,
                    "Failed to parse Gmail result $i: ${e.message}",
                    e
                )
            }
        }

        return results
    }
}
