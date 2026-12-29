package com.example.multispamdetector

import android.content.Context
import org.json.JSONObject
import java.io.BufferedReader
import java.io.InputStreamReader
import java.util.Locale
import kotlin.math.exp
import kotlin.math.sqrt

object OfflineSmsDetector {

    private var loaded = false

    private lateinit var vocabulary: Map<String, Int>
    private lateinit var idf: DoubleArray
    private lateinit var coefficients: DoubleArray

    private var intercept: Double = 0.0

    private const val MODEL_FILE = "sms_model.json"

    // High-priority scam/phishing patterns common in Indian and global SMS scams
    private val HIGH_RISK_PATTERNS = listOf(
        "verify your account",
        "account suspended",
        "account blocked",
        "account de-activated",
        "account deactivated",
        "card blocked",
        "card deactivated",
        "kyc pending",
        "update kyc",
        "kyc expired",
        "pan update",
        "electricity power will be disconnected",
        "electricity bill unpaid",
        "power cut at 9:30",
        ".apk",
        "download app to update",
        "claim your prize",
        "lottery winner",
        "won cash",
        "won rs",
        "won ₹",
        "won $",
        "won £",
        "share otp",
        "send otp",
        "work from home earn",
        "daily income 5000",
        "free recharge",
        "instant loan approved",
        "customs fee unpaid",
        "package delivery pending click",
        "payment failed click",
        "refund approved click",
    )

    private val SUSPICIOUS_URL_SHORTENERS = listOf(
        "bit.ly", "tinyurl.com", "t.co", "is.gd", "shorturl.at", "cutt.ly", "rb.gy", "wa.me", "t.me"
    )

    /**
     * Load the SMS model from assets.
     */
    private fun loadModel(context: Context) {
        if (loaded) return

        try {
            val inputStream = context.assets.open(MODEL_FILE)
            val reader = BufferedReader(InputStreamReader(inputStream))
            val jsonText = reader.use { it.readText() }
            val json = JSONObject(jsonText)

            val vocabularyJson = json.getJSONObject("vocabulary")
            val vocabularyMap = HashMap<String, Int>()
            val vocabularyKeys = vocabularyJson.keys()
            while (vocabularyKeys.hasNext()) {
                val word = vocabularyKeys.next()
                val index = vocabularyJson.getInt(word)
                vocabularyMap[word] = index
            }
            vocabulary = vocabularyMap

            val idfJson = json.getJSONArray("idf")
            idf = DoubleArray(idfJson.length())
            for (i in 0 until idfJson.length()) {
                idf[i] = idfJson.getDouble(i)
            }

            val coefficientsJson = json.getJSONArray("coefficients")
            coefficients = DoubleArray(coefficientsJson.length())
            for (i in 0 until coefficientsJson.length()) {
                coefficients[i] = coefficientsJson.getDouble(i)
            }

            intercept = json.getDouble("intercept")
            loaded = true
        } catch (e: Exception) {
            e.printStackTrace()
            loaded = false
        }
    }

    /**
     * Detect SMS using hybrid engine:
     * 1. Rule-based heuristic pattern matching (KYC, Bank, APK, Loan, Prize, OTP, Shorteners)
     * 2. ML TF-IDF Logistic Regression model
     */
    fun detect(
        context: Context,
        message: String
    ): DetectionResult {
        if (message.isBlank()) {
            return DetectionResult(
                prediction = "NOT SCAM",
                confidence = 0.0,
                message = "SMS message is empty"
            )
        }

        val lowerMsg = message.lowercase(Locale.ENGLISH)
        val scamText = lowerMsg.replace(Regex("""\b(?:do not|don.t|never)\s+(?:share|send)\s+(?:(?:this|your|the)\s+)?otp\b"""), "")

        // 1. Run Heuristic Rule Engine First
        var heuristicScore = 0.0
        val detectedFlags = mutableListOf<String>()

        for (pattern in HIGH_RISK_PATTERNS) {
            if (scamText.contains(pattern)) {
                heuristicScore += 35.0
                if (detectedFlags.size < 3) {
                    detectedFlags.add("Flagged term: \"$pattern\"")
                }
            }
        }

        // Check for URL shorteners in SMS
        for (shortener in SUSPICIOUS_URL_SHORTENERS) {
            if (scamText.contains(shortener)) {
                heuristicScore += 30.0
                detectedFlags.add("Contains suspicious shortener: $shortener")
                break
            }
        }

        // Check for suspicious link + urgent action combined
        if ((lowerMsg.contains("http://") || lowerMsg.contains("https://") || lowerMsg.contains("www.")) &&
            (lowerMsg.contains("click") || lowerMsg.contains("link") || lowerMsg.contains("update") || lowerMsg.contains("verify") || lowerMsg.contains("immediately"))
        ) {
            heuristicScore += 40.0
            detectedFlags.add("Contains link combined with urgent action request")
        }

        // 2. Run Machine Learning Model (if loaded)
        loadModel(context)
        var mlSpamProb = 0.0

        if (loaded) {
            try {
                val tokens = tokenize(lowerMsg)
                val termCounts = HashMap<String, Int>()
                for (token in tokens) {
                    termCounts[token] = (termCounts[token] ?: 0) + 1
                }
                if (tokens.size >= 2) {
                    for (i in 0 until tokens.size - 1) {
                        val bigram = tokens[i] + " " + tokens[i + 1]
                        termCounts[bigram] = (termCounts[bigram] ?: 0) + 1
                    }
                }

                val vector = DoubleArray(coefficients.size)
                for ((term, count) in termCounts) {
                    val index = vocabulary[term]
                    if (index != null && index >= 0 && index < vector.size) {
                        vector[index] = count.toDouble() * idf[index]
                    }
                }

                var sumSquares = 0.0
                for (value in vector) {
                    sumSquares += value * value
                }
                val norm = sqrt(sumSquares)
                if (norm > 0.0) {
                    for (i in vector.indices) {
                        vector[i] /= norm
                    }
                }

                var score = intercept
                for (i in vector.indices) {
                    score += vector[i] * coefficients[i]
                }
                mlSpamProb = sigmoid(score)
            } catch (e: Exception) {
                e.printStackTrace()
            }
        }

        // 3. Combine Heuristic + ML Verdict
        val isScamByHeuristics = heuristicScore >= 35.0
        val isScamByML = mlSpamProb >= 0.50

        val isScam = isScamByHeuristics || isScamByML

        val prediction = when {
            isScam -> "SCAM"
            heuristicScore >= 20.0 || mlSpamProb >= 0.40 -> "SUSPICIOUS"
            else -> "NOT SCAM"
        }
        val riskScore = maxOf(mlSpamProb * 100.0, heuristicScore * 2.0).coerceIn(0.0, 100.0)
        val confidence = if (isScam) {
            val calcConf = if (isScamByHeuristics && isScamByML) {
                (mlSpamProb * 100.0).coerceAtLeast(85.0)
            } else if (isScamByHeuristics) {
                (55.0 + heuristicScore).coerceIn(70.0, 98.0)
            } else {
                mlSpamProb * 100.0
            }
            Math.round(calcConf * 10.0) / 10.0
        } else {
            val hamProb = if (mlSpamProb > 0.0) (1.0 - mlSpamProb) * 100.0 else 90.0
            Math.round(hamProb.coerceIn(60.0, 98.0) * 10.0) / 10.0
        }

        return DetectionResult(
            prediction = prediction,
            confidence = confidence,
            riskScore = riskScore,
            message = if (detectedFlags.isNotEmpty()) detectedFlags.joinToString(" • ") else if (prediction == "NOT SCAM") "No strong SMS scam indicators detected." else "The SMS language classifier flagged suspicious wording."
        )
    }

    private fun sigmoid(x: Double): Double {
        return if (x >= 0) {
            1.0 / (1.0 + exp(-x))
        } else {
            val expX = exp(x)
            expX / (1.0 + expX)
        }
    }

    private fun tokenize(text: String): List<String> {
        val stopWords = setOf(
            "a", "an", "and", "are", "as", "at", "be", "been", "but", "by", "for", "from",
            "had", "has", "have", "he", "her", "here", "hers", "him", "his", "how", "i", "if",
            "in", "into", "is", "it", "its", "me", "more", "most", "my", "no", "nor", "not",
            "of", "on", "once", "only", "or", "our", "out", "over", "own", "she", "so",
            "some", "than", "that", "the", "their", "them", "then", "there", "these", "they",
            "this", "those", "through", "to", "too", "under", "until", "up", "very", "was",
            "we", "were", "what", "when", "where", "which", "while", "who", "whom", "why",
            "will", "with", "you", "your"
        )

        return Regex("[a-zA-Z0-9]+")
            .findAll(text)
            .map { it.value.lowercase(Locale.ENGLISH) }
            .filter { it !in stopWords }
            .toList()
    }

    data class DetectionResult(
        val prediction: String,
        val confidence: Double,
        val message: String,
        val riskScore: Double = 0.0
    )
}