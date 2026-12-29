package com.example.multispamdetector

data class ScamResult(
    val prediction: String,
    val confidence: Double?,
    val message: String?,
    val riskScore: Double = 0.0,
    val riskLevel: String = "UNKNOWN",
    val reasons: List<String> = emptyList(),
    val threatIndicators: List<String> = emptyList(),
    val recommendedAction: String? = null
)

data class PaymentDetectionResult(
    val classification: String,
    val riskScore: Double,
    val riskLevel: String,
    val confidence: Double,
    val reasons: List<String>,
    val threatIndicators: List<String>,
    val recommendedAction: String,
    val timestamp: Long
)

data class UnifiedDetectionResponse(
    val module: String,
    val classification: String,
    val riskScore: Double,
    val riskLevel: String,
    val confidence: Double,
    val reasons: List<String>,
    val threatIndicators: List<String>,
    val recommendedAction: String,
    val timestamp: Long
)

data class ScannedEmail(
    val id: String,
    val sender: String,
    val subject: String,
    val snippet: String,
    val isScam: Boolean,
    val riskLevel: String,
    val confidence: Double,
    val reasons: List<String>,
    val timestamp: Long = System.currentTimeMillis()
)
