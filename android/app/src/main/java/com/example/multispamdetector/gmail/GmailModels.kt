package com.example.multispamdetector

// ============================================================
// GMAIL RESULT
// ============================================================

data class GmailResult(

    // --------------------------------------------------------
    // Gmail identifiers
    // --------------------------------------------------------

    val messageId: String = "",

    val threadId: String = "",

    // --------------------------------------------------------
    // Email information
    // --------------------------------------------------------

    val sender: String = "",

    val recipient: String = "",

    val subject: String = "",

    val date: String = "",

    // --------------------------------------------------------
    // Detection result
    // --------------------------------------------------------
    //
    // Possible values:
    // SCAM
    // SUSPICIOUS
    // NOT_SCAM
    // UNKNOWN
    // --------------------------------------------------------

    val result: String = "UNKNOWN",

    // --------------------------------------------------------
    // Risk level
    // --------------------------------------------------------
    //
    // Possible values:
    // HIGH
    // MEDIUM
    // LOW
    // UNKNOWN
    // --------------------------------------------------------

    val riskLevel: String = "UNKNOWN",

    // --------------------------------------------------------
    // Numerical risk score
    // --------------------------------------------------------

    val riskScore: Double = 0.0,

    // --------------------------------------------------------
    // Detection confidence
    // --------------------------------------------------------

    val confidence: Double = 0.0,

    // --------------------------------------------------------
    // Suspicious words detected
    // --------------------------------------------------------

    val suspiciousWords: List<String> = emptyList(),

    // --------------------------------------------------------
    // URLs detected
    // --------------------------------------------------------

    val urls: List<String> = emptyList()
)


// ============================================================
// MANUAL GMAIL SCAN RESPONSE
// ============================================================

data class GmailScanResponse(

    // API request status
    val success: Boolean = false,

    // Gmail detection results
    val results: List<GmailResult> = emptyList(),

    // Error returned by backend
    val error: String? = null,
    val retryable: Boolean = false,
    val authorizationRequired: Boolean = false
)


// ============================================================
// AUTOMATIC GMAIL RESULTS RESPONSE
// ============================================================
//
// Backend endpoint:
//
// GET /gmail/automatic-results
//
// Example backend response:
//
// {
//     "success": true,
//     "count": 10,
//     "results": [...],
//     "type": "GMAIL_AUTOMATIC_RESULTS",
//     "updated_at": "..."
// }
// ============================================================

data class GmailAutomaticResultsResponse(

    // API request status
    val success: Boolean = false,

    // Automatically detected Gmail messages
    val results: List<GmailResult> = emptyList(),

    // Backend last-update timestamp
    val updatedAt: String = "",

    // Error returned by backend
    val error: String? = null
)