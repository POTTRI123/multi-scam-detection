package com.example.multispamdetector

object SmsAnalyzer {

    fun analyze(message: String): String {

        val text = message.lowercase()

        val scamWords = listOf(
            "urgent",
            "verify your account",
            "account blocked",
            "account suspended",
            "click here",
            "click the link",
            "claim your prize",
            "you have won",
            "winner",
            "lottery",
            "share otp",
            "send otp",
            "bank account",
            "credit card",
            "debit card",
            "kyc",
            "kyc expired",
            "update kyc",
            "password",
            "login",
            "http://",
            "https://",
            "bit.ly",
            "payment failed",
            "refund",
            "cashback",
            "prize",
            "free gift"
        )

        var score = 0

        for (word in scamWords) {
            if (text.contains(word)) {
                score++
            }
        }

        return if (score >= 2) {
            "SCAM"
        } else {
            "NOT_SCAM"
        }
    }
}