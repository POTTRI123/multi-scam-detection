package com.example.multispamdetector

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.provider.Telephony
import android.util.Log

class SmsDeliverReceiver : BroadcastReceiver() {

    override fun onReceive(
        context: Context,
        intent: Intent
    ) {
        Log.d("SmsDeliverReceiver", "SMS receiver started")
        Log.d("SmsDeliverReceiver", "Action: ${intent.action}")

        if (intent.action != Telephony.Sms.Intents.SMS_DELIVER_ACTION) {
            Log.d("SmsDeliverReceiver", "Not an SMS_DELIVER broadcast")
            return
        }

        try {
            val messages =
                Telephony.Sms.Intents.getMessagesFromIntent(intent)

            Log.d(
                "SmsDeliverReceiver",
                "Message count: ${messages.size}"
            )

            if (messages.isEmpty()) {
                Log.e(
                    "SmsDeliverReceiver",
                    "No SMS messages found"
                )
                return
            }

            val sender =
                messages[0].originatingAddress ?: "Unknown"

            val messageBody =
                messages.joinToString("") {
                    it.messageBody ?: ""
                }

            Log.d(
                "SmsDeliverReceiver",
                "SENDER = $sender"
            )

            Log.d(
                "SmsDeliverReceiver",
                "MESSAGE = $messageBody"
            )

            val result =
                SmsAnalyzer.analyze(messageBody)

            Log.d(
                "SmsDeliverReceiver",
                "RESULT = $result"
            )

            val preferences =
                context.getSharedPreferences(
                    "sms_detection",
                    Context.MODE_PRIVATE
                )

            preferences.edit()
                .putString("last_sender", sender)
                .putString("last_message", messageBody)
                .putString("last_result", result)
                .putLong(
                    "last_time",
                    System.currentTimeMillis()
                )
                .apply()

            val updateIntent =
                Intent(
                    "com.example.multispamdetector.SMS_UPDATED"
                )

            updateIntent.setPackage(context.packageName)

            context.sendBroadcast(updateIntent)

            Log.d(
                "SmsDeliverReceiver",
                "Dashboard update sent"
            )

        } catch (e: Exception) {
            Log.e(
                "SmsDeliverReceiver",
                "SMS processing error",
                e
            )
        }

        Log.d(
            "SmsDeliverReceiver",
            "SMS receiver finished"
        )
    }
}