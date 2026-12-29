package com.example.multispamdetector

import android.content.Context
import android.content.Intent
import androidx.core.content.ContextCompat

object GmailMonitorController {

    fun start(context: Context) {

        val intent = Intent(
            context,
            GmailMonitorService::class.java
        ).apply {

            action =
                GmailMonitorService.ACTION_START
        }

        ContextCompat.startForegroundService(
            context,
            intent
        )
    }

    fun stop(context: Context) {

        val intent = Intent(
            context,
            GmailMonitorService::class.java
        ).apply {

            action =
                GmailMonitorService.ACTION_STOP
        }

        context.startService(intent)
    }
}