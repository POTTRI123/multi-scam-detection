package com.example.multispamdetector

import android.app.AlertDialog
import android.content.Context
import android.content.Intent
import android.widget.Toast

internal fun openProtectionAccessSettings(context: Context, title: String, disclosure: String, action: String) {
    AlertDialog.Builder(context)
        .setTitle(title)
        .setMessage(disclosure)
        .setNegativeButton("Cancel", null)
        .setPositiveButton("Continue to Android settings") { _, _ ->
            try {
                context.startActivity(Intent(action))
            } catch (_: android.content.ActivityNotFoundException) {
                Toast.makeText(context, "These settings are unavailable on this device.", Toast.LENGTH_LONG).show()
            }
        }
        .show()
}