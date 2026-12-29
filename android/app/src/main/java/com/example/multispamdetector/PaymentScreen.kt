package com.example.multispamdetector

import com.example.multispamdetector.automation.ModuleScans
import android.content.Context
import android.content.Intent
import android.widget.Toast
import androidx.compose.foundation.Image
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.example.multispamdetector.R
import kotlinx.coroutines.launch
import java.util.Locale

// =============================================================
// PAYMENT SCAM DETECTION SCREEN
// Features: Automatic Notification Protection + Manual Checker
// =============================================================

@Composable
fun PaymentScreen() {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()

    var notificationAccessGranted by remember {
        mutableStateOf(GmailScamDetector.isNotificationAccessGranted(context))
    }

    var notificationConnected by remember { mutableStateOf(GmailNotificationListener.isServiceConnected) }

    var paymentText by remember { mutableStateOf("") }
    var upiId by remember { mutableStateOf("") }
    var amountText by remember { mutableStateOf("") }
    var result by remember { mutableStateOf<PaymentDetectionResult?>(null) }
    var loading by remember { mutableStateOf(false) }
    var errorMsg by remember { mutableStateOf("") }



    // Auto-refresh notification listener permission status
    DisposableEffect(Unit) {
        val handler = android.os.Handler(android.os.Looper.getMainLooper())
        val checkRunnable = object : Runnable {
            override fun run() {
                notificationAccessGranted = GmailScamDetector.isNotificationAccessGranted(context)
                notificationConnected = GmailNotificationListener.isServiceConnected
                handler.postDelayed(this, 2000)
            }
        }
        handler.post(checkRunnable)
        onDispose { handler.removeCallbacks(checkRunnable) }
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .padding(16.dp)
            .verticalScroll(rememberScrollState())
    ) {

        Row(
            verticalAlignment = Alignment.CenterVertically
        ) {
            Image(
                painter = painterResource(id = R.drawable.ic_app_logo),
                contentDescription = "ShieldGuard Logo",
                modifier = Modifier
                    .size(38.dp)
                    .clip(RoundedCornerShape(8.dp))
            )
            Spacer(modifier = Modifier.width(10.dp))
            Text(
                text = "💳 Payment & UPI Scam Detection",
                style = MaterialTheme.typography.titleLarge
            )
        }

        Spacer(modifier = Modifier.height(6.dp))

        run {
            Text(
                text = "Real-time automatic protection for PhonePe, Google Pay, Paytm, BHIM, and Bank Apps.",
                style = MaterialTheme.typography.bodySmall
            )

            Spacer(modifier = Modifier.height(14.dp))

            // ==========================================================
            // 1. AUTOMATIC PAYMENT NOTIFICATION PROTECTION CARD
            // ==========================================================
            Card(
                modifier = Modifier.fillMaxWidth()
            ) {
                Column(modifier = Modifier.padding(16.dp)) {

                    Text(
                        text = "🛡️ Automatic Payment Notification Protection",
                        style = MaterialTheme.typography.titleMedium,
                        fontWeight = FontWeight.Bold
                    )

                    Spacer(modifier = Modifier.height(8.dp))

                    Text(
                        text = "Checks notifications from supported payment apps on this device when you grant Notification Access. It can warn about suspicious collect requests, PIN traps, or remote-access requests.",
                        style = MaterialTheme.typography.bodySmall
                    )

                    Spacer(modifier = Modifier.height(12.dp))

                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Text(
                            text = when {
                                notificationAccessGranted && notificationConnected -> "✅ Auto Payment Protection: ACTIVE"
                                notificationAccessGranted -> "⚠️ Notification listener reconnecting"
                                else -> "⚠️ Notification Access: OFF"
                            },
                            style = MaterialTheme.typography.bodyMedium,
                            fontWeight = FontWeight.Bold,
                            color = if (notificationAccessGranted) MaterialTheme.colorScheme.onSurface else MaterialTheme.colorScheme.error
                        )
                    }

                    Spacer(modifier = Modifier.height(12.dp))

                    Button(
                        onClick = {
                            try {
                                openProtectionAccessSettings(
                                    context,
                                    "Allow payment notification checks?",
                                    "Android notification access lets Multi Scam Detector read notifications from supported payment apps when Payment protection is on. It checks the text on this device and saves the app name, time, verdict and reason in History. It does not save or send transaction text or initiate payments.",
                                    android.provider.Settings.ACTION_NOTIFICATION_LISTENER_SETTINGS
                                )
                            } catch (e: Exception) {
                                Toast.makeText(context, "Cannot open Notification Settings: ${e.message}", Toast.LENGTH_LONG).show()
                            }
                        },
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Text(
                            if (notificationAccessGranted) "Manage Notification Access" else "Enable Automatic Payment Protection"
                        )
                    }

                    if (!notificationAccessGranted) {
                        Spacer(modifier = Modifier.height(6.dp))
                        Text(
                            text = "Tap above → find \"Multi Scam Detector\" → toggle ON",
                            style = MaterialTheme.typography.labelSmall
                        )
                    }

                    Spacer(modifier = Modifier.height(10.dp))

                    // Test Auto Payment Scam Notification Alert Button
                    OutlinedButton(
                        onClick = {
                            scope.launch { GmailNotificationListener.showTestPaymentScamAlert(context) }
                            Toast.makeText(context, "Sample payment scam alert posted! Check notification bar.", Toast.LENGTH_LONG).show()
                        },
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Text("🧪 Test Auto Payment Scam Alert Notification")
                    }
                }
            }

            Spacer(modifier = Modifier.height(16.dp))

            // ==========================================================
        }

        // 2. How UPI Scams Work Card
        // ==========================================================
        Card(
            modifier = Modifier.fillMaxWidth(),
            colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.errorContainer)
        ) {
            Column(modifier = Modifier.padding(12.dp)) {
                Text(
                    text = "⚠️ UPI Safety Rules",
                    style = MaterialTheme.typography.titleSmall,
                    fontWeight = FontWeight.Bold
                )
                Spacer(modifier = Modifier.height(4.dp))
                Text(
                    text = "• Entering your UPI PIN ALWAYS sends money — never receives it.\n" +
                           "• Scanning a QR code is for SENDING money only.\n" +
                           "• Banks/Police/TRAI never ask for OTP or UPI PIN.\n" +
                           "• 'Collect requests' can only debit your account — never credit it.",
                    style = MaterialTheme.typography.bodySmall
                )
            }
        }

        Spacer(modifier = Modifier.height(20.dp))

        // ==========================================================
        // 3. MANUAL PAYMENT CHECKER
        // ==========================================================
        Text(
            text = "Manual Payment Check",
            style = MaterialTheme.typography.titleMedium,
            fontWeight = FontWeight.Bold
        )

        Spacer(modifier = Modifier.height(8.dp))

        OutlinedTextField(
            value = paymentText,
            onValueChange = { paymentText = it },
            label = { Text("Paste payment message, UPI collect note, or QR text") },
            modifier = Modifier.fillMaxWidth(),
            minLines = 4
        )

        Spacer(modifier = Modifier.height(10.dp))

        OutlinedTextField(
            value = upiId,
            onValueChange = { upiId = it },
            label = { Text("UPI ID / VPA (optional, e.g. name@bank)") },
            modifier = Modifier.fillMaxWidth(),
            singleLine = true
        )

        Spacer(modifier = Modifier.height(10.dp))

        OutlinedTextField(
            value = amountText,
            onValueChange = { amountText = it.filter { c -> c.isDigit() || c == '.' } },
            label = { Text("Amount in ₹ (optional)") },
            modifier = Modifier.fillMaxWidth(),
            singleLine = true
        )

        Spacer(modifier = Modifier.height(14.dp))

        if (errorMsg.isNotBlank()) {
            Text(text = errorMsg, color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodySmall)
            Spacer(modifier = Modifier.height(8.dp))
        }

        Button(
            onClick = {
                val text = paymentText.trim()
                val vpa = upiId.trim().ifBlank { null }
                if (text.isBlank() && vpa == null) {
                    errorMsg = "Enter payment message or UPI ID to analyze."
                    return@Button
                }
                errorMsg = ""
                loading = true
                result = null
                scope.launch {
                    val amount = amountText.toDoubleOrNull()
                    try {
                        result = ModuleScans.payment(context, text.ifBlank { vpa.orEmpty() }, amount, vpa)
                    } catch (cancelled: kotlinx.coroutines.CancellationException) {
                        throw cancelled
                    } catch (error: Exception) {
                        android.util.Log.e("PaymentScreen", "Unable to scan payment text", error)
                        errorMsg = "Payment scan failed."
                    } finally {
                        loading = false
                    }
                }
            },
            modifier = Modifier.fillMaxWidth(),
            enabled = !loading
        ) {
            Text(if (loading) "Analyzing Payment…" else "🔍 Check Payment Safety")
        }

        Spacer(modifier = Modifier.height(16.dp))

        // Sample test buttons
        Text(
            text = "Quick Test Examples:",
            style = MaterialTheme.typography.labelMedium
        )
        Spacer(modifier = Modifier.height(6.dp))

        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            OutlinedButton(
                onClick = {
                    paymentText = "Scan this QR code and enter your UPI PIN to receive ₹5000 cashback instantly"
                    upiId = "support-refund@paytm"
                },
                modifier = Modifier.weight(1f)
            ) { Text("🧪 Test Scam", style = MaterialTheme.typography.labelSmall) }

            OutlinedButton(
                onClick = {
                    paymentText = "Pay ₹250 for electricity bill"
                    upiId = "bescom@ybl"
                    amountText = "250"
                },
                modifier = Modifier.weight(1f)
            ) { Text("🧪 Test Safe", style = MaterialTheme.typography.labelSmall) }
        }

        Spacer(modifier = Modifier.height(20.dp))

        // ==========================================================
        // Results
        // ==========================================================
        result?.let { PaymentResultCard(result = it) }
    }
}

// =============================================================
// PAYMENT RESULT CARD
// =============================================================

@Composable
fun PaymentResultCard(result: PaymentDetectionResult) {
    val colors = scanTone(result.classification).cardColors()
    val icon = when (result.classification) {
        "SCAM" -> "🚨"
        "HIGH_RISK" -> "⛔"
        "SUSPICIOUS" -> "⚠️"
        "OFFLINE" -> "📵"
        "SAFE" -> "✅"
        else -> "ℹ️"
    }
    Card(
        modifier = Modifier.fillMaxWidth(),
        colors = colors
    ) {
        Column(modifier = Modifier.padding(16.dp)) {

            Row(verticalAlignment = Alignment.CenterVertically) {
                Text(
                    text = "$icon ${result.classification}",
                    style = MaterialTheme.typography.titleMedium,
                    fontWeight = FontWeight.Bold
                )
                Spacer(modifier = Modifier.weight(1f))
                Text(
                    text = "Risk: ${result.riskLevel}",
                    style = MaterialTheme.typography.labelMedium
                )
            }

            Spacer(modifier = Modifier.height(6.dp))

            // Fixed LinearProgressIndicator: accepts Float directly for maximum compatibility
            val progressVal = (result.riskScore / 100.0).toFloat().coerceIn(0f, 1f)
            LinearProgressIndicator(
                progress = { progressVal },
                modifier = Modifier.fillMaxWidth(),
                color = colors.contentColor,
                trackColor = colors.contentColor.copy(alpha = 0.22f)
            )

            Spacer(modifier = Modifier.height(4.dp))

            Text(
                text = "Risk Score: ${String.format(Locale.US, "%.0f", result.riskScore)}/100 | Confidence: ${String.format(Locale.US, "%.0f", result.confidence * 100)}%",
                style = MaterialTheme.typography.bodySmall
            )

            if (result.reasons.isNotEmpty()) {
                Spacer(modifier = Modifier.height(10.dp))
                Text(
                    text = "Detection Findings:",
                    style = MaterialTheme.typography.labelMedium,
                    fontWeight = FontWeight.Bold
                )
                result.reasons.forEach { reason ->
                    Spacer(modifier = Modifier.height(3.dp))
                    Text(text = "• $reason", style = MaterialTheme.typography.bodySmall)
                }
            }

            if (result.threatIndicators.isNotEmpty()) {
                Spacer(modifier = Modifier.height(8.dp))
                Text(
                    text = "Threat Indicators: ${result.threatIndicators.joinToString(", ")}",
                    style = MaterialTheme.typography.labelSmall
                )
            }

            Spacer(modifier = Modifier.height(12.dp))

            Card(
                modifier = Modifier.fillMaxWidth(),
                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface)
            ) {
                Column(modifier = Modifier.padding(10.dp)) {
                    Text(
                        text = "🛡️ Recommended Action",
                        style = MaterialTheme.typography.labelMedium,
                        fontWeight = FontWeight.Bold
                    )
                    Spacer(modifier = Modifier.height(4.dp))
                    Text(
                        text = result.recommendedAction,
                        style = MaterialTheme.typography.bodySmall
                    )
                }
            }
        }
    }
}
