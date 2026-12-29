package com.example.multispamdetector

import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import com.example.multispamdetector.ScanTone
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import android.content.Context

@Composable
fun GmailScreen(
    onEmailClick: ((GmailResult) -> Unit)? = null
) {

    val context = LocalContext.current

    val scope = rememberCoroutineScope()

    // ------------------------------------------------------------
    // STATE
    // ------------------------------------------------------------

    var results by remember {
        mutableStateOf<List<GmailResult>>(emptyList())
    }

    var isLoading by remember {
        mutableStateOf(false)
    }

    var errorMessage by remember {
        mutableStateOf<String?>(null)
    }

    var lastUpdated by remember {
        mutableStateOf("")
    }

    // ------------------------------------------------------------
    // LOAD AUTOMATIC GMAIL RESULTS
    // ------------------------------------------------------------

    suspend fun loadResults() {

        if (isLoading) {
            return
        }

        isLoading = true
        errorMessage = null

        try {

            val response =
                ApiService.getAutomaticGmailResults(context)

            if (response.success) {

                results = response.results

                lastUpdated = response.updatedAt

                errorMessage = null

            } else {

                errorMessage =
                    response.error
                        ?: "Unable to load Gmail results"
            }

        } catch (e: Exception) {

            errorMessage =
                e.message
                    ?: "Unable to connect to backend server"

        } finally {

            isLoading = false
        }
    }

    // ------------------------------------------------------------
    // INITIAL LOAD + AUTOMATIC REFRESH
    // ------------------------------------------------------------

    LaunchedEffect(Unit) {

        // Load immediately
        loadResults()

        // Continue checking every 60 seconds
        while (true) {

            delay(60_000)

            loadResults()
        }
    }

    // ------------------------------------------------------------
    // UI
    // ------------------------------------------------------------

    Column(
        modifier = Modifier
            .fillMaxSize()
            .padding(16.dp)
    ) {

        // ========================================================
        // HEADER
        // ========================================================

        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically
        ) {

            Column(
                modifier = Modifier.weight(1f)
            ) {

                Text(
                    text = "Gmail Protection",
                    style = MaterialTheme.typography.headlineSmall,
                    fontWeight = FontWeight.Bold
                )

                Spacer(
                    modifier = Modifier.height(2.dp)
                )

                Text(
                    text = "Automatic Scam Detection",
                    style = MaterialTheme.typography.bodyMedium
                )
            }

            // ----------------------------------------------------
            // REFRESH BUTTON
            // ----------------------------------------------------

            IconButton(
                onClick = {

                    if (!isLoading) {

                        scope.launch {

                            loadResults()
                        }
                    }
                }
            ) {

                Icon(
                    imageVector = Icons.Default.Refresh,
                    contentDescription = "Refresh Gmail results"
                )
            }
        }

        Spacer(
            modifier = Modifier.height(12.dp)
        )

        // ========================================================
        // BACKEND SERVER INFORMATION
        // ========================================================

        Card(
            modifier = Modifier.fillMaxWidth(),
            colors = CardDefaults.cardColors(
                containerColor = MaterialTheme.colorScheme.surfaceVariant
            )
        ) {

            Column(
                modifier = Modifier.padding(14.dp)
            ) {

                Text(
                    text = "Backend Server",
                    fontWeight = FontWeight.Bold
                )

                Spacer(
                    modifier = Modifier.height(4.dp)
                )

                Text(
                    text = ApiService.getBaseUrl(context),
                    style = MaterialTheme.typography.bodySmall
                )

                if (lastUpdated.isNotBlank()) {

                    Spacer(
                        modifier = Modifier.height(6.dp)
                    )

                    Text(
                        text = "Last updated: $lastUpdated",
                        style = MaterialTheme.typography.bodySmall
                    )
                }

                Spacer(
                    modifier = Modifier.height(4.dp)
                )

                Text(
                    text = "Automatic refresh: Every 60 seconds",
                    style = MaterialTheme.typography.bodySmall
                )
            }
        }

        Spacer(
            modifier = Modifier.height(12.dp)
        )

        // ========================================================
        // LOADING INDICATOR
        // ========================================================

        if (isLoading && results.isEmpty()) {

            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(20.dp),
                horizontalAlignment = Alignment.CenterHorizontally
            ) {

                CircularProgressIndicator()

                Spacer(
                    modifier = Modifier.height(10.dp)
                )

                Text(
                    text = "Loading Gmail results..."
                )
            }
        }

        // ========================================================
        // REFRESHING INDICATOR
        // ========================================================

        if (isLoading && results.isNotEmpty()) {

            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(vertical = 4.dp),
                horizontalArrangement = Arrangement.Center,
                verticalAlignment = Alignment.CenterVertically
            ) {

                CircularProgressIndicator(
                    modifier = Modifier
                        .width(18.dp)
                        .height(18.dp),
                    strokeWidth = 2.dp
                )

                Spacer(
                    modifier = Modifier.width(8.dp)
                )

                Text(
                    text = "Checking for new Gmail..."
                )
            }
        }

        // ========================================================
        // ERROR
        // ========================================================

        if (errorMessage != null) {

            Card(
                modifier = Modifier.fillMaxWidth(),
                colors = ScanTone.THREAT.cardColors()
            ) {

                Column(
                    modifier = Modifier.padding(16.dp)
                ) {

                    Text(
                        text = "Connection Error",
                        fontWeight = FontWeight.Bold
                    )

                    Spacer(
                        modifier = Modifier.height(6.dp)
                    )

                    Text(
                        text = errorMessage ?: "Unknown error"
                    )

                    Spacer(
                        modifier = Modifier.height(10.dp)
                    )

                    Button(
                        onClick = {

                            if (!isLoading) {

                                scope.launch {

                                    loadResults()
                                }
                            }
                        }
                    ) {

                        Text(
                            text = "Retry"
                        )
                    }
                }
            }

            Spacer(
                modifier = Modifier.height(12.dp)
            )
        }

        // ========================================================
        // NO RESULTS
        // ========================================================

        if (
            !isLoading &&
            errorMessage == null &&
            results.isEmpty()
        ) {

            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(top = 30.dp),
                horizontalAlignment = Alignment.CenterHorizontally
            ) {

                Text(
                    text = "📭",
                    style = MaterialTheme.typography.headlineMedium
                )

                Spacer(
                    modifier = Modifier.height(8.dp)
                )

                Text(
                    text = "No Gmail results found",
                    fontWeight = FontWeight.Bold
                )

                Spacer(
                    modifier = Modifier.height(6.dp)
                )

                Text(
                    text = "The Gmail monitor has not stored any results yet."
                )
            }
        }

        // ========================================================
        // RESULT COUNT
        // ========================================================

        if (results.isNotEmpty()) {

            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(vertical = 6.dp),
                verticalAlignment = Alignment.CenterVertically
            ) {

                Text(
                    text = "Detected Gmail: ${results.size}",
                    fontWeight = FontWeight.Bold
                )

                Spacer(
                    modifier = Modifier.weight(1f)
                )

                Text(
                    text = "Live",
                    color = MaterialTheme.colorScheme.primary,
                    fontWeight = FontWeight.Bold
                )
            }
        }

        // ========================================================
        // GMAIL RESULTS
        // ========================================================

        LazyColumn(
            modifier = Modifier
                .fillMaxWidth()
                .weight(1f),
            verticalArrangement = Arrangement.spacedBy(10.dp)
        ) {

            items(
                items = results,
                key = { email ->

                    email.messageId.ifBlank {

                        "${email.subject}_${email.date}_${email.sender}"
                    }
                }
            ) { email ->

                GmailResultCard(
                    email = email,
                    onClick = {

                        onEmailClick?.invoke(email)
                    }
                )
            }
        }
    }
}


// =================================================================
// GMAIL RESULT CARD
// =================================================================

@Composable
private fun GmailResultCard(
    email: GmailResult,
    onClick: () -> Unit
) {

    val result =
        email.result.trim().uppercase()

    // ------------------------------------------------------------
    // RESULT ICON
    // ------------------------------------------------------------

    val icon = when {

        result == "SCAM" ->
            "🔴"

        result == "SUSPICIOUS" ->
            "🟡"

        result == "NOT_SCAM" ||
                result == "SAFE" ->
            "🟢"

        else ->
            "⚪"
    }

    // ------------------------------------------------------------
    // RESULT TEXT
    // ------------------------------------------------------------

    val resultText = when {

        result == "SCAM" ->
            "SCAM"

        result == "SUSPICIOUS" ->
            "SUSPICIOUS"

        result == "NOT_SCAM" ||
                result == "SAFE" ->
            "NOT SCAM"

        else ->
            result.ifBlank {
                "UNKNOWN"
            }
    }

    // ------------------------------------------------------------
    // BACKGROUND COLOR
    // ------------------------------------------------------------

    Card(
        modifier = Modifier
            .fillMaxWidth()
            .clickable {

                onClick()
            },
        colors = com.example.multispamdetector.scanTone(result).cardColors()
    ) {

        Column(
            modifier = Modifier.padding(16.dp)
        ) {

            // ====================================================
            // RESULT HEADER
            // ====================================================

            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically
            ) {

                Text(
                    text = icon,
                    style = MaterialTheme.typography.titleLarge
                )

                Spacer(
                    modifier = Modifier.width(8.dp)
                )

                Text(
                    text = resultText,
                    fontWeight = FontWeight.Bold,
                    style = MaterialTheme.typography.titleMedium
                )
            }

            Spacer(
                modifier = Modifier.height(10.dp)
            )

            // ====================================================
            // SENDER
            // ====================================================

            Text(
                text = "From: ${
                    email.sender.ifBlank {
                        "Unknown sender"
                    }
                }",
                fontWeight = FontWeight.Medium
            )

            Spacer(
                modifier = Modifier.height(5.dp)
            )

            // ====================================================
            // RECIPIENT
            // ====================================================

            if (email.recipient.isNotBlank()) {

                Text(
                    text = "To: ${email.recipient}",
                    style = MaterialTheme.typography.bodySmall
                )

                Spacer(
                    modifier = Modifier.height(5.dp)
                )
            }

            // ====================================================
            // SUBJECT
            // ====================================================

            Text(
                text = email.subject.ifBlank {
                    "(No Subject)"
                },
                fontWeight = FontWeight.Bold
            )

            Spacer(
                modifier = Modifier.height(10.dp)
            )

            // ====================================================
            // RISK
            // ====================================================

            Text(
                text = "Risk: ${
                    email.riskLevel.ifBlank {
                        "UNKNOWN"
                    }
                }"
            )

            Spacer(
                modifier = Modifier.height(3.dp)
            )

            // ====================================================
            // RISK SCORE
            // ====================================================

            Text(
                text = "Risk Score: ${formatNumber(email.riskScore)}"
            )

            Spacer(
                modifier = Modifier.height(3.dp)
            )

            // ====================================================
            // CONFIDENCE
            // ====================================================

            Text(
                text = "Confidence: ${formatNumber(email.confidence)}%"
            )

            // ====================================================
            // SUSPICIOUS WORDS
            // ====================================================

            if (email.suspiciousWords.isNotEmpty()) {

                Spacer(
                    modifier = Modifier.height(10.dp)
                )

                Text(
                    text = "Suspicious indicators:",
                    fontWeight = FontWeight.Bold
                )

                Spacer(
                    modifier = Modifier.height(3.dp)
                )

                email.suspiciousWords
                    .take(5)
                    .forEach { word ->

                        Text(
                            text = "• $word",
                            style = MaterialTheme.typography.bodySmall
                        )
                    }
            }

            // ====================================================
            // URL COUNT
            // ====================================================

            if (email.urls.isNotEmpty()) {

                Spacer(
                    modifier = Modifier.height(8.dp)
                )

                Text(
                    text = "🔗 Links detected: ${email.urls.size}",
                    style = MaterialTheme.typography.bodySmall,
                    fontWeight = FontWeight.Medium
                )
            }

            // ====================================================
            // DATE
            // ====================================================

            if (email.date.isNotBlank()) {

                Spacer(
                    modifier = Modifier.height(8.dp)
                )

                Text(
                    text = email.date,
                    style = MaterialTheme.typography.bodySmall
                )
            }

            // ====================================================
            // MESSAGE ID
            // ====================================================

            if (email.messageId.isNotBlank()) {

                Spacer(
                    modifier = Modifier.height(6.dp)
                )

                Text(
                    text = "Message ID: ${shortenMessageId(email.messageId)}",
                    style = MaterialTheme.typography.bodySmall
                )
            }
        }
    }
}


// =================================================================
// FORMAT NUMBER
// =================================================================

private fun formatNumber(
    value: Double
): String {

    return if (value % 1.0 == 0.0) {

        value.toInt().toString()

    } else {

        "%.2f".format(value)
    }
}


// =================================================================
// SHORTEN MESSAGE ID
// =================================================================

private fun shortenMessageId(
    messageId: String
): String {

    return if (messageId.length > 30) {

        messageId.take(27) + "..."

    } else {

        messageId
    }
}