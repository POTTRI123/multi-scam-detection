package com.example.multispamdetector

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.Button
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import okhttp3.OkHttpClient
import okhttp3.Request
import org.json.JSONObject
import java.util.concurrent.TimeUnit

private val healthClient = OkHttpClient.Builder()
    .followRedirects(false)
    .readTimeout(80, TimeUnit.SECONDS)
    .callTimeout(90, TimeUnit.SECONDS)
    .build()

@Composable
fun ServerConfigScreen() {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    var input by remember { mutableStateOf(ApiService.getBaseUrl(context)) }
    var saved by remember { mutableStateOf(ApiService.getBaseUrl(context)) }
    var testing by remember { mutableStateOf(false) }
    var status by remember { mutableStateOf("") }
    val candidate = ApiService.normalizeBaseUrl(input)

    Column(
        Modifier.fillMaxSize().padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        Text("Backend server", style = MaterialTheme.typography.titleLarge)
        Text(saved.ifBlank { "No backend configured" })
        OutlinedTextField(
            value = input,
            onValueChange = { input = it },
            label = { Text("Server URL") },
            placeholder = { Text("https://api.example.com") },
            supportingText = {
                Text(if (BuildConfig.DEBUG) "HTTP is available for local development. Gmail requires HTTPS."
                    else "Use the public HTTPS address supplied with the app.")
            },
            singleLine = true,
            modifier = Modifier.fillMaxWidth()
        )
        OutlinedButton(
            enabled = candidate != null && !testing,
            onClick = {
                val base = candidate ?: return@OutlinedButton
                testing = true
                status = "Checking server… A sleeping server may take about a minute."
                scope.launch {
                    try {
                        status = testConnection(base)
                    } finally {
                        testing = false
                    }
                }
            }
        ) { Text("Test connection") }
        Button(
            enabled = candidate != null && !testing,
            onClick = {
                val base = candidate ?: return@Button
                ApiService.updateServerConfig(context, base)
                saved = base
                status = "Server address saved."
            }
        ) { Text("Save address") }
        if (status.isNotEmpty()) Text(status)
    }
}

private suspend fun testConnection(base: String): String = withContext(Dispatchers.IO) {
    try {
        val request = Request.Builder().url("$base/health").build()
        healthClient.newCall(request).execute().use { response ->
            when {
                !response.isSuccessful -> "Server returned HTTP ${response.code}."
                JSONObject(response.body?.string().orEmpty()).optBoolean("success") -> "Backend is healthy."
                else -> "The address did not return a valid backend health response."
            }
        }
    } catch (error: Exception) {
        "Could not verify the backend connection."
    }
}
