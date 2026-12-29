package com.example.multispamdetector

import android.Manifest
import android.content.pm.PackageManager
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Brush
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.ui.graphics.Color
import com.example.multispamdetector.ui.theme.moduleColors
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.lifecycle.repeatOnLifecycle
import androidx.work.WorkInfo
import androidx.work.WorkManager
import com.example.multispamdetector.automation.ScanJob
import com.example.multispamdetector.automation.ScanModule
import com.example.multispamdetector.automation.ScanScheduler
import kotlinx.coroutines.awaitCancellation
import java.text.DateFormat
import java.util.Date

private val Indigo = Color(0xFF192850)
private val Mint = Color(0xFFD9F7EE)

internal enum class ScanTone(
    val lightContainer: Color,
    val lightContent: Color,
    val darkContainer: Color,
    val darkContent: Color
) {
    TOTAL(Color(0xFFEAE7FF), Color(0xFF342368), Color(0xFF322650), Color(0xFFEAE0FF)),
    THREAT(Color(0xFFFFE2E8), Color(0xFF791A35), Color(0xFF4D2030), Color(0xFFFFD8E2)),
    SAFE(Color(0xFFDDF5E5), Color(0xFF185133), Color(0xFF1C402D), Color(0xFFC9F4D8)),
    SUSPICIOUS(Color(0xFFFFEDC9), Color(0xFF634000), Color(0xFF483513), Color(0xFFFFE2A8));

    @Composable
    fun cardColors() = if (isSystemInDarkTheme()) {
        CardDefaults.cardColors(containerColor = darkContainer, contentColor = darkContent)
    } else {
        CardDefaults.cardColors(containerColor = lightContainer, contentColor = lightContent)
    }
}

@Composable
internal fun ProtectionDashboard(onModule: (ScanModule) -> Unit, onSettings: () -> Unit) {
    val context = LocalContext.current
    val lifecycle = LocalLifecycleOwner.current.lifecycle
    val scheduler = remember(context) { ScanScheduler.get(context) }
    val counts by remember(scheduler) { scheduler.scans.counts() }.collectAsState(initial = emptyList())
    val history by remember(scheduler) { scheduler.scans.recent(100) }.collectAsState(initial = emptyList())
    val threats by remember(scheduler) { scheduler.scans.threats(10) }.collectAsState(initial = emptyList())
    val latest by remember(scheduler) { scheduler.scans.lastSuccessfulScans() }.collectAsState(initial = emptyList())
    val work by remember(context) {
        WorkManager.getInstance(context).getWorkInfosByTagFlow("automation.scan")
    }.collectAsState(initial = emptyList())
    var smsAllowed by remember { mutableStateOf(false) }
    var notificationAccess by remember { mutableStateOf(false) }
    var gmailConnected by remember { mutableStateOf<Boolean?>(null) }
    LaunchedEffect(lifecycle, context) {
        lifecycle.repeatOnLifecycle(Lifecycle.State.RESUMED) {
            smsAllowed = context.checkSelfPermission(Manifest.permission.RECEIVE_SMS) == PackageManager.PERMISSION_GRANTED
            notificationAccess = GmailScamDetector.isNotificationAccessGranted(context)
            gmailConnected = ApiService.hasGmailSession(context)
            awaitCancellation()
        }
    }
    val severityCounts = counts.associate { it.severity to it.total }
    val master = scheduler.masterEnabled()

    LazyColumn(
        Modifier.fillMaxSize(),
        contentPadding = PaddingValues(horizontal = 16.dp, vertical = 12.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        item {
            Column(
                Modifier.fillMaxWidth().background(
                    Brush.horizontalGradient(listOf(Color(0xFF24346A), Color(0xFF5F2983))),
                    RoundedCornerShape(24.dp)
                ).padding(20.dp),
                verticalArrangement = Arrangement.spacedBy(9.dp)
            ) {
                Text("Protection dashboard", style = MaterialTheme.typography.headlineSmall, color = Color.White)
                val protectionStatus = when {
                    !master -> "Automatic scans are paused"
                    ScanModule.entries.none(scheduler::isEnabled) -> "Choose a protection module to begin"
                    else -> "Automatic protection is on"
                }
                Text(protectionStatus, color = Color.White, style = MaterialTheme.typography.titleMedium)
                val background = when {
                    work.any { it.state == WorkInfo.State.RUNNING } -> "Running"
                    work.any { it.state == WorkInfo.State.ENQUEUED || it.state == WorkInfo.State.BLOCKED } -> "Scheduled"
                    else -> "Idle"
                }
                Text(
                    "Background work: $background\nLast scan: ${formatScanTime(latest.maxOfOrNull { it.scannedAt })}",
                    color = Color(0xFFF0E8FD), style = MaterialTheme.typography.bodyMedium
                )
                Button(
                    onClick = onSettings,
                    colors = ButtonDefaults.buttonColors(containerColor = Mint, contentColor = Indigo)
                ) { Text(if (master) "Manage protection" else "Set up automatic protection") }
            }
        }
        item {
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                ScanMetric("Scans", counts.sumOf { it.total }, ScanTone.TOTAL, Modifier.weight(1f))
                ScanMetric("Threats", severityCounts[3] ?: 0, ScanTone.THREAT, Modifier.weight(1f))
            }
        }
        item {
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                ScanMetric("Safe", severityCounts[1] ?: 0, ScanTone.SAFE, Modifier.weight(1f))
                ScanMetric("Suspicious", severityCounts[2] ?: 0, ScanTone.SUSPICIOUS, Modifier.weight(1f))
            }
        }
        item { Text("Protection modules", style = MaterialTheme.typography.titleLarge) }
        items(ScanModule.entries) { module ->
            val enabled = scheduler.isEnabled(module)
            val status = when {
                !enabled -> "Automatic scans off"
                module == ScanModule.SMS && !smsAllowed -> "Needs SMS permission"
                module == ScanModule.GMAIL && gmailConnected == false -> "Connect your Google account"
                module == ScanModule.GMAIL && gmailConnected == null -> "Checking Google connection"
                module == ScanModule.WEBSITE && WebsiteAccessibilityService.isRunning -> "Browser monitoring active"
                module == ScanModule.WEBSITE -> "Open Website to manage browser access"
                module == ScanModule.PAYMENT && !smsAllowed && !notificationAccess -> "Needs SMS or phone notification access"
                module == ScanModule.GMAIL -> "Inbox scans scheduled"
                else -> "Automatic scans enabled"
            }
            val title = when (module) {
                ScanModule.SMS -> "SMS messages"
                ScanModule.GMAIL -> "Gmail and email"
                ScanModule.WEBSITE -> "Websites and links"
                ScanModule.PAYMENT -> "Payments and UPI"
            }
            val palette = checkNotNull(moduleColors(module.name))
            Card(
                onClick = { onModule(module) },
                modifier = Modifier.fillMaxWidth(),
                colors = CardDefaults.cardColors(containerColor = palette.container, contentColor = palette.onContainer)
            ) {
                Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                    Text(title, style = MaterialTheme.typography.titleMedium)
                    Text(status, style = MaterialTheme.typography.bodyMedium)
                    Text(
                        "Last scan: ${formatScanTime(latest.firstOrNull { it.module == module.name }?.scannedAt)}",
                        style = MaterialTheme.typography.bodySmall
                    )
                }
            }
        }
        item {
            Text("Recent threats", style = MaterialTheme.typography.titleLarge)
            if (threats.isEmpty()) Text("No threats recorded.")
        }
        items(threats, key = { "threat-${it.id}" }) { ScanHistoryCard(it) }
        item {
            Text("Scan history", style = MaterialTheme.typography.titleLarge)
            if (history.isEmpty()) Text("Run a check from any module to start your history.")
        }
        items(history, key = { it.id }) { ScanHistoryCard(it) }
    }
}

@Composable
private fun ScanMetric(label: String, count: Int, tone: ScanTone, modifier: Modifier) {
    Card(modifier, colors = tone.cardColors()) {
        Column(Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(2.dp)) {
            Text(count.toString(), style = MaterialTheme.typography.headlineSmall)
            Text(label, style = MaterialTheme.typography.labelLarge)
        }
    }
}

@Composable
private fun ScanHistoryCard(job: ScanJob) {
    Card(Modifier.fillMaxWidth(), colors = scanTone(job.classification).cardColors()) {
        Column(Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(3.dp)) {
            Text("${job.module} · ${(job.classification ?: job.state).replace('_', ' ')}",
                style = MaterialTheme.typography.titleSmall)
            Text("${formatScanTime(job.updatedAt)}${job.riskScore?.let { " · Risk ${it.coerceIn(0.0, 100.0).toInt()}/100" }.orEmpty()}")
            job.senderLabel?.let { Text(it) }
            job.sourceLabel?.let { source ->
                val label = when (job.module) {
                    ScanModule.WEBSITE.name -> "Website"
                    ScanModule.GMAIL.name -> "Email"
                    ScanModule.PAYMENT.name -> "Payment app"
                    else -> "SMS preview"
                }
                Text("$label: $source")
            }
            job.reasonSummary?.let { Text(it) }
            when (job.alertStatus) {
                "POSTED" -> Text("Notification posted")
                "SUPPRESSED" -> Text("Notification suppressed")
            }
        }
    }
}

internal fun scanTone(verdict: String?): ScanTone = when (verdict) {
    "SCAM", "HIGH_RISK", "PHISHING" -> ScanTone.THREAT
    "SUSPICIOUS" -> ScanTone.SUSPICIOUS
    "SAFE", "NOT SCAM", "NOT_SCAM" -> ScanTone.SAFE
    else -> ScanTone.TOTAL
}

private fun formatScanTime(timestamp: Long?): String =
    timestamp?.let { DateFormat.getDateTimeInstance().format(Date(it)) } ?: "No scan yet"

