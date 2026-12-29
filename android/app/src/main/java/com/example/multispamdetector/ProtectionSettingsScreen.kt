package com.example.multispamdetector

import android.Manifest
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import androidx.core.content.ContextCompat
import com.example.multispamdetector.automation.ModuleScans
import com.example.multispamdetector.automation.ScanModule
import com.example.multispamdetector.automation.ScanScheduler
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.launch
import java.text.DateFormat
import java.util.Date

@Composable
internal fun ProtectionSettingsScreen() {
    val context = LocalContext.current
    val scheduler = remember(context) { ScanScheduler.get(context) }
    val scope = rememberCoroutineScope()
    val lastScans by remember(scheduler) { scheduler.scans.lastSuccessfulScans() }.collectAsState(initial = emptyList())
    var server by remember { mutableStateOf(false) }
    var busy by remember { mutableStateOf(false) }
    var status by remember { mutableStateOf("") }
    var master by remember { mutableStateOf(scheduler.masterEnabled()) }
    var modules by remember { mutableStateOf(ScanModule.entries.associateWith(scheduler::moduleEnabled)) }
    var smsPreview by remember { mutableStateOf(scheduler.smsPreviewsEnabled()) }
    var alerts by remember { mutableStateOf(scheduler.notificationsEnabled()) }
    var interval by remember { mutableLongStateOf(scheduler.gmailInterval()) }
    var gmailConnected by remember { mutableStateOf(false) }
    val smsPermission = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) { allowed ->
        if (!allowed) status = "Incoming SMS scanning needs Android SMS permission."
    }
    val notificationsPermission = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) { allowed ->
        if (!allowed) status = "Android notification permission is off. Scans can still run."
    }

    fun update(operation: suspend () -> Unit) {
        busy = true
        status = ""
        scope.launch {
            try {
                operation()
            } catch (cancelled: CancellationException) {
                throw cancelled
            } catch (error: Exception) {
                android.util.Log.e("ProtectionSettings", "Settings update failed", error)
                status = "Could not finish updating protection settings."
            } finally {
                master = scheduler.masterEnabled()
                modules = ScanModule.entries.associateWith(scheduler::moduleEnabled)
                alerts = scheduler.notificationsEnabled()
                smsPreview = scheduler.smsPreviewsEnabled()
                interval = scheduler.gmailInterval()
                busy = false
            }
        }
    }

    LaunchedEffect(server) {
        if (!server) gmailConnected = ApiService.hasGmailSession(context)
    }

    if (server) {
        Column(Modifier.fillMaxSize()) {
            OutlinedButton(onClick = { server = false }, modifier = Modifier.padding(start = 16.dp)) {
                Text("Back to protection settings")
            }
            ServerConfigScreen()
        }
        return
    }

    Column(
        Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        Text("Protection settings", style = MaterialTheme.typography.titleLarge)
        ProtectionSwitch("Automatic protection", if (master) "Enabled modules can run." else
            "Automatic scans are paused. You can still run manual checks.", master, !busy) { enabled ->
            update {
                scheduler.setMasterEnabled(enabled)
                if (!enabled) context.stopService(Intent(context, ScamVpnService::class.java))
            }
        }

        val automaticModules = ScanModule.entries
        for (module in automaticModules) {
            val last = lastScans.firstOrNull { it.module == module.name }?.scannedAt
            val timestamp = last?.let { DateFormat.getDateTimeInstance().format(Date(it)) } ?: "No successful scan yet"
            val title = when (module) {
                ScanModule.SMS -> "Incoming SMS"
                ScanModule.GMAIL -> "Gmail and email"
                ScanModule.WEBSITE -> "Browser protection"
                ScanModule.PAYMENT -> "Payment and UPI"
            }
            val detail = when (module) {
                ScanModule.SMS -> "Checks incoming SMS on this device. Automatic SMS checks do not send message text to the server."
                ScanModule.GMAIL -> if (BuildConfig.DEBUG) "Checks a connected inbox. Android notification access also enables local email notification checks." else "Checks a connected inbox."
                ScanModule.WEBSITE -> "Uses browser access you previously granted. Shared links can still be checked manually."
                ScanModule.PAYMENT -> "Checks payment-related SMS and supported payment alerts if Android notification access was granted."
            }
            ProtectionSwitch(title, "$detail\nLast scan: $timestamp", modules[module] == true, !busy) { enabled ->
                update {
                    if (!enabled && module == ScanModule.WEBSITE) {
                        context.stopService(Intent(context, ScamVpnService::class.java))
                    }
                    scheduler.setModuleEnabled(module, enabled)
                    if (enabled && module in setOf(ScanModule.SMS, ScanModule.PAYMENT) &&
                        ContextCompat.checkSelfPermission(context, Manifest.permission.RECEIVE_SMS) != PackageManager.PERMISSION_GRANTED
                    ) {
                        smsPermission.launch(Manifest.permission.RECEIVE_SMS)
                    }
                }
            }
        }

        if ((modules[ScanModule.SMS] == true || modules[ScanModule.PAYMENT] == true) &&
            ContextCompat.checkSelfPermission(context, Manifest.permission.RECEIVE_SMS) != PackageManager.PERMISSION_GRANTED
        ) {
            OutlinedButton(onClick = { smsPermission.launch(Manifest.permission.RECEIVE_SMS) }) {
                Text("Allow incoming SMS access")
            }
        }

        ProtectionSwitch("Scan notifications", "Every incoming SMS scan and high-risk findings from other modules.", alerts, !busy) { enabled ->
            update {
                scheduler.setNotificationsEnabled(enabled)
                if (enabled && Build.VERSION.SDK_INT >= 33 &&
                    ContextCompat.checkSelfPermission(context, Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED
                ) {
                    notificationsPermission.launch(Manifest.permission.POST_NOTIFICATIONS)
                }
            }
        }
        if (alerts && Build.VERSION.SDK_INT >= 33 &&
            ContextCompat.checkSelfPermission(context, Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED
        ) {
            OutlinedButton(onClick = { notificationsPermission.launch(Manifest.permission.POST_NOTIFICATIONS) }) {
                Text("Allow notifications")
            }
        }

        ProtectionSwitch(
            "SMS previews in history",
            "Save a short, redacted preview on this device. Turning this off clears saved previews.",
            smsPreview, !busy
        ) { enabled -> update { ModuleScans.setSmsPreviews(context, enabled) } }

        Text("Gmail background interval", style = MaterialTheme.typography.titleMedium)
        Row(horizontalArrangement = Arrangement.spacedBy(4.dp)) {
            ScanScheduler.GMAIL_INTERVALS.forEach { minutes ->
                OutlinedButton(enabled = !busy && minutes != interval, onClick = { update { scheduler.setGmailInterval(minutes) } }) {
                    Text("${minutes}m")
                }
            }
        }
        Text("Selected: $interval minutes. Android can delay scheduled work.")
        OutlinedButton(enabled = gmailConnected && !busy, onClick = {
            update {
                scheduler.setGmailPolling(false)
                val error = ApiService.disconnectGmail(context)
                gmailConnected = ApiService.hasGmailSession(context)
                status = error ?: "Gmail disconnected and Google access revoked."
            }
        }) { Text("Disconnect Gmail") }

        OutlinedButton(enabled = !busy, onClick = { server = true }) { Text("Backend address and connection test") }
        if (status.isNotBlank()) Text(status)
    }
}

@Composable
private fun ProtectionSwitch(
    label: String, detail: String, checked: Boolean, enabled: Boolean, onChange: (Boolean) -> Unit
) {
    Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
        Column(Modifier.weight(1f).padding(end = 8.dp)) {
            Text(label, style = MaterialTheme.typography.titleMedium)
            Text(detail, style = MaterialTheme.typography.bodySmall)
        }
        Switch(checked = checked, onCheckedChange = onChange, enabled = enabled)
    }
}
