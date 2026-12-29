package com.example.multispamdetector

import android.Manifest
import android.app.Activity
import android.app.NotificationChannel
import android.app.NotificationManager
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.graphics.Color
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.util.Log
import android.widget.Toast

import androidx.activity.ComponentActivity
import androidx.activity.compose.BackHandler
import androidx.activity.compose.setContent
import androidx.activity.result.ActivityResultLauncher
import androidx.activity.result.IntentSenderRequest
import androidx.activity.result.contract.ActivityResultContracts

import androidx.compose.foundation.Image
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.foundation.shape.RoundedCornerShape

import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.Dashboard
import androidx.compose.material.icons.outlined.Sms
import androidx.compose.material.icons.outlined.Mail
import androidx.compose.material.icons.outlined.Language
import androidx.compose.material.icons.outlined.Payments
import androidx.compose.material.icons.outlined.Settings
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.NavigationBarItemDefaults
import com.example.multispamdetector.ui.theme.moduleColors
import androidx.compose.material3.Surface
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text

import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.runtime.saveable.rememberSaveable

import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp

import androidx.core.app.NotificationCompat
import androidx.core.content.ContextCompat

import androidx.lifecycle.lifecycleScope
import com.example.multispamdetector.automation.ModuleScans
import com.example.multispamdetector.automation.ScanModule
import com.example.multispamdetector.automation.ScanScheduler

import com.example.multispamdetector.gmail.GmailAuth
import com.example.multispamdetector.ui.theme.MultispamdetectorTheme

import kotlinx.coroutines.launch
import com.example.multispamdetector.R


// ============================================================================
// MAIN ACTIVITY
// ============================================================================

class MainActivity : ComponentActivity() {

    companion object {

        private const val TAG = "MainActivity"

        private const val VPN_REQUEST_CODE = 1001
    }

    // =========================================================================
    // GMAIL AUTHORIZATION
    // =========================================================================

    private lateinit var gmailAuthorizationLauncher:
            ActivityResultLauncher<IntentSenderRequest>

    private lateinit var gmailAuth: GmailAuth

    private var gmailAuthorizedCallback:
            (() -> Unit)? = null

    // =========================================================================
    // SMS / NOTIFICATION PERMISSION
    // =========================================================================

    // =========================================================================
    // DYNAMIC SMS RECEIVER
    // =========================================================================


    // =========================================================================
    // ON CREATE
    // =========================================================================

    override fun onCreate(
        savedInstanceState: Bundle?
    ) {

        super.onCreate(savedInstanceState)

        Log.d(
            TAG,
            "========================================"
        )

        Log.d(
            TAG,
            "MULTI SCAM DETECTOR STARTING"
        )

        Log.d(
            TAG,
            "========================================"
        )

        // ---------------------------------------------------------------------
        // Gmail authorization launcher
        // ---------------------------------------------------------------------

        registerGmailAuthorizationLauncher()

        // ---------------------------------------------------------------------
        // Gmail auth object
        // ---------------------------------------------------------------------

        gmailAuth = GmailAuth(

            context = this,

            launcher = gmailAuthorizationLauncher,

            onAuthorizationCode = { serverAuthCode ->

                Log.d(
                    TAG,
                    "Gmail server authorization code received"
                )

                // Never print the actual authorization code.
                sendGmailAuthorizationToBackend(
                    serverAuthCode
                )
            },

            onAlreadyAuthorized = {

                Log.d(
                    TAG,
                    "Google reports Gmail is already authorized"
                )

                Toast.makeText(
                    this,
                    "Google authorization already exists. Checking backend...",
                    Toast.LENGTH_LONG
                ).show()

                checkGmailBackendConnection()
            }
        )

        // ---------------------------------------------------------------------
        // Notification channels
        // ---------------------------------------------------------------------

        createAllAppNotificationChannels()

        // ---------------------------------------------------------------------
        // Permissions
        // ---------------------------------------------------------------------


        // ---------------------------------------------------------------------
        // Shared URL
        // ---------------------------------------------------------------------

        val sharedUrl = getSharedUrl()

        // ---------------------------------------------------------------------
        // Compose UI
        // ---------------------------------------------------------------------

        setContent {

            MultiScamDetectorApp(

                sharedUrl = sharedUrl,

                onConnectGmail = {
                    connectGmail()
                },

                setGmailCallback = { callback ->
                    gmailAuthorizedCallback = callback
                }
            )
        }
    }

    // =========================================================================
    // SMS RECEIVER
    // =========================================================================

    override fun onStart() {

        super.onStart()
        val scheduler = ScanScheduler.get(applicationContext)
        if (scheduler.isEnabled(ScanModule.PAYMENT) ||
            (BuildConfig.DEBUG && scheduler.isEnabled(ScanModule.GMAIL))
        ) {
            GmailNotificationListener.reconnectIfGranted(this)
        }
        lifecycleScope.launch {
            try {
                ScanScheduler.get(applicationContext).reconcile()
            } catch (cancelled: kotlinx.coroutines.CancellationException) {
                throw cancelled
            } catch (error: Exception) {
                Log.e(TAG, "Could not restore scan scheduling", error)
            }
        }

    }

    private fun createAllAppNotificationChannels() {

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {

            val nm =
                getSystemService(
                    Context.NOTIFICATION_SERVICE
                ) as NotificationManager

            // -----------------------------------------------------------------
            // SMS SCAM
            // -----------------------------------------------------------------

            val smsScamChannel =
                NotificationChannel(
                    "scam_sms_critical",
                    "🚨 Scam SMS Alerts",
                    NotificationManager.IMPORTANCE_HIGH
                ).apply {

                    description =
                        "Real-time critical SMS scam alerts"

                    enableVibration(true)

                    vibrationPattern =
                        longArrayOf(
                            0,
                            500,
                            200,
                            500
                        )

                    enableLights(true)

                    lightColor =
                        Color.RED

                    lockscreenVisibility =
                        android.app.Notification
                            .VISIBILITY_PUBLIC
                }

            nm.createNotificationChannel(
                smsScamChannel
            )

            // -----------------------------------------------------------------
            // SMS SAFE
            // -----------------------------------------------------------------

            val smsSafeChannel =
                NotificationChannel(
                    "scam_sms_safe",
                    "✅ Safe SMS Verified",
                    NotificationManager.IMPORTANCE_HIGH
                ).apply {

                    description =
                        "Verified safe SMS confirmations"

                    enableVibration(true)

                    lightColor =
                        Color.GREEN
                }

            nm.createNotificationChannel(
                smsSafeChannel
            )

            // -----------------------------------------------------------------
            // PAYMENT SCAM
            // -----------------------------------------------------------------

            val paymentScamChannel =
                NotificationChannel(
                    "payment_scam_alert",
                    "🚨 Payment Scam Alerts",
                    NotificationManager.IMPORTANCE_HIGH
                ).apply {

                    description =
                        "Critical payment and UPI scam warnings"

                    enableVibration(true)

                    lightColor =
                        Color.RED
                }

            nm.createNotificationChannel(
                paymentScamChannel
            )

            // -----------------------------------------------------------------
            // COLLECT REQUEST
            // -----------------------------------------------------------------

            val collectChannel =
                NotificationChannel(
                    "collect_request_alert",
                    "⚠️ Collect Request Warnings",
                    NotificationManager.IMPORTANCE_HIGH
                ).apply {

                    description =
                        "Incoming UPI collect request cautions"

                    enableVibration(true)

                    lightColor =
                        Color.parseColor("#FF8C00")
                }

            nm.createNotificationChannel(
                collectChannel
            )

            // -----------------------------------------------------------------
            // WEBSITE
            // -----------------------------------------------------------------

            val websiteChannel =
                NotificationChannel(
                    "website_detection",
                    "🌐 Website Detection Alerts",
                    NotificationManager.IMPORTANCE_HIGH
                ).apply {

                    description =
                        "Real-time website phishing alerts"

                    enableVibration(true)

                    lightColor =
                        Color.RED
                }

            nm.createNotificationChannel(
                websiteChannel
            )

            // -----------------------------------------------------------------
            // GMAIL
            // -----------------------------------------------------------------

            val gmailChannel =
                NotificationChannel(
                    "gmail_scam_alerts",
                    "📧 Gmail Scam Detection",
                    NotificationManager.IMPORTANCE_HIGH
                ).apply {

                    description =
                        "SCAM, SUSPICIOUS and NOT SCAM Gmail alerts"

                    enableVibration(true)

                    vibrationPattern =
                        longArrayOf(
                            0,
                            400,
                            200,
                            400
                        )

                    enableLights(true)

                    lightColor =
                        Color.RED

                    lockscreenVisibility =
                        android.app.Notification
                            .VISIBILITY_PUBLIC
                }

            nm.createNotificationChannel(
                gmailChannel
            )
        }
    }

    // =========================================================================
    // GMAIL AUTHORIZATION LAUNCHER
    // =========================================================================

    private fun registerGmailAuthorizationLauncher() {

        gmailAuthorizationLauncher =
            registerForActivityResult(
                ActivityResultContracts.StartIntentSenderForResult()
            ) { result ->

                Log.d(
                    TAG,
                    "========================================"
                )

                Log.d(
                    TAG,
                    "GOOGLE AUTHORIZATION ACTIVITY RESULT"
                )

                Log.d(
                    TAG,
                    "Result code = ${result.resultCode}"
                )

                Log.d(
                    TAG,
                    "Returned intent = ${result.data != null}"
                )

                Log.d(
                    TAG,
                    "========================================"
                )

                if (result.data != null) {

                    try {

                        gmailAuth.handleAuthorizationResult(
                            result.data
                        )

                    } catch (e: Exception) {

                        Log.e(
                            TAG,
                            "Error handling Google authorization result",
                            e
                        )

                        Toast.makeText(
                            this,
                            "Gmail authorization result error: ${e.message}",
                            Toast.LENGTH_LONG
                        ).show()
                    }

                } else {

                    Log.e(
                        TAG,
                        "Google returned NULL Intent"
                    )

                    if (
                        result.resultCode ==
                        Activity.RESULT_CANCELED
                    ) {

                        Toast.makeText(
                            this,
                            "Google Gmail authorization was cancelled",
                            Toast.LENGTH_LONG
                        ).show()

                    } else {

                        Toast.makeText(
                            this,
                            "Google authorization failed. Result code: ${result.resultCode}",
                            Toast.LENGTH_LONG
                        ).show()
                    }
                }
            }
    }

    // =========================================================================
    // CONNECT GMAIL
    // =========================================================================

    private var checkingGmailBackend = false

    private fun connectGmail() {
        if (checkingGmailBackend) return
        checkingGmailBackend = true
        lifecycleScope.launch {
            try {
                val error = ApiService.gmailReadinessError(this@MainActivity)
                if (error == null) {
                    gmailAuth.connect()
                } else {
                    Toast.makeText(this@MainActivity, error, Toast.LENGTH_LONG).show()
                }
            } catch (cancelled: kotlinx.coroutines.CancellationException) {
                throw cancelled
            } catch (error: Exception) {
                Log.e(TAG, "Unable to start Gmail authorization", error)
                Toast.makeText(this@MainActivity, "Unable to open Google authorization.", Toast.LENGTH_LONG).show()
            } finally {
                checkingGmailBackend = false
            }
        }
    }

    private fun sendGmailAuthorizationToBackend(serverAuthCode: String) {
        lifecycleScope.launch {
            val error = ApiService.authorizeGmail(serverAuthCode, this@MainActivity)
            if (error == null) gmailAuthorizedCallback?.invoke()
            Toast.makeText(this@MainActivity, error ?: "Gmail connected successfully.", Toast.LENGTH_LONG).show()
        }
    }

    private fun checkGmailBackendConnection() {

        lifecycleScope.launch {

            try {

                val response =
                    ApiService.getAutomaticGmailResults(this@MainActivity)

                if (response.success) {

                    Log.d(
                        TAG,
                        "Gmail backend is connected"
                    )

                    gmailAuthorizedCallback?.invoke()

                    Toast.makeText(
                        this@MainActivity,
                        "Gmail is connected",
                        Toast.LENGTH_SHORT
                    ).show()

                } else {

                    Toast.makeText(
                        this@MainActivity,
                        "Please connect Gmail again",
                        Toast.LENGTH_SHORT
                    ).show()
                }

            } catch (e: Exception) {

                Log.e(
                    TAG,
                    "Gmail backend connection check failed",
                    e
                )

                Toast.makeText(
                    this@MainActivity,
                    "Please connect Gmail again",
                    Toast.LENGTH_SHORT
                ).show()
            }
        }
    }

    // =========================================================================
    // REQUEST PERMISSIONS
    // =========================================================================

    // =========================================================================
    // SHARED URL
    // =========================================================================

    private fun getSharedUrl(): String? {

        val currentIntent = intent

        if (
            currentIntent.action !=
            Intent.ACTION_SEND
        ) {
            return null
        }

        if (
            currentIntent.type !=
            "text/plain"
        ) {
            return null
        }

        return currentIntent.getStringExtra(
            Intent.EXTRA_TEXT
        )
    }

    // =========================================================================
    // WEBSITE PROTECTION
    // =========================================================================

    fun startWebsiteProtection() {
        if (!com.example.multispamdetector.automation.ScanScheduler.get(this)
                .isEnabled(ScanModule.WEBSITE)) {
            Toast.makeText(this, "Enable website protection in Settings first.", Toast.LENGTH_SHORT).show()
            return
        }

        val vpnIntent =
            VpnService.prepare(this)

        if (vpnIntent != null) {

            startActivityForResult(
                vpnIntent,
                VPN_REQUEST_CODE
            )

        } else {

            startVpnService()
        }
    }

    private fun startVpnService() {
        if (!ScanScheduler.get(this).isEnabled(ScanModule.WEBSITE)) return

        val serviceIntent =
            Intent(
                this,
                ScamVpnService::class.java
            )

        startService(
            serviceIntent
        )

        Toast.makeText(
            this,
            "Website Protection Started",
            Toast.LENGTH_SHORT
        ).show()
    }

    // =========================================================================
    // VPN RESULT
    // =========================================================================

    @Deprecated("Deprecated in Java")
    override fun onActivityResult(
        requestCode: Int,
        resultCode: Int,
        data: Intent?
    ) {

        super.onActivityResult(
            requestCode,
            resultCode,
            data
        )

        if (
            requestCode ==
            VPN_REQUEST_CODE &&
            resultCode ==
            RESULT_OK
        ) {

            startVpnService()

        } else if (
            requestCode ==
            VPN_REQUEST_CODE
        ) {

            Toast.makeText(
                this,
                "VPN permission was not granted",
                Toast.LENGTH_SHORT
            ).show()
        }
    }
}


// ============================================================================
// MAIN APP
// ============================================================================

@Composable
fun MultiScamDetectorApp(
    sharedUrl: String?,
    onConnectGmail: () -> Unit,
    setGmailCallback: (() -> Unit) -> Unit
) {
    var currentScreen by rememberSaveable(sharedUrl) {
        mutableStateOf(if (sharedUrl.isNullOrBlank()) "DASHBOARD" else "WEBSITE")
    }

    BackHandler(enabled = currentScreen != "DASHBOARD") {
        currentScreen = "DASHBOARD"
    }

    MultispamdetectorTheme {
        val activeColors = moduleColors(currentScreen)
        val baseScheme = MaterialTheme.colorScheme
        val screenScheme = activeColors?.let {
            baseScheme.copy(
                primary = it.accent, onPrimary = it.onAccent,
                primaryContainer = it.container, onPrimaryContainer = it.onContainer,
                surfaceTint = it.accent
            )
        } ?: baseScheme
        Scaffold(
            topBar = {
                Surface(
                    color = activeColors?.container ?: baseScheme.surface,
                    contentColor = activeColors?.onContainer ?: baseScheme.onSurface,
                    tonalElevation = 1.dp
                ) {
                    Row(
                        Modifier.fillMaxWidth().statusBarsPadding().padding(horizontal = 16.dp, vertical = 8.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(12.dp)
                    ) {
                        Image(
                            painter = androidx.compose.ui.res.painterResource(id = R.drawable.ic_app_logo),
                            contentDescription = null,
                            modifier = Modifier.size(40.dp).clip(RoundedCornerShape(12.dp))
                        )
                        Text(
                            "Multi Scam Detector",
                            modifier = Modifier.weight(1f),
                            style = MaterialTheme.typography.titleLarge,
                            fontWeight = FontWeight.SemiBold
                        )
                        IconButton(onClick = {
                            currentScreen = if (currentScreen == "CONFIG") "DASHBOARD" else "CONFIG"
                        }) {
                            Icon(Icons.Outlined.Settings, contentDescription = "Protection settings")
                        }
                    }
                }
            },
            bottomBar = {
                NavigationBar {
                    listOf(
                        Triple("DASHBOARD", "Home", Icons.Outlined.Dashboard),
                        Triple("SMS", "SMS", Icons.Outlined.Sms),
                        Triple("GMAIL", "Email", Icons.Outlined.Mail),
                        Triple("WEBSITE", "Links", Icons.Outlined.Language),
                        Triple("PAYMENT", "UPI", Icons.Outlined.Payments)
                    ).forEach { (route, label, icon) ->
                        val palette = moduleColors(route)
                        NavigationBarItem(
                            colors = NavigationBarItemDefaults.colors(
                                selectedIconColor = palette?.onContainer ?: baseScheme.onSecondaryContainer,
                                selectedTextColor = palette?.accent ?: baseScheme.onSurface,
                                indicatorColor = palette?.container ?: baseScheme.secondaryContainer
                            ),
                            selected = currentScreen == route,
                            onClick = { currentScreen = route },
                            icon = { Icon(icon, contentDescription = null) },
                            label = { Text(label) }
                        )
                    }
                }
            }
        ) { insets ->
            Box(Modifier.fillMaxSize().padding(insets)) {
                MaterialTheme(colorScheme = screenScheme) {
                    when (currentScreen) {
                    "DASHBOARD" -> ProtectionDashboard(
                        onModule = { currentScreen = it.name },
                        onSettings = { currentScreen = "CONFIG" }
                    )
                    "SMS" -> SmsScreen()
                    "WEBSITE" -> WebsiteScreen(sharedUrl = sharedUrl)
                    "GMAIL" -> GmailScreen(onConnectGmail = onConnectGmail, setGmailCallback = setGmailCallback)
                    "PAYMENT" -> PaymentScreen()
                    "CONFIG" -> ProtectionSettingsScreen()
                    }
                }
            }
        }
    }
}

@Composable
fun SmsScreen() {

    val context =
        LocalContext.current

    var message by remember {
        mutableStateOf("")
    }

    var result by remember {
        mutableStateOf<Any?>(null)
    }

    var loading by remember {
        mutableStateOf(false)
    }

    var sendSmsToBackend by remember { mutableStateOf(false) }
    val scope =
        rememberCoroutineScope()

    var hasSmsPermission by remember {

        mutableStateOf(
            ContextCompat.checkSelfPermission(
                context,
                Manifest.permission.RECEIVE_SMS
            ) == PackageManager.PERMISSION_GRANTED
        )
    }

    var hasNotifPermission by remember {

        mutableStateOf(
            if (
                Build.VERSION.SDK_INT >=
                Build.VERSION_CODES.TIRAMISU
            ) {

                ContextCompat.checkSelfPermission(
                    context,
                    Manifest.permission.POST_NOTIFICATIONS
                ) ==
                        PackageManager.PERMISSION_GRANTED

            } else {

                true
            }
        )
    }

    DisposableEffect(Unit) {

        val handler =
            android.os.Handler(
                android.os.Looper.getMainLooper()
            )

        val runnable =
            object : Runnable {

                override fun run() {

                    hasSmsPermission =
                        ContextCompat.checkSelfPermission(
                            context,
                            Manifest.permission.RECEIVE_SMS
                        ) ==
                                PackageManager.PERMISSION_GRANTED

                    hasNotifPermission =
                        if (
                            Build.VERSION.SDK_INT >=
                            Build.VERSION_CODES.TIRAMISU
                        ) {

                            ContextCompat.checkSelfPermission(
                                context,
                                Manifest.permission.POST_NOTIFICATIONS
                            ) ==
                                    PackageManager.PERMISSION_GRANTED

                        } else {

                            true
                        }

                    handler.postDelayed(
                        this,
                        2000
                    )
                }
            }

        handler.post(runnable)

        onDispose {
            handler.removeCallbacks(runnable)
        }
    }

    Column(
        modifier =
            Modifier
                .fillMaxSize()
                .padding(16.dp)
                .verticalScroll(
                    rememberScrollState()
                )
    ) {

        Text(
            text =
                "💬 SMS Scam Detection",
            style =
                MaterialTheme
                    .typography
                    .titleLarge
        )

        Spacer(
            modifier =
                Modifier.height(6.dp)
        )

        Text(
            text =
                "Real-time automatic background detection for incoming text messages."
        )

        Spacer(
            modifier =
                Modifier.height(14.dp)
        )

        run {
            Card(
                modifier =
                    Modifier.fillMaxWidth()
            ) {

                Column(
                    modifier =
                        Modifier.padding(16.dp)
                ) {

                    Text(
                        text =
                            "🛡️ Automatic Real-Time SMS Protection",
                        fontWeight =
                            FontWeight.Bold
                    )

                    Spacer(
                        modifier =
                            Modifier.height(8.dp)
                    )

                    Text(
                        text =
                            "Automatically detects scam SMS messages, phishing URLs, fake electricity bills and bank fraud."
                    )

                    Spacer(
                        modifier =
                            Modifier.height(12.dp)
                    )

                    val isAutoActive =
                        hasSmsPermission &&
                                hasNotifPermission

                    Text(
                        text =
                            if (isAutoActive) {
                                "✅ Auto SMS Detection: ACTIVE"
                            } else {
                                "⚠️ Permissions Required"
                            },
                        fontWeight =
                            FontWeight.Bold
                    )

                    Spacer(
                        modifier =
                            Modifier.height(10.dp)
                    )

                    if (!isAutoActive) {

                        Button(
                            onClick = {

                                try {

                                    val intent =
                                        Intent(
                                            android.provider.Settings
                                                .ACTION_APPLICATION_DETAILS_SETTINGS
                                        ).apply {

                                            data =
                                                android.net.Uri
                                                    .fromParts(
                                                        "package",
                                                        context.packageName,
                                                        null
                                                    )
                                        }

                                    context.startActivity(intent)

                                } catch (e: Exception) {

                                    Toast.makeText(
                                        context,
                                        "Open App Settings to grant permissions",
                                        Toast.LENGTH_LONG
                                    ).show()
                                }
                            },
                            modifier =
                                Modifier.fillMaxWidth()
                        ) {

                            Text(
                                "Grant SMS & Notification Permissions"
                            )
                        }

                        Spacer(
                            modifier =
                                Modifier.height(6.dp)
                        )
                    }

                    OutlinedButton(
                        onClick = {

                            SmsReceiver
                                .showTestSmsScamNotification(
                                    context
                                )

                            Toast.makeText(
                                context,
                                "Sample SCAM SMS alert posted!",
                                Toast.LENGTH_LONG
                            ).show()
                        },
                        modifier =
                            Modifier.fillMaxWidth()
                    ) {

                        Text(
                            "🧪 Test Auto SCAM SMS Alert"
                        )
                    }

                    Spacer(
                        modifier =
                            Modifier.height(6.dp)
                    )

                    OutlinedButton(
                        onClick = {

                            SmsReceiver
                                .showTestSmsSafeNotification(
                                    context
                                )

                            Toast.makeText(
                                context,
                                "Sample SAFE SMS alert posted!",
                                Toast.LENGTH_LONG
                            ).show()
                        },
                        modifier =
                            Modifier.fillMaxWidth()
                    ) {

                        Text(
                            "🧪 Test Auto SAFE SMS Alert"
                        )
                    }
                }
            }

            Spacer(
                modifier =
                    Modifier.height(20.dp)
            )

        }

        Text(
            text =
                "Manual SMS Check",
            fontWeight =
                FontWeight.Bold
        )

        Spacer(
            modifier =
                Modifier.height(8.dp)
        )

        OutlinedTextField(
            value =
                message,
            onValueChange = {
                message = it
            },
            label = {
                Text(
                    "Enter SMS text to analyze"
                )
            },
            modifier =
                Modifier.fillMaxWidth(),
            minLines = 4
        )

        Spacer(
            modifier =
                Modifier.height(12.dp)
        )

        if (ApiService.getBaseUrl(context).startsWith("https://")) {
            Row {
                androidx.compose.material3.Checkbox(
                    checked = sendSmsToBackend,
                    onCheckedChange = { sendSmsToBackend = it },
                    enabled = !loading
                )
                Text("Send this SMS to the backend for analysis")
            }
        }

        Button(
            onClick = {

                if (message.isBlank()) {
                    return@Button
                }

                loading = true
                result = null

                val cloudConsent = sendSmsToBackend
                sendSmsToBackend = false
                scope.launch {

                    try {

                        result = ModuleScans.sms(context, message, sendToBackend = cloudConsent)
                    } catch (cancelled: kotlinx.coroutines.CancellationException) {
                        throw cancelled
                    } catch (error: Exception) {
                        Log.e("SmsScreen", "Unable to scan SMS", error)
                        result = "Error: SMS detection failed"
                    }
                    loading = false
                }
            },
            modifier =
                Modifier.fillMaxWidth(),
            enabled =
                !loading
        ) {

            Text(
                if (loading) {
                    "Checking..."
                } else {
                    "🔍 Check SMS Safety"
                }
            )
        }

        Spacer(
            modifier =
                Modifier.height(16.dp)
        )

        result?.let {

            ResultTextCard(
                title = "SMS Result",
                verdict = (it as? ScamResult)?.prediction,
                value = if (it is ScamResult) buildString {
                    val verdict = if (it.prediction == "NOT SCAM") "SAFE" else it.prediction
                    append(verdict)
                    if (verdict != "ERROR") append(" · Risk ${it.riskScore.toInt()}/100")
                    it.message?.let { reason -> append("\n").append(reason) }
                } else it
            )
        }
    }
}


// ============================================================================
// WEBSITE SCREEN
// ============================================================================

@Composable
fun WebsiteScreen(
    sharedUrl: String?
) {

    val context =
        LocalContext.current

    var url by remember {
        mutableStateOf(
            sharedUrl ?: ""
        )
    }

    var result by remember {
        mutableStateOf<Any?>(null)
    }

    var loading by remember {
        mutableStateOf(false)
    }

    var autoDetectEnabled by remember {
        mutableStateOf(
            WebsiteAccessibilityService.isRunning
        )
    }

    val scope =
        rememberCoroutineScope()

    androidx.compose.runtime.LaunchedEffect(sharedUrl) {
        val shared = sharedUrl ?: return@LaunchedEffect
        url = shared
        loading = true
        try {
            result = ModuleScans.website(context, shared, cloud = false)
        } catch (cancelled: kotlinx.coroutines.CancellationException) {
            throw cancelled
        } catch (error: Exception) {
            Log.e("WebsiteScreen", "Unable to check shared URL", error)
            result = "Error: Could not check this link."
        } finally {
            loading = false
        }
    }

    DisposableEffect(Unit) {

        val handler =
            android.os.Handler(
                android.os.Looper.getMainLooper()
            )

        val runnable =
            object : Runnable {

                override fun run() {

                    autoDetectEnabled =
                        WebsiteAccessibilityService
                            .isRunning

                    handler.postDelayed(
                        this,
                        2000
                    )
                }
            }

        handler.post(runnable)

        onDispose {
            handler.removeCallbacks(runnable)
        }
    }

    Column(
        modifier =
            Modifier
                .fillMaxSize()
                .padding(16.dp)
                .verticalScroll(
                    rememberScrollState()
                )
    ) {

        Text(
            text =
                "Website Phishing Detection",
            style =
                MaterialTheme
                    .typography
                    .titleLarge
        )

        Spacer(
            modifier =
                Modifier.height(16.dp)
        )

        run {
            Card(
                modifier =
                    Modifier.fillMaxWidth()
            ) {

                Column(
                    modifier =
                        Modifier.padding(16.dp)
                ) {

                    Text(
                        text =
                            "🛡️ Automatic Website Protection",
                        style =
                            MaterialTheme
                                .typography
                                .titleMedium
                    )

                    Spacer(
                        modifier =
                            Modifier.height(8.dp)
                    )

                    Text(
                        text =
                            "Automatically detect phishing when websites are opened in supported browsers."
                    )

                    Spacer(
                        modifier =
                            Modifier.height(12.dp)
                    )

                    Text(
                        text =
                            if (autoDetectEnabled) {
                                "✅ Auto Detection: ACTIVE"
                            } else {
                                "⚠️ Auto Detection: OFF"
                            },
                        fontWeight =
                            FontWeight.Bold
                    )

                    Spacer(
                        modifier =
                            Modifier.height(10.dp)
                    )

                    Button(
                        onClick = {

                            try {

                                openProtectionAccessSettings(
                                    context,
                                    "Allow browser address checks?",
                                    "Accessibility access lets Multi Scam Detector read the address bar of supported browsers while browser protection is on. It checks URLs on this device and saves the website host and verdict in local History. It does not upload addresses from background checks or perform browser actions.",
                                    android.provider.Settings.ACTION_ACCESSIBILITY_SETTINGS
                                )

                            } catch (e: Exception) {

                                Toast.makeText(
                                    context,
                                    "Could not open Accessibility Settings",
                                    Toast.LENGTH_LONG
                                ).show()
                            }
                        },
                        modifier =
                            Modifier.fillMaxWidth()
                    ) {

                        Text(
                            if (autoDetectEnabled) {
                                "Manage Auto Detection Settings"
                            } else {
                                "Open Android accessibility settings"
                            }
                        )
                    }

                    Spacer(
                        modifier =
                            Modifier.height(10.dp)
                    )

                    OutlinedButton(
                        onClick = {

                            val testUrl =
                                "http://secure-paypal-login-account-update.xyz"

                            val testRes =
                                WebsiteDetector.detectUrl(
                                    testUrl
                                )

                            WebsiteNotificationHelper.showResult(
                                context,
                                testUrl,
                                testRes.prediction,
                                testRes.confidence ?: 95.0,
                                testRes.message
                            )

                            Toast.makeText(
                                context,
                                "Sample phishing alert posted!",
                                Toast.LENGTH_LONG
                            ).show()
                        },
                        modifier =
                            Modifier.fillMaxWidth()
                    ) {

                        Text(
                            "🧪 Test Phishing Alert"
                        )
                    }
                }
            }

            Spacer(
                modifier =
                    Modifier.height(20.dp)
            )

            OutlinedButton(
                onClick = {

                    (context as? MainActivity)
                        ?.startWebsiteProtection()

                },
                modifier =
                    Modifier.fillMaxWidth()
            ) {

                Text(
                    "Start VPN DNS Protection"
                )
            }

            Spacer(
                modifier =
                    Modifier.height(20.dp)
            )

        }

        Text(
            text =
                "Manual URL Check",
            style =
                MaterialTheme
                    .typography
                    .titleMedium
        )

        Spacer(
            modifier =
                Modifier.height(8.dp)
        )

        OutlinedTextField(
            value =
                url,
            onValueChange = {
                url = it
            },
            label = {
                Text(
                    "Enter website URL"
                )
            },
            modifier =
                Modifier.fillMaxWidth(),
            singleLine = true
        )

        Spacer(
            modifier =
                Modifier.height(12.dp)
        )

        Button(
            onClick = {

                if (url.isBlank()) {
                    return@Button
                }

                loading = true
                result = null

                scope.launch {

                    try {

                        val normalizedUrl =
                            WebsiteDetector
                                .normalizeUrl(url)
                                ?.trim()

                        if (
                            normalizedUrl.isNullOrEmpty()
                        ) {

                            result =
                                "Error: Invalid website URL"

                        } else {

                                result = ModuleScans.website(context, normalizedUrl, cloud = true)
                        }
                    } catch (cancelled: kotlinx.coroutines.CancellationException) {
                        throw cancelled
                    } catch (error: Exception) {
                        Log.e("WebsiteScreen", "Unable to scan URL", error)
                        result = "Error: Website detection failed"
                    }
                    loading = false
                }
            },
            modifier =
                Modifier.fillMaxWidth(),
            enabled =
                !loading
        ) {

            Text(
                if (loading) {
                    "Checking..."
                } else {
                    "Check Website"
                }
            )
        }

        Spacer(
            modifier =
                Modifier.height(16.dp)
        )

        result?.let {

            ResultTextCard(
                title =
                    "Website Result",
                value =
                    it
            )
        }
    }
}


// ============================================================================
// GMAIL SCREEN
// ============================================================================

@Composable
fun GmailScreen(
    onConnectGmail: () -> Unit,
    setGmailCallback: (() -> Unit) -> Unit
) {

    val context =
        LocalContext.current

    // =========================================================================
    // LOCAL NOTIFICATION ACCESS
    // =========================================================================

    var notificationAccessGranted by remember {

        mutableStateOf(
            GmailScamDetector
                .isNotificationAccessGranted(
                    context
                )
        )
    }

    // =========================================================================
    // OAUTH STATUS
    // =========================================================================

    var gmailConnected by remember {
        mutableStateOf(false)
    }

    // =========================================================================
    // CLOUD SCAN
    // =========================================================================

    var scanning by remember {
        mutableStateOf(false)
    }

    var results by remember {
        mutableStateOf<List<GmailResult>>(
            emptyList()
        )
    }

    var error by remember {
        mutableStateOf("")
    }

    var showCloudScan by remember {
        mutableStateOf(false)
    }

    // =========================================================================
    // MANUAL EMAIL CHECK STATE
    // =========================================================================

    var manualSender by remember { mutableStateOf("") }
    var manualSubject by remember { mutableStateOf("") }
    var manualBody by remember { mutableStateOf("") }
    var manualResult by remember { mutableStateOf<Any?>(null) }
    var manualLoading by remember { mutableStateOf(false) }

    val scope =
        rememberCoroutineScope()

    // Notification access check
    DisposableEffect(Unit) {
        val handler = android.os.Handler(android.os.Looper.getMainLooper())
        val checkRunnable = object : Runnable {
            override fun run() {
                notificationAccessGranted =
                    GmailScamDetector.isNotificationAccessGranted(context)
                handler.postDelayed(this, 3_000L)
            }
        }
        handler.post(checkRunnable)

        setGmailCallback {
            gmailConnected = true
        }

        onDispose {
            handler.removeCallbacks(checkRunnable)
            setGmailCallback {}
        }
    }


    // =========================================================================
    // UI
    // =========================================================================

    Column(
        modifier =
            Modifier
                .fillMaxSize()
                .padding(16.dp)
                .verticalScroll(
                    rememberScrollState()
                )
    ) {

        // =====================================================================
        // TITLE
        // =====================================================================

        Text(
            text =
                "📧 Gmail Scam Detection",
            style =
                MaterialTheme
                    .typography
                    .titleLarge
        )

        Spacer(
            modifier =
                Modifier.height(16.dp)
        )

        // =====================================================================
        // MANUAL EMAIL CHECK (DIRECT AI & ON-DEVICE DETECTION)
        // =====================================================================

        Card(
            modifier =
                Modifier.fillMaxWidth()
        ) {

            Column(
                modifier =
                    Modifier.padding(16.dp)
            ) {

                Text(
                    text =
                        "🔍 Manual Email Phishing & Scam Check",
                    style =
                        MaterialTheme
                            .typography
                            .titleMedium,
                    fontWeight =
                        FontWeight.Bold
                )

                Spacer(
                    modifier =
                        Modifier.height(6.dp)
                )

                Text(
                    text =
                        "Instantly check suspicious email text or phishing links using ShieldGuard AI and local detection — no OAuth required.",
                    style =
                        MaterialTheme
                            .typography
                            .bodySmall
                )

                Spacer(
                    modifier =
                        Modifier.height(12.dp)
                )

                OutlinedTextField(
                    value = manualSender,
                    onValueChange = { manualSender = it },
                    label = { Text("Sender Email Address (optional)") },
                    placeholder = { Text("e.g. security-alert@verify-bank.com") },
                    modifier = Modifier.fillMaxWidth(),
                    singleLine = true
                )

                Spacer(
                    modifier =
                        Modifier.height(8.dp)
                )

                OutlinedTextField(
                    value = manualSubject,
                    onValueChange = { manualSubject = it },
                    label = { Text("Email Subject (optional)") },
                    placeholder = { Text("e.g. URGENT: Your account has been suspended") },
                    modifier = Modifier.fillMaxWidth(),
                    singleLine = true
                )

                Spacer(
                    modifier =
                        Modifier.height(8.dp)
                )

                OutlinedTextField(
                    value = manualBody,
                    onValueChange = { manualBody = it },
                    label = { Text("Email Body / Text to Analyze") },
                    placeholder = { Text("Paste suspicious email text, headers, or links here...") },
                    modifier = Modifier.fillMaxWidth(),
                    minLines = 4,
                    maxLines = 8
                )

                Spacer(
                    modifier =
                        Modifier.height(10.dp)
                )

                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    OutlinedButton(
                        onClick = {
                            manualSender = "security-alert@bank-verification-update.xyz"
                            manualSubject = "URGENT: Your account has been suspended - Verify Identity"
                            manualBody = "Unauthorized transaction detected on your debit card. Click http://verify-secure-login.xyz to restore full access within 24 hours or account will be permanently blocked."
                        },
                        modifier = Modifier.weight(1f)
                    ) {
                        Text("🧪 Sample Phish", style = MaterialTheme.typography.labelSmall)
                    }

                    OutlinedButton(
                        onClick = {
                            manualSender = "notifications@github.com"
                            manualSubject = "ShieldGuard project: Build successful"
                            manualBody = "Hi team, your latest Android build completed with 0 errors. You can review and merge the pull request."
                        },
                        modifier = Modifier.weight(1f)
                    ) {
                        Text("🧪 Sample Safe", style = MaterialTheme.typography.labelSmall)
                    }
                }

                Spacer(
                    modifier =
                        Modifier.height(12.dp)
                )

                Button(
                    onClick = {
                        val bodyText = manualBody.trim()
                        val subjText = manualSubject.trim()
                        if (bodyText.isBlank() && subjText.isBlank()) {
                            Toast.makeText(context, "Please enter email text or subject", Toast.LENGTH_SHORT).show()
                            return@Button
                        }
                        manualLoading = true
                        manualResult = null
                        scope.launch {
                            try {
                                val res = ModuleScans.email(
                                    text = bodyText.ifBlank { subjText },
                                    subject = subjText,
                                    sender = manualSender.trim(),
                                    context = context
                                )
                                manualResult = res
                            } catch (e: Exception) {
                                manualResult = "Error: ${e.message ?: "Email check failed"}"
                            }
                            manualLoading = false
                        }
                    },
                    modifier = Modifier.fillMaxWidth(),
                    enabled = !manualLoading
                ) {
                    Text(if (manualLoading) "Checking with ShieldGuard AI..." else "🔍 Check Email Safety")
                }

                if (manualResult != null) {
                    Spacer(modifier = Modifier.height(12.dp))
                    ResultTextCard(
                        title = "Email Safety Result",
                        value = manualResult
                    )
                }
            }
        }

        Spacer(
            modifier =
                Modifier.height(20.dp)
        )

        if (BuildConfig.DEBUG) {
            // PHONE NOTIFICATION PROTECTION
            // =====================================================================

            Card(
                modifier =
                    Modifier.fillMaxWidth()
            ) {

                Column(
                    modifier =
                        Modifier.padding(16.dp)
                ) {

                    Text(
                        text =
                            "📱 Gmail Phone Notification Protection",
                        style =
                            MaterialTheme
                                .typography
                                .titleMedium
                    )

                    Spacer(
                        modifier =
                            Modifier.height(8.dp)
                    )

                    Text(
                        text =
                            "The app can also analyze Gmail notifications directly on the phone."
                    )

                    Spacer(
                        modifier =
                            Modifier.height(12.dp)
                    )

                    Text(
                        text =
                            if (notificationAccessGranted) {
                                "✅ Notification Access: ACTIVE"
                            } else {
                                "⚠️ Notification Access: OFF"
                            },
                        fontWeight =
                            FontWeight.Bold
                    )

                    Spacer(
                        modifier =
                            Modifier.height(10.dp)
                    )

                    Button(
                        onClick = {

                            try {

                                context.startActivity(
                                    Intent(
                                        android.provider.Settings
                                            .ACTION_NOTIFICATION_LISTENER_SETTINGS
                                    )
                                )

                            } catch (e: Exception) {

                                Toast.makeText(
                                    context,
                                    "Could not open Notification Settings",
                                    Toast.LENGTH_LONG
                                ).show()
                            }
                        },
                        modifier =
                            Modifier.fillMaxWidth()
                    ) {

                        Text(
                            if (notificationAccessGranted) {
                                "Manage Notification Access"
                            } else {
                                "Enable Gmail Notification Protection"
                            }
                        )
                    }

                    Spacer(
                        modifier =
                            Modifier.height(10.dp)
                    )

                    OutlinedButton(
                        onClick = {

                            scope.launch {

                                val sample =
                                    GmailScamDetector
                                        .analyzeEmail(
                                            context = context,
                                            sender =
                                                "security-alert@bank-verification-update.xyz",
                                            subject =
                                                "URGENT: Bank Account Suspended - Verify Identity",
                                            snippet =
                                                "Unauthorized transaction detected. Click here to verify your identity immediately."
                                        )

                                GmailNotificationHelper
                                    .showScamAlert(
                                        context,
                                        sample
                                    )

                                Toast.makeText(
                                    context,
                                    "Sample Gmail scam notification created.",
                                    Toast.LENGTH_LONG
                                ).show()
                            }
                        },
                        modifier =
                            Modifier.fillMaxWidth()
                    ) {

                        Text(
                            "🧪 Test Gmail Scam Notification"
                        )
                    }
                }
            }

            Spacer(
                modifier =
                    Modifier.height(20.dp)
            )

            // =====================================================================
            // LOCAL SCANNED EMAILS
            // =====================================================================

            Text(
                text =
                    "📱 Recent Phone-Detected Emails",
                style =
                    MaterialTheme
                        .typography
                        .titleMedium
            )

            Spacer(
                modifier =
                    Modifier.height(8.dp)
            )

            val scannedList =
                GmailScamDetector.scannedEmails

            if (scannedList.isEmpty()) {

                Card(
                    modifier =
                        Modifier.fillMaxWidth()
                ) {

                    Column(
                        modifier =
                            Modifier.padding(16.dp)
                    ) {

                        Text(
                            text =
                                "No phone Gmail notifications analyzed yet."
                        )
                    }
                }

            } else {

                scannedList.forEach { email ->

                    Spacer(
                        modifier =
                            Modifier.height(8.dp)
                    )

                    Card(
                        modifier =
                            Modifier.fillMaxWidth()
                    ) {

                        Column(
                            modifier =
                                Modifier.padding(14.dp)
                        ) {

                            Text(
                                text =
                                    if (email.isScam) {
                                        "🔴 SCAM DETECTED"
                                    } else {
                                        "🟢 NOT SCAM"
                                    },
                                fontWeight =
                                    FontWeight.Bold
                            )

                            Spacer(
                                modifier =
                                    Modifier.height(6.dp)
                            )

                            Text(
                                text =
                                    "From: ${email.sender}"
                            )

                            Text(
                                text =
                                    "Subject: ${email.subject}"
                            )

                            Text(
                                text =
                                    "Risk: ${email.riskLevel}"
                            )

                            Text(
                                text =
                                    "Confidence: ${
                                        String.format(
                                            "%.1f",
                                            email.confidence
                                        )
                                    }%"
                            )
                        }
                    }
                }
            }

            Spacer(
                modifier =
                    Modifier.height(20.dp)
            )

            // =====================================================================
        }

        // OPTIONAL CLOUD OAUTH
        // =====================================================================

        OutlinedButton(
            onClick = {
                showCloudScan = !showCloudScan
            },
            modifier =
                Modifier.fillMaxWidth()
        ) {

            Text(
                if (showCloudScan) {
                    "Hide Gmail OAuth"
                } else {
                    "Show Gmail OAuth"
                }
            )
        }

        if (showCloudScan) {
            val scheduler = remember(context) { ScanScheduler.get(context) }
            var polling by remember { mutableStateOf(scheduler.moduleEnabled(ScanModule.GMAIL)) }
            androidx.compose.runtime.LaunchedEffect(Unit) {
                gmailConnected = ApiService.hasGmailSession(context)
                if (!gmailConnected) results = emptyList()
                if (gmailConnected) {
                    val response = ApiService.getAutomaticGmailResults(context)
                    gmailConnected = response.success
                    if (response.success) results = response.results
                }
            }

            Spacer(
                modifier =
                    Modifier.height(10.dp)
            )

            Card(
                modifier =
                    Modifier.fillMaxWidth()
            ) {

                Column(
                    modifier =
                        Modifier.padding(16.dp)
                ) {

                    Text(
                        text =
                            if (gmailConnected) {
                                "✅ Gmail OAuth connected"
                            } else {
                                "⚠️ Gmail OAuth not connected"
                            }
                    )

                    Spacer(
                        modifier =
                            Modifier.height(10.dp)
                    )

                    Button(
                        onClick = {

                            onConnectGmail()
                        },
                        modifier =
                            Modifier.fillMaxWidth()
                    ) {

                        Text(
                            if (gmailConnected) {
                                "Change OAuth Account"
                            } else {
                                "Connect with Google OAuth"
                            }
                        )
                    }

                    if (gmailConnected) {
                        OutlinedButton(onClick = {
                            scope.launch {
                                try {
                                    scheduler.setGmailPolling(!polling)
                                    polling = scheduler.moduleEnabled(ScanModule.GMAIL)
                                    if (!scheduler.masterEnabled()) error = "Resume protection in Settings to run Gmail scans."
                                } catch (cancelled: kotlinx.coroutines.CancellationException) {
                                    throw cancelled
                                } catch (failure: Exception) {
                                    error = "Could not change Gmail background scanning."
                                }
                            }
                        }) {
                            Text(if (polling) "Pause Gmail background scans" else "Enable Gmail background scans")
                        }
                        Text("Runs when protection is on, at the interval set in Settings.")
                    }

                    Spacer(
                        modifier =
                            Modifier.height(8.dp)
                    )

                    Button(
                        onClick = {

                            scanning = true
                            error = ""

                            scope.launch {

                                try {

                                    val response =
                                        ApiService.scanGmail(
                                            5,
                                            context
                                        )

                                    if (response.success) {

                                        results =
                                            response.results

                                    } else {

                                        error =
                                            response.error
                                                ?: "Gmail scan failed"
                                    }

                                } catch (e: Exception) {

                                    error =
                                        e.message
                                            ?: "Gmail scan failed"
                                }

                                scanning = false
                            }
                        },
                        modifier =
                            Modifier.fillMaxWidth(),
                        enabled =
                            gmailConnected &&
                                    !scanning
                    ) {

                        Text(
                            if (scanning) {
                                "Scanning..."
                            } else {
                                "Scan via Google Cloud API"
                            }
                        )
                    }

                    if (
                        error.isNotBlank()
                    ) {

                        Spacer(
                            modifier =
                                Modifier.height(8.dp)
                        )

                        Text(
                            text =
                                error
                        )
                    }

                    results.forEach { gmailResult ->

                        Spacer(
                            modifier =
                                Modifier.height(8.dp)
                        )

                        GmailResultCard(
                            gmailResult =
                                gmailResult
                        )
                    }
                }
            }
        }
    }
}


// ============================================================================
// GMAIL RESULT CARD
// ============================================================================

@Composable
fun GmailResultCard(
    gmailResult: Any
) {

    val result =
        readGmailProperty(
            gmailResult,
            "result"
        ) ?: "UNKNOWN"

    val riskLevel =
        readGmailProperty(
            gmailResult,
            "riskLevel"
        ) ?: "UNKNOWN"

    val riskScore =
        readGmailProperty(
            gmailResult,
            "riskScore"
        ) ?: "N/A"

    val confidence =
        readGmailProperty(
            gmailResult,
            "confidence"
        ) ?: "N/A"

    val sender =
        readGmailProperty(
            gmailResult,
            "sender"
        ) ?: "Unknown"

    val recipient =
        readGmailProperty(
            gmailResult,
            "recipient"
        ) ?: "Unknown"

    val subject =
        readGmailProperty(
            gmailResult,
            "subject"
        ) ?: "No subject"

    val date =
        readGmailProperty(
            gmailResult,
            "date"
        ) ?: "Unknown"

    val suspiciousWords =
        readGmailCollectionSize(
            gmailResult,
            "suspiciousWords"
        )

    val urls =
        readGmailCollectionSize(
            gmailResult,
            "urls"
        )

    Card(
        modifier =
            Modifier.fillMaxWidth()
    ) {

        Column(
            modifier =
                Modifier.padding(16.dp)
        ) {

            Text(
                text =
                    "Gmail Scan Result",
                style =
                    MaterialTheme
                        .typography
                        .titleLarge
            )

            Spacer(
                modifier =
                    Modifier.height(12.dp)
            )

            Text(
                text =
                    when {

                        result.equals(
                            "SUSPICIOUS",
                            true
                        ) ->
                            "🟡 SUSPICIOUS EMAIL"

                        result.equals(
                            "SCAM",
                            true
                        ) ->
                            "🔴 SCAM EMAIL"

                        result.equals(
                            "NOT_SCAM",
                            true
                        ) ||
                                result.equals(
                                    "SAFE",
                                    true
                                ) ->
                            "🟢 NOT SCAM EMAIL"

                        else ->
                            result
                    },
                style =
                    MaterialTheme
                        .typography
                        .titleMedium
            )

            Spacer(
                modifier =
                    Modifier.height(12.dp)
            )

            Text(
                "Risk Level: $riskLevel"
            )

            Text(
                "Risk Score: $riskScore%"
            )

            Text(
                "Confidence: $confidence%"
            )

            Spacer(
                modifier =
                    Modifier.height(12.dp)
            )

            Text(
                "Sender",
                fontWeight =
                    FontWeight.Bold
            )

            Text(
                sender
            )

            Spacer(
                modifier =
                    Modifier.height(10.dp)
            )

            Text(
                "Recipient",
                fontWeight =
                    FontWeight.Bold
            )

            Text(
                recipient
            )

            Spacer(
                modifier =
                    Modifier.height(10.dp)
            )

            Text(
                "Subject",
                fontWeight =
                    FontWeight.Bold
            )

            Text(
                subject
            )

            Spacer(
                modifier =
                    Modifier.height(10.dp)
            )

            Text(
                "Date",
                fontWeight =
                    FontWeight.Bold
            )

            Text(
                date
            )

            Spacer(
                modifier =
                    Modifier.height(12.dp)
            )

            Text(
                "Suspicious Words: $suspiciousWords"
            )

            Text(
                "Links Found: $urls"
            )

            if (
                result.equals(
                    "SUSPICIOUS",
                    true
                ) ||
                result.equals(
                    "SCAM",
                    true
                )
            ) {

                Spacer(
                    modifier =
                        Modifier.height(12.dp)
                )

                Text(
                    "⚠️ Be careful before opening links, sharing personal information, or making payments."
                )
            }
        }
    }
}


// ============================================================================
// AUTOMATIC GMAIL RESULT CARD
// ============================================================================

@Composable
fun GmailAutomaticResultCard(
    email: GmailResult
) {

    val result =
        email.result.uppercase()

    val icon =
        when (result) {

            "SCAM" ->
                "🔴"

            "SUSPICIOUS" ->
                "🟡"

            "NOT_SCAM" ->
                "🟢"

            else ->
                "⚪"
        }

    val displayResult =
        when (result) {

            "SCAM" ->
                "SCAM"

            "SUSPICIOUS" ->
                "SUSPICIOUS"

            "NOT_SCAM" ->
                "NOT SCAM"

            else ->
                result
        }

    Card(
        modifier =
            Modifier.fillMaxWidth(),
        colors = scanTone(result).cardColors()
    ) {

        Column(
            modifier =
                Modifier.padding(16.dp)
        ) {

            Row(
                modifier =
                    Modifier.fillMaxWidth(),
                verticalAlignment =
                    androidx.compose.ui.Alignment
                        .CenterVertically
            ) {

                Text(
                    text =
                        icon,
                    style =
                        MaterialTheme
                            .typography
                            .titleLarge
                )

                Spacer(
                    modifier =
                        Modifier.width(8.dp)
                )

                Text(
                    text =
                        displayResult,
                    style =
                        MaterialTheme
                            .typography
                            .titleMedium,
                    fontWeight =
                        FontWeight.Bold
                )
            }

            Spacer(
                modifier =
                    Modifier.height(10.dp)
            )

            Text(
                text =
                    email.subject.ifBlank {
                        "(No Subject)"
                    },
                fontWeight =
                    FontWeight.Bold
            )

            Spacer(
                modifier =
                    Modifier.height(5.dp)
            )

            Text(
                text =
                    "From: ${
                        email.sender.ifBlank {
                            "Unknown sender"
                        }
                    }"
            )

            Spacer(
                modifier =
                    Modifier.height(5.dp)
            )

            Text(
                text =
                    "Risk: ${email.riskLevel}"
            )

            Text(
                text =
                    "Risk Score: ${email.riskScore}"
            )

            Text(
                text =
                    "Confidence: ${email.confidence}%"
            )

            if (
                email.suspiciousWords.isNotEmpty()
            ) {

                Spacer(
                    modifier =
                        Modifier.height(8.dp)
                )

                Text(
                    text =
                        "Suspicious indicators:",
                    fontWeight =
                        FontWeight.Bold
                )

                email.suspiciousWords
                    .take(5)
                    .forEach { word ->

                        Text(
                            text =
                                "• $word"
                        )
                    }
            }

            if (
                email.urls.isNotEmpty()
            ) {

                Spacer(
                    modifier =
                        Modifier.height(6.dp)
                )

                Text(
                    text =
                        "🔗 Links detected: ${email.urls.size}"
                )
            }

            if (
                email.date.isNotBlank()
            ) {

                Spacer(
                    modifier =
                        Modifier.height(6.dp)
                )

                Text(
                    text =
                        email.date
                )
            }
        }
    }
}


// ============================================================================
// GMAIL BACKEND NOTIFICATION HELPER
// ============================================================================

object GmailBackendNotificationHelper {

    private const val TAG =
        "GmailBackendNotification"

    private const val PREFS =
        "gmail_backend_notification_prefs"

    private const val KEY_IDS =
        "notified_message_ids"

    private const val KEY_INITIALIZED =
        "initialized"

    private const val CHANNEL_ID =
        "gmail_scam_alerts"

    // =========================================================================
    // PROCESS RESULTS
    // =========================================================================

    fun processResults(
        context: Context,
        results: List<GmailResult>
    ) {

        if (results.isEmpty()) {
            return
        }

        val prefs =
            context.getSharedPreferences(
                PREFS,
                Context.MODE_PRIVATE
            )

        val alreadyNotified =
            prefs.getStringSet(
                KEY_IDS,
                emptySet()
            )?.toMutableSet()
                ?: mutableSetOf()

        // ---------------------------------------------------------------------
        // FIRST RUN
        //
        // Do not send 10 notifications for the existing messages.
        // Mark current messages as already known.
        // ---------------------------------------------------------------------

        if (
            !prefs.getBoolean(
                KEY_INITIALIZED,
                false
            )
        ) {

            results.forEach { email ->

                if (
                    email.messageId.isNotBlank()
                ) {

                    alreadyNotified.add(
                        email.messageId
                    )
                }
            }

            prefs.edit()
                .putStringSet(
                    KEY_IDS,
                    alreadyNotified
                )
                .putBoolean(
                    KEY_INITIALIZED,
                    true
                )
                .apply()

            Log.d(
                TAG,
                "First Gmail sync completed. Existing messages marked as known."
            )

            return
        }

        // ---------------------------------------------------------------------
        // NEW MESSAGES
        // ---------------------------------------------------------------------

        var changed = false

        results.forEach { email ->

            val messageId =
                email.messageId.trim()

            if (messageId.isBlank()) {
                return@forEach
            }

            if (
                !alreadyNotified.contains(
                    messageId
                )
            ) {

                showResultNotification(
                    context,
                    email
                )

                alreadyNotified.add(
                    messageId
                )

                changed = true
            }
        }

        if (changed) {

            prefs.edit()
                .putStringSet(
                    KEY_IDS,
                    alreadyNotified
                )
                .apply()
        }
    }

    // =========================================================================
    // SHOW NOTIFICATION
    // =========================================================================

    private fun showResultNotification(
        context: Context,
        email: GmailResult
    ) {
        if (!ScanScheduler.get(context).canNotify(ScanModule.GMAIL)) return

        val result =
            email.result
                .trim()
                .uppercase()

        val title =
            when (result) {

                "SCAM" ->
                    "🔴 Gmail Scam Detected"

                "SUSPICIOUS" ->
                    "🟡 Gmail Suspicious"

                "NOT_SCAM" ->
                    "🟢 Gmail Safe"

                "SAFE" ->
                    "🟢 Gmail Safe"

                else ->
                    "📧 Gmail Result"
            }

        val resultText =
            when (result) {

                "SCAM" ->
                    "SCAM"

                "SUSPICIOUS" ->
                    "SUSPICIOUS"

                "NOT_SCAM" ->
                    "NOT SCAM"

                "SAFE" ->
                    "NOT SCAM"

                else ->
                    result
            }

        val subject =
            email.subject.ifBlank {
                "(No Subject)"
            }

        val sender =
            email.sender.ifBlank {
                "Unknown sender"
            }

        val body =
            "$subject\n" +
                    "$resultText\n" +
                    "From: $sender\n" +
                    "Confidence: ${email.confidence}%"

        val notificationId =
            createNotificationId(
                email.messageId
            )

        val builder =
            NotificationCompat
                .Builder(
                    context,
                    CHANNEL_ID
                )
                .setSmallIcon(
                    android.R.drawable
                        .ic_dialog_email
                )
                .setContentTitle(
                    title
                )
                .setContentText(
                    "$resultText • ${email.confidence}% confidence"
                )
                .setStyle(
                    NotificationCompat
                        .BigTextStyle()
                        .bigText(body)
                )
                .setPriority(
                    when (result) {

                        "SCAM" ->
                            NotificationCompat
                                .PRIORITY_HIGH

                        "SUSPICIOUS" ->
                            NotificationCompat
                                .PRIORITY_DEFAULT

                        else ->
                            NotificationCompat
                                .PRIORITY_DEFAULT
                    }
                )
                .setAutoCancel(true)
                .setCategory(
                    NotificationCompat
                        .CATEGORY_EMAIL
                )

        // ---------------------------------------------------------------------
        // Android 13+ permission
        // ---------------------------------------------------------------------

        if (
            Build.VERSION.SDK_INT >=
            Build.VERSION_CODES.TIRAMISU
        ) {

            val granted =
                ContextCompat.checkSelfPermission(
                    context,
                    Manifest.permission.POST_NOTIFICATIONS
                ) ==
                        PackageManager.PERMISSION_GRANTED

            if (!granted) {

                Log.w(
                    TAG,
                    "POST_NOTIFICATIONS permission is not granted"
                )

                return
            }
        }

        val notificationManager =
            context.getSystemService(
                Context.NOTIFICATION_SERVICE
            ) as NotificationManager

        notificationManager.notify(
            notificationId,
            builder.build()
        )

        Log.d(
            TAG,
            "Gmail notification shown: $result / $subject"
        )
    }

    // =========================================================================
    // CREATE STABLE NOTIFICATION ID
    // =========================================================================

    private fun createNotificationId(
        messageId: String
    ): Int {

        return if (
            messageId.isNotBlank()
        ) {

            messageId.hashCode()
                .and(
                    0x7FFFFFFF
                )

        } else {

            System.currentTimeMillis()
                .toInt()
                .and(
                    0x7FFFFFFF
                )
        }
    }
}


// ============================================================================
// READ GMAIL PROPERTY
// ============================================================================

private fun readGmailProperty(
    obj: Any,
    propertyName: String
): String? {

    try {

        val getterName =
            "get" +
                    propertyName.replaceFirstChar {
                        it.uppercase()
                    }

        val getter =
            obj.javaClass.methods.firstOrNull {

                it.name ==
                        getterName &&
                        it.parameterTypes.isEmpty()
            }

        if (getter != null) {

            val value =
                getter.invoke(obj)

            return value?.toString()
        }

        val field =
            obj.javaClass.declaredFields.firstOrNull {

                it.name ==
                        propertyName
            }

        if (field != null) {

            field.isAccessible = true

            val value =
                field.get(obj)

            return value?.toString()
        }

    } catch (e: Exception) {

        Log.e(
            "GmailResult",
            "Could not read property: $propertyName",
            e
        )
    }

    return null
}


// ============================================================================
// READ GMAIL COLLECTION SIZE
// ============================================================================

private fun readGmailCollectionSize(
    obj: Any,
    propertyName: String
): Int {

    try {

        val getterName =
            "get" +
                    propertyName.replaceFirstChar {
                        it.uppercase()
                    }

        val getter =
            obj.javaClass.methods.firstOrNull {

                it.name ==
                        getterName &&
                        it.parameterTypes.isEmpty()
            }

        if (getter != null) {

            val value =
                getter.invoke(obj)

            if (value is Collection<*>) {
                return value.size
            }

            if (value is Array<*>) {
                return value.size
            }
        }

        val field =
            obj.javaClass.declaredFields.firstOrNull {

                it.name ==
                        propertyName
            }

        if (field != null) {

            field.isAccessible = true

            val value =
                field.get(obj)

            if (value is Collection<*>) {
                return value.size
            }

            if (value is Array<*>) {
                return value.size
            }
        }

    } catch (e: Exception) {

        Log.e(
            "GmailResult",
            "Could not read collection: $propertyName",
            e
        )
    }

    return 0
}


// ============================================================================
// GENERIC RESULT CARD
// ============================================================================

@Composable
fun ResultTextCard(
    title: Any?,
    value: Any?,
    verdict: String? = (value as? ScamResult)?.prediction
) {

    val safeTitle =
        title?.toString()
            ?: "Result"

    val safeValue =
        value?.toString()
            ?: "N/A"

    Card(
        modifier = Modifier.fillMaxWidth(),
        colors = scanTone(verdict).cardColors()
    ) {

        Column(
            modifier =
                Modifier.padding(16.dp)
        ) {

            Text(
                text =
                    safeTitle,
                style =
                    MaterialTheme
                        .typography
                        .titleMedium
            )

            Spacer(
                modifier =
                    Modifier.height(8.dp)
            )

            Text(
                text =
                    safeValue
            )
        }
    }
}