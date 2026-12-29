package com.example.multispamdetector

import android.accessibilityservice.AccessibilityService
import android.accessibilityservice.AccessibilityServiceInfo
import android.util.Log
import android.view.accessibility.AccessibilityEvent
import android.view.accessibility.AccessibilityNodeInfo
import com.example.multispamdetector.automation.ModuleScans
import com.example.multispamdetector.automation.ScanModule
import com.example.multispamdetector.automation.ScanScheduler
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch
import okhttp3.HttpUrl.Companion.toHttpUrlOrNull

class WebsiteAccessibilityService : AccessibilityService() {
    private val serviceScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private var lastUrl: String? = null

    override fun onServiceConnected() {
        super.onServiceConnected()
        serviceInfo = serviceInfo.apply {
            eventTypes = AccessibilityEvent.TYPE_WINDOW_STATE_CHANGED or
                AccessibilityEvent.TYPE_WINDOW_CONTENT_CHANGED or
                AccessibilityEvent.TYPE_VIEW_TEXT_CHANGED
            flags = flags or AccessibilityServiceInfo.FLAG_REPORT_VIEW_IDS
            packageNames = browserPackages.toTypedArray()
        }
        isRunning = true
        Log.i(TAG, "Browser protection service connected")
    }

    override fun onAccessibilityEvent(event: AccessibilityEvent?) {
        val scheduler = ScanScheduler.get(this)
        if (!scheduler.isEnabled(ScanModule.WEBSITE)) {
            lastUrl = null
            return
        }
        val browser = event?.packageName?.toString() ?: return
        if (browser !in browserPackages) return
        val address = addressFrom(event.source, browser, traverse = false)
            ?: addressFrom(rootInActiveWindow, browser, traverse = true)
            ?: return
        if (address == lastUrl) return
        lastUrl = address
        serviceScope.launch {
            try {
                if (scheduler.isEnabled(ScanModule.WEBSITE)) {
                    ModuleScans.website(applicationContext, address, cloud = false)
                    Log.d(TAG, "Automatic browser scan completed")
                }
            } catch (cancelled: CancellationException) {
                throw cancelled
            } catch (error: Exception) {
                Log.w(TAG, "Automatic browser scan failed (${error.javaClass.simpleName})")
            }
        }
    }

    private fun addressFrom(node: AccessibilityNodeInfo?, browser: String, traverse: Boolean): String? {
        if (node == null) return null
        if (node.packageName?.toString() != browser) return null
        if (node.viewIdResourceName?.substringAfter(":id/") in addressBarIds) {
            // Chrome exposes an editable field while a new address is being typed.
            if (node.isFocused && node.isEditable) return null
            val text = node.text?.toString()?.trim().orEmpty()
            if (text.isEmpty() || text.any(Char::isWhitespace)) return null
            val candidate = if ("://" in text) text else "https://$text"
            val url = candidate.toHttpUrlOrNull() ?: return null
            if ('.' !in url.host || url.host.startsWith("192.168.") || url.host.startsWith("10.") ||
                url.host.startsWith("127.") || url.username.isNotEmpty() || url.password.isNotEmpty()
            ) return null
            return url.newBuilder().fragment(null).build().toString()
        }
        if (traverse) {
            for (i in 0 until node.childCount) {
                addressFrom(node.getChild(i), browser, traverse = true)?.let { return it }
            }
        }
        return null
    }

    override fun onInterrupt() = Unit

    override fun onDestroy() {
        isRunning = false
        serviceScope.cancel()
        super.onDestroy()
    }

    companion object {
        private const val TAG = "WebsiteAutoDetect"
        @Volatile var isRunning = false
            private set

        private val browserPackages = setOf(
            "com.android.chrome", "com.chrome.beta", "com.chrome.dev", "com.chrome.canary",
            "com.sec.android.app.sbrowser", "org.mozilla.firefox", "org.mozilla.firefox_beta",
            "com.microsoft.emmx", "com.opera.browser", "com.opera.mini.native", "com.brave.browser",
            "com.UCMobile.intl", "com.vivaldi.browser", "com.kiwibrowser.browser"
        )
        private val addressBarIds = setOf(
            "url_bar", "url_field", "location_bar_edit_text", "address_bar",
            "mozac_browser_toolbar_url_view", "toolbar_url_view", "address_field"
        )
    }
}

