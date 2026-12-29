package com.example.multispamdetector.automation

import android.content.Context
import androidx.work.CoroutineWorker
import androidx.work.WorkerParameters
import com.example.multispamdetector.ApiService

class GmailScanWorker(context: Context, parameters: WorkerParameters) : CoroutineWorker(context, parameters) {
    override suspend fun doWork(): Result {
        val scheduler = ScanScheduler.get(applicationContext)
        if (!scheduler.gmailPollingEnabled()) return Result.success()
        val response = ApiService.scanGmail(maxResults = 10, context = applicationContext, background = true)
        if (response.success) return Result.success()
        if (response.retryable && runAttemptCount < 3) return Result.retry()
        // Keep the periodic schedule for transient failures after the per-run retries are exhausted.
        return if (response.retryable || response.authorizationRequired) Result.success() else Result.failure()
    }
}
