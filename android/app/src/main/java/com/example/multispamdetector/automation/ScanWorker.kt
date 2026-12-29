package com.example.multispamdetector.automation

import android.content.Context
import android.util.Log
import androidx.work.CoroutineWorker
import androidx.work.WorkerParameters
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import java.util.UUID

internal sealed interface ScanOutcome {
    data class Completed(val classification: String, val riskScore: Double) : ScanOutcome
    data class Retry(val error: ScanError) : ScanOutcome
    data class Failed(val error: ScanError) : ScanOutcome
}

internal enum class ScanError { TIMEOUT, TEMPORARY_FAILURE, AUTHORIZATION_REQUIRED, INVALID_INPUT, INTERNAL_ERROR }

// Implemented by the application when the module adapters are connected.
internal interface ScanProcessor {
    suspend fun process(job: ScanJob): ScanOutcome
}

class ScanWorker(context: Context, parameters: WorkerParameters) : CoroutineWorker(context, parameters) {
    override suspend fun doWork(): Result {
        val id = inputData.getString(JOB_ID) ?: return Result.failure()
        val scheduler = ScanScheduler.get(applicationContext)
        val job = scheduler.scans.byId(id) ?: return Result.success()
        val module = ScanModule.valueOf(job.module)
        if (!scheduler.isEnabled(module) || job.state in setOf("SUCCEEDED", "FAILED")) {
            return Result.success()
        }

        val processor = applicationContext as? ScanProcessor
        if (processor == null) {
            Log.e(TAG, "No scan processor is registered for ${job.module}")
            return Result.failure()
        }

        val claim = UUID.randomUUID().toString()
        val now = ScanScheduler.now()
        if (scheduler.scans.claim(id, claim, now, now + LEASE_MS) == 0) return Result.retry()

        suspend fun finish(
            state: String, outcome: ScanOutcome.Completed? = null, error: ScanError? = null,
            failure: Int = 0
        ) = scheduler.scans.finish(
            id, claim, state, ScanScheduler.now(), failure,
            outcome?.classification, outcome?.riskScore, error?.name
        )

        try {
            if (!scheduler.isEnabled(module)) {
                finish("QUEUED")
                return Result.success()
            }
            val outcome = withTimeoutOrNull(PROCESSING_TIMEOUT_MS) { processor.process(job) }
                ?: ScanOutcome.Retry(ScanError.TIMEOUT)
            if (!scheduler.isEnabled(module)) {
                finish("QUEUED")
                return Result.success()
            }
            return when (outcome) {
                is ScanOutcome.Completed -> {
                    finish("SUCCEEDED", outcome)
                    Result.success()
                }
                is ScanOutcome.Failed -> {
                    finish("FAILED", error = outcome.error, failure = 1)
                    Result.failure()
                }
                is ScanOutcome.Retry -> {
                    val exhausted = job.failures + 1 >= MAX_FAILURES
                    finish(if (exhausted) "FAILED" else "QUEUED", error = outcome.error, failure = 1)
                    if (exhausted) Result.failure() else Result.retry()
                }
            }
        } catch (cancelled: CancellationException) {
            withContext(NonCancellable) { finish("QUEUED") }
            throw cancelled
        } catch (error: Exception) {
            Log.e(TAG, "Scan failed for ${job.module} (${error.javaClass.simpleName})")
            finish("FAILED", error = ScanError.INTERNAL_ERROR, failure = 1)
            return Result.failure()
        }
    }

    companion object {
        internal const val JOB_ID = "scan_job_id"
        private const val TAG = "ScanWorker"
        private const val MAX_FAILURES = 4
        private const val PROCESSING_TIMEOUT_MS = 90_000L
        private const val LEASE_MS = 120_000L
    }
}
