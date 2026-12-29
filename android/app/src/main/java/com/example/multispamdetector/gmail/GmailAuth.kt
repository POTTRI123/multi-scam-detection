package com.example.multispamdetector.gmail

import android.content.Context
import android.content.Intent
import android.util.Log
import android.widget.Toast

import androidx.activity.result.ActivityResultLauncher
import androidx.activity.result.IntentSenderRequest

import com.example.multispamdetector.BuildConfig
import com.google.android.gms.auth.api.identity.AuthorizationRequest
import com.google.android.gms.auth.api.identity.Identity
import com.google.android.gms.common.api.Scope


class GmailAuth(
    private val context: Context,
    private val launcher: ActivityResultLauncher<IntentSenderRequest>,
    private val onAuthorizationCode: (String) -> Unit,
    private val onAlreadyAuthorized: () -> Unit
) {

    companion object {

        private const val TAG = "GmailAuth"

        const val GMAIL_READONLY =
            "https://www.googleapis.com/auth/gmail.readonly"

        // YOUR WEB APPLICATION OAUTH CLIENT ID
        const val SERVER_CLIENT_ID =
            "1006165183731-m1j7v0ea28ckg5k0i2k59njlt21v1jg1.apps.googleusercontent.com"
    }


    // ============================================================
    // CONNECT GMAIL
    // ============================================================

    fun connect() {

        Log.d(TAG, "==========================================")
        Log.d(TAG, "STARTING GMAIL AUTHORIZATION")
        Log.d(TAG, "==========================================")

        try {

            val clientId = BuildConfig.GMAIL_WEB_CLIENT_ID.ifBlank { SERVER_CLIENT_ID }.trim()

            if (clientId.isBlank()) {

                Log.e(TAG, "SERVER_CLIENT_ID is empty")

                Toast.makeText(
                    context,
                    "Gmail configuration error: Web Client ID missing",
                    Toast.LENGTH_LONG
                ).show()

                return
            }

            Log.d(TAG, "Web Client ID is configured")


            // ======================================================
            // GMAIL SCOPE
            // ======================================================

            val gmailScope = Scope(GMAIL_READONLY)

            Log.d(TAG, "Gmail scope created")


            // ======================================================
            // AUTHORIZATION REQUEST
            // ======================================================

            val request = AuthorizationRequest
                .builder()
                .setRequestedScopes(
                    listOf(gmailScope)
                )
                .requestOfflineAccess(
                    clientId
                )
                .build()


            Log.d(TAG, "AuthorizationRequest created")


            // ======================================================
            // AUTHORIZATION CLIENT
            // ======================================================

            val authorizationClient =
                Identity.getAuthorizationClient(context)


            Log.d(TAG, "Calling Google authorize()")


            authorizationClient
                .authorize(request)

                .addOnSuccessListener { result ->

                    Log.d(TAG, "==========================================")
                    Log.d(TAG, "GOOGLE AUTHORIZE SUCCESS")
                    Log.d(TAG, "==========================================")

                    Log.d(
                        TAG,
                        "hasResolution=${result.hasResolution()}"
                    )

                    Log.d(
                        TAG,
                        "hasServerAuthCode=${
                            !result.serverAuthCode.isNullOrBlank()
                        }"
                    )

                    Log.d(
                        TAG,
                        "hasAccessToken=${
                            !result.accessToken.isNullOrBlank()
                        }"
                    )


                    // ==================================================
                    // GOOGLE NEEDS USER CONSENT
                    // ==================================================

                    if (result.hasResolution()) {

                        Log.d(
                            TAG,
                            "Google authorization requires resolution"
                        )

                        val pendingIntent =
                            result.pendingIntent

                        if (pendingIntent == null) {

                            Log.e(
                                TAG,
                                "PendingIntent is NULL"
                            )

                            Toast.makeText(
                                context,
                                "Google authorization could not start",
                                Toast.LENGTH_LONG
                            ).show()

                            return@addOnSuccessListener
                        }


                        try {

                            val intentSender =
                                pendingIntent.intentSender

                            val intentSenderRequest =
                                IntentSenderRequest
                                    .Builder(intentSender)
                                    .build()


                            Log.d(
                                TAG,
                                "Launching Google authorization UI"
                            )

                            launcher.launch(
                                intentSenderRequest
                            )

                        } catch (e: Exception) {

                            Log.e(
                                TAG,
                                "Could not launch Google authorization",
                                e
                            )

                            Toast.makeText(
                                context,
                                "Could not open Google authorization",
                                Toast.LENGTH_LONG
                            ).show()
                        }

                    } else {

                        // ==================================================
                        // NO RESOLUTION REQUIRED
                        // ==================================================

                        Log.d(
                            TAG,
                            "No Google resolution required"
                        )

                        processAuthorizationResult(
                            result.serverAuthCode,
                            result.accessToken
                        )
                    }
                }

                .addOnFailureListener { exception ->

                    Log.e(
                        TAG,
                        "=========================================="
                    )

                    Log.e(
                        TAG,
                        "GOOGLE AUTHORIZATION FAILED"
                    )

                    Log.e(
                        TAG,
                        "=========================================="
                    )

                    Log.e(
                        TAG,
                        "Exception type: ${exception.javaClass.name}"
                    )

                    Log.e(
                        TAG,
                        "Exception message: ${exception.message}"
                    )

                    Log.e(
                        TAG,
                        "Full exception:",
                        exception
                    )


                    Toast.makeText(
                        context,
                        "Gmail authorization failed: ${exception.message}",
                        Toast.LENGTH_LONG
                    ).show()
                }

        } catch (e: Exception) {

            Log.e(
                TAG,
                "Unexpected Gmail authorization error",
                e
            )

            Toast.makeText(
                context,
                "Gmail connection error: ${e.message}",
                Toast.LENGTH_LONG
            ).show()
        }
    }


    // ============================================================
    // PROCESS AUTHORIZATION RESULT
    // ============================================================

    private fun processAuthorizationResult(
        serverAuthCode: String?,
        accessToken: String?
    ) {

        Log.d(TAG, "==========================================")
        Log.d(TAG, "PROCESSING AUTHORIZATION DATA")
        Log.d(TAG, "==========================================")


        // ========================================================
        // SERVER AUTHORIZATION CODE
        // ========================================================

        if (!serverAuthCode.isNullOrBlank()) {

            Log.d(
                TAG,
                "SERVER AUTHORIZATION CODE RECEIVED"
            )

            // NEVER print the actual authorization code.

            onAuthorizationCode(
                serverAuthCode
            )

            return
        }


        // ========================================================
        // ACCESS TOKEN
        // ========================================================

        if (!accessToken.isNullOrBlank()) {

            Log.d(
                TAG,
                "Existing Gmail authorization detected"
            )

            onAlreadyAuthorized()

            return
        }


        // ========================================================
        // NOTHING RECEIVED
        // ========================================================

        Log.e(
            TAG,
            "NO AUTHORIZATION CODE OR ACCESS TOKEN RECEIVED"
        )

        Toast.makeText(
            context,
            "Gmail authorization was not completed",
            Toast.LENGTH_LONG
        ).show()
    }


    // ============================================================
    // GOOGLE ACTIVITY RESULT
    // ============================================================

    fun handleAuthorizationResult(
        data: Intent?
    ) {

        Log.d(TAG, "==========================================")
        Log.d(TAG, "PROCESSING GOOGLE AUTHORIZATION RESULT")
        Log.d(TAG, "==========================================")


        if (data == null) {

            Log.e(
                TAG,
                "Google returned NULL Intent"
            )

            Toast.makeText(
                context,
                "Google authorization returned no data",
                Toast.LENGTH_LONG
            ).show()

            return
        }


        try {

            val authorizationClient =
                Identity.getAuthorizationClient(context)


            val result =
                authorizationClient
                    .getAuthorizationResultFromIntent(data)


            Log.d(
                TAG,
                "Authorization result received"
            )

            Log.d(
                TAG,
                "hasServerAuthCode=${
                    !result.serverAuthCode.isNullOrBlank()
                }"
            )

            Log.d(
                TAG,
                "hasAccessToken=${
                    !result.accessToken.isNullOrBlank()
                }"
            )


            processAuthorizationResult(
                result.serverAuthCode,
                result.accessToken
            )

        } catch (e: Exception) {

            Log.e(
                TAG,
                "ERROR PROCESSING GOOGLE AUTH RESULT",
                e
            )

            Toast.makeText(
                context,
                "Authorization result error: ${e.message}",
                Toast.LENGTH_LONG
            ).show()
        }
    }
}