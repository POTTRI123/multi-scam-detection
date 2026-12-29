package com.example.multispamdetector.gmail

import android.content.Context
import android.util.Log

import com.google.android.gms.auth.api.identity.AuthorizationResult
import com.google.android.gms.auth.api.identity.Identity

class GmailApi(
    private val context: Context
) {

    companion object {
        private const val TAG = "GmailApi"
    }

    fun getAuthorizationResult(
        result: AuthorizationResult
    ) {

        Log.d(
            TAG,
            "Authorization result received"
        )

        val accessToken =
            result.accessToken

        if (accessToken != null) {

            Log.d(
                TAG,
                "Gmail access token received"
            )

        } else {

            Log.e(
                TAG,
                "Gmail access token is null"
            )
        }
    }
}