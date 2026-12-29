package com.example.multispamdetector.gmail

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.AtomicFile
import android.util.Log
import java.io.File
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

internal object GmailSession {
    private const val ALIAS = "automation_gmail_session"

    @Synchronized
    fun write(context: Context, server: String, token: String) {
        val cipher = Cipher.getInstance("AES/GCM/NoPadding").apply {
            init(Cipher.ENCRYPT_MODE, key())
            updateAAD(server.encodeToByteArray())
        }
        val encrypted = cipher.doFinal(token.encodeToByteArray())
        val file = file(context)
        val output = file.startWrite()
        try {
            output.write(cipher.iv + encrypted)
            file.finishWrite(output)
        } catch (error: Exception) {
            file.failWrite(output)
            throw error
        }
    }

    @Synchronized
    fun read(context: Context, server: String): String? {
        val file = file(context)
        if (!file.baseFile.exists()) return null
        return try {
            val bytes = file.readFully()
            require(bytes.size >= 28)
            Cipher.getInstance("AES/GCM/NoPadding").run {
                init(Cipher.DECRYPT_MODE, key(), GCMParameterSpec(128, bytes, 0, 12))
                updateAAD(server.encodeToByteArray())
                doFinal(bytes, 12, bytes.size - 12).decodeToString()
            }
        } catch (error: Exception) {
            Log.w("GmailSession", "Gmail session could not be opened (${error.javaClass.simpleName})")
            null
        }
    }

    @Synchronized
    fun clearIfCurrent(context: Context, server: String, token: String) {
        if (read(context, server) == token) file(context).delete()
    }

    private fun file(context: Context) = AtomicFile(File(context.noBackupFilesDir, "gmail_session"))

    private fun key(): SecretKey {
        val store = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        (store.getKey(ALIAS, null) as? SecretKey)?.let { return it }
        return KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore").run {
            init(
                KeyGenParameterSpec.Builder(ALIAS, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
                    .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                    .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                    .build()
            )
            generateKey()
        }
    }
}
