package com.secaudit.fixture

import android.webkit.WebView
import android.webkit.WebViewClient
import android.webkit.SslErrorHandler
import android.net.http.SslError
import java.net.URL

class KotlinSample {
    val insecureIv = byteArrayOf(0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10)

    val client = object : WebViewClient() {
        override fun onReceivedSslError(view: WebView?, handler: SslErrorHandler?, error: SslError?) {
            handler?.proceed()
        }
    }

    companion object {
        const val API_SECRET_TOKEN = "sk_live_99887766554433221100"
    }

    suspend fun fetchExternalData(): String {
        return URL("http://api.insecure.org/feed").readText()
    }
}
