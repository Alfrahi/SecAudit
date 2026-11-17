package com.secaudit.fixture;

import android.app.Activity;
import android.os.Bundle;
import android.webkit.WebView;

public class MainActivity extends Activity {

    @Override
    protected void onCreate(Bundle saved) {
        super.onCreate(saved);
        setTitle(R.string.app_name);
        WebView wv = new WebView(this);
        new VulnApp().configureWebView(wv);
        new VulnApp().handleIntent(this);
        new VulnApp().logSession(VulnApp.AUTH_TOKEN);
        new VulnApp().broadcastToken(this, VulnApp.AUTH_TOKEN);
        new VulnApp().saveToken(this, VulnApp.AUTH_TOKEN, "1234");
        try {
            new VulnApp().encryptRandomIv("correct_iv_arbitration");
        } catch (Throwable ignored) {
        }
        new VulnApp().triggerSslErrorProceed(wv);
    }
}
