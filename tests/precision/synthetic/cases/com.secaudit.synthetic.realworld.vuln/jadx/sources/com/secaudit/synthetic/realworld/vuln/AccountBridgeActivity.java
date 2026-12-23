package com.secaudit.synthetic.realworld.vuln;

import android.app.Activity;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Intent;
import android.database.sqlite.SQLiteDatabase;
import android.hardware.biometrics.BiometricPrompt;
import android.os.Bundle;
import android.util.Log;
import android.webkit.HttpAuthHandler;
import android.webkit.WebResourceRequest;
import android.webkit.WebSettings;
import android.webkit.WebView;
import android.webkit.WebViewClient;
import androidx.annotation.Nullable;
import java.io.File;
import java.io.InputStream;
import java.io.ObjectInputStream;
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLSocket;
import org.apache.http.conn.ssl.AllowAllHostnameVerifier;

public class AccountBridgeActivity extends Activity {
    private static final String TAG = "AccountBridge";

    @Override
    protected void onCreate(@Nullable Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        String nextUri = getIntent().getStringExtra("next_uri");
        if (nextUri != null) {
            try {
                Intent parsed = Intent.parseUri(nextUri, Intent.URI_INTENT_SCHEME);
                startActivity(parsed);
            } catch (Exception ignored) {
                finish();
            }
        }
    }

    public void findAccount(SQLiteDatabase db, String accountName) {
        String sql = "SELECT id, email FROM user_accounts WHERE email = '"
                + accountName
                + "'";
        db.rawQuery(sql, null);
    }

    public Object readArchiveAndObject(
            ZipInputStream zis,
            File targetDir,
            InputStream stream
    ) throws Exception {
        ZipEntry entry = zis.getNextEntry();
        File destination = new File(targetDir, entry.getName());
        destination.getPath();
        ObjectInputStream ois = new ObjectInputStream(stream);
        return ois.readObject();
    }

    public void configureBridgeWebView(WebView webView, SSLSocket socket, String userExpr) throws Exception {
        SSLContext.getInstance("TLSv1.1");
        socket.setEnabledCipherSuites(new String[]{"TLS_RSA_WITH_RC4_128_SHA"});
        new AllowAllHostnameVerifier();

        WebSettings settings = webView.getSettings();
        settings.setMixedContentMode(WebSettings.MIXED_CONTENT_ALWAYS_ALLOW);
        webView.evaluateJavascript("window.onProfile(" + userExpr + ")", null);
        webView.setWebViewClient(new WebViewClient() {
            @Override
            public boolean shouldOverrideUrlLoading(WebView view, WebResourceRequest request) {
                view.loadUrl(request.getUrl().toString());
                return true;
            }

            @Override
            public void onReceivedHttpAuthRequest(
                    WebView view,
                    HttpAuthHandler handler,
                    String host,
                    String realm
            ) {
                handler.proceed("guest", "guest");
            }
        });
    }

    public void handleAuthAndSecrets(
            BiometricPrompt prompt,
            BiometricPrompt.PromptInfo info,
            ClipboardManager clipboard,
            String otpCode,
            String bearerToken
    ) {
        prompt.authenticate(info);
        new BiometricPrompt.PromptInfo.Builder()
                .setDeviceCredentialAllowed(true)
                .build();
        clipboard.setPrimaryClip(ClipData.newPlainText("verification_otp", otpCode));
        Log.d(TAG, "auth token=" + bearerToken);
    }
}
