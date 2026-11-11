package com.secaudit.fixture;

import android.app.Activity;
import android.content.BroadcastReceiver;
import android.content.ContentValues;
import android.content.Context;
import android.content.Intent;
import android.net.Uri;
import android.os.Bundle;
import android.util.Log;
import android.webkit.WebSettings;
import android.webkit.WebView;
import android.webkit.WebViewClient;

import java.io.FileOutputStream;
import java.net.URL;
import java.security.MessageDigest;

import javax.crypto.Cipher;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * Deliberately vulnerable fixture app.  Exists only to smoke-test the SecAudit
 * pipeline; every weakness below is intentional.
 */
public class VulnApp {

    // ---- 1. hardcoded secrets -------------------------------------------
    public static final String API_KEY = "sk_live_9f2a7c41b6e3d5801abf";
    public static final String AUTH_TOKEN = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.payload.signature";
    private static final String DB_PASSWORD = "Sup3rS3cretDbPwd!";

    // ---- 2. weak crypto -------------------------------------------------
    public byte[] encryptEcb(String plain) throws Exception {
        Cipher c = Cipher.getInstance("AES/ECB/PKCS5Padding");
        c.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(API_KEY.substring(0, 16).getBytes(), "AES"));
        return c.doFinal(plain.getBytes());
    }

    public byte[] encryptStaticIv(String plain) throws Exception {
        Cipher c = Cipher.getInstance("AES/CBC/PKCS5Padding");
        byte[] iv = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16};
        c.init(Cipher.ENCRYPT_MODE,
                new SecretKeySpec(API_KEY.substring(0, 16).getBytes(), "AES"),
                new IvParameterSpec(iv));
        return c.doFinal(plain.getBytes());
    }

    public byte[] legacyDigest(String password) throws Exception {
        MessageDigest md = MessageDigest.getInstance("MD5");
        return md.digest(password.getBytes());
    }

    // ---- 3. cleartext traffic ------------------------------------------
    public void callApi() throws Exception {
        URL url = new URL("http://api.sec-fixture.test/v1/balance");
        url.openConnection();
    }

    // ---- 4. plaintext storage ------------------------------------------
    public void saveToken(Context ctx, String token, String pin) {
        ctx.getSharedPreferences("creds", Context.MODE_PRIVATE)
                .edit()
                .putString("auth_token", token)
                .putString("user_pin", pin)
                .putString("password", DB_PASSWORD)
                .commit();
        try {
            new FileOutputStream("/sdcard/audit_dump.txt").write(token.getBytes());
        } catch (Exception ignored) { }
    }

    public void storeExternalImage(byte[] data) throws Exception {
        FileOutputStream out = new FileOutputStream(
                android.os.Environment.getExternalStorageDirectory() + "/secret.jpg");
        out.write(data);
    }

    // ---- 5. logging sensitive data --------------------------------------
    public void logSession(String token) {
        Log.d("Session", "token=" + token);
        Log.e("Http", "Authorization: Bearer " + AUTH_TOKEN);
        Log.w("Http", token);
    }

    // ---- 6. WebView misconfig ------------------------------------------
    public void configureWebView(WebView wv) {
        WebSettings s = wv.getSettings();
        s.setJavaScriptEnabled(true);
        s.setAllowFileAccessFromFileURLs(true);
        s.setAllowUniversalAccessFromFileURLs(true);
        wv.addJavascriptInterface(new Bridge(), "nativeBridge");
        wv.setWebViewClient(new WebViewClient() {
            @Override
            public void onReceivedSslError(WebView view,
                                           android.webkit.SslErrorHandler handler,
                                           android.net.http.SslError error) {
                handler.proceed();
            }
        });
    }

    public class Bridge {
        @android.webkit.JavascriptInterface
        public String getToken() { return AUTH_TOKEN; }
    }

    // ---- 7. dynamic code loading ---------------------------------------
    public void loadPlugin(String path) {
        new dalvik.system.DexClassLoader(path, null, null, null);
    }

    // ---- 8. native exec -------------------------------------------------
    public void runRootCheck() {
        try {
            Runtime.getRuntime().exec(new String[]{"su", "-c", "id"});
        } catch (Exception ignored) { }
    }

    // ---- 9. unvalidated intent extra -----------------------------------
    public void handleIntent(Activity a) {
        Intent i = a.getIntent();
        Uri data = i.getData();
        String callback = i.getStringExtra("callback");
        if (callback != null && callback.startsWith("http")) {
            a.getIntent().getParcelableExtra("extra");
        }
        if (data != null) { Log.d("DeepLink", data.toString()); }
    }

    // ---- 10. broadcast leaking data ------------------------------------
    public void broadcastToken(Context ctx, String token) {
        Intent i = new Intent("com.secaudit.fixture.TOKEN");
        i.putExtra("token", token);
        ctx.sendBroadcast(i);
    }

    // ---- 11. provider without restrictions -----------------------------
    public void provide(Context ctx, Uri uri) {
        ContentValues cv = new ContentValues();
        cv.put("secret", DB_PASSWORD);
        ctx.getContentResolver().insert(uri, cv);
    }

    // ---- 12. trusting all TLS ------------------------------------------
    public void badTrustManager() {
        try {
            new javax.net.ssl.X509TrustManager() {
                @Override
                public void checkClientTrusted(java.security.cert.X509Certificate[] c, String a) { }

                @Override
                public void checkServerTrusted(java.security.cert.X509Certificate[] c, String a) { }

                @Override
                public java.security.cert.X509Certificate[] getAcceptedIssuers() { return null; }
            };
        } catch (Exception ignored) { }
    }
}
