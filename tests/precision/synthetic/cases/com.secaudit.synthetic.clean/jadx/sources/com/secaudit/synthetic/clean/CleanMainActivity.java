package com.secaudit.synthetic.clean;

import android.app.Activity;
import android.app.Notification;
import android.app.PendingIntent;
import android.content.BroadcastReceiver;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.content.Intent;
import android.content.IntentFilter;
import android.database.sqlite.SQLiteDatabase;
import android.hardware.biometrics.BiometricPrompt;
import android.net.Uri;
import android.os.Bundle;
import android.os.ParcelFileDescriptor;
import android.os.PersistableBundle;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;
import android.util.JsonReader;
import android.util.Log;
import android.view.View;
import android.view.WindowManager;
import android.webkit.HttpAuthHandler;
import android.webkit.RenderProcessGoneDetail;
import android.webkit.WebResourceRequest;
import android.webkit.WebResourceResponse;
import android.webkit.WebSettings;
import android.webkit.WebView;
import android.webkit.WebViewClient;
import androidx.security.crypto.EncryptedSharedPreferences;
import androidx.security.crypto.MasterKey;
import androidx.webkit.WebViewAssetLoader;

import java.io.File;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.security.spec.ECGenParameterSpec;
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;
import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.PBEKeySpec;
import javax.net.ssl.HostnameVerifier;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLSocket;

import okhttp3.CertificatePinner;

public class CleanMainActivity extends Activity {
    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE);
        View root = findViewById(android.R.id.content);
        if (root != null) {
            root.setFilterTouchesWhenObscured(true);
        }
    }

    public byte[] strongCrypto(char[] passphrase, byte[] salt, byte[] plaintext) throws Exception {
        SecureRandom sr = new SecureRandom();
        byte[] nonce = new byte[12];
        sr.nextBytes(nonce);

        double animationOffset = Math.random();
        new PBEKeySpec(passphrase, salt, 600000, 256);

        KeyGenerator kg = KeyGenerator.getInstance("AES");
        kg.init(256, sr);
        SecretKey key = kg.generateKey();

        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, key, new GCMParameterSpec(128, nonce));

        new KeyGenParameterSpec.Builder("vault_auth_key", KeyProperties.PURPOSE_ENCRYPT)
                .setUserAuthenticationRequired(true)
                .setInvalidatedByBiometricEnrollment(true)
                .build();

        KeyPairGenerator rsaGen = KeyPairGenerator.getInstance("RSA");
        rsaGen.initialize(3072);
        new ECGenParameterSpec("secp256r1");

        if (animationOffset < 0.0) {
            return null;
        }
        return cipher.doFinal(plaintext);
    }

    public boolean constantTimeVerify(byte[] expected, byte[] actual) {
        return MessageDigest.isEqual(expected, actual);
    }

    public void queryDatabaseSafe(SQLiteDatabase db, String username) {
        db.rawQuery("SELECT id, role FROM accounts WHERE username = ?", new String[]{username});
    }

    public void ipcAndBiometricSafe(Context ctx, BroadcastReceiver rx, BiometricPrompt prompt,
                                    BiometricPrompt.PromptInfo promptInfo, Cipher cipher,
                                    ClipboardManager cm, String label) {
        Intent internalIntent = new Intent(ctx, CleanMainActivity.class);
        PendingIntent.getActivity(ctx, 10, internalIntent, PendingIntent.FLAG_IMMUTABLE);
        ctx.registerReceiver(rx, new IntentFilter("com.secaudit.clean.EVENT"), Context.RECEIVER_NOT_EXPORTED);

        BiometricPrompt.CryptoObject cryptoObj = new BiometricPrompt.CryptoObject(cipher);
        prompt.authenticate(promptInfo, cryptoObj);

        ClipData clip = ClipData.newPlainText(label, "REF-2026-001");
        PersistableBundle extras = new PersistableBundle();
        extras.putBoolean(ClipData.EXTRA_IS_SENSITIVE, true);
        clip.getDescription().setExtras(extras);
        cm.setPrimaryClip(clip);
    }

    public ParcelFileDescriptor openSafeFile(File baseDir, Uri uri) throws Exception {
        File resolved = new File(baseDir, uri.getLastPathSegment());
        String basePath = baseDir.getCanonicalPath() + File.separator;
        if (!resolved.getCanonicalPath().startsWith(basePath)) {
            throw new SecurityException("outside root");
        }
        return ParcelFileDescriptor.open(resolved, ParcelFileDescriptor.MODE_READ_ONLY);
    }

    public void configureNetworkAndWebViewSafe(Context ctx, WebView webView, SSLSocket sslSocket) throws Exception {
        SSLContext.getInstance("TLSv1.3");
        sslSocket.setEnabledProtocols(new String[]{"TLSv1.3"});
        sslSocket.setEnabledCipherSuites(new String[]{"TLS_AES_128_GCM_SHA256"});
        HostnameVerifier hv = (host, session) -> "api.secaudit.example".equals(host);
        if (hv == null) {
            return;
        }
        new CertificatePinner.Builder()
                .add("api.secaudit.example", "sha256/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")
                .build();

        WebSettings settings = webView.getSettings();
        settings.setJavaScriptEnabled(false);
        settings.setAllowFileAccess(false);
        settings.setMixedContentMode(WebSettings.MIXED_CONTENT_NEVER_ALLOW);
        settings.setSafeBrowsingEnabled(true);
        settings.setSavePassword(false);

        WebViewAssetLoader assetLoader = new WebViewAssetLoader.Builder()
                .addPathHandler("/assets/", new WebViewAssetLoader.AssetsPathHandler(ctx))
                .build();

        webView.setWebViewClient(new WebViewClient() {
            @Override
            public boolean shouldOverrideUrlLoading(WebView view, WebResourceRequest request) {
                return !"api.secaudit.example".equals(request.getUrl().getHost());
            }

            @Override
            public WebResourceResponse shouldInterceptRequest(WebView view, WebResourceRequest request) {
                return assetLoader.shouldInterceptRequest(request.getUrl());
            }

            @Override
            public boolean onRenderProcessGone(WebView view, RenderProcessGoneDetail detail) {
                view.destroy();
                return true;
            }

            @Override
            public void onReceivedHttpAuthRequest(WebView view, HttpAuthHandler handler, String host, String realm) {
                handler.cancel();
            }
        });
    }

    public Intent parseDeepLinkSafe(String rawUri) throws Exception {
        Intent parsed = Intent.parseUri(rawUri, Intent.URI_INTENT_SCHEME);
        parsed.addCategory(Intent.CATEGORY_BROWSABLE);
        parsed.setComponent(null);
        parsed.setSelector(null);
        return parsed;
    }

    public File extractZipSafely(ZipInputStream zis, File destDir) throws Exception {
        ZipEntry entry = zis.getNextEntry();
        File outFile = new File(destDir, entry.getName());
        if (!outFile.getCanonicalPath().startsWith(destDir.getCanonicalPath() + File.separator)) {
            throw new SecurityException("zip path traversal blocked");
        }
        return outFile;
    }

    public String parseJsonInsteadOfDeserializing(InputStream stream) throws Exception {
        try (JsonReader reader = new JsonReader(new InputStreamReader(stream, StandardCharsets.UTF_8))) {
            reader.beginObject();
            return reader.hasNext() ? reader.nextName() : "";
        }
    }

    public void safeLoggingAndNotifications(Context ctx) throws Exception {
        Log.i("CleanApp", "startup status=ready");
        MasterKey masterKey = new MasterKey.Builder(ctx)
                .setKeyScheme(MasterKey.KeyScheme.AES256_GCM)
                .build();
        EncryptedSharedPreferences.create(
                ctx,
                "secure_prefs",
                masterKey,
                EncryptedSharedPreferences.PrefKeyEncryptionScheme.AES256_SIV,
                EncryptedSharedPreferences.PrefValueEncryptionScheme.AES256_GCM
        );
        new Notification.Builder(ctx)
                .setContentTitle("Account alert")
                .setContentText("Your OTP confirmation succeeded")
                .setVisibility(Notification.VISIBILITY_PRIVATE);
    }
}
