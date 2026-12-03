package com.secaudit.synthetic.vuln;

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
import android.location.LocationManager;
import android.net.Uri;
import android.os.Bundle;
import android.os.ParcelFileDescriptor;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;
import android.security.keystore.KeyProtection;
import android.telephony.SmsManager;
import android.telephony.TelephonyManager;
import android.util.Log;
import android.view.WindowManager;
import android.webkit.HttpAuthHandler;
import android.webkit.WebResourceRequest;
import android.webkit.WebSettings;
import android.webkit.WebView;
import android.webkit.WebViewClient;

import org.apache.http.conn.ssl.AllowAllHostnameVerifier;

import java.io.File;
import java.io.InputStream;
import java.io.ObjectInputStream;
import java.security.KeyPairGenerator;
import java.security.SecureRandom;
import java.security.spec.ECGenParameterSpec;
import java.util.Random;
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLSocket;

public class VulnMainActivity extends Activity {
    public void weakCryptoAndSecrets(byte[] rawKeyBytes, char[] passphrase, byte[] salt) throws Exception {
        byte[] nonce = new byte[16];
        new Random().nextBytes(nonce);

        new PBEKeySpec(passphrase, salt, 1000, 256);
        Cipher.getInstance("RSA/ECB/PKCS1Padding");
        Cipher.getInstance("DES");
        new SecretKeySpec(rawKeyBytes, "AES");

        new KeyGenParameterSpec.Builder("k_no_auth", KeyProperties.PURPOSE_ENCRYPT)
                .setAttestationChallenge("fixed-challenge".getBytes())
                .setInvalidatedByBiometricEnrollment(false)
                .build();
        new KeyProtection.Builder(KeyProperties.PURPOSE_DECRYPT).build();

        KeyPairGenerator rsaGen = KeyPairGenerator.getInstance("RSA");
        rsaGen.initialize(1024);
        new ECGenParameterSpec("secp192r1");

        SecureRandom seeded = new SecureRandom();
        seeded.setSeed(987654321L);

        byte[] fixedIv = new byte[]{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12};
        new GCMParameterSpec(128, fixedIv);
    }

    public boolean verifyHmac(String computedSignature, String expectedSignature) {
        return computedSignature.equals(expectedSignature);
    }

    public void queryDatabase(SQLiteDatabase db, String username) {
        db.rawQuery("SELECT * FROM accounts WHERE owner='" + username + "'", null);
    }

    public void ipcAndBiometric(Context ctx, BroadcastReceiver rx, BiometricPrompt prompt,
                                BiometricPrompt.PromptInfo promptInfo, ClipboardManager cm,
                                String userOtp, int pendingFlags) {
        Intent target = getIntent().getParcelableExtra("next_intent");
        startActivity(getIntent().getParcelableExtra("next_intent"));
        if (target != null) {
            Intent explicit = new Intent(ctx, VulnMainActivity.class);
            PendingIntent.getBroadcast(ctx, 101, explicit, PendingIntent.FLAG_MUTABLE);
            PendingIntent.getActivity(ctx, 102, explicit, pendingFlags);
        }
        ctx.registerReceiver(rx, new IntentFilter("com.secaudit.synthetic.EVENT"));
        prompt.authenticate(promptInfo);
        cm.setPrimaryClip(ClipData.newPlainText("otp_clip", userOtp));
    }

    public ParcelFileDescriptor openFile(Uri uri, String mode) throws Exception {
        File rootDir = new File("/data/local/tmp/files");
        File requested = new File(rootDir, uri.getLastPathSegment());
        return ParcelFileDescriptor.open(requested, ParcelFileDescriptor.MODE_READ_ONLY);
    }

    public void configureNetworkAndWebView(WebView webView, SSLSocket sslSocket) throws Exception {
        SSLContext.getInstance("TLSv1");
        sslSocket.setEnabledProtocols(new String[]{"TLSv1.1"});
        sslSocket.setEnabledCipherSuites(new String[]{"TLS_RSA_WITH_RC4_128_SHA"});
        new AllowAllHostnameVerifier();

        WebSettings settings = webView.getSettings();
        settings.setMixedContentMode(WebSettings.MIXED_CONTENT_ALWAYS_ALLOW);
        settings.setSafeBrowsingEnabled(false);
        settings.setSavePassword(true);

        webView.setWebViewClient(new WebViewClient() {
            @Override
            public boolean shouldOverrideUrlLoading(WebView view, WebResourceRequest request) {
                view.loadUrl(request.getUrl().toString());
                return true;
            }

            @Override
            public void onReceivedHttpAuthRequest(WebView view, HttpAuthHandler handler, String host, String realm) {
                handler.proceed("guest", "guest");
            }
        });
    }

    public void parseDeepLink(String rawUri) throws Exception {
        Intent parsed = Intent.parseUri(rawUri, Intent.URI_INTENT_SCHEME);
        startActivity(parsed);
    }

    public Object loadUntrustedArchiveAndObject(ZipInputStream zis, File destDir, InputStream objStream) throws Exception {
        ZipEntry entry = zis.getNextEntry();
        File entryOut = new File(destDir, entry.getName());
        entryOut.getName();
        return new ObjectInputStream(objStream).readObject();
    }

    public void privacyAndSecrets(Context ctx, TelephonyManager tm, SmsManager sms, LocationManager lm,
                                  String token, String sessionSecret) throws Exception {
        ctx.openFileOutput("session.json", Context.MODE_WORLD_READABLE);
        File.createTempFile("session_", ".tmp");
        String aws = "AKIAIOSFODNN7EXAMPLE";
        String fb = "https://secaudit-synth-test.firebaseio.com";
        String slack = "https://hooks.slack.com/services/T000SYNTH01/B000SYNTH02/SynthFakeWebhookToken12345";
        String stripe = "sk_live_000000000000000000000000Synth";
        String google = "AIzaSyD00000000000000000000000000Synth1";
        String jwt = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJzeW50aC10ZXN0In0.SynthTestSigValue000000";
        String pem = "-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEA000SYNTHETICTESTKEYDATA000\n-----END RSA PRIVATE KEY-----";
        Log.d("Auth", "auth bearer token=" + sessionSecret);
        Log.i("Net", token);
        tm.getImei();
        sms.sendTextMessage("+15550100", null, aws + fb + slack + stripe + google + jwt + pem, null, null);
        lm.getLastKnownLocation(LocationManager.GPS_PROVIDER);
        ctx.getPackageManager().getInstalledPackages(0);
        int overlayType = WindowManager.LayoutParams.TYPE_APPLICATION_OVERLAY;
        new Notification.Builder(ctx)
                .setContentText("OTP code: 123456")
                .setVisibility(Notification.VISIBILITY_PUBLIC);
    }

    public boolean onFilterTouchEventForSecurity(android.view.MotionEvent event) {
        return true;
    }

    public void weakPlatformAuthAndUiControls(Context ctx, android.widget.EditText otpInput,
                                            android.widget.EditText passwordInput,
                                            android.view.View tapView, WebView webView) throws Exception {
        getWindow().clearFlags(WindowManager.LayoutParams.FLAG_SECURE);
        tapView.setFilterTouchesWhenObscured(false);
        otpInput.setInputType(android.text.InputType.TYPE_CLASS_NUMBER);
        passwordInput.setImportantForAutofill(android.view.View.IMPORTANT_FOR_AUTOFILL_NO);
        new BiometricPrompt.PromptInfo.Builder().setDeviceCredentialAllowed(true).build();
        java.security.Signature.getInstance("SHA1withRSA");
        SSLSocket rawSock = (SSLSocket) javax.net.ssl.SSLSocketFactory.getDefault().createSocket("api.example.com", 443);
        rawSock.startHandshake();
        ctx.startService(new Intent("com.secaudit.synthetic.INTERNAL_SYNC"));
        Uri deepUri = getIntent().getData();
        webView.loadUrl(deepUri.toString());
        android.os.StrictMode.enableDefaults();
    }
}
