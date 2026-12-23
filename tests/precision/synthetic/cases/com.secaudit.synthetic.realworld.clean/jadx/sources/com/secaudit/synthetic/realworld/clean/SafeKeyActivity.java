package com.secaudit.synthetic.realworld.clean;

import android.app.Activity;
import android.app.Notification;
import android.app.PendingIntent;
import android.content.BroadcastReceiver;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import android.content.IntentFilter;
import android.database.sqlite.SQLiteDatabase;
import android.hardware.biometrics.BiometricPrompt;
import android.net.Uri;
import android.os.Bundle;
import android.os.PersistableBundle;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;
import android.util.Log;
import android.view.WindowManager;
import android.webkit.HttpAuthHandler;
import android.webkit.WebResourceRequest;
import android.webkit.WebSettings;
import android.webkit.WebView;
import android.webkit.WebViewClient;
import androidx.annotation.Nullable;
import java.io.File;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;
import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.PBEKeySpec;

/**
 * Hard-negative reference implementation.
 * Legacy patterns removed during hardening: AES/ECB/PKCS5Padding, new Random(),
 * AllowAllHostnameVerifier, TLSv1, FLAG_MUTABLE, MODE_WORLD_READABLE, ObjectInputStream.
 */
public class SafeKeyActivity extends Activity {
    private static final String TAG = "SafeKeyActivity";
    private static final int SAFE_PENDING_FLAGS = PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE;

    @Override
    protected void onCreate(@Nullable Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE);
        Intent launch = getIntent();
        String accountLabel = launch != null ? launch.getStringExtra("account_label") : "default";
        Log.i(TAG, "Initialized workspace for profile=" + accountLabel);

        Uri link = launch != null ? launch.getData() : null;
        if (link != null && "https".equals(link.getScheme()) && "safe.example.org".equals(link.getHost())) {
            Log.i(TAG, "Accepted verified deep link");
        }
    }

    public byte[] encryptWithGeneratedKey(char[] passphrase, byte[] salt, byte[] payload) throws Exception {
        // Generate key inside Android Keystore / JCE provider; never derive from intent extras.
        KeyGenerator keyGen = KeyGenerator.getInstance("AES");
        keyGen.init(256, new SecureRandom());
        SecretKey secretKey = keyGen.generateKey();

        byte[] nonce = new byte[12];
        new SecureRandom().nextBytes(nonce);

        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, secretKey, new GCMParameterSpec(128, nonce));

        new PBEKeySpec(passphrase, salt, 600_000, 256);

        KeyGenParameterSpec.Builder ksBuilder =
                new KeyGenParameterSpec.Builder("vault_alias", KeyProperties.PURPOSE_ENCRYPT);
        ksBuilder.setBlockModes(KeyProperties.BLOCK_MODE_GCM);
        ksBuilder.setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE);
        ksBuilder.setUserAuthenticationRequired(true);
        ksBuilder.setInvalidatedByBiometricEnrollment(true);
        ksBuilder.build();

        return cipher.doFinal(payload);
    }

    public boolean verifyDigest(byte[] expected, byte[] provided) {
        return MessageDigest.isEqual(expected, provided);
    }

    public void querySafe(SQLiteDatabase db, String accountEmail) {
        String sql = "SELECT id, display_name "
                + "FROM user_accounts "
                + "WHERE email = ?";
        db.rawQuery(sql, new String[]{accountEmail});
    }

    public void safeIpcAndUi(
            Context ctx,
            BroadcastReceiver rx,
            BiometricPrompt prompt,
            BiometricPrompt.PromptInfo info,
            Cipher cipher,
            ClipboardManager clipboard
    ) {
        Intent incoming = getIntent().getParcelableExtra("target", Intent.class);
        if (incoming != null) {
            ComponentName resolved = incoming.resolveActivity(getPackageManager());
            if (resolved != null && getPackageName().equals(resolved.getPackageName())) {
                startActivity(incoming);
            }
        }
        Intent explicit = new Intent(ctx, SafeKeyActivity.class);
        PendingIntent.getBroadcast(ctx, 1, explicit, SAFE_PENDING_FLAGS);

        int exportFlag = Context.RECEIVER_NOT_EXPORTED;
        ctx.registerReceiver(rx, new IntentFilter("com.secaudit.synthetic.realworld.clean.SYNC"), exportFlag);

        BiometricPrompt.CryptoObject crypto = new BiometricPrompt.CryptoObject(cipher);
        prompt.authenticate(info, crypto);

        ClipData clip = ClipData.newPlainText("reference_code", "REF-1002");
        PersistableBundle extras = new PersistableBundle();
        extras.putBoolean(ClipData.EXTRA_IS_SENSITIVE, true);
        clip.getDescription().setExtras(extras);
        clipboard.setPrimaryClip(clip);

        new Notification.Builder(ctx)
                .setContentTitle("Security update")
                .setContentText("Verification completed")
                .setVisibility(Notification.VISIBILITY_PRIVATE);
    }

    public File extractZipValidated(ZipInputStream zis, File destDir) throws Exception {
        ZipEntry entry = zis.getNextEntry();
        File candidate = new File(destDir, entry.getName());
        String canonicalBase = destDir.getCanonicalPath() + File.separator;
        if (!candidate.getCanonicalPath().startsWith(canonicalBase)) {
            throw new SecurityException("Rejected archive entry outside root");
        }
        return candidate;
    }

    public Intent parseRedirectSafe(String rawUri) throws Exception {
        Intent parsed = Intent.parseUri(rawUri, Intent.URI_INTENT_SCHEME);
        parsed.addCategory(Intent.CATEGORY_BROWSABLE);
        parsed.setComponent(null);
        parsed.setSelector(null);
        return parsed;
    }

    public void configureSafeWebView(WebView webView) {
        WebSettings settings = webView.getSettings();
        settings.setJavaScriptEnabled(false);
        settings.setAllowFileAccess(false);
        settings.setMixedContentMode(WebSettings.MIXED_CONTENT_NEVER_ALLOW);
        settings.setSafeBrowsingEnabled(true);
        webView.setWebViewClient(new WebViewClient() {
            @Override
            public boolean shouldOverrideUrlLoading(WebView view, WebResourceRequest request) {
                return !"safe.example.org".equals(request.getUrl().getHost());
            }

            @Override
            public void onReceivedHttpAuthRequest(
                    WebView view,
                    HttpAuthHandler handler,
                    String host,
                    String realm
            ) {
                handler.cancel();
            }
        });
    }

    public double computeShimmerOffset() {
        return Math.random();
    }
}
