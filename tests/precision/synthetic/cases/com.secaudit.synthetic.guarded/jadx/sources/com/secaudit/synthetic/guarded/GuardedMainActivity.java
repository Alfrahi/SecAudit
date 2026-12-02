package com.secaudit.synthetic.guarded;

import android.app.Activity;
import android.app.PendingIntent;
import android.content.BroadcastReceiver;
import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import android.content.IntentFilter;
import android.database.sqlite.SQLiteDatabase;
import android.hardware.biometrics.BiometricPrompt;
import android.os.Bundle;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;
import android.util.Log;
import android.view.WindowManager;
import android.webkit.HttpAuthHandler;
import android.webkit.WebView;
import android.webkit.WebViewClient;
import androidx.room.Room;
import com.tencent.mmkv.MMKV;
import net.sqlcipher.database.SupportFactory;
import javax.crypto.Cipher;

public class GuardedMainActivity extends Activity {
    private static final int IMMUTABLE_PI_FLAGS = PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE);
    }

    public void validatedIntentAndReceiverAndPending(Context ctx, BroadcastReceiver rx) {
        Intent incoming = getIntent().getParcelableExtra("target");
        if (incoming != null) {
            ComponentName comp = incoming.resolveActivity(getPackageManager());
            if (comp != null && getPackageName().equals(comp.getPackageName())) {
                startActivity(incoming);
            }
        }

        Intent actionIntent = new Intent(ctx, GuardedMainActivity.class);
        PendingIntent.getBroadcast(ctx, 42, actionIntent, IMMUTABLE_PI_FLAGS);

        int rxFlags = Context.RECEIVER_NOT_EXPORTED;
        ctx.registerReceiver(rx, new IntentFilter("com.secaudit.guarded.SYNC"), rxFlags);
    }

    public void literalSqlConcat(SQLiteDatabase db) {
        String sql = "SELECT id, title "
                + "FROM articles "
                + "WHERE published = 1";
        db.rawQuery(sql, null);
    }

    public void splitBuilders(Context ctx, byte[] roomKey, String mmkvKey, BiometricPrompt prompt,
                              BiometricPrompt.PromptInfo info, Cipher cipher) {
        KeyGenParameterSpec.Builder ksBuilder = new KeyGenParameterSpec.Builder("split_key", KeyProperties.PURPOSE_ENCRYPT);
        ksBuilder.setUserAuthenticationRequired(true);
        ksBuilder.build();

        SupportFactory factory = new SupportFactory(roomKey);
        androidx.room.RoomDatabase.Builder<GuardedMainActivity> dbBuilder =
                Room.databaseBuilder(ctx, GuardedMainActivity.class, "split.db");
        dbBuilder.openHelperFactory(factory);
        dbBuilder.build();

        MMKV.mmkvWithID("guarded_vault", MMKV.SINGLE_PROCESS_MODE, mmkvKey);

        BiometricPrompt.CryptoObject boundCrypto = new BiometricPrompt.CryptoObject(cipher);
        prompt.authenticate(info, boundCrypto);
    }

    public void wordBoundaryLogsAndAuth(WebView webView) {
        Log.d("UiState", "navigation panel expanded; spinner updated; Company ping complete");
        webView.setWebViewClient(new WebViewClient() {
            @Override
            public void onReceivedHttpAuthRequest(WebView view, HttpAuthHandler handler, String host, String realm) {
                handler.cancel();
            }

            public void helperMethodDoesNotCrossBoundary(HttpAuthHandler localHelper) {
                localHelper.toString();
            }
        });
    }
}
