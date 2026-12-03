package com.secaudit.synthetic.vuln;

import android.app.PendingIntent;
import android.content.Context;
import android.content.Intent;
import android.media.projection.MediaProjectionManager;
import android.net.Uri;
import android.os.ParcelFileDescriptor;
import android.webkit.WebView;
import androidx.datastore.core.DataStoreFactory;
import com.google.crypto.tink.integration.android.AndroidKeysetManager;
import java.io.File;

public class ExtraVulnCases {
    public ParcelFileDescriptor openFile(Uri uri, String mode) throws Exception {
        String name = uri.getLastPathSegment();
        File f = new File("/data/data/com.secaudit.synthetic.vuln/files", name);
        return ParcelFileDescriptor.open(f, ParcelFileDescriptor.MODE_READ_ONLY);
    }

    public void pendingIntentHijack(Context ctx) {
        Intent implicit = new Intent("com.secaudit.synthetic.vuln.UNSAFE");
        PendingIntent.getActivity(ctx, 0, implicit, PendingIntent.FLAG_MUTABLE | PendingIntent.FLAG_ALLOW_UNSAFE_IMPLICIT_INTENT);
    }

    public void mediaProjection(Context ctx) {
        MediaProjectionManager mpm = (MediaProjectionManager) ctx.getSystemService(Context.MEDIA_PROJECTION_SERVICE);
        mpm.createScreenCaptureIntent();
    }

    public void encryptedDataStore(Context ctx) {
        AndroidKeysetManager.Builder b = new AndroidKeysetManager.Builder();
        DataStoreFactory.INSTANCE.create(null, null, null, null, null);
    }

    public void evalJs(WebView webView, String userInput) {
        webView.evaluateJavascript("javascript:handle(" + userInput + ")", null);
    }
}
