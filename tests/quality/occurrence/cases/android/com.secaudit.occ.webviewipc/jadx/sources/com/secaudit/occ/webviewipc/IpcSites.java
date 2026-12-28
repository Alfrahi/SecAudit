package com.secaudit.occ.webviewipc;

import android.app.PendingIntent;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.content.Intent;

/** IPC defects: command execution, dynamic loading, mutable PendingIntents, intent extras, clipboard. */
public class IpcSites {

    public Process runDiagnostic(String command) throws Exception {
        // Defect: runtime command execution.
        return Runtime.getRuntime().exec(new String[]{"/system/bin/sh", "-c", command});
    }

    public ClassLoader loadPlugin(String dexPath, ClassLoader parent) {
        // Defect: runtime-loaded code cannot be statically audited.  The
        // fully-qualified name keeps the engine evidence to one attributed
        // location (an import line would be a second, unattributable hit).
        return new dalvik.system.DexClassLoader(dexPath, null, null, parent);
    }

    public PendingIntent mutablePending(Context ctx, Intent target) {
        // Defect: a mutable PendingIntent lets third parties fill in the target.
        return PendingIntent.getActivity(ctx, 0, target, PendingIntent.FLAG_MUTABLE);
    }

    public PendingIntent immutablePending(Context ctx, Intent target) {
        // Clean near-miss: FLAG_IMMUTABLE keeps the PendingIntent immutable.
        return PendingIntent.getActivity(ctx, 1, target, PendingIntent.FLAG_IMMUTABLE);
    }

    public String consumeTarget(Intent intent) {
        // Defect: an untrusted Intent extra consumed without validation.
        return intent.getStringExtra("target");
    }

    public void redirect(Context ctx, Intent self) {
        // Defect: an Intent extra forwarded straight into startActivity.
        ctx.startActivity((Intent) self.getParcelableExtra("next"));
    }

    public void copyToClipboard(ClipboardManager cm, String authToken) {
        // Defect: sensitive material copied to the system clipboard.
        cm.setPrimaryClip(ClipData.newPlainText("session token", authToken));
    }

    public void copyReference(ClipboardManager cm, String reference) {
        // Clean near-miss: a non-sensitive reference copy stays silent.
        cm.setPrimaryClip(ClipData.newPlainText("reference", reference));
    }
}