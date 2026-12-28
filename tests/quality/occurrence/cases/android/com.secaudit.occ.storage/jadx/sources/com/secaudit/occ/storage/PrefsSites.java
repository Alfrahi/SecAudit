package com.secaudit.occ.storage;

import android.content.Context;
import java.io.File;
import java.io.FileOutputStream;

/** Preference and file persistence sites: plaintext defects and their clean near-misses. */
public class PrefsSites {

    public void writeSessionToken(Context ctx, String token) throws Exception {
        // Defect: a credential-shaped key written to plain SharedPreferences.
        ctx.getSharedPreferences("session", Context.MODE_PRIVATE)
                .edit().putString("auth_token", token).apply();
    }

    public void writeDisplayName(Context ctx, String name) {
        // Clean near-miss: the key carries no sensitive word, so the rule stays silent.
        ctx.getSharedPreferences("profile", Context.MODE_PRIVATE)
                .edit().putString("display_name", name).apply();
    }

    public void openWorldReadableFile(Context ctx) throws Exception {
        // Defect: deprecated world-readable mode on a private file.
        ctx.openFileOutput("cache_payload.bin", Context.MODE_WORLD_READABLE);
    }

    public void openPrivateFile(Context ctx) throws Exception {
        // Clean near-miss: the private mode is not world-accessible.
        ctx.openFileOutput("cache_payload.bin", Context.MODE_PRIVATE);
    }

    public void writeLegacyExport() throws Exception {
        // Defect: world-readable legacy shared-storage path.
        File out = new File("/sdcard/export/report.txt");
        new FileOutputStream(out);
    }

    public File appScopedDir(Context ctx) {
        // Informational usage signal: the recommended app-scoped external API.
        return ctx.getExternalFilesDir(null);
    }
}