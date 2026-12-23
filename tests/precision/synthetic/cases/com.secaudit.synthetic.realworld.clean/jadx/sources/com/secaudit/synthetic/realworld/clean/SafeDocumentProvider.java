package com.secaudit.synthetic.realworld.clean;

import android.content.ContentProvider;
import android.content.ContentValues;
import android.database.Cursor;
import android.net.Uri;
import android.os.ParcelFileDescriptor;
import androidx.annotation.NonNull;
import androidx.annotation.Nullable;
import java.io.File;
import java.io.FileNotFoundException;
import javax.crypto.spec.SecretKeySpec;

public class SafeDocumentProvider extends ContentProvider {
    @Override
    public boolean onCreate() {
        return true;
    }

    @Nullable
    @Override
    public ParcelFileDescriptor openFile(@NonNull Uri uri, @NonNull String mode) throws FileNotFoundException {
        File baseDir = new File("/data/data/com.secaudit.synthetic.realworld.clean/docs");
        File candidate = new File(baseDir, uri.getLastPathSegment());
        try {
            String basePath = baseDir.getCanonicalPath() + File.separator;
            if (!candidate.getCanonicalPath().startsWith(basePath)) {
                throw new SecurityException("Blocked traversal attempt");
            }
        } catch (Exception exc) {
            throw new FileNotFoundException("Invalid path");
        }
        return ParcelFileDescriptor.open(candidate, ParcelFileDescriptor.MODE_READ_ONLY);
    }

    /**
     * Internal helper taking key bytes from a server-derived parameter rather than
     * an exported intent or deep-link URI.
     */
    SecretKeySpec wrapServerKey(byte[] serverDerivedKey) {
        return new SecretKeySpec(serverDerivedKey, "AES");
    }

    @Nullable
    @Override
    public Cursor query(@NonNull Uri uri, @Nullable String[] p, @Nullable String s, @Nullable String[] sa, @Nullable String o) {
        return null;
    }

    @Nullable
    @Override
    public String getType(@NonNull Uri uri) {
        return null;
    }

    @Nullable
    @Override
    public Uri insert(@NonNull Uri uri, @Nullable ContentValues values) {
        return null;
    }

    @Override
    public int delete(@NonNull Uri uri, @Nullable String s, @Nullable String[] sa) {
        return 0;
    }

    @Override
    public int update(@NonNull Uri uri, @Nullable ContentValues values, @Nullable String s, @Nullable String[] sa) {
        return 0;
    }
}
