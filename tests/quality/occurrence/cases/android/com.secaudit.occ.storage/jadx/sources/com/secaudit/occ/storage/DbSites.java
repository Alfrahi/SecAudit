package com.secaudit.occ.storage;

import android.content.Context;
import android.database.sqlite.SQLiteDatabase;

/** Database call sites: SQL-construction and plaintext-database defects with clean near-misses. */
public class DbSites {

    public void queryAccount(SQLiteDatabase db, String owner) {
        // Defect: string-concatenated SQL.
        db.rawQuery("SELECT * FROM accounts WHERE owner='" + owner + "'", null);
    }

    public void queryAccountSafely(SQLiteDatabase db, String owner) {
        // Clean near-miss: a bound placeholder never concatenates user input.
        db.rawQuery("SELECT id, role FROM accounts WHERE owner = ?", new String[]{owner});
    }

    public void openCredentialDb(Context ctx) {
        // Defect: a plaintext SQLite file named for credentials.
        ctx.openOrCreateDatabase("credentials_cache.db", Context.MODE_PRIVATE, null);
    }
}