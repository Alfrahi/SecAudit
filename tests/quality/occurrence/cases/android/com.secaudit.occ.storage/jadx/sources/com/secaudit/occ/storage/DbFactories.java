package com.secaudit.occ.storage;

import android.content.Context;
import androidx.room.Room;
import androidx.sqlite.db.SupportSQLiteOpenHelper;
import com.tencent.mmkv.MMKV;
import io.realm.RealmConfiguration;

/** Database-factory call sites: unencrypted-store defects, their encrypted siblings, and one positive control. */
public class DbFactories {

    public Object buildRealm() {
        // Defect: Realm configured without an encryption key.
        return new RealmConfiguration.Builder().name("local.realm").build();
    }

    public Object buildEncryptedRealm(byte[] key64) {
        // Clean near-miss: the builder chain carries an encryption key.
        return new RealmConfiguration.Builder().encryptionKey(key64).build();
    }

    public Object buildRoom(Context ctx) {
        // Defect: Room created without an encrypted open-helper factory.
        return Room.databaseBuilder(ctx, DbFactories.class, "app_plain.db").build();
    }

    public Object buildEncryptedRoom(Context ctx, SupportSQLiteOpenHelper.Factory factory) {
        // Clean near-miss: an encrypted helper factory is attached to the builder.
        return Room.databaseBuilder(ctx, DbFactories.class, "vault.db")
                .openHelperFactory(factory)
                .build();
    }

    public Object initMmkv() {
        // Defect: MMKV initialized without a crypt key.
        return MMKV.defaultMMKV();
    }

    public Object initEncryptedMmkv(String cryptKey) {
        // Clean near-miss: a non-null crypt key is supplied.
        return MMKV.defaultMMKV(MMKV.SINGLE_PROCESS_MODE, cryptKey);
    }

    public Object openSqlCipher(java.io.File dbFile, String passphrase) {
        // Positive control: SQLCipher encrypted database engine in use.  The
        // fully-qualified single call site keeps the engine evidence to one
        // attributed location.
        return net.sqlcipher.database.SQLiteDatabase.openOrCreateDatabase(dbFile, passphrase, null);
    }
}