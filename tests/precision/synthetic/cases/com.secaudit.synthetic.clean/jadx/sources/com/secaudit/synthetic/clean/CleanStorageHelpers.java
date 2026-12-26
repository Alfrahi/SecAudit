package com.secaudit.synthetic.clean;

import android.content.Context;
import androidx.room.Room;
import com.tencent.mmkv.MMKV;
import io.realm.RealmConfiguration;
import net.sqlcipher.database.SupportFactory;
import java.io.File;

public class CleanStorageHelpers {
    public File appScopedExternalDir(Context ctx) {
        // Recommended external-storage pattern: app-scoped, no storage permission.
        return ctx.getExternalFilesDir(null);
    }

    public Object openEncryptedRealm(byte[] key64) {
        return new RealmConfiguration.Builder().encryptionKey(key64).build();
    }

    public Object openEncryptedRoom(Context ctx, byte[] passphrase) {
        SupportFactory factory = new SupportFactory(passphrase);
        return Room.databaseBuilder(ctx, CleanStorageHelpers.class, "vault.db")
                .openHelperFactory(factory)
                .build();
    }

    public Object openEncryptedMmkv(String cryptKey) {
        return MMKV.defaultMMKV(MMKV.SINGLE_PROCESS_MODE, cryptKey);
    }

    public Object openSqlCipher(Context ctx, File dbFile, String passphrase) {
        net.sqlcipher.database.SQLiteDatabase.loadLibs(ctx);
        return net.sqlcipher.database.SQLiteDatabase.openOrCreateDatabase(dbFile, passphrase, null);
    }
}
