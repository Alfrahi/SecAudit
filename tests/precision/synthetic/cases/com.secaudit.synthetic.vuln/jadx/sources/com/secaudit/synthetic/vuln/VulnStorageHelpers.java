package com.secaudit.synthetic.vuln;

import android.content.Context;
import androidx.room.Room;
import com.tencent.mmkv.MMKV;
import io.realm.RealmConfiguration;

public class VulnStorageHelpers {
    public Object openRealm() {
        return new RealmConfiguration.Builder().name("local.realm").build();
    }

    public Object openRoom(Context ctx) {
        return Room.databaseBuilder(ctx, VulnStorageHelpers.class, "app_unencrypted.db").build();
    }

    public Object openMmkv() {
        return MMKV.defaultMMKV();
    }

    public Object openPlaintextSqlite(Context ctx) {
        return ctx.openOrCreateDatabase("credentials_cache.db", Context.MODE_PRIVATE, null);
    }
}
