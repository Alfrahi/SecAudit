package com.secaudit.fixture;

import android.app.Service;
import android.content.Intent;
import android.os.IBinder;

public class SyncService extends Service {
    @Override
    public IBinder onBind(Intent intent) { return null; }

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        new VulnApp().logSession(VulnApp.AUTH_TOKEN);
        new VulnApp().broadcastToken(this, VulnApp.AUTH_TOKEN);
        return START_STICKY;
    }
}
