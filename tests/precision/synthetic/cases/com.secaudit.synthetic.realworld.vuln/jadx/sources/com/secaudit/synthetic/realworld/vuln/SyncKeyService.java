package com.secaudit.synthetic.realworld.vuln;

import android.app.PendingIntent;
import android.app.Service;
import android.content.BroadcastReceiver;
import android.content.Intent;
import android.content.IntentFilter;
import android.os.IBinder;
import androidx.annotation.Nullable;
import javax.crypto.spec.GCMParameterSpec;

public class SyncKeyService extends Service {
    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        if (intent != null) {
            byte[] sessionIv = intent.getByteArrayExtra("session_iv");
            if (sessionIv != null) {
                new GCMParameterSpec(
                        128,
                        sessionIv
                );
            }
        }
        Intent implicitAction = new Intent("com.secaudit.synthetic.realworld.ACTION_SYNC");
        PendingIntent.getBroadcast(
                this,
                77,
                implicitAction,
                PendingIntent.FLAG_MUTABLE
        );
        return START_NOT_STICKY;
    }

    public void attachReceiver(BroadcastReceiver rx) {
        IntentFilter filter = new IntentFilter("com.secaudit.synthetic.realworld.REFRESH");
        registerReceiver(rx, filter);
    }

    @Nullable
    @Override
    public IBinder onBind(Intent intent) {
        return null;
    }
}
