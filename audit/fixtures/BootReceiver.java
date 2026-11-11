package com.secaudit.fixture;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;

public class BootReceiver extends BroadcastReceiver {
    @Override
    public void onReceive(Context ctx, Intent intent) {
        new VulnApp().logSession(VulnApp.AUTH_TOKEN);
        new VulnApp().broadcastToken(ctx, VulnApp.AUTH_TOKEN);
    }
}
