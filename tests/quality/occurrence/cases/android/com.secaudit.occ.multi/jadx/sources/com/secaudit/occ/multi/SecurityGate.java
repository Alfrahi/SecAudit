package com.secaudit.occ.multi;

import android.app.KeyguardManager;
import android.content.Context;

/** Positive control: the app verifies device lock before caching secrets. */
public class SecurityGate {

    public boolean deviceLockVerified(Context context) {
        KeyguardManager keyguard = (KeyguardManager) context.getSystemService(Context.KEYGUARD_SERVICE);
        return keyguard != null && keyguard.isDeviceSecure();
    }
}
