package com.secaudit.occ.network;

import android.content.Context;
import com.google.android.gms.security.ProviderInstaller;
import okhttp3.CertificatePinner;

/** Positive controls: certificate pinning and the GMS security provider updater. */
public class PinningSites {

    public CertificatePinner buildPinner() {
        // Positive control: an OkHttp CertificatePinner binds connections to expected keys.
        return new CertificatePinner.Builder()
                .add("reports.corp-synth.test", "sha256/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")
                .build();
    }

    public void installSecurityProvider(Context ctx) throws Exception {
        // Positive control: the GMS provider updater patches legacy TLS providers.
        ProviderInstaller.installIfNeeded(ctx);
    }
}