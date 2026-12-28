package com.secaudit.occ.network;

import javax.net.ssl.HostnameVerifier;
import javax.net.ssl.SSLSession;

/** Hostname-verifier defects and the strict verifier near-miss. */
public class HostnameSites {

    public HostnameVerifier acceptingVerifier() {
        // Defect: the verifier unconditionally accepts every hostname.
        return new HostnameVerifier() {
            @Override
            public boolean verify(String hostname, SSLSession session) {
                return true;
            }
        };
    }

    public HostnameVerifier strictVerifier(final String expectedHost) {
        // Clean near-miss: a verifier that compares the host stays silent.
        return new HostnameVerifier() {
            @Override
            public boolean verify(String hostname, SSLSession session) {
                return expectedHost.equals(hostname);
            }
        };
    }
}