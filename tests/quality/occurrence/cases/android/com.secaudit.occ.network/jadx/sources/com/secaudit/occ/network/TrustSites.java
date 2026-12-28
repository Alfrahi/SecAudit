package com.secaudit.occ.network;

import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;
import javax.net.ssl.TrustManager;
import javax.net.ssl.X509TrustManager;

/** Trust-manager defects and the strict validator near-miss. */
public class TrustSites {

    public TrustManager acceptingManager() {
        // Defect: an empty checkServerTrusted body accepts every chain.
        return new X509TrustManager() {
            @Override
            public void checkServerTrusted(X509Certificate[] chain, String authType) {
                // Deliberately silent: the chain is never validated.
            }

            @Override
            public void checkClientTrusted(X509Certificate[] chain, String authType) {
                // Client chains are not validated in this synthetic case.
            }

            @Override
            public X509Certificate[] getAcceptedIssuers() {
                return new X509Certificate[0];
            }
        };
    }

    public TrustManager strictManager() {
        // Clean near-miss: a body that throws on failure stays silent.
        return new X509TrustManager() {
            @Override
            public void checkServerTrusted(X509Certificate[] chain, String authType)
                    throws CertificateException {
                if (chain == null || chain.length == 0) {
                    throw new CertificateException("empty certificate chain");
                }
            }

            @Override
            public void checkClientTrusted(X509Certificate[] chain, String authType)
                    throws CertificateException {
                // Client chains are not validated in this synthetic case.
            }

            @Override
            public X509Certificate[] getAcceptedIssuers() {
                return new X509Certificate[0];
            }
        };
    }
}