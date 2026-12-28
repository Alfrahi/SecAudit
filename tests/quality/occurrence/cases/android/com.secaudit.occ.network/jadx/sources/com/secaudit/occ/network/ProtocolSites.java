package com.secaudit.occ.network;

import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLSocket;

/** Legacy protocol and weak cipher-suite defects with a modern near-miss. */
public class ProtocolSites {

    public void enableLegacyProtocols(SSLSocket socket) {
        // Defect: TLS 1.1 left negotiable.
        socket.setEnabledProtocols(new String[]{"TLSv1.1"});
    }

    public SSLContext legacyContext() throws Exception {
        // Defect: an SSLv3 security context.
        return SSLContext.getInstance("SSLv3");
    }

    public void enableNullSuite(SSLSocket socket) {
        // Defect: a NULL-encryption cipher suite in the enabled allowlist.
        socket.setEnabledCipherSuites(new String[]{"TLS_RSA_WITH_NULL_SHA"});
    }

    public void enableModernStack(SSLSocket socket) throws Exception {
        // Clean near-miss: TLS 1.3 with an AEAD suite stays silent.
        SSLContext context = SSLContext.getInstance("TLSv1.3");
        context.init(null, null, null);
        socket.setEnabledProtocols(new String[]{"TLSv1.3"});
        socket.setEnabledCipherSuites(new String[]{"TLS_AES_128_GCM_SHA256"});
    }
}