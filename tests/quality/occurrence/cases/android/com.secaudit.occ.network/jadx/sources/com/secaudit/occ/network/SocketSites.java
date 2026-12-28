package com.secaudit.occ.network;

import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.SSLSocketFactory;

/** Raw SSLSocket usage without hostname verification, and the hardened near-miss. */
public class SocketSites {

    public SSLSocket rawSocket(String host) throws Exception {
        // Defect: createSocket without endpoint identification.
        SSLSocketFactory factory = SSLSocketFactory.getDefault();
        return (SSLSocket) factory.createSocket(host, 443);
    }

    public SSLSocket verifiedSocket(String host) throws Exception {
        // Clean near-miss: endpoint identification is enforced on the socket.
        SSLSocketFactory factory = SSLSocketFactory.getDefault();
        SSLSocket socket = (SSLSocket) factory.createSocket(host, 443);
        SSLParameters params = socket.getSSLParameters();
        params.setEndpointIdentificationAlgorithm("HTTPS");
        socket.setSSLParameters(params);
        return socket;
    }
}