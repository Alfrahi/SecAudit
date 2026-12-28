package com.secaudit.occ.network;

import java.io.InputStream;
import java.net.HttpURLConnection;
import java.net.URL;

/** Cleartext endpoint defects and their HTTPS near-misses. */
public class CleartextSites {

    public InputStream fetchLegacyReport() throws Exception {
        // Defect: cleartext HTTP endpoint on a remote host.
        URL url = new URL("http://reports.corp-synth.test/v1/latest");
        HttpURLConnection con = (HttpURLConnection) url.openConnection();
        return con.getInputStream();
    }

    public InputStream fetchSecureReport() throws Exception {
        // Clean near-miss: the same endpoint over HTTPS stays silent.
        URL url = new URL("https://reports.corp-synth.test/v1/latest");
        HttpURLConnection con = (HttpURLConnection) url.openConnection();
        return con.getInputStream();
    }
}