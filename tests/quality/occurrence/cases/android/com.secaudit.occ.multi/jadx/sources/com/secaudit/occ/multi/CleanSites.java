package com.secaudit.occ.multi;

import java.security.Key;
import java.security.MessageDigest;
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;

/**
 * Clean surfaces: near-miss spellings that must stay silent for the rules they
 * resemble, plus one informational no-IV indicator the corpus labels as such.
 */
public class CleanSites {

    public byte[] gcmSite(byte[] data, Key key, byte[] iv) throws Exception {
        // GCM is not ECB; it must not be attributed to CRYPTO-ECB.  The missing-IV
        // review indicator (CRYPTO-NOIV) is expected here and labelled as such.
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, key, new GCMParameterSpec(128, iv));
        return cipher.doFinal(data);
    }

    public String sha256Site(String input) throws Exception {
        // SHA-256 is not a legacy hash; CRYPTO-LEGACY must stay silent here.
        MessageDigest digest = MessageDigest.getInstance("SHA-256");
        byte[] out = digest.digest(input.getBytes("UTF-8"));
        StringBuilder sb = new StringBuilder();
        for (byte b : out) {
            sb.append(String.format("%02x", b));
        }
        return sb.toString();
    }
}
