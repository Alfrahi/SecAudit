package com.secaudit.occ.multi;

import java.security.Key;
import java.security.MessageDigest;
import javax.crypto.Cipher;

/** Legacy-primitive call sites; the DES site intentionally trips two rules at once. */
public class LegacySites {

    public byte[] md5Site(String input) throws Exception {
        MessageDigest digest = MessageDigest.getInstance("MD5");
        return digest.digest(input.getBytes("UTF-8"));
    }

    public byte[] desSite(byte[] data, Key key) throws Exception {
        // DES/ECB is both a legacy primitive and a weak block mode: two labelled
        // occurrences share one entity, one per rule.
        Cipher cipher = Cipher.getInstance("DES/ECB/PKCS5Padding");
        cipher.init(Cipher.ENCRYPT_MODE, key);
        return cipher.doFinal(data);
    }
}
