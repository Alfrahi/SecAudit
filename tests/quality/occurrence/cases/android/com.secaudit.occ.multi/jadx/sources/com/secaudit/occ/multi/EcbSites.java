package com.secaudit.occ.multi;

import java.security.Key;
import javax.crypto.Cipher;

/** Three independent weak-block-mode call sites, one per method, for occurrence counting. */
public class EcbSites {

    public byte[] siteOne(byte[] data, Key key) throws Exception {
        Cipher cipher = Cipher.getInstance("AES/ECB/PKCS5Padding");
        cipher.init(Cipher.ENCRYPT_MODE, key);
        return cipher.doFinal(data);
    }

    public byte[] siteTwoBareAes(byte[] data, Key key) throws Exception {
        // Bare "AES" defaults to ECB/PKCS5Padding on the JCE: the same defect class.
        Cipher cipher = Cipher.getInstance("AES");
        cipher.init(Cipher.ENCRYPT_MODE, key);
        return cipher.doFinal(data);
    }

    public byte[] siteThreeNoPadding(byte[] data, Key key) throws Exception {
        Cipher cipher = Cipher.getInstance("AES/ECB/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, key);
        return cipher.doFinal(data);
    }
}
