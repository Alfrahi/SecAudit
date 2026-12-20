package com.secaudit.occ.holdout;

import java.security.Key;
import javax.crypto.Cipher;

/** Holdout-only weak-block-mode sites; excluded from tuning until unfrozen. */
public class HoldoutSites {

    public byte[] holdoutOne(byte[] data, Key key) throws Exception {
        Cipher cipher = Cipher.getInstance("AES/ECB/PKCS5Padding");
        cipher.init(Cipher.ENCRYPT_MODE, key);
        return cipher.doFinal(data);
    }

    public byte[] holdoutTwo(byte[] data, Key key) throws Exception {
        Cipher cipher = Cipher.getInstance("AES/ECB/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, key);
        return cipher.doFinal(data);
    }
}
