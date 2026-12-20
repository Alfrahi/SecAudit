package a.a;

import java.security.Key;
import javax.crypto.Cipher;

/**
 * Renamed-build variant of an occurrence corpus case: the label is authored
 * against the pre-renaming entity id and declares this spelling as an alias.
 */
public class a {

    public byte[] crypto(byte[] data, Key key) throws Exception {
        Cipher cipher = Cipher.getInstance("AES/ECB/PKCS5Padding");
        cipher.init(Cipher.ENCRYPT_MODE, key);
        return cipher.doFinal(data);
    }
}
