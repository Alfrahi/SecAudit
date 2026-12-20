package a.b;

import java.security.MessageDigest;

/** Renamed-build variant: legacy-hash occurrence whose class is matched by alias. */
public class c {

    public byte[] legacyHash(String input) throws Exception {
        MessageDigest digest = MessageDigest.getInstance("MD5");
        return digest.digest(input.getBytes("UTF-8"));
    }
}
