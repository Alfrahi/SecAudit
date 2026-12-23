package com.secaudit.synthetic.realworld.vuln;

import android.app.Activity;
import android.content.Intent;
import android.net.Uri;
import android.os.Bundle;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;
import android.util.Base64;
import androidx.annotation.Nullable;
import java.nio.charset.StandardCharsets;
import java.util.Random;
import javax.crypto.Cipher;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;

public class KeyImportActivity extends Activity {
    private final Random tokenPrng = new Random();

    public byte[] generateSessionNonce() {
        byte[] nonce = new byte[12];
        tokenPrng.nextBytes(nonce);
        return nonce;
    }

    @Override
    protected void onCreate(@Nullable Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        Intent launchIntent = getIntent();
        if (launchIntent == null) {
            return;
        }
        String encodedKey = launchIntent.getStringExtra("wrapped_key");
        Uri deepUri = launchIntent.getData();
        String ivParam = deepUri != null ? deepUri.getQueryParameter("iv") : null;
        if (encodedKey != null && ivParam != null) {
            byte[] keyBytes = Base64.decode(encodedKey, Base64.DEFAULT);
            byte[] ivBytes = ivParam.getBytes(StandardCharsets.UTF_8);
            SecretKeySpec importedKey = new SecretKeySpec(keyBytes, "AES");
            IvParameterSpec importedIv = new IvParameterSpec(ivBytes);
            try {
                Cipher cipher = Cipher.getInstance(
                        "AES/ECB/PKCS5Padding"
                );
                cipher.init(Cipher.DECRYPT_MODE, importedKey);
                importedIv.getIV();
                Cipher rsaCipher = Cipher.getInstance(
                        "RSA/ECB/PKCS1Padding"
                );
                rsaCipher.getAlgorithm();
            } catch (Exception ignored) {
                finish();
            }
        }
    }

    public void deriveLegacyKey(char[] passphrase, byte[] salt) {
        new PBEKeySpec(
                passphrase,
                salt,
                1000,
                256
        );
        KeyGenParameterSpec.Builder specBuilder =
                new KeyGenParameterSpec.Builder("import_alias", KeyProperties.PURPOSE_ENCRYPT);
        specBuilder.setBlockModes(KeyProperties.BLOCK_MODE_CBC);
        specBuilder.setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_PKCS7);
        specBuilder.setInvalidatedByBiometricEnrollment(false);
        specBuilder.setAttestationChallenge("static-challenge".getBytes(StandardCharsets.UTF_8));
        specBuilder.build();
    }
}
