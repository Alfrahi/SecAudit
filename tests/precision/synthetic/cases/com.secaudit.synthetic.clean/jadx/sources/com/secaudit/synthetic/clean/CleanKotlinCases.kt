package com.secaudit.synthetic.clean

import android.content.Intent
import android.hardware.biometrics.BiometricPrompt
import javax.crypto.Cipher

class CleanKotlinCases {
    fun biometricWithCrypto(prompt: BiometricPrompt, info: BiometricPrompt.PromptInfo, cipher: Cipher) {
        val cryptoObject = BiometricPrompt.CryptoObject(cipher)
        prompt.authenticate(info, cryptoObject)
    }

    fun sanitizedIntentUri(raw: String): Intent {
        return Intent.parseUri(raw, Intent.URI_INTENT_SCHEME).apply {
            addCategory(Intent.CATEGORY_BROWSABLE)
            component = null
            selector = null
        }
    }
}
