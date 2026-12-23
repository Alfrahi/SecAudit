package com.secaudit.synthetic.realworld.clean

import android.content.Context
import android.hardware.biometrics.BiometricPrompt
import androidx.room.Room
import androidx.room.RoomDatabase
import com.tencent.mmkv.MMKV
import net.sqlcipher.database.SupportFactory
import javax.crypto.Cipher

class RealworldCleanStorage {
    fun openEncryptedStores(ctx: Context, dbPassphrase: ByteArray, mmkvKey: String) {
        val factory = SupportFactory(dbPassphrase)
        Room.databaseBuilder(
            ctx,
            RoomDatabase::class.java,
            "secure_profile.db"
        ).apply {
            openHelperFactory(factory)
        }.build()

        MMKV.mmkvWithID("secure_prefs", MMKV.SINGLE_PROCESS_MODE, mmkvKey)
    }

    fun authenticateBound(
        prompt: BiometricPrompt,
        info: BiometricPrompt.PromptInfo,
        cipher: Cipher
    ) {
        prompt.authenticate(info, BiometricPrompt.CryptoObject(cipher))
    }
}
