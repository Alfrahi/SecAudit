package com.secaudit.synthetic.realworld.vuln

import android.content.Context
import androidx.room.Room
import androidx.room.RoomDatabase
import com.tencent.mmkv.MMKV
import io.realm.RealmConfiguration
import java.security.KeyPairGenerator
import java.security.SecureRandom
import java.security.spec.ECGenParameterSpec

class RealworldVulnStorage {
    fun openPlainStores(ctx: Context) {
        Room.databaseBuilder(
            ctx,
            RoomDatabase::class.java,
            "customer_profile.db"
        ).build()

        MMKV.defaultMMKV()

        RealmConfiguration.Builder()
            .name("offline_cache.realm")
            .build()
    }

    fun weakParameters(): ByteArray {
        val prng = SecureRandom()
        prng.setSeed(133742L)
        val rsa = KeyPairGenerator.getInstance("RSA")
        rsa.initialize(1024)
        ECGenParameterSpec("secp192r1")
        val out = ByteArray(16)
        prng.nextBytes(out)
        return out
    }
}
