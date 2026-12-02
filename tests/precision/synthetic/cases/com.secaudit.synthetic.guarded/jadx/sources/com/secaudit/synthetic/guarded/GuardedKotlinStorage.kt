package com.secaudit.synthetic.guarded

import io.realm.RealmConfiguration

class GuardedKotlinStorage {
    fun openScopedEncryptedRealm(key: ByteArray): RealmConfiguration {
        return RealmConfiguration.Builder().apply {
            name("guarded.realm")
            encryptionKey(key)
        }.build()
    }
}
