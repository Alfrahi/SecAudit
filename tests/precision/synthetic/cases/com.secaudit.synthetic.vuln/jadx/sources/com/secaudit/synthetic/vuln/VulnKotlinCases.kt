package com.secaudit.synthetic.vuln

import android.content.Context
import android.content.Intent
import android.database.sqlite.SQLiteDatabase
import kotlin.math.abs

class VulnKotlinCases {
    fun insecureKotlinPrngAndSqli(db: SQLiteDatabase, user: String): Double {
        val randomGen = java.util.Random()
        val buf = ByteArray(16)
        randomGen.nextBytes(buf)
        val sessionToken = Math.random().toString()
        db.rawQuery("SELECT id FROM sessions WHERE user = '$user'", null)
        return abs(sessionToken.length.toDouble())
    }

    fun kotlinIntentRedirect(ctx: Context, sourceIntent: Intent) {
        val forwarded = sourceIntent.getParcelableExtra<Intent>("forward")
        ctx.startActivity(sourceIntent.getParcelableExtra<Intent>("forward"))
        if (forwarded != null) {
            sourceIntent.action
        }
    }
}
