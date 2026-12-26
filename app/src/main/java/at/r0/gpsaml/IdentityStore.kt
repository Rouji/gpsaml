package at.r0.gpsaml

import android.content.Context
import android.os.Build
import java.util.UUID

/** Persisted host identity, analogous to gpclient's os_profile host-id/serial. */
object IdentityStore {
    fun load(context: Context): Identity {
        val prefs = context.getSharedPreferences("identity", Context.MODE_PRIVATE)
        val hostId = prefs.getString("host-id", null) ?: UUID.randomUUID().toString().also {
            prefs.edit().putString("host-id", it).apply()
        }
        val serialno = prefs.getString("serialno", null) ?: UUID.randomUUID().toString().replace("-", "").uppercase().also {
            prefs.edit().putString("serialno", it).apply()
        }
        val computer = "Android-" + Build.MODEL.replace(Regex("[^A-Za-z0-9._-]"), "-")
        return Identity(hostId, serialno, computer)
    }
}
