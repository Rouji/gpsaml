package at.r0.gpsaml

import android.content.Context
import android.os.Build
import java.util.UUID

/** Persisted host identity, analogous to gpclient's os_profile host-id/serial. */
object IdentityStore {
    fun load(context: Context): Identity {
        val prefs = context.getSharedPreferences("identity", Context.MODE_PRIVATE)
        var hostId = prefs.getString("host-id", null)
        var serialno = prefs.getString("serialno", null)
        val editor = prefs.edit()
        var dirty = false
        if (hostId == null) {
            hostId = UUID.randomUUID().toString()
            editor.putString("host-id", hostId)
            dirty = true
        }
        if (serialno == null) {
            serialno = UUID.randomUUID().toString().replace("-", "").uppercase()
            editor.putString("serialno", serialno)
            dirty = true
        }
        if (dirty) editor.apply()
        val computer = "Android-" + Build.MODEL.replace(Regex("[^A-Za-z0-9._-]"), "-")
        return Identity(hostId, serialno, computer)
    }

    // TOFU peer-cert pins, keyed by the actual peer hostname
    // (portal host only as fallback when the peer hostname is unknown).
    fun getCertFingerprint(context: Context, host: String): String? =
        context.getSharedPreferences("cert-pins", Context.MODE_PRIVATE)
            .getString("pin:${host.lowercase()}", null)

    fun storeCertFingerprint(context: Context, host: String, fingerprint: String) {
        context.getSharedPreferences("cert-pins", Context.MODE_PRIVATE)
            .edit().putString("pin:${host.lowercase()}", fingerprint).apply()
    }
}
