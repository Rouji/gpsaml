package at.r0.gpsaml

import android.app.Activity
import android.content.Intent
import android.os.Bundle
import android.widget.Toast

/**
 * Entry point for `globalprotectcallback:` URLs. The PAN post-SAML page
 * navigates here (meta refresh) after the default browser authenticates
 * against Keycloak; the callback payload is base64 HTML with the usual
 * saml-auth-status / saml-username / *-cookie tags, or a CAS query string.
 * Only proceeds when MainActivity has a pending [SamlSession] (single-use,
 * expiring); the parsed result is stored there, never in Intent extras,
 * and MainActivity is launched with a plain intent.
 */
class SamlCallbackActivity : Activity() {

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val data = intent.data
        if (data == null) { fail("Missing callback URI"); return }
        if (!SamlSession.hasPending()) { fail("No pending SAML login"); return }
        // Two forms: globalprotectcallback:<payload> (scheme) or
        // https://applink.gpcloudservice.com/globalprotectcallback/<payload>.
        val payload: String? = when {
            data.scheme.equals("globalprotectcallback", ignoreCase = true) ->
                data.schemeSpecificPart
            data.scheme.equals("https", ignoreCase = true) &&
                data.host.equals("applink.gpcloudservice.com", ignoreCase = true) ->
                data.path?.takeIf { it.startsWith("/globalprotectcallback") }
                    ?.removePrefix("/globalprotectcallback")?.trimStart('/')
            else -> null
        }
        if (payload == null) { fail("Unexpected callback URI"); return }
        try {
            val result = GpProtocol.parseGpcallback("globalprotectcallback:$payload")
            val portal = SamlSession.consumePending()
            if (portal == null) { fail("Pending SAML login expired"); return }
            SamlSession.storeResult(portal, result)
            startActivity(Intent(this, MainActivity::class.java).apply {
                addFlags(Intent.FLAG_ACTIVITY_CLEAR_TOP or Intent.FLAG_ACTIVITY_SINGLE_TOP)
            })
            finish()
        } catch (e: Exception) {
            fail(e.message ?: "Invalid globalprotectcallback payload")
        }
    }

    private fun fail(message: String) {
        Toast.makeText(this, "SAML callback failed: $message", Toast.LENGTH_LONG).show()
        finish()
    }
}
