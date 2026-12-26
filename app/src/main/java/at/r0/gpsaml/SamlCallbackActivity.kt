package at.r0.gpsaml

import android.app.Activity
import android.content.Intent
import android.os.Bundle
import android.util.Log
import android.widget.Toast

/**
 * Entry point for `globalprotectcallback:` URLs. The PAN post-SAML page
 * navigates here (meta refresh) after the default browser authenticates
 * against Keycloak; the callback payload is base64 HTML with the usual
 * saml-auth-status / saml-username / *-cookie tags, or a CAS query string.
 * Forwards the parsed result to MainActivity (singleTop onNewIntent).
 */
/** Portal host for the in-flight browser SAML login (callback activity has no extras). */
object SamlSession { var portal: String? = null }

class SamlCallbackActivity : Activity() {

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val data = intent.data
        if (data == null) { fail("Missing callback URI"); return }
        // Two forms: globalprotectcallback:<payload> (scheme) or
        // https://applink.gpcloudservice.com/globalprotectcallback/<payload>.
        val payload = when {
            data.scheme.equals("globalprotectcallback", ignoreCase = true) ->
                data.schemeSpecificPart
            data.scheme.equals("https", ignoreCase = true) &&
                data.host.equals("applink.gpcloudservice.com", ignoreCase = true) &&
                data.path?.startsWith("/globalprotectcallback") == true ->
                data.path!!.removePrefix("/globalprotectcallback").trimStart('/')
            else -> { fail("Unexpected callback URI: $data"); return }
        }
        Log.d("gpsaml", "SamlCallbackActivity data=$data")
        try {
            val result = GpProtocol.parseGpcallback("globalprotectcallback:$payload")
            Log.d("gpsaml", "callback parsed user=${result.username}")
            startActivity(Intent(this, MainActivity::class.java).apply {
                addFlags(Intent.FLAG_ACTIVITY_CLEAR_TOP or Intent.FLAG_ACTIVITY_SINGLE_TOP)
                SamlSession.portal?.let { putExtra(SamlActivity.EXTRA_PORTAL, it) }
                putExtra(SamlActivity.RESULT_USERNAME, result.username)
                result.preloginCookie?.let { putExtra(SamlActivity.RESULT_PRELOGIN_COOKIE, it) }
                result.portalUserauthcookie?.let { putExtra(SamlActivity.RESULT_PORTAL_COOKIE, it) }
                result.token?.let { putExtra(SamlActivity.RESULT_TOKEN, it) }
            })
        } catch (e: Exception) {
            fail(e.message ?: "Invalid globalprotectcallback payload")
        }
        finish()
    }

    private fun fail(message: String) {
        Toast.makeText(this, "SAML callback failed: $message", Toast.LENGTH_LONG).show()
        finish()
    }
}
