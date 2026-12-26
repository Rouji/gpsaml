package at.r0.gpsaml

import android.app.Activity
import android.content.Intent
import android.net.VpnService
import android.os.Bundle
import android.widget.Toast

/**
 * Entry point for `globalprotectcallback:` URLs. The PAN post-SAML page
 * navigates here (meta refresh) after the default browser authenticates
 * against Keycloak; the callback payload is base64 HTML with the usual
 * saml-auth-status / saml-username / *-cookie tags, or a CAS query string.
 * Only proceeds when a pending [SamlSession] exists (single-use,
 * expiring); the parsed result is stored there, never in Intent extras.
 *
 * UI-started logins hand the result to MainActivity for user confirmation
 * before connecting. Headless (tile-started) logins start the VPN
 * directly, without MainActivity ever appearing.
 */
class SamlCallbackActivity : Activity() {

    private var headlessPending: Intent? = null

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
            val pending = SamlSession.consumePending()
            if (pending == null) { fail("Pending SAML login expired"); return }
            SamlSession.storeResult(pending.portal, result)
            if (pending.headless) {
                startVpnDirectly(pending.portal, result)
            } else {
                startActivity(Intent(this, MainActivity::class.java).apply {
                    addFlags(Intent.FLAG_ACTIVITY_CLEAR_TOP or Intent.FLAG_ACTIVITY_SINGLE_TOP)
                })
            }
            finish()
        } catch (e: Exception) {
            fail(e.message ?: "Invalid globalprotectcallback payload")
        }
    }

    /** Headless path: no MainActivity, no confirmation dialog. The VPN
     *  permission prompt (if not yet granted) is the only UI. */
    private fun startVpnDirectly(portal: String, saml: GpProtocol.SamlAuthData) {
        val normalized = GpProtocol.normalizePortalHost(portal)
        if (normalized == null) { fail("Invalid portal host"); return }
        val intent = Intent(this, GpVpnService::class.java).apply {
            putExtra(GpVpnService.EXTRA_PORTAL, normalized)
            putExtra(GpVpnService.EXTRA_USERNAME, saml.username)
            saml.preloginCookie?.let { putExtra(GpVpnService.EXTRA_PRELOGIN_COOKIE, it) }
            saml.portalUserauthcookie?.let { putExtra(GpVpnService.EXTRA_PORTAL_COOKIE, it) }
            saml.token?.let { putExtra(GpVpnService.EXTRA_TOKEN, it) }
        }
        val permission = VpnService.prepare(this)
        if (permission != null) {
            headlessPending = intent
            startActivityForResult(permission, REQ_VPN_PREPARE)
        } else {
            startForegroundService(intent)
        }
    }

    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode == REQ_VPN_PREPARE && resultCode == Activity.RESULT_OK) {
            headlessPending?.let { startForegroundService(it) }
        }
        headlessPending = null
    }

    private fun fail(message: String) {
        Toast.makeText(this, "SAML callback failed: $message", Toast.LENGTH_LONG).show()
        finish()
    }

    companion object {
        private const val REQ_VPN_PREPARE = 2
    }
}
