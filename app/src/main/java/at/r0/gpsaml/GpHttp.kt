package at.r0.gpsaml

import java.io.BufferedReader
import java.io.InputStreamReader
import java.net.HttpURLConnection
import java.net.URL

/**
 * HTTPS transport used only for the portal prelogin that seeds the browser
 * SAML login. The authenticated tunnel itself is handled by the native
 * OpenConnect engine (see VpnService). Stateless.
 */
object GpHttp {

    private fun post(host: String, path: String, params: Map<String, String>): String {
        val normalized = GpProtocol.requirePortalHost(host)
        val conn = (URL("https://$normalized$path").openConnection() as HttpURLConnection).apply {
            requestMethod = "POST"
            doOutput = true
            doInput = true
            connectTimeout = 15_000
            readTimeout = 30_000
            instanceFollowRedirects = false
            setRequestProperty("User-Agent", GpProtocol.USER_AGENT)
            setRequestProperty("Content-Type", "application/x-www-form-urlencoded")
        }
        val body = GpProtocol.encodeForm(params).toByteArray(Charsets.UTF_8)
        conn.setRequestProperty("Content-Length", body.size.toString())
        conn.outputStream.use { it.write(body) }
        val stream = if (conn.responseCode in 200..399) conn.inputStream else conn.errorStream
            ?: throw IllegalStateException("HTTP ${conn.responseCode} from ${conn.url}")
        return BufferedReader(InputStreamReader(stream, Charsets.UTF_8)).use { it.readText() }
    }

    fun portalPrelogin(host: String, identity: Identity, externalBrowser: Boolean = false): GpProtocol.PreloginResult =
        GpProtocol.parsePrelogin(post(host, "/global-protect/prelogin.esp", GpProtocol.preloginParams(identity, externalBrowser)))

    /** Portal getconfig with the SAML cookies (prelogin-cookie / portal-userauthcookie). */
    fun portalGetconfig(host: String, identity: Identity, saml: GpProtocol.SamlAuthData): GpProtocol.PortalConfig {
        val normalized = GpProtocol.requirePortalHost(host)
        val cfg = GpProtocol.parsePortalConfig(
            post(normalized, "/global-protect/getconfig.esp", GpProtocol.portalGetconfigParams(identity, saml, normalized)),
        )
        if (cfg.cscRequired) throw GpProtocol.SamlParseException("Portal requires CSC checks; this build sends csc-support=no")
        if (cfg.gateways.isEmpty()) throw GpProtocol.SamlParseException("getconfig returned no gateways")
        return cfg
    }
}
