package at.r0.gpsaml

import java.io.BufferedReader
import java.io.InputStreamReader
import java.net.HttpURLConnection
import java.net.URL

/**
 * HTTPS transport used only for the portal prelogin that seeds the browser
 * SAML login. The authenticated tunnel itself is handled by the native
 * OpenConnect engine (see VpnService).
 */
class GpHttp {

    fun portalPrelogin(host: String, identity: Identity, externalBrowser: Boolean = false): GpProtocol.PreloginResult {
        val conn = (URL("https://$host/global-protect/prelogin.esp").openConnection() as HttpURLConnection).apply {
            requestMethod = "POST"
            doOutput = true
            doInput = true
            connectTimeout = 15_000
            readTimeout = 30_000
            instanceFollowRedirects = false
            setRequestProperty("User-Agent", GpProtocol.USER_AGENT)
            setRequestProperty("Content-Type", "application/x-www-form-urlencoded")
        }
        val body = GpProtocol.encodeForm(GpProtocol.preloginParams(identity, externalBrowser)).toByteArray(Charsets.UTF_8)
        conn.setRequestProperty("Content-Length", body.size.toString())
        conn.outputStream.use { it.write(body) }
        val stream = if (conn.responseCode in 200..399) conn.inputStream else conn.errorStream
            ?: throw IllegalStateException("HTTP ${conn.responseCode} from ${conn.url}")
        val xml = BufferedReader(InputStreamReader(stream, Charsets.UTF_8)).use { it.readText() }
        return GpProtocol.parsePrelogin(xml)
    }

    /** Portal getconfig with the SAML cookies (prelogin-cookie / portal-userauthcookie). */
    fun portalGetconfig(host: String, identity: Identity, saml: GpProtocol.SamlAuthData): GpProtocol.PortalConfig {
        val conn = (URL("https://$host/global-protect/getconfig.esp").openConnection() as HttpURLConnection).apply {
            requestMethod = "POST"
            doOutput = true
            doInput = true
            connectTimeout = 15_000
            readTimeout = 30_000
            setRequestProperty("User-Agent", GpProtocol.USER_AGENT)
            setRequestProperty("Content-Type", "application/x-www-form-urlencoded")
        }
        val body = GpProtocol.encodeForm(GpProtocol.portalGetconfigParams(identity, saml.username, saml, host)).toByteArray(Charsets.UTF_8)
        conn.setRequestProperty("Content-Length", body.size.toString())
        conn.outputStream.use { it.write(body) }
        val stream = if (conn.responseCode in 200..399) conn.inputStream else conn.errorStream
            ?: throw IllegalStateException("HTTP ${conn.responseCode} from ${conn.url}")
        val cfg = GpProtocol.parsePortalConfig(BufferedReader(InputStreamReader(stream, Charsets.UTF_8)).use { it.readText() })
        if (cfg.cscRequired) throw GpProtocol.SamlParseException("Portal requires CSC checks; this build sends csc-support=no")
        if (cfg.gateways.isEmpty()) throw GpProtocol.SamlParseException("getconfig returned no gateways")
        return cfg
    }
}
