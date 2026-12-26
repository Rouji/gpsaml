package at.r0.gpsaml

import android.content.Context
import android.content.Intent
import android.net.Uri
import java.net.InetAddress
import java.net.ServerSocket
import java.security.SecureRandom
import kotlin.concurrent.thread

/**
 * Delegates SAML login to the default browser (e.g. Firefox), where passkeys
 * work natively — embedded WebViews cannot do WebAuthn for an RP the app
 * is not Digital-Asset-Links-associated with (idp.example.com has no
 * assetlinks.json for us).
 *
 * An Intent cannot POST, so for POST saml-requests a one-shot loopback page
 * auto-submits the IdP form. After login the PAN post-auth page navigates to
 * `globalprotectcallback:<base64 html>` (see SamlCallbackActivity).
 */
object ExternalSaml {

    /**
     * @param launch how to open the URL: MainActivity passes
     * [Context.startActivity]; the Quick Settings tile passes
     * [TileService.startActivityAndCollapse] via a PendingIntent, since
     * starting an activity from a service is not allowed otherwise.
     */
    fun launch(
        context: Context,
        saml: GpProtocol.SamlPrelogin,
        launch: (Intent) -> Unit = { context.startActivity(it) },
    ) {
        if (saml.method == "REDIRECT") {
            openBrowser(launch, saml.request)
            return
        }
        val form = GpProtocol.parseSamlForm(saml.request)
        val server = LoopbackFormServer(form, timeoutSeconds = saml.timeoutSeconds.coerceIn(30, 600))
        openBrowser(launch, server.start())
    }

    private fun openBrowser(launch: (Intent) -> Unit, url: String) {
        // No setPackage/chooser: let the system default browser (Firefox) handle it.
        launch(Intent(Intent.ACTION_VIEW, Uri.parse(url)).apply {
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        })
    }
}

/** Serves one auto-submitting copy of the SAML form from 127.0.0.1, then exits. */
private class LoopbackFormServer(private val form: GpProtocol.SamlForm, private val timeoutSeconds: Int) {

    private var socket: ServerSocket? = null
    private val token: String = ByteArray(16).also { SecureRandom().nextBytes(it) }
        .joinToString("") { "%02x".format(it) }

    fun start(): String {
        socket = ServerSocket(0, 1, InetAddress.getByName("127.0.0.1"))
        val port = socket!!.localPort
        thread(name = "gp-loopback", isDaemon = true) {
            try {
                socket!!.soTimeout = timeoutSeconds * 1000
                val conn = socket!!.accept()
                // Drain request headers WITHOUT closing the input stream
                // (closing a Socket input stream closes the socket itself).
                val input = conn.getInputStream()
                val firstLine = readLine(input)
                val requestPath = firstLine?.split(' ')?.getOrNull(1)
                if (requestPath != "/$token") {
                    conn.getOutputStream().use { out ->
                        out.write("HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".toByteArray(Charsets.US_ASCII))
                        out.flush()
                    }
                    conn.close()
                    return@thread
                }
                var emptyLine = false
                while (!emptyLine) {
                    val line = readLine(input) ?: ""
                    emptyLine = line.isEmpty()
                }
                val page = renderPage()
                val bytes = page.toByteArray(Charsets.UTF_8)
                conn.getOutputStream().use { out ->
                    out.write("HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: $bytes\r\nConnection: close\r\n\r\n".toByteArray(Charsets.US_ASCII))
                    out.write(bytes)
                    out.flush()
                }
                conn.close()
            } catch (_: Exception) { /* browser never came, or timed out */ }
            finally { try { socket?.close() } catch (_: Exception) {} }
        }
        return "http://127.0.0.1:$port/$token"
    }

    private fun readLine(input: java.io.InputStream): String? {
        var line = ""
        var sawAny = false
        while (true) {
            val b = input.read()
            if (b == -1) return if (sawAny) line else null
            sawAny = true
            if (b == '\n'.code) break
            if (b != '\r'.code) line += b.toChar()
        }
        return line
    }

    private fun renderPage(): String {
        val inputs = form.fields.entries.joinToString("\n") {
            """<input type="hidden" name="${escapeAttr(it.key)}" value="${escapeAttr(it.value)}" />"""
        }
        return """<!doctype html><html><head><meta charset="utf-8"><title>Redirecting to sign-in…</title></head>
<body><form id="f" method="POST" action="${escapeAttr(form.action)}">$inputs
<p>Continuing to your identity provider…</p>
<button type="submit">Continue to sign in</button></form>
<script>document.getElementById('f').submit();</script></body></html>"""
    }

    private fun escapeAttr(s: String): String = s
        .replace("&", "&amp;").replace("\"", "&quot;").replace("<", "&lt;").replace(">", "&gt;")
}
